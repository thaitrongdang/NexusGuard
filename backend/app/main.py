"""NexusGuard FastAPI application, WebSocket live event hub, and API Contract v1 routes."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Header, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.ai.inference import RiskInferenceEngine
from app.config import Settings
from app.core.ledger import NexusGuardLedger
from app.core.relay import ConsortiumRelay
from app.core.step_up import build_soc_trace, verify_step_up
from app.crypto.jws_cert import Iso20022JwsSigner
from app.demo.scenarios import run_scenario
from app.errors import NexusGuardError
from app.schemas import (
    APIErrorDetail,
    APIErrorResponse,
    DemoConfigRequest,
    DemoConfigResponse,
    HealthResponse,
    LiveWsEvent,
    ResetDemoResponse,
    RunScenarioRequest,
    RunScenarioResponse,
    SimoBroadcastRequest,
    SimoBroadcastResponse,
    SocTraceResponse,
    StepUpVerifyRequest,
    StepUpVerifyResponse,
    SystemStateResponse,
    TransferExecuteRequest,
    TransferExecuteResponse,
    TransferPreviewRequest,
    TransferPreviewResponse,
)

logger = logging.getLogger("nexusguard")


class WebSocketHub:
    """Manages active SOC/Mobile WebSocket subscribers and broadcasts LiveWsEvent envelopes."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)

    async def broadcast(self, event_type: str, payload: dict[str, Any]) -> None:
        envelope = LiveWsEvent(
            event_type=event_type,  # type: ignore[arg-type]
            timestamp_iso=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            payload=payload,
        ).model_dump()
        dead: list[WebSocket] = []
        for conn in list(self._connections):
            try:
                await conn.send_json(envelope)
            except Exception:
                dead.append(conn)
        for conn in dead:
            self._connections.discard(conn)


def _error_json(
    status_code: int,
    code: str,
    message: str,
    details: dict[str, Any] | None = None,
) -> JSONResponse:
    body = APIErrorResponse(
        error=APIErrorDetail(code=code, message=message, details=details or {})
    ).model_dump()
    return JSONResponse(status_code=status_code, content=body)


def create_app(
    settings: Settings | None = None,
    inference_engine: RiskInferenceEngine | None = None,
) -> FastAPI:
    """Create and configure the NexusGuard FastAPI application."""
    cfg = settings or Settings()
    engine = inference_engine or RiskInferenceEngine()
    relay = ConsortiumRelay(timeout_ms=cfg.fail_open_timeout_ms)
    jws_signer = Iso20022JwsSigner()
    ledger = NexusGuardLedger(
        settings=cfg,
        inference_engine=engine,
        relay_fn=relay.relay,
    )
    ws_hub = WebSocketHub()

    app = FastAPI(
        title="NexusGuard MVP Backend",
        version="1.0.0",
        description=(
            "Real-time 0% PII interbank mule contagion defense: 64-Byte Risk Token, "
            "Tagged-Tranche Watermark, 120ms Fail-Open Relay & CPU INT8 ONNX."
        ),
    )
    app.state.settings = cfg
    app.state.ledger = ledger
    app.state.relay = relay
    app.state.jws_signer = jws_signer
    app.state.ws_hub = ws_hub

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Idempotency-Key", "X-Request-ID"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(NexusGuardError)
    async def handle_domain_error(_request: Request, exc: NexusGuardError) -> JSONResponse:
        return _error_json(exc.status_code, exc.code, exc.message, exc.details)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        safe_errors = [
            {
                "loc": list(err.get("loc", ())),
                "msg": str(err.get("msg", "")),
                "type": str(err.get("type", "")),
            }
            for err in exc.errors()
        ]
        return _error_json(
            422,
            "VALIDATION_ERROR",
            "Request payload failed schema validation",
            {"errors": safe_errors},
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        code = "NOT_FOUND" if exc.status_code == 404 else f"HTTP_{exc.status_code}"
        return _error_json(exc.status_code, code, str(exc.detail))

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled NexusGuard server error: %s", exc)
        return _error_json(500, "INTERNAL_SERVER_ERROR", "An internal server error occurred")

    # -----------------------------------------------------------------------
    # API Contract v1 Routes
    # -----------------------------------------------------------------------

    @app.get("/api/v1/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            onnx_loaded=ledger.inference.onnx_loaded,
            model_version=ledger.inference.model_version,
            cpu_provider=ledger.inference.cpu_provider,
        )

    @app.get("/api/v1/state", response_model=SystemStateResponse)
    async def get_state() -> SystemStateResponse:
        return ledger.get_state()

    @app.post("/api/v1/transfers/preview", response_model=TransferPreviewResponse)
    async def preview_transfer(req: TransferPreviewRequest) -> TransferPreviewResponse:
        return ledger.preview_transfer(req)

    @app.post("/api/v1/transfers/execute", response_model=TransferExecuteResponse)
    async def execute_transfer(
        req: TransferExecuteRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> TransferExecuteResponse:
        response, events = await ledger.execute_transfer(req, idempotency_key=idempotency_key)
        for ev_type, ev_payload in events:
            await ws_hub.broadcast(ev_type, ev_payload)
        return response

    @app.post("/api/v1/step-up/verify", response_model=StepUpVerifyResponse)
    async def resolve_step_up(req: StepUpVerifyRequest) -> StepUpVerifyResponse:
        response, events = verify_step_up(ledger, req)
        for ev_type, ev_payload in events:
            await ws_hub.broadcast(ev_type, ev_payload)
        return response

    @app.get("/api/v1/soc/trace/{cluster_id}", response_model=SocTraceResponse)
    async def get_soc_trace(cluster_id: str) -> SocTraceResponse:
        return build_soc_trace(ledger, cluster_id, jws_signer)

    @app.post("/api/v1/simo/broadcast", response_model=SimoBroadcastResponse)
    async def broadcast_simo(req: SimoBroadcastRequest) -> SimoBroadcastResponse:
        entry = ledger.broadcast_simo(req.cluster_id, req.pseudonyms, req.reason)
        await ws_hub.broadcast("SIMO_BROADCASTED", entry.model_dump())
        return entry

    @app.post("/api/v1/demo/config", response_model=DemoConfigResponse)
    async def update_demo_config(req: DemoConfigRequest) -> DemoConfigResponse:
        if req.shadow_mode is not None:
            ledger.shadow_mode = req.shadow_mode
        if req.wan_delay_ms is not None:
            ledger.wan_delay_ms = req.wan_delay_ms
        return DemoConfigResponse(
            shadow_mode=ledger.shadow_mode,
            wan_delay_ms=ledger.wan_delay_ms,
        )

    @app.post("/api/v1/demo/run-scenario", response_model=RunScenarioResponse)
    async def trigger_scenario(req: RunScenarioRequest) -> RunScenarioResponse:
        return await run_scenario(ledger, req.scenario, ws_hub.broadcast)

    @app.post("/api/v1/demo/reset", response_model=ResetDemoResponse)
    async def reset_demo() -> ResetDemoResponse:
        reset_ms = ledger.reset()
        await ws_hub.broadcast("DEMO_RESET", {"reset_ms": reset_ms})
        return ResetDemoResponse(
            status="reset_complete",
            reset_ms=reset_ms,
            accounts_initialized=len(ledger.accounts),
        )

    @app.websocket("/ws/live-events")
    async def live_events_socket(ws: WebSocket) -> None:
        await ws_hub.connect(ws)
        try:
            while True:
                # Keep connection alive; ignore client ping/keepalive frames
                await ws.receive_text()
        except WebSocketDisconnect:
            ws_hub.disconnect(ws)
        except Exception:
            ws_hub.disconnect(ws)

    return app


app = create_app()
