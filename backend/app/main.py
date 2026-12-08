"""NexusGuard FastAPI application, WebSocket live event hub, and API Contract v1 routes."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Header, Path, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.ai.inference import RiskInferenceEngine
from app.config import BENCHMARK_METRICS_PATH, FRONTEND_DIST_DIR, Settings
from app.core.ledger import NexusGuardLedger
from app.core.relay import ConsortiumRelay
from app.core.step_up import build_soc_trace, verify_step_up
from app.crypto.jws_cert import Iso20022JwsSigner
from app.crypto.token64 import TokenError
from app.demo.scenarios import run_scenario
from app.errors import NexusGuardError
from app.schemas import (
    APIErrorDetail,
    APIErrorResponse,
    BenchmarksResponse,
    DemoConfigRequest,
    DemoConfigResponse,
    HealthResponse,
    LiveWsEvent,
    LiveWsEventType,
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
_MAX_WS_CONNECTIONS = 100
_WS_SEND_TIMEOUT_SEC = 2.0


class WebSocketHub:
    """Manages bounded SOC/Mobile WebSocket subscribers with concurrent timeout broadcasts."""

    def __init__(self, max_connections: int = _MAX_WS_CONNECTIONS) -> None:
        self._connections: set[WebSocket] = set()
        self._max_connections = max_connections

    async def connect(self, ws: WebSocket) -> bool:
        if len(self._connections) >= self._max_connections:
            await ws.close(code=1013, reason="WebSocket subscriber limit reached")
            return False
        await ws.accept()
        self._connections.add(ws)
        return True

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)

    async def _send_one(self, conn: WebSocket, envelope: dict[str, Any]) -> WebSocket | None:
        try:
            await asyncio.wait_for(conn.send_json(envelope), timeout=_WS_SEND_TIMEOUT_SEC)
            return None
        except Exception:
            return conn

    async def broadcast(self, event_type: LiveWsEventType, payload: dict[str, Any]) -> None:
        if not self._connections:
            return
        envelope = LiveWsEvent(
            event_type=event_type,
            timestamp_iso=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            payload=payload,
        ).model_dump()
        conns = list(self._connections)
        results = await asyncio.gather(*(self._send_one(c, envelope) for c in conns))
        for dead in results:
            if dead is not None:
                self._connections.discard(dead)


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
    benchmarks_cache: dict[str, Any] = {"mtime_ns": None, "data": None}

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
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith("/api/"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'"
            )
        return response

    @app.exception_handler(NexusGuardError)
    async def handle_domain_error(_request: Request, exc: NexusGuardError) -> JSONResponse:
        return _error_json(exc.status_code, exc.code, exc.message, exc.details)

    @app.exception_handler(TokenError)
    async def handle_token_error(_request: Request, exc: TokenError) -> JSONResponse:
        return _error_json(exc.status_code, exc.code, str(exc))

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
        idempotency_key: str | None = Header(
            default=None, alias="Idempotency-Key", min_length=1, max_length=128
        ),
    ) -> TransferExecuteResponse:
        response, events = await ledger.execute_transfer(req, idempotency_key=idempotency_key)
        for ev_type, ev_payload in events:
            await ws_hub.broadcast(ev_type, ev_payload)
        return response

    @app.post("/api/v1/step-up/verify", response_model=StepUpVerifyResponse)
    async def resolve_step_up(req: StepUpVerifyRequest) -> StepUpVerifyResponse:
        response, events = await verify_step_up(ledger, req)
        for ev_type, ev_payload in events:
            await ws_hub.broadcast(ev_type, ev_payload)
        return response

    @app.get("/api/v1/soc/trace/{cluster_id}", response_model=SocTraceResponse)
    async def get_soc_trace(
        cluster_id: str = Path(min_length=4, max_length=66),
    ) -> SocTraceResponse:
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

    @app.get("/api/v1/benchmarks", response_model=BenchmarksResponse)
    async def get_benchmarks() -> BenchmarksResponse:
        if not BENCHMARK_METRICS_PATH.exists():
            raise NexusGuardError(
                "BENCHMARKS_NOT_READY",
                "Benchmark metrics are not currently available",
                status_code=503,
            )
        mtime = BENCHMARK_METRICS_PATH.stat().st_mtime_ns
        if benchmarks_cache["mtime_ns"] != mtime or benchmarks_cache["data"] is None:
            payload = json.loads(BENCHMARK_METRICS_PATH.read_text(encoding="utf-8"))
            benchmarks_cache["data"] = BenchmarksResponse.model_validate(payload)
            benchmarks_cache["mtime_ns"] = mtime
        return benchmarks_cache["data"]

    @app.websocket("/ws/live-events")
    async def live_events_socket(ws: WebSocket) -> None:
        origin = ws.headers.get("origin")
        host = ws.headers.get("host")
        same_host_origins = {f"http://{host}", f"https://{host}"} if host else set()
        allowed_ws = set(cfg.cors_origins) | same_host_origins
        if origin is not None and origin not in allowed_ws:
            await ws.close(code=1008, reason="WebSocket origin not allowed")
            return
        if not await ws_hub.connect(ws):
            return
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            ws_hub.disconnect(ws)
        except Exception:
            ws_hub.disconnect(ws)

    # Single-origin production SPA serving (when frontend/dist is built)
    dist_index = FRONTEND_DIST_DIR / "index.html"
    if dist_index.is_file():
        assets_dir = FRONTEND_DIST_DIR / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

        dist_root = FRONTEND_DIST_DIR.resolve()

        @app.get("/", include_in_schema=False)
        async def serve_spa_root() -> FileResponse:
            return FileResponse(dist_index)

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa_fallback(full_path: str) -> Any:
            if full_path.startswith(("api/", "ws/", "docs", "redoc", "openapi.json")):
                return _error_json(404, "NOT_FOUND", "Endpoint not found")
            candidate = (dist_root / full_path).resolve()
            if candidate.is_file() and candidate.is_relative_to(dist_root):
                return FileResponse(candidate)
            return FileResponse(dist_index)

    return app


app = create_app()
