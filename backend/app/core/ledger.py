"""3-Bank + E-Wallet Digital Twin Ledger, Tagged-Tranche Watermark & 0%-PII DAG engine."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from app.ai.inference import RiskInferenceEngine, build_risk_features
from app.config import (
    COOLING_OFF_SEC,
    EARMARK_TTL_SEC,
    QD2345_SINGLE_TX_LIMIT_VND,
    RISK_GATE_THRESHOLD,
    SIMO_INSTITUTIONS_COUNT,
    Settings,
)
from app.crypto.token64 import (
    FLAG_KYB_WHITE,
    FLAG_SHADOW,
    FLAG_SIMO_HIT,
    GraphSketch,
    ReplayGuard,
    compute_tx_binding,
    encode_delta_t_log8,
    pack_risk_token,
    verify_and_decode,
)
from app.crypto.voprf import EpochVoprfPseudonymizer
from app.errors import NexusGuardError
from app.schemas import (
    AccountView,
    DagEdgeView,
    DagGraphView,
    DagNodeView,
    DemoConfigResponse,
    FailOpenLogEntry,
    LatencyBreakdown,
    PendingStepUpView,
    ShadowAuditEntry,
    ShapFactor,
    SimoBroadcastResponse,
    StepUpChallenge,
    SystemStateResponse,
    Token64Decoded,
    TrancheView,
    TransferExecuteRequest,
    TransferExecuteResponse,
    TransferPreviewRequest,
    TransferPreviewResponse,
)


@dataclass
class TaggedTranche:
    tranche_id: str
    tx_id: str
    cluster_id: str
    amount_vnd: int
    risk_score: float
    status: Literal[
        "EARMARKED_15M",
        "STEP_UP_PENDING",
        "RELEASED_REVOKED",
        "SOC_COMPLIANCE_QUEUE",
        "EXPIRED_RELEASED",
    ]
    created_at: float
    expires_at: float


@dataclass
class InboundLineage:
    tx_id: str
    cluster_id_bytes: bytes
    cluster_id_hex: str
    hop_count: int
    risk_score: float
    simo_hit: bool
    received_at: float


@dataclass
class AccountRecord:
    account_id: str
    bank_code: str
    bank_id: int
    raw_account_no: str
    local_display_name: str  # Bank-local PII only: NEVER leaves bank firewall
    pseudonym_id: str        # Public anonymous handle (#V-88A1, #M-39F2, ...)
    role: str
    total_balance_vnd: int
    account_age_days: int
    kyb_merchant_score: float
    is_kyb_whitelisted: bool = False
    kyb_whitelist_recommended: bool = False
    simo_watchlist: bool = False
    status: Literal["ACTIVE"] = "ACTIVE"
    tranches: list[TaggedTranche] = field(default_factory=list)
    inbound_history: list[tuple[float, str, int]] = field(default_factory=list)
    outbound_history: list[tuple[float, str, int]] = field(default_factory=list)
    last_lineage: InboundLineage | None = None


@dataclass
class PendingStepUp:
    step_up_id: str
    tx_id: str
    tranche_id: str
    cluster_id: str
    cluster_id_bytes: bytes
    from_account_id: str
    to_account_id: str
    amount_vnd: int
    flagged_amount_vnd: int
    clean_balance_available_vnd: int
    created_at: float
    expires_at: float
    risk_score: float
    hop_count: int
    delta_t_sec: int
    status: Literal["PENDING", "RELEASED_REVOKED", "SOC_COMPLIANCE_QUEUE"] = "PENDING"


@dataclass
class RelayOutcome:
    delivered: bool
    fail_open_triggered: bool
    relay_rtt_ms: float
    reason: str | None = None


RelayCallable = Callable[[bytes, int], Awaitable[RelayOutcome]]


def get_flagged_balance(account: AccountRecord, now: float | None = None) -> int:
    """Return total VND currently earmarked for outbound step-up or SOC compliance review."""
    ts = time.time() if now is None else now
    flagged = 0
    for tranche in account.tranches:
        if tranche.status == "SOC_COMPLIANCE_QUEUE":
            flagged += tranche.amount_vnd
        elif tranche.status in ("EARMARKED_15M", "STEP_UP_PENDING") and tranche.expires_at > ts:
            flagged += tranche.amount_vnd
    return min(account.total_balance_vnd, flagged)


def get_available_clean_balance(account: AccountRecord, now: float | None = None) -> int:
    """Decree 52 Art. 11 Tagged-Tranche Watermark: clean balance is ALWAYS spendable freely."""
    return max(0, account.total_balance_vnd - get_flagged_balance(account, now=now))


def _utc_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


async def _default_fast_relay(_token: bytes, wan_delay_ms: int) -> RelayOutcome:
    start = time.perf_counter()
    measured = max(1.0, float(wan_delay_ms) * 0.25)
    return RelayOutcome(
        delivered=True,
        fail_open_triggered=False,
        relay_rtt_ms=round((time.perf_counter() - start) * 1000.0 + measured, 2),
    )


class NexusGuardLedger:
    """In-memory 3-Bank + E-Wallet Digital Twin with real 64B Token & Watermark accounting."""

    def __init__(
        self,
        settings: Settings | None = None,
        inference_engine: RiskInferenceEngine | None = None,
        relay_fn: RelayCallable | None = None,
    ) -> None:
        self.settings = settings or Settings()
        self.inference = inference_engine or RiskInferenceEngine()
        self.relay_fn: RelayCallable = relay_fn or _default_fast_relay
        self.voprf = EpochVoprfPseudonymizer(
            epoch_id=self.settings.epoch_id,
            master_secret=self.settings.voprf_epoch_secret,
        )
        self.replay_guard = ReplayGuard(ttl_sec=EARMARK_TTL_SEC)

        self.shadow_mode: bool = False
        self.wan_delay_ms: int = self.settings.default_wan_delay_ms

        self.accounts: dict[str, AccountRecord] = {}
        self.tx_lineages: dict[str, InboundLineage] = {}
        self.pending_step_ups: dict[str, PendingStepUp] = {}
        self.dag_nodes: dict[str, DagNodeView] = {}
        self.dag_edges: list[DagEdgeView] = []
        self.recent_tokens: list[Token64Decoded] = []
        self.simo_feed: list[SimoBroadcastResponse] = []
        self.fail_open_logs: list[FailOpenLogEntry] = []
        self.shadow_audit_logs: list[ShadowAuditEntry] = []
        self.cluster_shap_history: dict[str, list[ShapFactor]] = {}
        self._idempotency_cache: dict[str, tuple[str, TransferExecuteResponse]] = {}
        self._seq: int = 0
        self.reset()

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        date_part = datetime.now(UTC).strftime("%Y%m%d")
        return f"{prefix}-{date_part}-{self._seq:04d}"

    def reset(self) -> float:
        """Restore the 6 Part-I Figure 1 accounts and clear all runtime state in <100ms."""
        start = time.perf_counter()
        self.shadow_mode = False
        self.wan_delay_ms = self.settings.default_wan_delay_ms
        self.replay_guard.clear()
        self.tx_lineages.clear()
        self.pending_step_ups.clear()
        self.dag_nodes.clear()
        self.dag_edges.clear()
        self.recent_tokens.clear()
        self.simo_feed.clear()
        self.fail_open_logs.clear()
        self.shadow_audit_logs.clear()
        self.cluster_shap_history.clear()
        self._idempotency_cache.clear()
        self._seq = 0

        seeded = [
            AccountRecord(
                account_id="ACC_VICTIM_A",
                bank_code="BANK_A",
                bank_id=1,
                raw_account_no="19038881000001",
                local_display_name="TRAN MINH AN",
                pseudonym_id="#V-88A1",
                role="RETAIL_SENDER",
                total_balance_vnd=150_000_000,
                account_age_days=1420,
                kyb_merchant_score=0.25,
            ),
            AccountRecord(
                account_id="ACC_MULE_B",
                bank_code="BANK_B",
                bank_id=2,
                raw_account_no="00710009992202",
                local_display_name="NGUYEN VAN X",
                pseudonym_id="#M-39F2",
                role="MULE_AGGREGATOR",
                total_balance_vnd=2_500_000,
                account_age_days=25,
                kyb_merchant_score=0.0,
                simo_watchlist=True,
            ),
            AccountRecord(
                account_id="ACC_MULE_C",
                bank_code="BANK_C",
                bank_id=3,
                raw_account_no="88600120003303",
                local_display_name="LE THI MULE",
                pseudonym_id="#M-77C9",
                role="FRESH_MULE",
                total_balance_vnd=500_000,
                account_age_days=12,
                kyb_merchant_score=0.0,
            ),
            AccountRecord(
                account_id="ACC_MULE_D",
                bank_code="BANK_D",
                bank_id=4,
                raw_account_no="22090180004404",
                local_display_name="PHAM VAN MULE",
                pseudonym_id="#M-41B2",
                role="FRESH_MULE",
                total_balance_vnd=300_000,
                account_age_days=8,
                kyb_merchant_score=0.0,
            ),
            AccountRecord(
                account_id="ACC_SME_C",
                bank_code="BANK_C",
                bank_id=3,
                raw_account_no="88609988005505",
                local_display_name="CUA HANG DIEN THOAI AN PHAT",
                pseudonym_id="#S-62E4",
                role="SME_MERCHANT",
                total_balance_vnd=100_000_000,
                account_age_days=980,
                kyb_merchant_score=0.85,
            ),
            AccountRecord(
                account_id="ACC_WALLET_E",
                bank_code="EWALLET_E",
                bank_id=5,
                raw_account_no="0909888777",
                local_display_name="VI RUA TIEN P2P",
                pseudonym_id="#X-990E",
                role="CASHOUT_WALLET",
                total_balance_vnd=0,
                account_age_days=4,
                kyb_merchant_score=0.0,
            ),
        ]
        self.accounts = {acc.account_id: acc for acc in seeded}
        return round((time.perf_counter() - start) * 1000.0, 2)

    def get_account(self, account_id: str) -> AccountRecord:
        acc = self.accounts.get(account_id)
        if acc is None:
            raise NexusGuardError(
                "NOT_FOUND",
                f"Account '{account_id}' not found",
                status_code=404,
                details={"account_id": account_id},
            )
        return acc

    def serialize_account(self, acc: AccountRecord, now: float | None = None) -> AccountView:
        ts = time.time() if now is None else now
        tranche_views: list[TrancheView] = []
        for tranche in acc.tranches:
            status = tranche.status
            ttl_rem = max(0, int(round(tranche.expires_at - ts)))
            if status in ("EARMARKED_15M", "STEP_UP_PENDING") and ttl_rem == 0:
                status = "EXPIRED_RELEASED"
            tranche_views.append(
                TrancheView(
                    tranche_id=tranche.tranche_id,
                    tx_id=tranche.tx_id,
                    cluster_id=tranche.cluster_id,
                    amount_vnd=tranche.amount_vnd,
                    risk_score=tranche.risk_score,
                    status=status,
                    ttl_remaining_sec=ttl_rem if status != "RELEASED_REVOKED" else 0,
                )
            )
        return AccountView(
            account_id=acc.account_id,
            bank_code=acc.bank_code,
            bank_id=acc.bank_id,
            pseudonym_id=acc.pseudonym_id,
            local_display_name=acc.local_display_name,
            role=acc.role,
            account_age_days=acc.account_age_days,
            total_balance_vnd=acc.total_balance_vnd,
            clean_balance_available_vnd=get_available_clean_balance(acc, now=ts),
            flagged_balance_vnd=get_flagged_balance(acc, now=ts),
            is_kyb_whitelisted=acc.is_kyb_whitelisted,
            kyb_whitelist_recommended=acc.kyb_whitelist_recommended,
            simo_watchlist=acc.simo_watchlist,
            status=acc.status,
            tranches=tranche_views,
        )

    def get_state(self) -> SystemStateResponse:
        now = time.time()
        return SystemStateResponse(
            config=DemoConfigResponse(shadow_mode=self.shadow_mode, wan_delay_ms=self.wan_delay_ms),
            accounts=[self.serialize_account(a, now=now) for a in self.accounts.values()],
            pending_step_ups=[
                PendingStepUpView(
                    step_up_id=s.step_up_id,
                    tx_id=s.tx_id,
                    tranche_id=s.tranche_id,
                    cluster_id=s.cluster_id,
                    from_account_id=s.from_account_id,
                    to_account_id=s.to_account_id,
                    amount_vnd=s.amount_vnd,
                    flagged_amount_vnd=s.flagged_amount_vnd,
                    clean_balance_available_vnd=s.clean_balance_available_vnd,
                    ttl_remaining_sec=max(0, int(round(s.expires_at - now))),
                    recommended_methods=["NFC_CCCD", "VNEID_L2"],
                    status=s.status,
                )
                for s in self.pending_step_ups.values()
                if s.status == "PENDING"
            ],
            dag=DagGraphView(nodes=list(self.dag_nodes.values()), edges=list(self.dag_edges)),
            recent_tokens=list(self.recent_tokens[-20:]),
            simo_feed=list(self.simo_feed),
            fail_open_logs=list(self.fail_open_logs),
            shadow_audit_logs=list(self.shadow_audit_logs),
        )

    def preview_transfer(self, req: TransferPreviewRequest) -> TransferPreviewResponse:
        sender = self.get_account(req.from_account_id)
        recipient = self.get_account(req.to_account_id)
        reasons: list[str] = []
        risk = 0.08

        if recipient.simo_watchlist:
            reasons.append("Recipient appears on SBV SIMO 2.0 aggregator risk watchlist")
            risk = max(risk, 0.68)
        if recipient.account_age_days <= 30 and req.amount_vnd >= QD2345_SINGLE_TX_LIMIT_VND:
            reasons.append(
                f"High-value transfer ({req.amount_vnd:,} VND) to fresh account "
                f"({recipient.account_age_days} days old)"
            )
            risk = max(risk, 0.62)
        if (
            sender.role == "RETAIL_SENDER"
            and req.amount_vnd >= 30_000_000
            and recipient.kyb_merchant_score < 0.5
        ):
            reasons.append("Unusual large outbound transfer exceeding Decision 2345 biometric band")
            risk = max(risk, 0.64)

        cooling_required = len(reasons) > 0 and not recipient.is_kyb_whitelisted
        return TransferPreviewResponse(
            cooling_off_required=cooling_required,
            cooling_off_sec=COOLING_OFF_SEC if cooling_required else 0,
            risk_score=round(risk, 2),
            warning_title=(
                "SIMO 2.0 High Contagion Risk — 60s Cooling-Off Active"
                if cooling_required
                else "Transfer Verified — Low Risk"
            ),
            reasons=reasons,
        )

    def _window_stats(
        self, acc: AccountRecord, now: float
    ) -> tuple[int, int, int, int]:
        """Compute strictly causal (< now) 24h outbound, 15m fan-out, 15m fan-in, and delta_t."""
        cum_24h = sum(amt for ts, _, amt in acc.outbound_history if ts < now and now - ts <= 86_400)
        fan_out_15m = len(
            {dst for ts, dst, _ in acc.outbound_history if ts < now and now - ts <= 900}
        )
        fan_in_15m = len(
            {src for ts, src, _ in acc.inbound_history if ts < now and now - ts <= 900}
        )
        if acc.inbound_history:
            last_in_ts = acc.inbound_history[-1][0]
            delta_t = int(max(0.0, now - last_in_ts))
        else:
            delta_t = 3600
        return cum_24h, fan_out_15m, fan_in_15m, delta_t

    def _upsert_dag_node(
        self,
        acc: AccountRecord,
        *,
        hop_level: int,
        risk_score: float,
        status: Literal["NORMAL", "FLAGGED_15M", "GATED_STEP_UP", "REVOKED_CLEARED", "SOC_QUEUE"],
        now: float,
    ) -> None:
        existing = self.dag_nodes.get(acc.pseudonym_id)
        final_hop = min(existing.hop_level, hop_level) if existing else hop_level
        final_risk = max(existing.risk_score, risk_score) if existing else risk_score
        self.dag_nodes[acc.pseudonym_id] = DagNodeView(
            id=acc.pseudonym_id,
            pseudonym_id=acc.pseudonym_id,
            bank_code=acc.bank_code,
            role=acc.role,
            hop_level=final_hop,
            risk_score=round(final_risk, 4),
            status=status,
            flagged_amount_vnd=get_flagged_balance(acc, now=now),
            pii_contained=False,
        )

    def _hash_execute_req(self, req: TransferExecuteRequest) -> str:
        raw = json.dumps(req.model_dump(), sort_keys=True)
        return hashlib.sha256(raw.encode()).hexdigest()

    async def execute_transfer(
        self,
        req: TransferExecuteRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[TransferExecuteResponse, list[tuple[str, dict[str, Any]]]]:
        """Execute a transfer through VOPRF -> AI -> 64B Token -> Relay -> Watermark."""
        if idempotency_key:
            req_hash = self._hash_execute_req(req)
            cached = self._idempotency_cache.get(idempotency_key)
            if cached is not None:
                prev_hash, prev_resp = cached
                if prev_hash != req_hash:
                    raise NexusGuardError(
                        "IDEMPOTENCY_KEY_REUSED",
                        "Idempotency-Key was already used with a different transfer payload",
                        status_code=422,
                        details={"idempotency_key": idempotency_key},
                    )
                return prev_resp, []

        total_start = time.perf_counter()
        now = time.time()
        sender = self.get_account(req.from_account_id)
        recipient = self.get_account(req.to_account_id)

        if req.amount_vnd > sender.total_balance_vnd:
            raise NexusGuardError(
                "INSUFFICIENT_FUNDS",
                f"Insufficient balance: requested {req.amount_vnd:,} VND, "
                f"available {sender.total_balance_vnd:,} VND",
                status_code=422,
                details={
                    "requested_vnd": req.amount_vnd,
                    "total_balance_vnd": sender.total_balance_vnd,
                },
            )

        tx_id = self._next_id("TX")

        # 1. Local Ring Buffer & VOPRF Pseudonymization (0% PII)
        t0 = time.perf_counter()
        sender_oprf = self.voprf.pseudonymize(sender.bank_code, sender.raw_account_no)
        recv_oprf = self.voprf.pseudonymize(recipient.bank_code, recipient.raw_account_no)
        cum_24h, fan_out_15m, fan_in_15m, natural_dt = self._window_stats(sender, now)

        clean_avail_pre = get_available_clean_balance(sender, now=now)
        will_touch_flagged = (not sender.is_kyb_whitelisted) and (req.amount_vnd > clean_avail_pre)

        parent_lineage: InboundLineage | None = None
        if req.parent_tx_id and req.parent_tx_id in self.tx_lineages:
            parent_lineage = self.tx_lineages[req.parent_tx_id]
        elif (
            sender.last_lineage is not None
            and (now - sender.last_lineage.received_at) <= 900
            and (will_touch_flagged or sender.kyb_merchant_score < 0.5)
        ):
            parent_lineage = sender.last_lineage

        if parent_lineage is not None:
            cluster_id_bytes = parent_lineage.cluster_id_bytes
            cluster_id_hex = parent_lineage.cluster_id_hex
            hop_count = min(15, parent_lineage.hop_count + 1)
            incoming_risk = parent_lineage.risk_score
            incoming_simo = parent_lineage.simo_hit
            delta_t_sec = (
                req.simulated_delta_t_sec
                if req.simulated_delta_t_sec is not None
                else max(1, int(now - parent_lineage.received_at))
            )
        else:
            cluster_id_bytes = self.voprf.derive_cluster_id(tx_id, sender_oprf)
            cluster_id_hex = f"0x{cluster_id_bytes.hex().upper()}"
            hop_count = 0
            incoming_risk = 0.0
            incoming_simo = False
            delta_t_sec = (
                req.simulated_delta_t_sec if req.simulated_delta_t_sec is not None else natural_dt
            )
        redis_voprf_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        # 2. Causal AI Scoring (INT8 ONNX CPU or Slice-1 fallback)
        features = build_risk_features(
            amount_vnd=req.amount_vnd,
            cum_24h_outbound_vnd=cum_24h,
            delta_t_sec=delta_t_sec,
            fan_out_15m=fan_out_15m,
            fan_in_15m=fan_in_15m,
            account_age_days=sender.account_age_days,
            incoming_token_hop=hop_count,
            incoming_token_risk=incoming_risk,
            incoming_simo_flag=incoming_simo or recipient.simo_watchlist,
            kyb_merchant_score=sender.kyb_merchant_score,
            recipient_simo_watchlist=recipient.simo_watchlist,
        )
        prediction = self.inference.predict(features)

        # 3. Pack, HMAC-SHA256 Sign & Self-Verify Exact 64-Byte Risk Token
        t1 = time.perf_counter()
        flags = 0
        if self.shadow_mode:
            flags |= FLAG_SHADOW
        if incoming_simo or recipient.simo_watchlist or sender.simo_watchlist:
            flags |= FLAG_SIMO_HIT
        if sender.is_kyb_whitelisted or recipient.is_kyb_whitelisted:
            flags |= FLAG_KYB_WHITE

        sketch = GraphSketch(
            ancestor_ema_risk=incoming_risk if incoming_risk > 0 else prediction.risk_score,
            fanout_15m=fan_out_15m + 1,
            split24h_vnd=cum_24h + req.amount_vnd,
            account_age_days=sender.account_age_days,
            biometric_verified=req.amount_vnd >= QD2345_SINGLE_TX_LIMIT_VND,
        )
        tx_binding = compute_tx_binding(tx_id, req.amount_vnd, recv_oprf)
        origin_ts_mod24h = int(now) % 86_400
        raw_token = pack_risk_token(
            flags=flags,
            hop_count=hop_count,
            pattern_mask=prediction.pattern_mask,
            risk_score=prediction.risk_score,
            origin_ts_mod24h=origin_ts_mod24h,
            delta_t_log8=encode_delta_t_log8(delta_t_sec),
            issuer_bank_id=sender.bank_id,
            hsm_key_id=self.settings.hsm_key_id,
            trace_cluster_id=cluster_id_bytes,
            graph_sketch_8b=sketch.pack(),
            tx_binding_12b=tx_binding,
            hsm_epoch_key=self.settings.hsm_epoch_key,
        )
        decoded_dict = verify_and_decode(
            raw_token,
            expected_tx_binding=tx_binding,
            hsm_epoch_key=self.settings.hsm_epoch_key,
            replay_guard=self.replay_guard,
        )
        token_model = Token64Decoded.model_validate(decoded_dict)
        hsm_hmac_ms = round((time.perf_counter() - t1) * 1000.0, 3)

        # 4. Consortium Relay (with 120ms Fail-Open Circuit Breaker)
        relay_outcome = await self.relay_fn(raw_token, self.wan_delay_ms)

        # 5. Tagged-Tranche Watermark Hook & Balance Settlement
        t2 = time.perf_counter()
        events_to_emit: list[tuple[str, dict[str, Any]]] = []
        step_up_challenge: StepUpChallenge | None = None
        clean_avail = get_available_clean_balance(sender, now=now)
        touches_flagged = (not sender.is_kyb_whitelisted) and (req.amount_vnd > clean_avail)

        status: Literal["CLEARED", "CLEARED_SHADOW", "STEP_UP_REQUIRED", "FAIL_OPEN_CLEARED"]
        edge_status: Literal[
            "CLEARED",
            "CLEARED_SHADOW",
            "BLOCKED_STEP_UP",
            "CLEARED_REVOKED",
            "DECLINED_TIMEOUT",
            "FAIL_OPEN_CLEARED",
        ]

        if relay_outcome.fail_open_triggered:
            sender.total_balance_vnd -= req.amount_vnd
            recipient.total_balance_vnd += req.amount_vnd
            sender.outbound_history.append((now, recipient.pseudonym_id, req.amount_vnd))
            recipient.inbound_history.append((now, sender.pseudonym_id, req.amount_vnd))
            status = "FAIL_OPEN_CLEARED"
            edge_status = "FAIL_OPEN_CLEARED"
            fo_entry = FailOpenLogEntry(
                event_id=self._next_id("FO"),
                tx_id=tx_id,
                timestamp_iso=_utc_iso(),
                reason=relay_outcome.reason or "WAN_TIMEOUT_120MS",
                measured_ms=relay_outcome.relay_rtt_ms,
                timeout_threshold_ms=self.settings.fail_open_timeout_ms,
                fallback_engine="LOCAL_BANK_FDS",
                queued_for_async_sync=True,
            )
            self.fail_open_logs.append(fo_entry)
            events_to_emit.append(("FAIL_OPEN_TRIGGERED", fo_entry.model_dump()))
        elif touches_flagged and self.shadow_mode:
            sender.total_balance_vnd -= req.amount_vnd
            recipient.total_balance_vnd += req.amount_vnd
            sender.outbound_history.append((now, recipient.pseudonym_id, req.amount_vnd))
            recipient.inbound_history.append((now, sender.pseudonym_id, req.amount_vnd))
            status = "CLEARED_SHADOW"
            edge_status = "CLEARED_SHADOW"
            self.shadow_audit_logs.append(
                ShadowAuditEntry(
                    tx_id=tx_id,
                    cluster_id=cluster_id_hex,
                    amount_vnd=req.amount_vnd,
                    risk_score=prediction.risk_score,
                    would_have_gated=True,
                    timestamp_iso=_utc_iso(),
                )
            )
        elif touches_flagged:
            # Decree 52 Art. 11 Safe Harbor: hold ONLY this outbound; clean balance stays free
            active_tranche = next(
                (
                    tr
                    for tr in reversed(sender.tranches)
                    if tr.status == "EARMARKED_15M" and tr.expires_at > now
                ),
                None,
            )
            if active_tranche is None:
                active_tranche = next(
                    (tr for tr in reversed(sender.tranches) if tr.status == "SOC_COMPLIANCE_QUEUE"),
                    None,
                )
            if active_tranche is None:
                raise NexusGuardError(
                    "STEP_UP_REQUIRED",
                    "Flagged tranche requires step-up authentication",
                    status_code=422,
                )
            if active_tranche.status == "EARMARKED_15M":
                active_tranche.status = "STEP_UP_PENDING"

            step_up_id = self._next_id("SU")
            ttl_sec = max(60, int(round(active_tranche.expires_at - now)))
            pending = PendingStepUp(
                step_up_id=step_up_id,
                tx_id=tx_id,
                tranche_id=active_tranche.tranche_id,
                cluster_id=cluster_id_hex,
                cluster_id_bytes=cluster_id_bytes,
                from_account_id=sender.account_id,
                to_account_id=recipient.account_id,
                amount_vnd=req.amount_vnd,
                flagged_amount_vnd=active_tranche.amount_vnd,
                clean_balance_available_vnd=clean_avail,
                created_at=now,
                expires_at=now + ttl_sec,
                risk_score=prediction.risk_score,
                hop_count=hop_count,
                delta_t_sec=delta_t_sec,
            )
            self.pending_step_ups[step_up_id] = pending
            step_up_challenge = StepUpChallenge(
                step_up_id=step_up_id,
                tranche_id=active_tranche.tranche_id,
                flagged_amount_vnd=active_tranche.amount_vnd,
                clean_balance_available_vnd=clean_avail,
                ttl_sec=ttl_sec,
                recommended_methods=["NFC_CCCD", "VNEID_L2"],
            )
            status = "STEP_UP_REQUIRED"
            edge_status = "BLOCKED_STEP_UP"
        else:
            # Clean outbound transfer settles immediately with zero friction
            sender.total_balance_vnd -= req.amount_vnd
            recipient.total_balance_vnd += req.amount_vnd
            sender.outbound_history.append((now, recipient.pseudonym_id, req.amount_vnd))
            recipient.inbound_history.append((now, sender.pseudonym_id, req.amount_vnd))
            status = "CLEARED"
            edge_status = "CLEARED"

            if prediction.risk_score >= RISK_GATE_THRESHOLD and not recipient.is_kyb_whitelisted:
                recipient.tranches.append(
                    TaggedTranche(
                        tranche_id=self._next_id("TR"),
                        tx_id=tx_id,
                        cluster_id=cluster_id_hex,
                        amount_vnd=req.amount_vnd,
                        risk_score=prediction.risk_score,
                        status="EARMARKED_15M",
                        created_at=now,
                        expires_at=now + EARMARK_TTL_SEC,
                    )
                )

            lineage = InboundLineage(
                tx_id=tx_id,
                cluster_id_bytes=cluster_id_bytes,
                cluster_id_hex=cluster_id_hex,
                hop_count=hop_count,
                risk_score=prediction.risk_score,
                simo_hit=bool(flags & FLAG_SIMO_HIT),
                received_at=now,
            )
            self.tx_lineages[tx_id] = lineage
            if prediction.risk_score >= 0.45 or bool(flags & FLAG_SIMO_HIT):
                recipient.last_lineage = lineage

        tranche_hook_ms = round((time.perf_counter() - t2) * 1000.0, 3)

        # Update 0%-PII DAG & Token Audit Trail
        self._upsert_dag_node(
            sender,
            hop_level=hop_count,
            risk_score=prediction.risk_score,
            status="GATED_STEP_UP" if status == "STEP_UP_REQUIRED" else (
                "FLAGGED_15M" if get_flagged_balance(sender, now=now) > 0 else "NORMAL"
            ),
            now=now,
        )
        self._upsert_dag_node(
            recipient,
            hop_level=hop_count + 1,
            risk_score=prediction.risk_score,
            status="FLAGGED_15M" if get_flagged_balance(recipient, now=now) > 0 else "NORMAL",
            now=now,
        )
        edge = DagEdgeView(
            id=tx_id,
            source=sender.pseudonym_id,
            target=recipient.pseudonym_id,
            amount_vnd=req.amount_vnd,
            delta_t_sec=delta_t_sec,
            hop_count=hop_count,
            risk_score=prediction.risk_score,
            status=edge_status,
            cluster_id=cluster_id_hex,
            token_64b=token_model,
        )
        self.dag_edges.append(edge)
        self.recent_tokens.append(token_model)

        shap_models = [ShapFactor.model_validate(item) for item in prediction.shap_attributions]
        self.cluster_shap_history[cluster_id_hex] = shap_models

        measured_total_ms = round(
            max(
                (time.perf_counter() - total_start) * 1000.0,
                redis_voprf_ms
                + hsm_hmac_ms
                + prediction.inference_ms
                + relay_outcome.relay_rtt_ms
                + tranche_hook_ms,
            ),
            2,
        )

        response = TransferExecuteResponse(
            tx_id=tx_id,
            status=status,
            cluster_id=cluster_id_hex,
            hop_count=hop_count,
            risk_score=prediction.risk_score,
            risk_level=prediction.risk_level,
            pattern_label=prediction.pattern_label,
            latency_breakdown_ms=LatencyBreakdown(
                redis_voprf_ms=redis_voprf_ms,
                hsm_hmac_ms=hsm_hmac_ms,
                onnx_int8_ms=prediction.inference_ms,
                relay_rtt_ms=relay_outcome.relay_rtt_ms,
                tranche_hook_ms=tranche_hook_ms,
                total_ms=measured_total_ms,
                fail_open_triggered=relay_outcome.fail_open_triggered,
            ),
            token_64b=token_model,
            shap_attributions=shap_models,
            step_up=step_up_challenge,
        )

        if status == "STEP_UP_REQUIRED":
            events_to_emit.append(
                (
                    "STEP_UP_TRIGGERED",
                    {
                        "tx_id": tx_id,
                        "cluster_id": cluster_id_hex,
                        "source": sender.pseudonym_id,
                        "target": recipient.pseudonym_id,
                        "amount_vnd": req.amount_vnd,
                        "risk_score": prediction.risk_score,
                        "step_up": step_up_challenge.model_dump() if step_up_challenge else None,
                    },
                )
            )
        elif status != "FAIL_OPEN_CLEARED":
            events_to_emit.append(
                (
                    "TX_RELAYED",
                    {
                        "tx_id": tx_id,
                        "cluster_id": cluster_id_hex,
                        "source": sender.pseudonym_id,
                        "target": recipient.pseudonym_id,
                        "amount_vnd": req.amount_vnd,
                        "hop_count": hop_count,
                        "delta_t_sec": delta_t_sec,
                        "risk_score": prediction.risk_score,
                        "status": status,
                        "token_64b": token_model.model_dump(),
                    },
                )
            )

        if idempotency_key:
            self._idempotency_cache[idempotency_key] = (self._hash_execute_req(req), response)

        return response, events_to_emit

    def broadcast_simo(
        self, cluster_id: str, pseudonyms: list[str], reason: str
    ) -> SimoBroadcastResponse:
        entry = SimoBroadcastResponse(
            broadcast_id=self._next_id("SIMO"),
            institutions_notified=SIMO_INSTITUTIONS_COUNT,
            timestamp=_utc_iso(),
            cluster_id=cluster_id,
            pseudonyms=pseudonyms,
            reason=reason,
        )
        self.simo_feed.append(entry)
        return entry
