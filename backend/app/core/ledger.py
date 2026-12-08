"""3-Bank + E-Wallet Digital Twin Ledger, Tagged-Tranche Watermark & 0%-PII DAG engine."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from app.ai.inference import RiskInferenceEngine, RiskPrediction, build_risk_features
from app.config import (
    COOLING_OFF_SEC,
    EARMARK_TTL_SEC,
    QD2345_SINGLE_TX_LIMIT_VND,
    RISK_GATE_THRESHOLD,
    SIMO_INSTITUTIONS_COUNT,
    Settings,
)
from app.core.relay import ConsortiumRelay, RelayCallable, RelayOutcome
from app.core.seed import build_seed_accounts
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
    LiveWsEventType,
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

NodeStatus = Literal["NORMAL", "FLAGGED_15M", "GATED_STEP_UP", "REVOKED_CLEARED", "SOC_QUEUE"]
_NODE_STATUS_RANK: dict[NodeStatus, int] = {
    "NORMAL": 0,
    "REVOKED_CLEARED": 1,
    "FLAGGED_15M": 2,
    "GATED_STEP_UP": 3,
    "SOC_QUEUE": 4,
}
_MAX_IDEMPOTENCY_ENTRIES = 2_000
_MAX_AUDIT_ENTRIES = 500
_MAX_RECENT_TOKENS = 200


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
    recipient_account_id: str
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
    local_display_name: str  # Bank-local Mobile SDK display only (0% in Token/DAG/SIMO/ISO20022)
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


def get_soc_held_balance(account: AccountRecord) -> int:
    """Return VND held in SOC_COMPLIANCE_QUEUE (Circular 17 Art. 13 / AML Law Art. 44)."""
    return sum(t.amount_vnd for t in account.tranches if t.status == "SOC_COMPLIANCE_QUEUE")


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
        default_relay = ConsortiumRelay(timeout_ms=self.settings.fail_open_timeout_ms)
        self.relay_fn: RelayCallable = relay_fn or default_relay.relay
        self.voprf = EpochVoprfPseudonymizer(
            epoch_id=self.settings.epoch_id,
            master_secret=self.settings.voprf_epoch_secret,
        )
        self.replay_guard = ReplayGuard(ttl_sec=EARMARK_TTL_SEC)
        self._lock = asyncio.Lock()
        self._reset_epoch: int = 0

        self.shadow_mode: bool = False
        self.wan_delay_ms: int = self.settings.default_wan_delay_ms

        self.accounts: dict[str, AccountRecord] = {}
        self.tx_lineages: OrderedDict[str, InboundLineage] = OrderedDict()
        self.pending_step_ups: dict[str, PendingStepUp] = {}
        self.dag_nodes: dict[str, DagNodeView] = {}
        self.dag_edges: deque[DagEdgeView] = deque(maxlen=_MAX_AUDIT_ENTRIES)
        self.recent_tokens: deque[Token64Decoded] = deque(maxlen=_MAX_RECENT_TOKENS)
        self.simo_feed: deque[SimoBroadcastResponse] = deque(maxlen=_MAX_AUDIT_ENTRIES)
        self.fail_open_logs: deque[FailOpenLogEntry] = deque(maxlen=_MAX_AUDIT_ENTRIES)
        self.shadow_audit_logs: deque[ShadowAuditEntry] = deque(maxlen=_MAX_AUDIT_ENTRIES)
        self.cluster_shap_history: dict[str, tuple[float, list[ShapFactor]]] = {}
        self._idempotency_cache: OrderedDict[str, tuple[str, TransferExecuteResponse]] = (
            OrderedDict()
        )
        self._inflight_idempotency: set[str] = set()
        self._seq: int = 0
        self.reset()

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        date_part = datetime.now(UTC).strftime("%Y%m%d")
        return f"{prefix}-{date_part}-{self._seq:04d}"

    def reset(self) -> float:
        """Restore the 6 Part-I Figure 1 accounts and clear all runtime state in <100ms."""
        start = time.perf_counter()
        self._reset_epoch += 1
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
        self._inflight_idempotency.clear()
        self._seq = 0
        self.accounts = build_seed_accounts(AccountRecord)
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
        active_step_ups: list[PendingStepUpView] = []
        for s in self.pending_step_ups.values():
            if s.status != "PENDING":
                continue
            ttl_rem = max(0, int(round(s.expires_at - now)))
            if ttl_rem == 0:
                continue
            sender = self.accounts.get(s.from_account_id)
            live_clean = (
                get_available_clean_balance(sender, now=now)
                if sender is not None
                else s.clean_balance_available_vnd
            )
            active_step_ups.append(
                PendingStepUpView(
                    step_up_id=s.step_up_id,
                    tx_id=s.tx_id,
                    tranche_id=s.tranche_id,
                    cluster_id=s.cluster_id,
                    from_account_id=s.from_account_id,
                    to_account_id=s.to_account_id,
                    amount_vnd=s.amount_vnd,
                    flagged_amount_vnd=s.flagged_amount_vnd,
                    clean_balance_available_vnd=live_clean,
                    ttl_remaining_sec=ttl_rem,
                    recommended_methods=["NFC_CCCD", "VNEID_L2"],
                    status=s.status,
                )
            )
        return SystemStateResponse(
            config=DemoConfigResponse(shadow_mode=self.shadow_mode, wan_delay_ms=self.wan_delay_ms),
            accounts=[self.serialize_account(a, now=now) for a in self.accounts.values()],
            pending_step_ups=active_step_ups,
            dag=DagGraphView(nodes=list(self.dag_nodes.values()), edges=list(self.dag_edges)),
            recent_tokens=list(self.recent_tokens)[-20:],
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

    def _window_stats(self, acc: AccountRecord, now: float) -> tuple[int, int, int, int]:
        """Compute strictly causal (< now) 24h outbound, 15m fan-out, 15m fan-in, and delta_t."""
        # Prune histories older than 24h to keep memory bounded
        acc.outbound_history = [h for h in acc.outbound_history if now - h[0] <= 86_400]
        acc.inbound_history = [h for h in acc.inbound_history if now - h[0] <= 86_400]

        cum_24h = sum(amt for ts, _, amt in acc.outbound_history if ts < now)
        fan_out_15m = len(
            {dst for ts, dst, _ in acc.outbound_history if ts < now and now - ts <= 900}
        )
        fan_in_15m = len(
            {src for ts, src, _ in acc.inbound_history if ts < now and now - ts <= 900}
        )
        delta_t = int(max(0.0, now - acc.inbound_history[-1][0])) if acc.inbound_history else 3600
        return cum_24h, fan_out_15m, fan_in_15m, delta_t

    def _upsert_dag_node(
        self,
        acc: AccountRecord,
        *,
        hop_level: int,
        risk_score: float,
        status: NodeStatus,
        now: float,
        force_status: bool = False,
    ) -> None:
        existing = self.dag_nodes.get(acc.pseudonym_id)
        final_hop = min(existing.hop_level, hop_level) if existing else hop_level
        final_risk = max(existing.risk_score, risk_score) if existing else risk_score
        if existing and not force_status:
            final_status = (
                status
                if _NODE_STATUS_RANK[status] >= _NODE_STATUS_RANK[existing.status]
                else existing.status
            )
        else:
            final_status = status

        self.dag_nodes[acc.pseudonym_id] = DagNodeView(
            id=acc.pseudonym_id,
            pseudonym_id=acc.pseudonym_id,
            bank_code=acc.bank_code,
            role=acc.role,
            hop_level=final_hop,
            risk_score=round(final_risk, 4),
            status=final_status,
            flagged_amount_vnd=get_flagged_balance(acc, now=now),
            pii_contained=False,
        )

    def _hash_execute_req(self, req: TransferExecuteRequest) -> str:
        raw = json.dumps(req.model_dump(), sort_keys=True)
        return hashlib.sha256(raw.encode()).hexdigest()

    def _resolve_lineage(
        self,
        req: TransferExecuteRequest,
        sender: AccountRecord,
        sender_oprf: bytes,
        tx_id: str,
        natural_dt: int,
        now: float,
    ) -> tuple[bytes, str, int, float, bool, int]:
        clean_avail_pre = get_available_clean_balance(sender, now=now)
        will_touch_flagged = (not sender.is_kyb_whitelisted) and (req.amount_vnd > clean_avail_pre)

        parent_lineage: InboundLineage | None = None
        if req.parent_tx_id is not None:
            candidate = self.tx_lineages.get(req.parent_tx_id)
            if candidate is None or candidate.recipient_account_id != sender.account_id:
                raise NexusGuardError(
                    "INVALID_PARENT_TX",
                    f"parent_tx_id '{req.parent_tx_id}' does not belong to sender account",
                    status_code=422,
                    details={"parent_tx_id": req.parent_tx_id},
                )
            parent_lineage = candidate
        elif (
            sender.last_lineage is not None
            and (now - sender.last_lineage.received_at) <= EARMARK_TTL_SEC
            and (will_touch_flagged or sender.kyb_merchant_score < 0.5)
        ):
            parent_lineage = sender.last_lineage

        if parent_lineage is not None:
            dt = (
                req.simulated_delta_t_sec
                if req.simulated_delta_t_sec is not None
                else max(1, int(now - parent_lineage.received_at))
            )
            return (
                parent_lineage.cluster_id_bytes,
                parent_lineage.cluster_id_hex,
                min(15, parent_lineage.hop_count + 1),
                parent_lineage.risk_score,
                parent_lineage.simo_hit,
                dt,
            )

        cluster_bytes = self.voprf.derive_cluster_id(tx_id, sender_oprf)
        dt = req.simulated_delta_t_sec if req.simulated_delta_t_sec is not None else natural_dt
        return cluster_bytes, f"0x{cluster_bytes.hex().upper()}", 0, 0.0, False, dt

    def _mint_and_verify_token(
        self,
        *,
        tx_id: str,
        sender: AccountRecord,
        recipient: AccountRecord,
        recv_oprf: bytes,
        amount_vnd: int,
        cum_24h: int,
        fan_out_15m: int,
        hop_count: int,
        delta_t_sec: int,
        incoming_risk: float,
        incoming_simo: bool,
        cluster_id_bytes: bytes,
        prediction: RiskPrediction,
        now: float,
    ) -> tuple[bytes, Token64Decoded, int]:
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
            split24h_vnd=cum_24h + amount_vnd,
            account_age_days=sender.account_age_days,
            biometric_verified=amount_vnd >= QD2345_SINGLE_TX_LIMIT_VND,
        )
        tx_binding = compute_tx_binding(tx_id, amount_vnd, recv_oprf)
        raw_token = pack_risk_token(
            flags=flags,
            hop_count=hop_count,
            pattern_mask=prediction.pattern_mask,
            risk_score=prediction.risk_score,
            origin_ts_mod24h=int(now) % 86_400,
            delta_t_log8=encode_delta_t_log8(delta_t_sec),
            issuer_bank_id=sender.bank_id,
            hsm_key_id=self.settings.hsm_key_id,
            trace_cluster_id=cluster_id_bytes,
            graph_sketch_8b=sketch.pack(),
            tx_binding_12b=tx_binding,
            hsm_epoch_key=self.settings.hsm_epoch_key,
        )
        decoded = verify_and_decode(
            raw_token,
            expected_tx_binding=tx_binding,
            hsm_epoch_key=self.settings.hsm_epoch_key,
            replay_guard=self.replay_guard,
            check_freshness=True,
            now=now,
        )
        return raw_token, Token64Decoded.model_validate(decoded), flags

    def _consume_earmarked_fifo(
        self, sender: AccountRecord, overflow_vnd: int, now: float
    ) -> None:
        """Reduce active EARMARKED_15M tranches FIFO when Shadow/Fail-Open spends past clean."""
        remaining = overflow_vnd
        for tranche in sender.tranches:
            if remaining <= 0:
                break
            if tranche.status == "EARMARKED_15M" and tranche.expires_at > now:
                deduct = min(tranche.amount_vnd, remaining)
                tranche.amount_vnd -= deduct
                remaining -= deduct
                if tranche.amount_vnd == 0:
                    tranche.status = "RELEASED_REVOKED"

    def _settle_balances(
        self, sender: AccountRecord, recipient: AccountRecord, amount_vnd: int, now: float
    ) -> None:
        sender.total_balance_vnd -= amount_vnd
        recipient.total_balance_vnd += amount_vnd
        sender.outbound_history.append((now, recipient.pseudonym_id, amount_vnd))
        recipient.inbound_history.append((now, sender.pseudonym_id, amount_vnd))

    def _enforce_local_compliance_hold(
        self, sender: AccountRecord, amount_vnd: int
    ) -> None:
        soc_held = get_soc_held_balance(sender)
        if soc_held > 0 and amount_vnd > max(0, sender.total_balance_vnd - soc_held):
            raise NexusGuardError(
                "SOC_COMPLIANCE_HOLD",
                "Requested amount touches funds held in SOC Compliance Queue "
                "(Circular 17 Art. 13 / AML Law Art. 44); clean balance remains spendable",
                status_code=422,
                details={
                    "soc_held_vnd": soc_held,
                    "max_without_soc_vnd": max(0, sender.total_balance_vnd - soc_held),
                },
            )

    def _record_lineage(self, tx_id: str, lineage: InboundLineage) -> None:
        self.tx_lineages[tx_id] = lineage
        while len(self.tx_lineages) > _MAX_IDEMPOTENCY_ENTRIES:
            self.tx_lineages.popitem(last=False)

    def _store_idempotency(
        self, key: str, req_hash: str, response: TransferExecuteResponse
    ) -> None:
        self._idempotency_cache[key] = (req_hash, response)
        while len(self._idempotency_cache) > _MAX_IDEMPOTENCY_ENTRIES:
            self._idempotency_cache.popitem(last=False)

    async def execute_transfer(
        self,
        req: TransferExecuteRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[TransferExecuteResponse, list[tuple[LiveWsEventType, dict[str, Any]]]]:
        """Execute a transfer atomically across VOPRF -> AI -> 64B Token -> Relay -> Watermark."""
        total_start = time.perf_counter()
        req_hash = self._hash_execute_req(req) if idempotency_key else ""

        # Phase 1 (Locked): idempotency claim, pre-validation, causal features, AI, 64B token
        async with self._lock:
            if idempotency_key:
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
                if idempotency_key in self._inflight_idempotency:
                    raise NexusGuardError(
                        "IDEMPOTENCY_CONFLICT",
                        "A transfer with this Idempotency-Key is already in flight",
                        status_code=409,
                        details={"idempotency_key": idempotency_key},
                    )
                self._inflight_idempotency.add(idempotency_key)

            try:
                now = time.time()
                sender = self.get_account(req.from_account_id)
                recipient = self.get_account(req.to_account_id)

                if req.amount_vnd > sender.total_balance_vnd:
                    raise NexusGuardError(
                        "INSUFFICIENT_FUNDS",
                        "Insufficient account balance for requested transfer",
                        status_code=422,
                        details={"requested_vnd": req.amount_vnd},
                    )

                self._enforce_local_compliance_hold(sender, req.amount_vnd)

                if not req.bypass_cooling_off:
                    preview = self.preview_transfer(
                        TransferPreviewRequest(
                            from_account_id=req.from_account_id,
                            to_account_id=req.to_account_id,
                            amount_vnd=req.amount_vnd,
                        )
                    )
                    if preview.cooling_off_required:
                        raise NexusGuardError(
                            "COOLING_OFF_REQUIRED",
                            preview.warning_title,
                            status_code=422,
                            details={
                                "cooling_off_sec": preview.cooling_off_sec,
                                "reasons": preview.reasons,
                            },
                        )

                tx_id = self._next_id("TX")

                t0 = time.perf_counter()
                sender_oprf = self.voprf.pseudonymize(sender.bank_code, sender.raw_account_no)
                recv_oprf = self.voprf.pseudonymize(recipient.bank_code, recipient.raw_account_no)
                cum_24h, fan_out_15m, fan_in_15m, natural_dt = self._window_stats(sender, now)
                (
                    cluster_id_bytes,
                    cluster_id_hex,
                    hop_count,
                    incoming_risk,
                    incoming_simo,
                    delta_t_sec,
                ) = self._resolve_lineage(req, sender, sender_oprf, tx_id, natural_dt, now)
                redis_voprf_ms = round((time.perf_counter() - t0) * 1000.0, 3)

                # Strictly pass incoming_simo (zero train/serve skew); watchlist handled post-model
                features = build_risk_features(
                    amount_vnd=req.amount_vnd,
                    cum_24h_outbound_vnd=cum_24h,
                    delta_t_sec=delta_t_sec,
                    fan_out_15m=fan_out_15m,
                    fan_in_15m=fan_in_15m,
                    account_age_days=sender.account_age_days,
                    incoming_token_hop=hop_count,
                    incoming_token_risk=incoming_risk,
                    incoming_simo_flag=incoming_simo,
                    kyb_merchant_score=sender.kyb_merchant_score,
                    recipient_simo_watchlist=recipient.simo_watchlist,
                )
                prediction = self.inference.predict(features)

                t1 = time.perf_counter()
                raw_token, token_model, token_flags = self._mint_and_verify_token(
                    tx_id=tx_id,
                    sender=sender,
                    recipient=recipient,
                    recv_oprf=recv_oprf,
                    amount_vnd=req.amount_vnd,
                    cum_24h=cum_24h,
                    fan_out_15m=fan_out_15m,
                    hop_count=hop_count,
                    delta_t_sec=delta_t_sec,
                    incoming_risk=incoming_risk,
                    incoming_simo=incoming_simo,
                    cluster_id_bytes=cluster_id_bytes,
                    prediction=prediction,
                    now=now,
                )
                hsm_hmac_ms = round((time.perf_counter() - t1) * 1000.0, 3)

                wan_delay_snapshot = self.wan_delay_ms
                epoch_snapshot = self._reset_epoch
            except Exception:
                if idempotency_key:
                    self._inflight_idempotency.discard(idempotency_key)
                raise

        # Phase 2 (Unlocked): Real async Consortium WAN relay (120ms Fail-Open circuit breaker)
        try:
            relay_outcome: RelayOutcome = await self.relay_fn(raw_token, wan_delay_snapshot)
        except Exception:
            if idempotency_key:
                async with self._lock:
                    self._inflight_idempotency.discard(idempotency_key)
            raise

        # Phase 3 (Locked): Verify reset epoch & balance post-await, apply Watermark & DAG
        async with self._lock:
            try:
                if self._reset_epoch != epoch_snapshot:
                    raise NexusGuardError(
                        "STATE_RESET_IN_FLIGHT",
                        "Ledger state was reset while transfer relay was in flight",
                        status_code=409,
                    )

                now = time.time()
                sender = self.get_account(req.from_account_id)
                recipient = self.get_account(req.to_account_id)

                if req.amount_vnd > sender.total_balance_vnd:
                    raise NexusGuardError(
                        "INSUFFICIENT_FUNDS",
                        "Insufficient account balance after relay completion",
                        status_code=422,
                        details={"requested_vnd": req.amount_vnd},
                    )
                self._enforce_local_compliance_hold(sender, req.amount_vnd)

                t2 = time.perf_counter()
                events_to_emit: list[tuple[LiveWsEventType, dict[str, Any]]] = []
                step_up_challenge: StepUpChallenge | None = None
                clean_avail = get_available_clean_balance(sender, now=now)
                touches_flagged = (not sender.is_kyb_whitelisted) and (
                    req.amount_vnd > clean_avail
                )

                status: Literal[
                    "CLEARED", "CLEARED_SHADOW", "STEP_UP_REQUIRED", "FAIL_OPEN_CLEARED"
                ]
                edge_status: Literal[
                    "CLEARED",
                    "CLEARED_SHADOW",
                    "BLOCKED_STEP_UP",
                    "CLEARED_REVOKED",
                    "DECLINED_TIMEOUT",
                    "FAIL_OPEN_CLEARED",
                ]

                if relay_outcome.fail_open_triggered:
                    # Genuine Local Bank FDS fallback (zeroing interbank 64B Token features)
                    local_features = build_risk_features(
                        amount_vnd=req.amount_vnd,
                        cum_24h_outbound_vnd=cum_24h,
                        delta_t_sec=delta_t_sec,
                        fan_out_15m=fan_out_15m,
                        fan_in_15m=fan_in_15m,
                        account_age_days=sender.account_age_days,
                        incoming_token_hop=0,
                        incoming_token_risk=0.0,
                        incoming_simo_flag=False,
                        kyb_merchant_score=sender.kyb_merchant_score,
                        recipient_simo_watchlist=recipient.simo_watchlist,
                    )
                    prediction = self.inference.predict(local_features)
                    if touches_flagged:
                        self._consume_earmarked_fifo(sender, req.amount_vnd - clean_avail, now)
                    self._settle_balances(sender, recipient, req.amount_vnd, now)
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
                    self._consume_earmarked_fifo(sender, req.amount_vnd - clean_avail, now)
                    self._settle_balances(sender, recipient, req.amount_vnd, now)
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
                    # Reject if an active STEP_UP_PENDING challenge already holds this account
                    existing_pending = next(
                        (
                            p
                            for p in self.pending_step_ups.values()
                            if p.from_account_id == sender.account_id
                            and p.status == "PENDING"
                            and p.expires_at > now
                        ),
                        None,
                    )
                    active_tranche = next(
                        (
                            tr
                            for tr in reversed(sender.tranches)
                            if tr.status == "EARMARKED_15M" and tr.expires_at > now
                        ),
                        None,
                    )
                    if active_tranche is None:
                        if existing_pending is not None:
                            raise NexusGuardError(
                                "STEP_UP_ALREADY_PENDING",
                                "A Step-Up challenge is already active for this flagged tranche",
                                status_code=409,
                                details={"step_up_id": existing_pending.step_up_id},
                            )
                        raise NexusGuardError(
                            "STEP_UP_REQUIRED",
                            "Flagged tranche requires step-up authentication",
                            status_code=422,
                        )

                    active_tranche.status = "STEP_UP_PENDING"
                    step_up_id = self._next_id("SU")
                    ttl_sec = max(1, int(round(active_tranche.expires_at - now)))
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
                        expires_at=active_tranche.expires_at,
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
                    self._settle_balances(sender, recipient, req.amount_vnd, now)
                    status = "CLEARED"
                    edge_status = "CLEARED"

                    if (
                        prediction.risk_score >= RISK_GATE_THRESHOLD
                        and not recipient.is_kyb_whitelisted
                    ):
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
                        recipient_account_id=recipient.account_id,
                        cluster_id_bytes=cluster_id_bytes,
                        cluster_id_hex=cluster_id_hex,
                        hop_count=hop_count,
                        risk_score=prediction.risk_score,
                        simo_hit=bool(token_flags & FLAG_SIMO_HIT),
                        received_at=now,
                    )
                    self._record_lineage(tx_id, lineage)
                    if prediction.risk_score >= 0.45 or bool(token_flags & FLAG_SIMO_HIT):
                        recipient.last_lineage = lineage

                tranche_hook_ms = round((time.perf_counter() - t2) * 1000.0, 3)

                sender_node_status: NodeStatus = (
                    "GATED_STEP_UP"
                    if status == "STEP_UP_REQUIRED"
                    else ("FLAGGED_15M" if get_flagged_balance(sender, now=now) > 0 else "NORMAL")
                )
                recv_node_status: NodeStatus = (
                    "FLAGGED_15M" if get_flagged_balance(recipient, now=now) > 0 else "NORMAL"
                )
                self._upsert_dag_node(
                    sender,
                    hop_level=hop_count,
                    risk_score=prediction.risk_score,
                    status=sender_node_status,
                    now=now,
                )
                self._upsert_dag_node(
                    recipient,
                    hop_level=hop_count + 1,
                    risk_score=prediction.risk_score,
                    status=recv_node_status,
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

                shap_models = [
                    ShapFactor.model_validate(item) for item in prediction.shap_attributions
                ]
                prev_shap = self.cluster_shap_history.get(cluster_id_hex)
                if prev_shap is None or prediction.risk_score >= prev_shap[0]:
                    self.cluster_shap_history[cluster_id_hex] = (prediction.risk_score, shap_models)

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
                                "step_up": (
                                    step_up_challenge.model_dump() if step_up_challenge else None
                                ),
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
                    self._store_idempotency(idempotency_key, req_hash, response)
                return response, events_to_emit
            finally:
                if idempotency_key:
                    self._inflight_idempotency.discard(idempotency_key)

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
