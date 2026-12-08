"""Pydantic v2 API & WebSocket Contract v1 schemas (parity with frontend/src/types/contract.ts)."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

_PSEUDONYM_RE = re.compile(r"^(#[A-Z0-9-]{2,24}|[0-9a-fA-F]{32,64})$")
_CLUSTER_ID_RE = re.compile(r"^0x[0-9A-Fa-f]{16,64}$")

LiveWsEventType = Literal[
    "TX_RELAYED",
    "STEP_UP_TRIGGERED",
    "TRANCHE_RELEASED_REVOKED",
    "SOC_ESCALATED",
    "SIMO_BROADCASTED",
    "FAIL_OPEN_TRIGGERED",
    "DEMO_RESET",
]

# ---------------------------------------------------------------------------
# Unified Error Envelope
# ---------------------------------------------------------------------------


class APIErrorDetail(BaseModel):
    code: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class APIErrorResponse(BaseModel):
    error: APIErrorDetail


# ---------------------------------------------------------------------------
# Core Cryptographic, AI & Latency Schemas (Contract v1)
# ---------------------------------------------------------------------------


class ShapFactor(BaseModel):
    feature: str
    contribution: float
    direction: Literal["risk", "safe"]


class Token64Fields(BaseModel):
    version: int
    flags: list[str]
    hop_count: int
    patterns: list[str]
    risk_score: float
    delta_t_sec: int
    issuer_bank_id: int
    hsm_key_id: int
    trace_cluster_id: str
    anti_replay_digest_hex: str
    hmac_tag_hex: str


class Token64Decoded(BaseModel):
    byte_length: Literal[64] = 64
    base64url: str = Field(min_length=86, max_length=86)
    hex: str = Field(min_length=128, max_length=128)
    pii_contained: Literal[False] = False
    fields: Token64Fields


class LatencyBreakdown(BaseModel):
    redis_voprf_ms: float
    hsm_hmac_ms: float
    onnx_int8_ms: float
    relay_rtt_ms: float
    tranche_hook_ms: float
    total_ms: float
    fail_open_triggered: bool


class StepUpChallenge(BaseModel):
    step_up_id: str
    tranche_id: str
    flagged_amount_vnd: int
    clean_balance_available_vnd: int
    ttl_sec: int
    recommended_methods: list[Literal["NFC_CCCD", "VNEID_L2"]] = Field(
        default_factory=lambda: ["NFC_CCCD", "VNEID_L2"]
    )


# ---------------------------------------------------------------------------
# Health & Demo Configuration
# ---------------------------------------------------------------------------


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    onnx_loaded: bool
    model_version: str
    cpu_provider: str


class DemoConfigRequest(BaseModel):
    shadow_mode: bool | None = None
    wan_delay_ms: int | None = Field(default=None, ge=0, le=5000)


class DemoConfigResponse(BaseModel):
    shadow_mode: bool
    wan_delay_ms: int


# ---------------------------------------------------------------------------
# Transfers: Preview & Execute
# ---------------------------------------------------------------------------


class TransferPreviewRequest(BaseModel):
    from_account_id: str = Field(min_length=1, max_length=64)
    to_account_id: str = Field(min_length=1, max_length=64)
    amount_vnd: int = Field(gt=0, le=100_000_000_000)

    @model_validator(mode="after")
    def _distinct_accounts(self) -> TransferPreviewRequest:
        if self.from_account_id == self.to_account_id:
            raise ValueError("from_account_id and to_account_id must be distinct")
        return self


class TransferPreviewResponse(BaseModel):
    cooling_off_required: bool
    cooling_off_sec: int
    risk_score: float
    warning_title: str
    reasons: list[str]


class TransferExecuteRequest(BaseModel):
    from_account_id: str = Field(min_length=1, max_length=64)
    to_account_id: str = Field(min_length=1, max_length=64)
    amount_vnd: int = Field(gt=0, le=100_000_000_000)
    bypass_cooling_off: bool = False
    parent_tx_id: str | None = Field(default=None, max_length=64)
    simulated_delta_t_sec: int | None = Field(default=None, ge=0, le=86_400)

    @model_validator(mode="after")
    def _distinct_accounts(self) -> TransferExecuteRequest:
        if self.from_account_id == self.to_account_id:
            raise ValueError("from_account_id and to_account_id must be distinct")
        return self


class TransferExecuteResponse(BaseModel):
    tx_id: str
    status: Literal["CLEARED", "CLEARED_SHADOW", "STEP_UP_REQUIRED", "FAIL_OPEN_CLEARED"]
    cluster_id: str
    hop_count: int
    risk_score: float
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    pattern_label: str
    latency_breakdown_ms: LatencyBreakdown
    token_64b: Token64Decoded
    shap_attributions: list[ShapFactor]
    step_up: StepUpChallenge | None = None


# ---------------------------------------------------------------------------
# Ledger, Watermark & DAG State Views
# ---------------------------------------------------------------------------


class TrancheView(BaseModel):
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
    ttl_remaining_sec: int


class AccountView(BaseModel):
    account_id: str
    bank_code: str
    bank_id: int
    pseudonym_id: str
    local_display_name: str
    role: str
    account_age_days: int
    total_balance_vnd: int
    clean_balance_available_vnd: int
    flagged_balance_vnd: int
    is_kyb_whitelisted: bool
    kyb_whitelist_recommended: bool
    simo_watchlist: bool
    status: Literal["ACTIVE"] = "ACTIVE"
    tranches: list[TrancheView] = Field(default_factory=list)


class PendingStepUpView(BaseModel):
    step_up_id: str
    tx_id: str
    tranche_id: str
    cluster_id: str
    from_account_id: str
    to_account_id: str
    amount_vnd: int
    flagged_amount_vnd: int
    clean_balance_available_vnd: int
    ttl_remaining_sec: int
    recommended_methods: list[Literal["NFC_CCCD", "VNEID_L2"]]
    status: Literal["PENDING", "RELEASED_REVOKED", "SOC_COMPLIANCE_QUEUE"]


class DagNodeView(BaseModel):
    id: str
    pseudonym_id: str
    bank_code: str
    role: str
    hop_level: int
    risk_score: float
    status: Literal["NORMAL", "FLAGGED_15M", "GATED_STEP_UP", "REVOKED_CLEARED", "SOC_QUEUE"]
    flagged_amount_vnd: int = 0
    pii_contained: Literal[False] = False


class DagEdgeView(BaseModel):
    id: str
    source: str
    target: str
    amount_vnd: int
    delta_t_sec: int
    hop_count: int
    risk_score: float
    status: Literal[
        "CLEARED",
        "CLEARED_SHADOW",
        "BLOCKED_STEP_UP",
        "CLEARED_REVOKED",
        "DECLINED_TIMEOUT",
        "FAIL_OPEN_CLEARED",
    ]
    cluster_id: str
    token_64b: Token64Decoded


class DagGraphView(BaseModel):
    nodes: list[DagNodeView] = Field(default_factory=list)
    edges: list[DagEdgeView] = Field(default_factory=list)


class SimoBroadcastResponse(BaseModel):
    broadcast_id: str
    institutions_notified: int
    timestamp: str
    cluster_id: str
    pseudonyms: list[str]
    reason: str


class FailOpenLogEntry(BaseModel):
    event_id: str
    tx_id: str
    timestamp_iso: str
    reason: str
    measured_ms: float
    timeout_threshold_ms: int
    fallback_engine: str
    queued_for_async_sync: bool = True


class ShadowAuditEntry(BaseModel):
    tx_id: str
    cluster_id: str
    amount_vnd: int
    risk_score: float
    would_have_gated: bool
    timestamp_iso: str


class SystemStateResponse(BaseModel):
    config: DemoConfigResponse
    accounts: list[AccountView]
    pending_step_ups: list[PendingStepUpView]
    dag: DagGraphView
    recent_tokens: list[Token64Decoded]
    simo_feed: list[SimoBroadcastResponse]
    fail_open_logs: list[FailOpenLogEntry]
    shadow_audit_logs: list[ShadowAuditEntry] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Step-Up Verification, SOC Trace & SIMO Broadcast
# ---------------------------------------------------------------------------


class StepUpVerifyRequest(BaseModel):
    step_up_id: str = Field(min_length=1, max_length=64)
    method: Literal["NFC_CCCD", "VNEID_L2", "TIMEOUT_EXPIRED"]


class StepUpVerificationStep(BaseModel):
    stage: str
    status: Literal["PASSED", "FAILED", "ESCALATED"]
    detail: str
    latency_ms: float


class StepUpVerifyResponse(BaseModel):
    step_up_id: str
    outcome: Literal["RELEASED_REVOKED", "SOC_COMPLIANCE_QUEUE"]
    unlock_sec: float
    revoked_broadcast_ms: float
    verification_steps: list[StepUpVerificationStep]
    updated_account: AccountView
    revocation_token_64b: Token64Decoded | None = None
    regulatory_reference: str
    kyb_whitelist_recommended: bool = False


class SimoBroadcastRequest(BaseModel):
    cluster_id: str = Field(min_length=18, max_length=66)
    pseudonyms: list[str] = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=3, max_length=500)

    @field_validator("cluster_id")
    @classmethod
    def _validate_cluster_id(cls, value: str) -> str:
        if not _CLUSTER_ID_RE.match(value):
            raise ValueError("cluster_id must be a 0x-prefixed hex trace identifier")
        return value

    @field_validator("pseudonyms")
    @classmethod
    def _validate_pseudonyms(cls, values: list[str]) -> list[str]:
        for item in values:
            if not _PSEUDONYM_RE.match(item):
                raise ValueError(
                    "Each pseudonym must be an anonymous handle (#X-0000) or hex VOPRF digest"
                )
        return values


class SocTraceResponse(BaseModel):
    cluster_id: str
    trace_latency_ms: float
    dag: DagGraphView
    shap_summary: list[ShapFactor]
    iso20022_certificate: dict[str, Any]
    jws_signature: str
    verified_by_pubkey: bool
    public_key_jwk: dict[str, Any]


# ---------------------------------------------------------------------------
# Demo Scenarios, Reset & AI Benchmarks
# ---------------------------------------------------------------------------


class RunScenarioRequest(BaseModel):
    scenario: Literal["MULTI_HOP_SCAM", "SME_FALSE_POSITIVE", "WAN_FAIL_OPEN"]


class ScenarioStepSummary(BaseModel):
    step: int
    label: str
    tx_id: str
    status: str
    amount_vnd: int
    risk_score: float


class RunScenarioResponse(BaseModel):
    scenario: Literal["MULTI_HOP_SCAM", "SME_FALSE_POSITIVE", "WAN_FAIL_OPEN"]
    steps_executed: list[ScenarioStepSummary]
    summary: str
    active_cluster_id: str | None = None
    active_step_up_id: str | None = None


class ResetDemoResponse(BaseModel):
    status: Literal["reset_complete"] = "reset_complete"
    reset_ms: float
    accounts_initialized: int


class BenchmarkModelResult(BaseModel):
    name: str
    recall_at_05fpr: float
    precision: float
    pr_auc: float
    fpr_actual: float
    p99_ms: float


class BenchmarksResponse(BaseModel):
    dataset_info: dict[str, Any]
    operating_fpr_cap: float = 0.005
    models: list[BenchmarkModelResult]
    latency_distribution_ms: dict[str, float] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# WebSocket Live Event Envelope
# ---------------------------------------------------------------------------


class LiveWsEvent(BaseModel):
    event_type: LiveWsEventType
    timestamp_iso: str
    payload: dict[str, Any]
