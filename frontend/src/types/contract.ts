/**
 * NexusGuard Shared API & WebSocket Contract v1
 * 1:1 parity with backend/app/schemas.py
 */

export interface APIErrorDetail {
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface APIError {
  error: APIErrorDetail;
}

export interface ShapFactor {
  feature: string;
  contribution: number;
  direction: 'risk' | 'safe';
}

export interface Token64Fields {
  version: number;
  flags: string[];
  hop_count: number;
  patterns: string[];
  risk_score: number;
  delta_t_sec: number;
  issuer_bank_id: number;
  hsm_key_id: number;
  trace_cluster_id: string;
  anti_replay_digest_hex: string;
  hmac_tag_hex: string;
}

export interface Token64Decoded {
  byte_length: 64;
  base64url: string;
  hex: string;
  pii_contained: false;
  fields: Token64Fields;
}

export interface LatencyBreakdown {
  redis_voprf_ms: number;
  hsm_hmac_ms: number;
  onnx_int8_ms: number;
  relay_rtt_ms: number;
  tranche_hook_ms: number;
  total_ms: number;
  fail_open_triggered: boolean;
}

export interface StepUpChallenge {
  step_up_id: string;
  tranche_id: string;
  flagged_amount_vnd: number;
  clean_balance_available_vnd: number;
  ttl_sec: number;
  recommended_methods: Array<'NFC_CCCD' | 'VNEID_L2'>;
}

export interface HealthResponse {
  status: 'ok';
  onnx_loaded: boolean;
  model_version: string;
  cpu_provider: string;
}

export interface DemoConfig {
  shadow_mode: boolean;
  wan_delay_ms: number;
}

export interface TransferPreviewRequest {
  from_account_id: string;
  to_account_id: string;
  amount_vnd: number;
}

export interface TransferPreviewResponse {
  cooling_off_required: boolean;
  cooling_off_sec: number;
  risk_score: number;
  warning_title: string;
  reasons: string[];
}

export interface TransferExecuteRequest {
  from_account_id: string;
  to_account_id: string;
  amount_vnd: number;
  bypass_cooling_off?: boolean;
  parent_tx_id?: string | null;
  simulated_delta_t_sec?: number | null;
}

export interface TransferExecuteResponse {
  tx_id: string;
  status: 'CLEARED' | 'CLEARED_SHADOW' | 'STEP_UP_REQUIRED' | 'FAIL_OPEN_CLEARED';
  cluster_id: string;
  hop_count: number;
  risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  pattern_label: string;
  latency_breakdown_ms: LatencyBreakdown;
  token_64b: Token64Decoded;
  shap_attributions: ShapFactor[];
  step_up?: StepUpChallenge | null;
}

export interface TrancheView {
  tranche_id: string;
  tx_id: string;
  cluster_id: string;
  amount_vnd: number;
  risk_score: number;
  status:
    | 'EARMARKED_15M'
    | 'STEP_UP_PENDING'
    | 'RELEASED_REVOKED'
    | 'SOC_COMPLIANCE_QUEUE'
    | 'EXPIRED_RELEASED';
  ttl_remaining_sec: number;
}

export interface AccountView {
  account_id: string;
  bank_code: string;
  bank_id: number;
  pseudonym_id: string;
  local_display_name: string;
  role: string;
  account_age_days: number;
  total_balance_vnd: number;
  clean_balance_available_vnd: number;
  flagged_balance_vnd: number;
  is_kyb_whitelisted: boolean;
  kyb_whitelist_recommended: boolean;
  simo_watchlist: boolean;
  status: 'ACTIVE';
  tranches: TrancheView[];
}

export interface PendingStepUpView {
  step_up_id: string;
  tx_id: string;
  tranche_id: string;
  cluster_id: string;
  from_account_id: string;
  to_account_id: string;
  amount_vnd: number;
  flagged_amount_vnd: number;
  clean_balance_available_vnd: number;
  ttl_remaining_sec: number;
  recommended_methods: Array<'NFC_CCCD' | 'VNEID_L2'>;
  status: 'PENDING' | 'RELEASED_REVOKED' | 'SOC_COMPLIANCE_QUEUE';
}

export interface DagNodeView {
  id: string;
  pseudonym_id: string;
  bank_code: string;
  role: string;
  hop_level: number;
  risk_score: number;
  status: 'NORMAL' | 'FLAGGED_15M' | 'GATED_STEP_UP' | 'REVOKED_CLEARED' | 'SOC_QUEUE';
  flagged_amount_vnd: number;
  pii_contained: false;
}

export interface DagEdgeView {
  id: string;
  source: string;
  target: string;
  amount_vnd: number;
  delta_t_sec: number;
  hop_count: number;
  risk_score: number;
  status:
    | 'CLEARED'
    | 'CLEARED_SHADOW'
    | 'BLOCKED_STEP_UP'
    | 'CLEARED_REVOKED'
    | 'DECLINED_TIMEOUT'
    | 'FAIL_OPEN_CLEARED';
  cluster_id: string;
  token_64b: Token64Decoded;
}

export interface DagGraphView {
  nodes: DagNodeView[];
  edges: DagEdgeView[];
}

export interface SimoBroadcastResponse {
  broadcast_id: string;
  institutions_notified: number;
  timestamp: string;
  cluster_id: string;
  pseudonyms: string[];
  reason: string;
}

export interface FailOpenLogEntry {
  event_id: string;
  tx_id: string;
  timestamp_iso: string;
  reason: string;
  measured_ms: number;
  timeout_threshold_ms: number;
  fallback_engine: string;
  queued_for_async_sync: boolean;
}

export interface ShadowAuditEntry {
  tx_id: string;
  cluster_id: string;
  amount_vnd: number;
  risk_score: number;
  would_have_gated: boolean;
  timestamp_iso: string;
}

export interface SystemStateResponse {
  config: DemoConfig;
  accounts: AccountView[];
  pending_step_ups: PendingStepUpView[];
  dag: DagGraphView;
  recent_tokens: Token64Decoded[];
  simo_feed: SimoBroadcastResponse[];
  fail_open_logs: FailOpenLogEntry[];
  shadow_audit_logs: ShadowAuditEntry[];
}

export interface StepUpVerifyRequest {
  step_up_id: string;
  method: 'NFC_CCCD' | 'VNEID_L2' | 'TIMEOUT_EXPIRED';
}

export interface StepUpVerificationStep {
  stage: string;
  status: 'PASSED' | 'FAILED' | 'ESCALATED';
  detail: string;
  latency_ms: number;
}

export interface StepUpVerifyResponse {
  step_up_id: string;
  outcome: 'RELEASED_REVOKED' | 'SOC_COMPLIANCE_QUEUE';
  unlock_sec: number;
  revoked_broadcast_ms: number;
  verification_steps: StepUpVerificationStep[];
  updated_account: AccountView;
  revocation_token_64b?: Token64Decoded | null;
  regulatory_reference: string;
  kyb_whitelist_recommended: boolean;
}

export interface SocTraceResponse {
  cluster_id: string;
  trace_latency_ms: number;
  dag: DagGraphView;
  shap_summary: ShapFactor[];
  iso20022_certificate: Record<string, unknown>;
  jws_signature: string;
  verified_by_pubkey: boolean;
  public_key_jwk: Record<string, unknown>;
}

export type ScenarioId = 'MULTI_HOP_SCAM' | 'SME_FALSE_POSITIVE' | 'WAN_FAIL_OPEN';

export interface ScenarioStepSummary {
  step: number;
  label: string;
  tx_id: string;
  status: string;
  amount_vnd: number;
  risk_score: number;
}

export interface RunScenarioResponse {
  scenario: ScenarioId;
  steps_executed: ScenarioStepSummary[];
  summary: string;
  active_cluster_id?: string | null;
  active_step_up_id?: string | null;
}

export interface ResetDemoResponse {
  status: 'reset_complete';
  reset_ms: number;
  accounts_initialized: number;
}

export interface BenchmarkModelResult {
  name: string;
  recall_at_05fpr: number;
  precision: number;
  pr_auc: number;
  fpr_actual: number;
  p99_ms: number;
}

export interface BenchmarksResponse {
  dataset_info: Record<string, string | number>;
  operating_fpr_cap: number;
  models: BenchmarkModelResult[];
  latency_distribution_ms: Record<string, number>;
}

export type LiveWsEventType =
  | 'TX_RELAYED'
  | 'STEP_UP_TRIGGERED'
  | 'TRANCHE_RELEASED_REVOKED'
  | 'SOC_ESCALATED'
  | 'SIMO_BROADCASTED'
  | 'FAIL_OPEN_TRIGGERED'
  | 'DEMO_RESET';

export interface LiveWsEvent {
  event_type: LiveWsEventType;
  timestamp_iso: string;
  payload: Record<string, unknown>;
}
