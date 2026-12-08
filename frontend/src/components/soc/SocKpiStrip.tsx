import type {
  AccountView,
  LatencyBreakdown,
  PendingStepUpView,
  SystemStateResponse,
  Token64Decoded,
} from '../../types/contract';
import { fmtVnd } from '../../utils/format';

interface SocKpiStripProps {
  state: SystemStateResponse | null;
  latestToken: Token64Decoded | null;
  latestLatency: LatencyBreakdown | null;
  latestPatternLabel: string;
  spotlight: boolean;
}

export function SocKpiStrip({
  state,
  latestToken,
  latestLatency,
  latestPatternLabel,
  spotlight,
}: SocKpiStripProps) {
  const walletE: AccountView | undefined = state?.accounts.find(
    (a) => a.account_id === 'ACC_WALLET_E',
  );
  const escapedVnd = walletE?.total_balance_vnd ?? 0;
  const pendingStepUp: PendingStepUpView | undefined = state?.pending_step_ups[0];
  const isRevoked = Boolean(latestToken?.fields.flags.includes('REVOKED'));
  const hasSocEscalation = Boolean(
    state?.dag.nodes.some((n) => n.status === 'SOC_QUEUE'),
  );
  const failOpen = Boolean(
    latestLatency?.fail_open_triggered || (state && state.config.wan_delay_ms > 120),
  );

  const score = latestToken?.fields.risk_score ?? 0;
  const badgeTone = isRevoked
    ? 'border-teal-400/50 bg-teal-900/35 text-teal-300'
    : failOpen
      ? 'border-amber-400/50 bg-amber-900/35 text-amber-300'
      : score >= 0.85
        ? 'border-red-500/50 bg-red-600/20 text-red-300'
        : score >= 0.45
          ? 'border-amber-400/50 bg-amber-700/25 text-amber-300'
          : 'border-slate-500/40 bg-slate-700/20 text-slate-300';

  const riskBadgeLabel = isRevoked
    ? 'CLEARED / REVOKED'
    : failOpen
      ? 'LOCAL FDS FALLBACK'
      : latestToken
        ? latestPatternLabel
        : 'STANDBY — READY';

  const interdictionText = failOpen
    ? 'FAIL-OPEN CLEARED'
    : isRevoked
      ? 'TRANCHE UNLOCKED'
      : pendingStepUp
        ? 'HOP 2 GATED (15m)'
        : hasSocEscalation
          ? 'ESCALATED TO SOC'
          : state?.dag.edges.length
            ? 'MONITORED LIVE'
            : 'IDLE • ARMED';

  const interdictionColor = failOpen
    ? 'text-amber-300'
    : isRevoked
      ? 'text-teal-300'
      : hasSocEscalation
        ? 'text-red-300'
        : pendingStepUp
          ? 'text-amber-300'
          : 'text-slate-100';

  const sub10mCount =
    state?.dag.edges.filter((e) => e.amount_vnd >= 5_000_000 && e.amount_vnd <= 9_990_000)
      .length ?? 0;

  return (
    <div
      id="kpiGrid"
      className={`grid grid-cols-1 gap-2.5 sm:grid-cols-3 ${
        spotlight
          ? 'rounded-xl ring-2 ring-teal-400 shadow-[0_0_24px_rgba(20,184,166,0.45)]'
          : ''
      }`}
    >
      <div className="flex flex-col gap-1.5 rounded-xl border border-[#1E3A5F] bg-[#0F2438] p-3">
        <span className="text-[10px] font-bold tracking-wider text-slate-400 uppercase">
          Contagion Risk Score
        </span>
        <div className="font-mono-tech flex items-baseline gap-1.5 text-xl font-extrabold text-white">
          <span>{score.toFixed(2)}</span>
          <span className="text-xs font-semibold text-slate-400">/ 1.00</span>
        </div>
        <div>
          <span
            className={`inline-flex items-center rounded border px-2 py-0.5 text-[10.5px] font-bold ${badgeTone}`}
          >
            {riskBadgeLabel}
          </span>
        </div>
      </div>

      <div className="flex flex-col gap-1.5 rounded-xl border border-[#1E3A5F] bg-[#0F2438] p-3">
        <span className="text-[10px] font-bold tracking-wider text-slate-400 uppercase">
          Smurfing &amp; Latency SLA
        </span>
        <div className="font-mono-tech text-base font-extrabold text-white">
          {sub10mCount > 0 ? `Sub-10M × ${sub10mCount} hops` : `${state?.dag.edges.length ?? 0} Active Edges`}
        </div>
        <div className="font-mono-tech text-[11px] text-slate-300">
          {latestLatency
            ? `ONNX: ${latestLatency.onnx_int8_ms.toFixed(2)}ms • Total: ${latestLatency.total_ms.toFixed(1)}ms`
            : 'INT8 ONNX CPU • <18ms SLA'}
        </div>
      </div>

      <div className="flex flex-col gap-1.5 rounded-xl border border-[#1E3A5F] bg-[#0F2438] p-3">
        <span className="text-[10px] font-bold tracking-wider text-slate-400 uppercase">
          Interdiction Status
        </span>
        <div className={`text-[15px] font-extrabold ${interdictionColor}`}>
          {interdictionText}
        </div>
        <div className="flex items-center justify-between gap-2 text-[11px]">
          <span className="font-mono-tech font-bold text-teal-300">
            {failOpen ? '0% Tx Dropped' : `${fmtVnd(escapedVnd)} Escaped`}
          </span>
          <span
            className={`font-mono-tech rounded border px-1.5 py-0.5 text-[10px] font-bold ${
              isRevoked
                ? 'border-teal-400/50 bg-teal-900/40 text-teal-300'
                : 'border-slate-500/40 bg-slate-800/60 text-slate-300'
            }`}
          >
            {isRevoked ? 'REVOKED=1' : 'REVOKED=0'}
          </span>
        </div>
      </div>
    </div>
  );
}
