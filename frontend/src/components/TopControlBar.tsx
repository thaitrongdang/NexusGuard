import {
  Activity,
  BarChart3,
  Play,
  RotateCcw,
  Shield,
  Zap,
} from 'lucide-react';
import type { HealthResponse, ScenarioId } from '../types/contract';
import type { WsStatus } from '../services/useLiveSocket';

interface TopControlBarProps {
  health: HealthResponse | null;
  wsStatus: WsStatus;
  failOpenActive: boolean;
  wanDelayMs: number;
  latestTotalMs: number | null;
  shadowMode: boolean;
  activeScenario: ScenarioId | null;
  busy: boolean;
  spotlightTarget: string | null;
  onRunScenario: (scenario: ScenarioId) => void;
  onToggleShadow: () => void;
  onOpenBenchmarks: () => void;
  onReset: () => void;
}

export function TopControlBar({
  health,
  wsStatus,
  failOpenActive,
  wanDelayMs,
  latestTotalMs,
  shadowMode,
  activeScenario,
  busy,
  spotlightTarget,
  onRunScenario,
  onToggleShadow,
  onOpenBenchmarks,
  onReset,
}: TopControlBarProps) {
  const isOffline = !health && wsStatus === 'offline';
  const pillSpotlight =
    spotlightTarget === 'livePill'
      ? 'ring-2 ring-amber-400 shadow-[0_0_24px_rgba(245,158,11,0.55)]'
      : '';

  const pillClasses = isOffline
    ? 'bg-red-950/70 border-red-500/60 text-red-300'
    : failOpenActive
      ? 'bg-amber-950/60 border-amber-400/70 text-amber-300'
      : 'bg-teal-950/60 border-teal-400/50 text-teal-300';

  const dotClasses = isOffline
    ? 'bg-red-500 shadow-[0_0_8px_#EF4444]'
    : failOpenActive
      ? 'bg-amber-400 shadow-[0_0_8px_#F59E0B] animate-pulse'
      : 'bg-teal-400 shadow-[0_0_8px_#14B8A6] animate-pulse';

  const statusText = isOffline
    ? 'BACKEND OFFLINE (localhost:8000)'
    : failOpenActive
      ? `FAIL-OPEN ACTIVE (${wanDelayMs}ms > 120ms)`
      : `LIVE • ${health?.onnx_loaded ? 'INT8 ONNX' : 'RULE'} • ${
          latestTotalMs !== null ? `${latestTotalMs.toFixed(1)}ms` : 'SLA <120ms'
        }`;

  return (
    <header className="sticky top-0 z-40 flex min-h-[52px] flex-wrap items-center justify-between gap-2 border-b border-[#1E3A5F] bg-[#08111A] px-3.5 py-1.5 xl:flex-nowrap">
      <div className="flex shrink-0 items-center gap-2.5">
        <div className="flex items-center gap-2 font-extrabold tracking-wider text-white">
          <div className="grid h-7 w-7 place-items-center rounded-lg bg-gradient-to-br from-[#0F6E6E] to-[#14B8A6] shadow-[0_0_14px_rgba(20,184,166,0.35)]">
            <Shield className="h-4 w-4 text-white" aria-hidden="true" />
          </div>
          <span className="text-sm">NEXUSGUARD</span>
        </div>

        <div
          id="livePill"
          role="status"
          aria-live="polite"
          className={`font-mono-tech inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-1 text-[11px] font-semibold transition-all ${pillClasses} ${pillSpotlight}`}
        >
          <span className={`h-2 w-2 rounded-full ${dotClasses}`} />
          <span>{statusText}</span>
          {wsStatus === 'connected' && !isOffline && (
            <Activity className="h-3.5 w-3.5 text-teal-400" aria-label="WebSocket connected" />
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-end gap-1.5 xl:flex-nowrap">
        <button
          type="button"
          disabled={busy}
          onClick={() => onRunScenario('MULTI_HOP_SCAM')}
          className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border px-2 py-1 text-[11.5px] font-semibold transition disabled:opacity-50 ${
            activeScenario === 'MULTI_HOP_SCAM'
              ? 'border-red-400 bg-red-600/30 text-white'
              : 'border-red-500/50 bg-red-600/15 text-red-300 hover:bg-red-600/25 hover:text-white'
          }`}
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          <span>1. Multi-Hop Scam</span>
        </button>

        <button
          type="button"
          disabled={busy}
          onClick={() => onRunScenario('SME_FALSE_POSITIVE')}
          className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border px-2 py-1 text-[11.5px] font-semibold transition disabled:opacity-50 ${
            activeScenario === 'SME_FALSE_POSITIVE'
              ? 'border-teal-400 bg-teal-700/40 text-white'
              : 'border-teal-500/50 bg-teal-900/25 text-teal-300 hover:bg-teal-800/40 hover:text-white'
          }`}
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          <span>2. SME Unlock</span>
        </button>

        <button
          type="button"
          disabled={busy}
          onClick={() => onRunScenario('WAN_FAIL_OPEN')}
          className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border px-2 py-1 text-[11.5px] font-semibold transition disabled:opacity-50 ${
            activeScenario === 'WAN_FAIL_OPEN'
              ? 'border-amber-400 bg-amber-600/35 text-white'
              : 'border-amber-500/50 bg-amber-700/20 text-amber-300 hover:bg-amber-700/35 hover:text-white'
          }`}
        >
          <Zap className="h-3.5 w-3.5" aria-hidden="true" />
          <span>3. WAN &gt;120ms</span>
        </button>

        <div className="mx-0.5 hidden h-5 w-px bg-[#1E3A5F] sm:block" aria-hidden="true" />

        <button
          type="button"
          role="switch"
          aria-checked={shadowMode}
          disabled={busy}
          onClick={onToggleShadow}
          className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border px-2 py-1 text-[11.5px] font-semibold transition disabled:opacity-50 ${
            shadowMode
              ? 'border-amber-400 bg-amber-500/15 text-amber-300'
              : 'border-[#1E3A5F] bg-[#0F2438] text-slate-300 hover:bg-[#142E47]'
          }`}
        >
          <span>Shadow (90d)</span>
          <span
            className={`relative inline-flex h-4 w-7 items-center rounded-full transition-colors ${
              shadowMode ? 'bg-amber-400' : 'bg-[#1E3A5F]'
            }`}
          >
            <span
              className={`inline-block h-3 w-3 rounded-full transition-transform ${
                shadowMode ? 'translate-x-3.5 bg-[#0A1520]' : 'translate-x-0.5 bg-slate-300'
              }`}
            />
          </span>
        </button>

        <button
          type="button"
          onClick={onOpenBenchmarks}
          className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[#1E3A5F] bg-[#0F2438] px-2 py-1 text-[11.5px] font-semibold text-slate-100 transition hover:border-[#2E5485] hover:bg-[#142E47]"
        >
          <BarChart3 className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
          <span>Benchmarks</span>
        </button>

        <button
          type="button"
          disabled={busy}
          onClick={onReset}
          className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-[#1E3A5F] bg-[#0F2438] px-2 py-1 text-[11.5px] font-semibold text-slate-100 transition hover:border-[#2E5485] hover:bg-[#142E47] disabled:opacity-50"
        >
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Reset</span>
        </button>
      </div>
    </header>
  );
}
