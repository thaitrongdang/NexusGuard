import type { ShapFactor } from '../../types/contract';

interface ShapAttributionBarProps {
  factors: ShapFactor[];
}

const RISK_PALETTE = ['#DC2626', '#D97706', '#CA8A04', '#EA580C'];
const SAFE_PALETTE = ['#059669', '#0F766E'];

export function ShapAttributionBar({ factors }: ShapAttributionBarProps) {
  const totalMag = factors.reduce((acc, f) => acc + Math.max(0.01, f.contribution), 0);
  const netRisk = factors.reduce(
    (acc, f) => acc + (f.direction === 'risk' ? f.contribution : -f.contribution),
    0,
  );

  return (
    <div className="flex flex-col gap-2 rounded-xl border border-[#1E3A5F] bg-[#0F2438] p-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[10.5px] font-bold tracking-wider text-slate-400 uppercase">
          Fed-TGN INT8 Explainability (Live Symmetric Log-Odds SHAP)
        </span>
        <span className="font-mono-tech text-[10.5px] text-slate-300">
          {factors.length > 0
            ? `Net Attribution: ${netRisk >= 0 ? '+' : ''}${netRisk.toFixed(2)}`
            : 'No active inference'}
        </span>
      </div>

      {factors.length === 0 ? (
        <div className="flex h-6 items-center justify-center rounded-md bg-[#08131E] text-[11px] text-slate-500">
          Run a scenario or transfer to inspect live ONNX CPU SHAP attributions
        </div>
      ) : (
        <div className="flex h-6 gap-0.5 overflow-hidden rounded-md bg-[#08131E]">
          {factors.map((factor, idx) => {
            const pct = Math.max(12, (Math.max(0.01, factor.contribution) / totalMag) * 100);
            const bg =
              factor.direction === 'risk'
                ? RISK_PALETTE[idx % RISK_PALETTE.length]
                : SAFE_PALETTE[idx % SAFE_PALETTE.length];
            const sign = factor.direction === 'risk' ? '+' : '-';
            return (
              <div
                key={`${factor.feature}-${idx}`}
                style={{ width: `${pct}%`, backgroundColor: bg }}
                title={`${factor.feature} (${sign}${factor.contribution.toFixed(2)})`}
                className="flex items-center justify-center truncate px-2 text-[10.5px] font-bold text-white transition-all duration-300"
              >
                <span className="truncate">
                  {factor.feature} {sign}
                  {factor.contribution.toFixed(2)}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
