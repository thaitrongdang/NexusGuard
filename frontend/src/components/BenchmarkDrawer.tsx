import { useEffect, useRef } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { X } from 'lucide-react';
import type { BenchmarksResponse } from '../types/contract';

interface BenchmarkDrawerProps {
  open: boolean;
  benchmarks: BenchmarksResponse | null;
  loading: boolean;
  onClose: () => void;
}

const MODEL_COLORS = ['#64748B', '#F59E0B', '#14B8A6'];

export function BenchmarkDrawer({
  open,
  benchmarks,
  loading,
  onClose,
}: BenchmarkDrawerProps) {
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (open) closeRef.current?.focus();
  }, [open]);

  if (!open) return null;

  const chartData =
    benchmarks?.models.map((m, i) => ({
      shortName: m.name.includes('Siloed')
        ? 'Siloed FDS'
        : m.name.includes('Rule')
          ? 'Rule 64B Token'
          : 'Fed-TGN INT8',
      fullName: m.name,
      recallPct: Number((m.recall_at_05fpr * 100).toFixed(2)),
      prAucPct: Number((m.pr_auc * 100).toFixed(2)),
      fprPct: Number((m.fpr_actual * 100).toFixed(3)),
      precisionPct: Number((m.precision * 100).toFixed(2)),
      p99Ms: m.p99_ms,
      color: MODEL_COLORS[i % MODEL_COLORS.length],
    })) ?? [];

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="benchModalTitle"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="flex max-h-[88vh] w-full max-w-3xl flex-col gap-4 overflow-y-auto rounded-2xl border border-[#2A4D78] bg-[#0F2438] p-5 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 id="benchModalTitle" className="text-base font-extrabold text-white">
              AI Benchmarks — Real 3-Way Ablation (Strict Temporal Split, FPR ≤ 0.5%)
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Live metrics served from <code className="text-teal-300">GET /api/v1/benchmarks</code>{' '}
              ({benchmarks?.dataset_info.num_transactions ?? 50000} VN payments •{' '}
              {benchmarks?.dataset_info.onnx_size_kb ?? 34.5} KB INT8 ONNX CPU)
            </p>
          </div>
          <button
            ref={closeRef}
            type="button"
            aria-label="Close AI benchmarks modal"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-[#142E47] hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {loading || !benchmarks ? (
          <div className="py-10 text-center text-sm text-slate-300">
            Loading 3-way ablation benchmark metrics…
          </div>
        ) : (
          <>
            <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2">
              <div className="rounded-xl border border-[#1E3A5F] bg-[#08131E] p-3">
                <div className="mb-2 text-[11px] font-bold tracking-wider text-slate-300 uppercase">
                  Recall @ FPR ≤ 0.5% (%) ↑
                </div>
                <div className="h-48 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={chartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                      <CartesianGrid stroke="#1E3A5F" strokeDasharray="3 3" vertical={false} />
                      <XAxis dataKey="shortName" tick={{ fill: '#CBD5E1', fontSize: 11 }} />
                      <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} />
                      <Tooltip
                        contentStyle={{
                          background: '#0F2438',
                          border: '1px solid #14B8A6',
                          borderRadius: 8,
                          fontSize: 12,
                        }}
                      />
                      <Bar dataKey="recallPct" name="Recall@0.5%FPR (%)" radius={[6, 6, 0, 0]}>
                        {chartData.map((entry) => (
                          <Cell key={entry.shortName} fill={entry.color} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="rounded-xl border border-[#1E3A5F] bg-[#08131E] p-3">
                <div className="mb-2 text-[11px] font-bold tracking-wider text-slate-300 uppercase">
                  PR-AUC (%) ↑
                </div>
                <div className="h-48 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={chartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                      <CartesianGrid stroke="#1E3A5F" strokeDasharray="3 3" vertical={false} />
                      <XAxis dataKey="shortName" tick={{ fill: '#CBD5E1', fontSize: 11 }} />
                      <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} />
                      <Tooltip
                        contentStyle={{
                          background: '#0F2438',
                          border: '1px solid #14B8A6',
                          borderRadius: 8,
                          fontSize: 12,
                        }}
                      />
                      <Bar dataKey="prAucPct" name="PR-AUC (%)" radius={[6, 6, 0, 0]}>
                        {chartData.map((entry) => (
                          <Cell key={entry.shortName} fill={entry.color} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>

            <div className="overflow-x-auto rounded-xl border border-[#1E3A5F] bg-[#08131E] p-3">
              <table className="font-mono-tech w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1E3A5F] text-[10.5px] text-slate-400 uppercase">
                    <th className="py-1.5 pr-3">Model</th>
                    <th className="py-1.5 pr-3 text-right">Recall@0.5%FPR</th>
                    <th className="py-1.5 pr-3 text-right">Precision</th>
                    <th className="py-1.5 pr-3 text-right">PR-AUC</th>
                    <th className="py-1.5 pr-3 text-right">Actual FPR</th>
                    <th className="py-1.5 text-right">CPU p99 (ms)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E3A5F]/60">
                  {chartData.map((row) => (
                    <tr
                      key={row.fullName}
                      className={row.shortName === 'Fed-TGN INT8' ? 'text-teal-300 font-bold' : 'text-slate-200'}
                    >
                      <td className="py-2 pr-3 font-sans">{row.fullName}</td>
                      <td className="py-2 pr-3 text-right">{row.recallPct.toFixed(2)}%</td>
                      <td className="py-2 pr-3 text-right">{row.precisionPct.toFixed(2)}%</td>
                      <td className="py-2 pr-3 text-right">{row.prAucPct.toFixed(2)}%</td>
                      <td className="py-2 pr-3 text-right">{row.fprPct.toFixed(3)}%</td>
                      <td className="py-2 text-right">{row.p99Ms.toFixed(3)}ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
