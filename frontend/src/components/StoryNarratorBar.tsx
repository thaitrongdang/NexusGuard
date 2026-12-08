import { ChevronLeft, ChevronRight, Pause, Play } from 'lucide-react';
import type { ScenarioId } from '../types/contract';

export interface StoryStepMeta {
  chip: string;
  pill: string;
  tone: 'teal' | 'red' | 'amber';
  title: string;
  desc: string;
  spotlight: 'phone1Frame' | 'phone2Frame' | 'dagCard' | 'kpiGrid' | 'livePill';
}

interface StoryNarratorBarProps {
  activeScenario: ScenarioId | null;
  steps: StoryStepMeta[];
  stepIdx: number;
  paused: boolean;
  speedMs: number;
  onChangeSpeed: (ms: number) => void;
  onPrev: () => void;
  onNext: () => void;
  onTogglePause: () => void;
  onJump: (idx: number) => void;
}

export function StoryNarratorBar({
  activeScenario,
  steps,
  stepIdx,
  paused,
  speedMs,
  onChangeSpeed,
  onPrev,
  onNext,
  onTogglePause,
  onJump,
}: StoryNarratorBarProps) {
  const current = activeScenario && stepIdx >= 0 ? steps[stepIdx] : null;
  const pillStyle =
    current?.tone === 'red'
      ? 'border-red-500/60 bg-red-600/20 text-red-300'
      : current?.tone === 'amber'
        ? 'border-amber-400/60 bg-amber-700/25 text-amber-300'
        : 'border-teal-400/50 bg-teal-900/30 text-teal-300';

  return (
    <div className="flex flex-col gap-1.5 border-b border-[#1E3A5F] bg-gradient-to-r from-[#0B1D30] via-[#0F2942] to-[#0B1D30] px-4 py-2 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-[260px] flex-1 items-center gap-2.5">
          <span
            className={`font-mono-tech shrink-0 rounded-full border px-2.5 py-0.5 text-[10.5px] font-extrabold tracking-wide ${pillStyle}`}
          >
            {current ? current.pill : 'LIVE BACKEND STAGE'}
          </span>
          <span className="leading-snug text-slate-100">
            {current ? (
              <>
                <strong className="text-white">{current.title}:</strong> {current.desc}
              </>
            ) : (
              <>
                Chọn <strong>1. Multi-Hop Scam</strong>, <strong>2. SME Unlock</strong> hoặc{' '}
                <strong>3. WAN &gt;120ms Fail-Open</strong> ở trên (hoặc thao tác trực tiếp trên 2
                điện thoại) — toàn bộ dữ liệu chạy <strong>100% thật</strong> qua FastAPI + INT8
                ONNX CPU + 64B Token + WebSocket.
              </>
            )}
          </span>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <select
            aria-label="Auto-play speed"
            value={speedMs}
            onChange={(e) => onChangeSpeed(Number(e.target.value))}
            className="rounded-md border border-[#1E3A5F] bg-[#08131E] px-2 py-1 text-[11px] font-semibold text-slate-200"
          >
            <option value={4500}>Chậm (4.5s/bước)</option>
            <option value={2500}>Vừa (2.5s/bước)</option>
            <option value={0}>Thủ công (Tự bấm)</option>
          </select>

          {activeScenario && steps.length > 0 && (
            <>
              <button
                type="button"
                disabled={stepIdx <= 0}
                onClick={onPrev}
                className="inline-flex items-center gap-0.5 rounded-md border border-[#1E3A5F] bg-[#0F2438] px-2 py-1 text-[11px] font-semibold text-slate-200 hover:bg-[#142E47] disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Trước</span>
              </button>
              <button
                type="button"
                onClick={onTogglePause}
                className="inline-flex items-center gap-1 rounded-md border border-amber-400/60 bg-[#0F2438] px-2.5 py-1 text-[11px] font-semibold text-amber-300 hover:bg-[#142E47]"
              >
                {paused || speedMs === 0 ? (
                  <>
                    <Play className="h-3 w-3" aria-hidden="true" />
                    <span>Tiếp tục</span>
                  </>
                ) : (
                  <>
                    <Pause className="h-3 w-3" aria-hidden="true" />
                    <span>Tạm dừng</span>
                  </>
                )}
              </button>
              <button
                type="button"
                disabled={stepIdx >= steps.length - 1}
                onClick={onNext}
                className="inline-flex items-center gap-0.5 rounded-md border border-teal-400/60 bg-[#0F2438] px-2 py-1 text-[11px] font-semibold text-teal-300 hover:bg-[#142E47] disabled:opacity-40"
              >
                <span>Tiếp</span>
                <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </>
          )}
        </div>
      </div>

      {activeScenario && steps.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
          {steps.map((s, idx) => (
            <div key={s.chip} className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => onJump(idx)}
                className={`rounded-md border px-2.5 py-0.5 text-[11px] font-semibold transition ${
                  idx === stepIdx
                    ? 'border-sky-400 bg-sky-500/20 text-white shadow-[0_0_10px_rgba(56,189,248,0.35)]'
                    : idx < stepIdx
                      ? 'border-teal-400/45 bg-teal-900/25 text-teal-300'
                      : 'border-[#1E3A5F] bg-[#08131E] text-slate-400 hover:border-sky-400/60 hover:text-slate-200'
                }`}
              >
                {s.chip}
              </button>
              {idx < steps.length - 1 && (
                <span className="text-slate-600 select-none" aria-hidden="true">
                  →
                </span>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
