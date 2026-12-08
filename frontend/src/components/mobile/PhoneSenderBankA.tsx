import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Shield } from 'lucide-react';
import type {
  AccountView,
  TransferExecuteResponse,
  TransferPreviewResponse,
} from '../../types/contract';
import { fmtVnd, shortCluster } from '../../utils/format';

export type Phone1Screen = 'form' | 'warning' | 'protected' | 'sent';

interface PhoneSenderBankAProps {
  victimAccount: AccountView | undefined;
  shadowMode: boolean;
  failOpenActive: boolean;
  screen: Phone1Screen;
  preview: TransferPreviewResponse | null;
  lastResult: TransferExecuteResponse | null;
  busy: boolean;
  spotlight: boolean;
  onPreviewTransfer: (toAccountId: string, amountVnd: number) => Promise<void>;
  onCancelProtect: () => void;
  onProceedTransfer: (toAccountId: string, amountVnd: number) => Promise<void>;
  onResetScreen: () => void;
}

export function PhoneSenderBankA({
  victimAccount,
  shadowMode,
  failOpenActive,
  screen,
  preview,
  lastResult,
  busy,
  spotlight,
  onPreviewTransfer,
  onCancelProtect,
  onProceedTransfer,
  onResetScreen,
}: PhoneSenderBankAProps) {
  const [recipientId, setRecipientId] = useState('ACC_MULE_B');
  const [amountInput, setAmountInput] = useState('39200000');
  const [countdown, setCountdown] = useState(60);

  useEffect(() => {
    if (screen !== 'warning') return;
    setCountdown(preview?.cooling_off_sec ?? 60);
    const timer = window.setInterval(() => {
      setCountdown((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [screen, preview?.cooling_off_sec]);

  const parsedAmount = Math.max(100_000, Number(amountInput.replace(/[^\d]/g, '')) || 39_200_000);

  return (
    <div
      id="phone1Frame"
      className={`flex min-h-[560px] flex-col overflow-hidden rounded-[26px] border-[6px] border-slate-800 bg-white text-[#0F2942] shadow-2xl transition-shadow ${
        spotlight
          ? 'ring-3 ring-red-400 shadow-[0_0_28px_rgba(239,68,68,0.55)]'
          : ''
      }`}
    >
      <div className="flex h-6 items-center justify-between border-b border-slate-200 bg-slate-50 px-3.5 text-[10px] font-bold">
        <span className="tabular-nums">9:41</span>
        <div className="h-2.5 w-14 rounded-full bg-slate-900" aria-hidden="true" />
        <span>5G 100%</span>
      </div>

      <div className="flex items-center justify-between gap-2 bg-[#0F2942] px-3 py-2 text-white">
        <span className="truncate text-[10px] font-extrabold tracking-wider uppercase">
          BANK A • SMARTBANK
        </span>
        <span className="shrink-0 whitespace-nowrap rounded-full border border-teal-400/50 bg-teal-500/20 px-2 py-0.5 text-[9.5px] font-bold text-teal-300">
          HOP 0 / SENDER
        </span>
      </div>

      <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto bg-white p-3">
        {screen === 'form' && (
          <>
            <div className="flex flex-col gap-1 rounded-xl border border-slate-200 bg-slate-50 p-2.5">
              <span className="text-[9.5px] font-bold tracking-wider text-slate-500 uppercase">
                Source Account ({victimAccount?.local_display_name ?? 'TRAN MINH AN'})
              </span>
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono-tech text-[11px] font-bold text-slate-700">
                  {victimAccount?.pseudonym_id ?? '#V-88A1'}
                </span>
                <span className="font-mono-tech text-xs font-extrabold text-[#0F6E6E]">
                  {fmtVnd(victimAccount?.total_balance_vnd ?? 150_000_000)}
                </span>
              </div>
            </div>

            <div className="flex flex-col gap-2 rounded-xl border border-slate-200 bg-slate-50 p-2.5">
              <label
                htmlFor="p1Recipient"
                className="text-[9.5px] font-bold tracking-wider text-slate-500 uppercase"
              >
                Recipient (NAPAS 24/7)
              </label>
              <select
                id="p1Recipient"
                value={recipientId}
                onChange={(e) => setRecipientId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-[#0F2942]"
              >
                <option value="ACC_MULE_B">NGUYEN VAN X — Bank B (SIMO Watchlist)</option>
                <option value="ACC_SME_C">CUA HANG DIEN THOAI AN PHAT — Bank C</option>
              </select>

              <label
                htmlFor="p1Amount"
                className="text-[9.5px] font-bold tracking-wider text-slate-500 uppercase"
              >
                Transfer Amount (VND)
              </label>
              <input
                id="p1Amount"
                type="text"
                inputMode="numeric"
                value={parsedAmount.toLocaleString('en-US')}
                onChange={(e) => setAmountInput(e.target.value)}
                className="font-mono-tech w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm font-bold text-[#0F2942]"
              />
            </div>

            <button
              type="button"
              disabled={busy}
              onClick={() => onPreviewTransfer(recipientId, parsedAmount)}
              className="w-full rounded-xl bg-[#0F6E6E] px-3 py-2.5 text-xs font-bold text-white transition hover:bg-[#115E59] disabled:opacity-50"
            >
              {busy ? 'Checking SIMO 2.0…' : 'Continue Transfer →'}
            </button>

            <div className="mt-auto flex flex-col gap-1 rounded-xl border border-teal-200 bg-teal-50/70 p-2.5">
              <div className="flex items-center gap-1.5 text-[10.5px] font-bold text-[#0F6E6E]">
                <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Protected by NexusGuard SDK</span>
              </div>
              <p className="text-[10px] leading-relaxed text-slate-600">
                Real-time SIMO 2.0 &amp; INT8 ONNX risk check runs before debit via{' '}
                <code>/api/v1/transfers/preview</code>.
              </p>
            </div>
          </>
        )}

        {screen === 'warning' && (
          <>
            <div className="flex flex-col gap-2 rounded-xl border border-red-300 bg-red-50 p-2.5 text-red-950">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1 text-[11px] font-extrabold text-red-600">
                  <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                  SIMO 2.0 WARNING
                </span>
                <span className="font-mono-tech rounded-md bg-red-600 px-2 py-0.5 text-xs font-extrabold text-white">
                  {countdown}s
                </span>
              </div>
              <p className="text-[11px] leading-snug font-semibold">
                {preview?.warning_title ?? 'High Contagion Risk — 60s Cooling-Off Active'}
              </p>
              <ul className="list-disc space-y-0.5 pl-4 text-[10.5px] text-red-900">
                {(preview?.reasons ?? ['Recipient flagged on SIMO 2.0 watchlist']).map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
              <div className="font-mono-tech flex items-center justify-between rounded-lg border border-red-200 bg-white px-2 py-1.5 text-[11px]">
                <span>Amount at Risk:</span>
                <strong className="text-red-600">{fmtVnd(parsedAmount)}</strong>
              </div>
            </div>

            <button
              type="button"
              onClick={onCancelProtect}
              className="w-full rounded-xl bg-[#0F6E6E] px-3 py-2.5 text-xs font-extrabold text-white transition hover:bg-[#115E59]"
            >
              CANCEL &amp; PROTECT FUNDS
            </button>

            <button
              type="button"
              disabled={countdown > 0 || busy}
              onClick={() => onProceedTransfer(recipientId, parsedAmount)}
              className="font-mono-tech w-full rounded-xl bg-slate-200 px-3 py-2 text-[11px] font-bold text-slate-600 transition enabled:bg-amber-600 enabled:text-white disabled:cursor-not-allowed"
            >
              {countdown > 0 ? `Wait ${countdown}s to Proceed Anyway` : 'Proceed Transfer Anyway'}
            </button>

            <button
              type="button"
              disabled={busy}
              onClick={() => onProceedTransfer(recipientId, parsedAmount)}
              className="mt-auto pt-1 text-center text-[10.5px] text-slate-500 underline hover:text-[#0F6E6E] disabled:opacity-50"
            >
              Demo: Fast-forward 60s → Execute Hop 0 Transfer
            </button>
          </>
        )}

        {screen === 'protected' && (
          <>
            <div className="mt-3 flex flex-col items-center gap-2 rounded-xl border border-emerald-300 bg-emerald-50 p-4 text-center text-emerald-900">
              <CheckCircle2 className="h-8 w-8 text-emerald-600" aria-hidden="true" />
              <strong className="text-sm">{fmtVnd(parsedAmount)} Protected!</strong>
              <p className="text-[11px] leading-relaxed">
                Transfer cancelled during the 60s SIMO 2.0 Cooling-Off window. Zero funds left Bank A.
              </p>
            </div>
            <button
              type="button"
              onClick={onResetScreen}
              className="mt-2 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-bold text-[#0F2942] hover:bg-slate-50"
            >
              ← Back to Transfer
            </button>
          </>
        )}

        {screen === 'sent' && (
          <>
            <div className="flex flex-col gap-1.5 rounded-xl border border-amber-300 bg-amber-50 p-2.5 text-amber-950">
              <strong className="text-xs">
                {failOpenActive
                  ? '⚡ Cleared via Local Bank FDS (Fail-Open)'
                  : shadowMode
                    ? '✔ Cleared Silently (Shadow Audit Mode)'
                    : '⚠ Transfer Relayed Across Interbank Rail'}
              </strong>
              <p className="text-[11px] leading-snug">
                {failOpenActive
                  ? 'WAN congestion exceeded 120ms SLA. Circuit breaker tripped cleanly — 0% dropped.'
                  : shadowMode
                    ? 'Passed with zero customer friction while SOC logged SHADOW AUDIT.'
                    : 'Funds relayed with signed 64-Byte Risk Token (0% PII) for downstream Hop monitoring.'}
              </p>
            </div>

            {lastResult && (
              <div className="flex flex-col gap-1 rounded-xl border border-slate-200 bg-slate-50 p-2.5">
                <span className="text-[9.5px] font-bold tracking-wider text-slate-500 uppercase">
                  64-Byte Risk Token Issued
                </span>
                <div className="font-mono-tech text-[10.5px] font-bold text-[#0F6E6E]">
                  {shortCluster(lastResult.cluster_id)} • hop={lastResult.hop_count} • risk=
                  {lastResult.risk_score.toFixed(2)}
                </div>
                <div className="font-mono-tech text-[10px] text-slate-500">
                  Total SLA: {lastResult.latency_breakdown_ms.total_ms.toFixed(1)}ms • 0% PII
                </div>
              </div>
            )}

            <button
              type="button"
              onClick={onResetScreen}
              className="mt-auto w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-bold text-[#0F2942] hover:bg-slate-50"
            >
              New Transfer
            </button>
          </>
        )}
      </div>
    </div>
  );
}
