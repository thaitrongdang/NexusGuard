import { useEffect, useState } from 'react';
import { CheckCircle2, Clock, ShieldAlert, Smartphone } from 'lucide-react';
import type {
  AccountView,
  PendingStepUpView,
  StepUpVerifyResponse,
} from '../../types/contract';
import { fmtCompactVnd, fmtMMSS, fmtVnd } from '../../utils/format';

export type Phone2Mode = 'mule' | 'sme';

interface PhoneRecipientBankCProps {
  mode: Phone2Mode;
  account: AccountView | undefined;
  pendingStepUp: PendingStepUpView | undefined;
  lastVerification: StepUpVerifyResponse | null;
  cleanFeedback: string | null;
  busy: boolean;
  spotlight: boolean;
  onChangeMode: (mode: Phone2Mode) => void;
  onCleanTransfer: () => Promise<void>;
  onTriggerFlaggedOutbound: () => Promise<void>;
  onStartStepUp: (stepUpId: string, method: 'NFC_CCCD' | 'VNEID_L2') => void;
  onSimulateTimeout: (stepUpId: string) => Promise<void>;
}

export function PhoneRecipientBankC({
  mode,
  account,
  pendingStepUp,
  lastVerification,
  cleanFeedback,
  busy,
  spotlight,
  onChangeMode,
  onCleanTransfer,
  onTriggerFlaggedOutbound,
  onStartStepUp,
  onSimulateTimeout,
}: PhoneRecipientBankCProps) {
  const [ttlSec, setTtlSec] = useState(pendingStepUp?.ttl_remaining_sec ?? 900);

  useEffect(() => {
    setTtlSec(pendingStepUp?.ttl_remaining_sec ?? 900);
    if (!pendingStepUp) return;
    const t = window.setInterval(() => {
      setTtlSec((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(t);
  }, [pendingStepUp?.step_up_id, pendingStepUp?.ttl_remaining_sec]);

  const cleanBal = account?.clean_balance_available_vnd ?? (mode === 'sme' ? 100_000_000 : 500_000);
  const flaggedBal = account?.flagged_balance_vnd ?? 0;
  const hasSocHold = Boolean(account?.tranches.some((tr) => tr.status === 'SOC_COMPLIANCE_QUEUE'));
  const wasRevoked = Boolean(
    lastVerification?.outcome === 'RELEASED_REVOKED' &&
      lastVerification.updated_account.account_id === account?.account_id,
  );
  const cleanSendAmt = mode === 'sme' ? 50_000_000 : 400_000;

  return (
    <div
      id="phone2Frame"
      className={`flex min-h-[560px] flex-col overflow-hidden rounded-[26px] border-[6px] border-slate-800 bg-white text-[#0F2942] shadow-2xl transition-shadow ${
        spotlight
          ? 'ring-3 ring-teal-400 shadow-[0_0_28px_rgba(20,184,166,0.55)]'
          : ''
      }`}
    >
      <div className="flex h-6 items-center justify-between border-b border-slate-200 bg-slate-50 px-3.5 text-[10px] font-bold">
        <span className="tabular-nums">9:41</span>
        <div className="h-2.5 w-14 rounded-full bg-slate-900" aria-hidden="true" />
        <span>5G 98%</span>
      </div>

      <div className="flex items-center justify-between bg-[#0F3554] px-3 py-2 text-white">
        <span className="text-[10px] font-extrabold tracking-wider uppercase">
          BANK C • {mode === 'sme' ? 'SME MERCHANT' : 'HOP 2 MULE'}
        </span>
        <span className="rounded-full border border-teal-400/50 bg-teal-500/20 px-2 py-0.5 text-[9.5px] font-bold text-teal-300">
          {account?.pseudonym_id ?? (mode === 'sme' ? '#S-62E4' : '#M-77C9')}
        </span>
      </div>

      <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto bg-white p-3">
        <div className="grid grid-cols-2 gap-1 rounded-lg bg-slate-200 p-0.5" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'mule'}
            onClick={() => onChangeMode('mule')}
            className={`rounded-md px-2 py-1 text-[10.5px] font-bold transition ${
              mode === 'mule' ? 'bg-white text-[#0F2942] shadow-xs' : 'text-slate-600'
            }`}
          >
            Overseas Mule
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'sme'}
            onClick={() => onChangeMode('sme')}
            className={`rounded-md px-2 py-1 text-[10.5px] font-bold transition ${
              mode === 'sme' ? 'bg-white text-[#0F2942] shadow-xs' : 'text-slate-600'
            }`}
          >
            Legit SME (100M)
          </button>
        </div>

        {/* Decree 52 Art. 11 Tagged-Tranche Watermark Card */}
        <div className="flex flex-col gap-1.5 rounded-xl border border-slate-200 bg-slate-50 p-2.5">
          <div className="flex items-center justify-between">
            <span className="text-[9.5px] font-bold tracking-wider text-slate-500 uppercase">
              Watermark Balance (Decree 52 — No Freeze)
            </span>
            <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[9px] font-extrabold text-emerald-700">
              {account?.status ?? 'ACTIVE'}
            </span>
          </div>

          <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5">
            <div>
              <div className="text-[9.5px] font-bold text-emerald-600">
                Clean Available (Instant)
              </div>
              <div className="font-mono-tech text-xs font-extrabold text-[#0F2942]">
                {fmtVnd(cleanBal)}
              </div>
            </div>
            <button
              type="button"
              disabled={busy || cleanBal < cleanSendAmt}
              onClick={onCleanTransfer}
              className="shrink-0 whitespace-nowrap rounded-lg border border-emerald-300 bg-emerald-50 px-2 py-1 text-[10px] font-extrabold text-emerald-700 transition hover:bg-emerald-100 disabled:opacity-40"
            >
              Send {fmtCompactVnd(cleanSendAmt)} →
            </button>
          </div>

          <div
            className={`flex items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 ${
              flaggedBal > 0
                ? 'border-amber-300 bg-amber-50'
                : 'border-slate-200 bg-white'
            }`}
          >
            <div>
              <div
                className={`text-[9.5px] font-bold ${
                  flaggedBal > 0 ? 'text-amber-700' : 'text-slate-500'
                }`}
              >
                Flagged Inbound (15m Gate)
              </div>
              <div
                className={`font-mono-tech text-xs font-extrabold ${
                  flaggedBal > 0 ? 'text-amber-800' : 'text-slate-400'
                }`}
              >
                {fmtVnd(flaggedBal)}
              </div>
            </div>
            <span className="font-mono-tech text-[10px] font-extrabold text-amber-700">
              {hasSocHold ? 'SOC HOLD' : flaggedBal > 0 ? 'GATED' : 'CLEAR'}
            </span>
          </div>

          {cleanFeedback && (
            <div className="rounded-lg bg-emerald-50 px-2 py-1 text-[10.5px] font-bold text-emerald-700">
              {cleanFeedback}
            </div>
          )}
        </div>

        {/* Active Step-Up Gate */}
        {pendingStepUp ? (
          <div className="flex flex-col gap-2 rounded-xl border border-amber-400 bg-amber-50/40 p-2.5">
            <div className="flex items-center justify-between">
              <span className="text-[10.5px] font-extrabold text-amber-800">
                STEP-UP GATE (15m TTL)
              </span>
              <span className="font-mono-tech inline-flex items-center gap-1 text-[11px] font-extrabold text-red-600">
                <Clock className="h-3 w-3" aria-hidden="true" />
                {fmtMMSS(ttlSec)}
              </span>
            </div>

            <div className="inline-flex items-center gap-1 rounded-md bg-emerald-100 px-2 py-1 text-[10px] font-extrabold text-emerald-700">
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Balance Status: SAFE IN ACCT • Zero-Penalty</span>
            </div>

            <p className="text-[10.5px] leading-snug text-slate-600">
              Outbound <strong>{fmtVnd(pendingStepUp.amount_vnd)}</strong> touches flagged{' '}
              <strong>{fmtVnd(pendingStepUp.flagged_amount_vnd)}</strong>. Clean funds stay 100%
              usable.
            </p>

            <button
              type="button"
              disabled={busy}
              onClick={() => onStartStepUp(pendingStepUp.step_up_id, 'NFC_CCCD')}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl bg-[#0F6E6E] px-2.5 py-2 text-[11.5px] font-bold text-white transition hover:bg-[#115E59] disabled:opacity-50"
            >
              <Smartphone className="h-3.5 w-3.5" aria-hidden="true" />
              <span>TAP CHIP-CCCD NFC NOW (&lt;15s)</span>
            </button>

            <button
              type="button"
              disabled={busy}
              onClick={() => onStartStepUp(pendingStepUp.step_up_id, 'VNEID_L2')}
              className="w-full rounded-xl border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-bold text-[#0F2942] hover:bg-slate-50 disabled:opacity-50"
            >
              No NFC? Use VNeID Level-2
            </button>

            <button
              type="button"
              disabled={busy}
              onClick={() => onSimulateTimeout(pendingStepUp.step_up_id)}
              className="w-full rounded-xl border border-red-200 bg-red-50 px-2.5 py-1.5 text-[10.5px] font-bold text-red-700 hover:bg-red-100 disabled:opacity-50"
            >
              Simulate 15m Timeout (Overseas Mule)
            </button>
          </div>
        ) : hasSocHold ? (
          <div className="flex flex-col gap-1.5 rounded-xl border border-red-300 bg-red-50 p-2.5 text-red-950">
            <div className="flex items-center gap-1.5 text-[11px] font-extrabold text-red-600">
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
              <span>Outbound Declined (15m Expired)</span>
            </div>
            <p className="text-[10.5px] leading-snug">
              Flagged tranche escalated to <strong>SOC Compliance Review</strong> (Circular 17 Art.
              13 / AML Art. 44). Your clean balance ({fmtVnd(cleanBal)}) remains ACTIVE and
              spendable!
            </p>
          </div>
        ) : wasRevoked ? (
          <div className="flex flex-col gap-1 rounded-xl border border-emerald-300 bg-emerald-50 p-2.5 text-emerald-950">
            <strong className="text-xs text-emerald-700">
              ✔ Tranche Unlocked — REVOKED=1
            </strong>
            <p className="text-[10.5px] leading-snug">
              Verified in {lastVerification?.unlock_sec.toFixed(2)}s. Revocation token broadcast in{' '}
              {lastVerification?.revoked_broadcast_ms.toFixed(1)}ms (&lt;200ms).
              {lastVerification?.kyb_whitelist_recommended && ' KYB Whitelist recommended.'}
            </p>
          </div>
        ) : flaggedBal > 0 ? (
          <div className="flex flex-col gap-2 rounded-xl border border-amber-300 bg-amber-50/50 p-2.5">
            <p className="text-[10.5px] text-slate-700">
              Flagged tranche ({fmtVnd(flaggedBal)}) is earmarked. Clean funds flow freely; touching
              flagged funds triggers Step-Up.
            </p>
            <button
              type="button"
              disabled={busy}
              onClick={onTriggerFlaggedOutbound}
              className="w-full rounded-xl bg-amber-600 px-2.5 py-2 text-[11px] font-bold text-white hover:bg-amber-700 disabled:opacity-50"
            >
              Attempt Outbound Touching Flagged Funds
            </button>
          </div>
        ) : (
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 text-center text-[11px] text-slate-500">
            No flagged inbound tranches on {account?.pseudonym_id ?? 'this account'}. All funds are
            instant.
          </div>
        )}
      </div>
    </div>
  );
}
