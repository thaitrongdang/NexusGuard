import { useEffect, useState } from 'react';
import { CheckCircle2, Loader2, X } from 'lucide-react';
import type { StepUpVerifyResponse } from '../../types/contract';

interface NfcTapModalProps {
  open: boolean;
  method: 'NFC_CCCD' | 'VNEID_L2';
  result: StepUpVerifyResponse | null;
  error: string | null;
  onClose: () => void;
}

const DEFAULT_STAGES = {
  NFC_CCCD: [
    'PACE Encrypted Tunnel (Chip-to-SDK)',
    'SOD Passive Authentication (MPS Root CA)',
    'Chip DG15 Active Auth (Ed25519 Nonce) + RAR-C06',
  ],
  VNEID_L2: [
    'OIDC PKCE Deep-Link Handshake',
    'VNeID Level-2 Biometric Liveness Assertion',
    'Signed ID Token Verification → Bank C',
  ],
};

export function NfcTapModal({ open, method, result, error, onClose }: NfcTapModalProps) {
  const [visualStage, setVisualStage] = useState(0);

  useEffect(() => {
    if (!open) {
      setVisualStage(0);
      return;
    }
    setVisualStage(1);
    const t1 = window.setTimeout(() => setVisualStage(2), 450);
    const t2 = window.setTimeout(() => setVisualStage(3), 900);
    return () => {
      window.clearTimeout(t1);
      window.clearTimeout(t2);
    };
  }, [open, method]);

  if (!open) return null;

  const isComplete = Boolean(result && visualStage >= 3);
  const steps = result?.verification_steps ?? [];
  const labels = DEFAULT_STAGES[method];

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="nfcModalHeading"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="flex w-full max-w-md flex-col gap-3.5 rounded-2xl border border-slate-200 bg-white p-5 text-[#0F2942] shadow-2xl">
        <div className="flex items-center justify-between">
          <h2 id="nfcModalHeading" className="text-[15px] font-extrabold">
            {method === 'NFC_CCCD'
              ? 'Chip-CCCD NFC Verification (<15s)'
              : 'VNeID Level-2 Fallback (OIDC Deep-Link)'}
          </h2>
          <button
            type="button"
            aria-label="Close verification modal"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="text-xs text-slate-600">
          {method === 'NFC_CCCD'
            ? 'Executing real ICAO 9303 3-stage cryptographic verification against backend /api/v1/step-up/verify.'
            : 'Executing App-to-App OIDC Level-2 clearance for non-NFC devices.'}
        </p>

        <div className="flex flex-col gap-2">
          {labels.map((fallbackLabel, idx) => {
            const stepNum = idx + 1;
            const backendStep = steps[idx];
            const done = isComplete || visualStage > stepNum;
            const active = !done && visualStage === stepNum;
            return (
              <div
                key={fallbackLabel}
                className={`flex items-start gap-2.5 rounded-xl border p-2.5 text-xs transition-all ${
                  done
                    ? 'border-emerald-400 bg-emerald-50 text-emerald-900'
                    : active
                      ? 'border-teal-400 bg-teal-50 text-teal-900'
                      : 'border-slate-200 bg-slate-50 text-slate-500'
                }`}
              >
                <div className="mt-0.5 shrink-0">
                  {done ? (
                    <CheckCircle2 className="h-4 w-4 text-emerald-600" aria-hidden="true" />
                  ) : active ? (
                    <Loader2 className="h-4 w-4 animate-spin text-teal-600" aria-hidden="true" />
                  ) : (
                    <span className="font-mono-tech inline-block w-4 text-center font-bold">
                      {stepNum}
                    </span>
                  )}
                </div>
                <div className="flex flex-col gap-0.5">
                  <span className="font-bold">
                    {backendStep ? `${backendStep.stage}` : fallbackLabel}
                  </span>
                  {backendStep && done && (
                    <span className="text-[10.5px] opacity-85">
                      {backendStep.detail} ({backendStep.latency_ms}ms)
                    </span>
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {error && (
          <div className="rounded-xl border border-red-300 bg-red-50 p-3 text-xs font-semibold text-red-700">
            {error}
          </div>
        )}

        {isComplete && result && (
          <div className="flex flex-col gap-1 rounded-xl border border-emerald-400 bg-emerald-50 p-3 text-emerald-900">
            <strong className="text-xs">
              ✔ Cleared in <span className="font-mono-tech">{result.unlock_sec.toFixed(2)}s</span>{' '}
              • REVOKED=1 ({result.revoked_broadcast_ms.toFixed(1)}ms &lt; 200ms)
            </strong>
            <span className="text-[11px]">{result.regulatory_reference}</span>
          </div>
        )}

        <div className="flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl bg-[#0F2942] px-4 py-2 text-xs font-bold text-white hover:bg-slate-800"
          >
            {isComplete ? 'Done' : 'Close'}
          </button>
        </div>
      </div>
    </div>
  );
}
