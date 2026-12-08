import { useEffect, useRef } from 'react';
import { CheckCircle2, Download, ShieldCheck, X } from 'lucide-react';
import type { SocTraceResponse } from '../../types/contract';

interface TraceCertModalProps {
  trace: SocTraceResponse | null;
  loading: boolean;
  onClose: () => void;
  onToast: (msg: string) => void;
}

export function TraceCertModal({ trace, loading, onClose, onToast }: TraceCertModalProps) {
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (trace || loading) {
      closeRef.current?.focus();
    }
  }, [trace, loading]);

  if (!trace && !loading) return null;

  const handleDownload = () => {
    if (!trace) return;
    const bundle = {
      cluster_id: trace.cluster_id,
      trace_latency_ms: trace.trace_latency_ms,
      verified_by_pubkey: trace.verified_by_pubkey,
      public_key_jwk: trace.public_key_jwk,
      jws_signature: trace.jws_signature,
      iso20022_certificate: trace.iso20022_certificate,
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `nexusguard-iso20022-${trace.cluster_id.slice(0, 14)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    onToast('Downloaded Ed25519 JWS-signed ISO 20022 trace certificate (.json)');
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="traceModalTitle"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="flex max-h-[82vh] w-full max-w-2xl flex-col gap-3 overflow-hidden rounded-2xl border border-[#2A4D78] bg-[#0F2438] p-5 shadow-2xl">
        <div className="flex shrink-0 items-start justify-between gap-3">
          <div>
            <h2 id="traceModalTitle" className="text-base font-extrabold text-white">
              ISO 20022 pacs.008 Trace Certificate (C05 / SBV)
            </h2>
            {trace && (
              <div className="mt-2 flex flex-wrap gap-2">
                <span className="font-mono-tech inline-flex items-center gap-1 rounded border border-teal-400/50 bg-teal-900/40 px-2 py-0.5 text-[11px] font-bold text-teal-300">
                  Trace Time: {trace.trace_latency_ms.toFixed(2)}ms &lt; 3000ms SLA
                </span>
                <span className="inline-flex items-center gap-1 rounded border border-emerald-400/50 bg-emerald-900/40 px-2 py-0.5 text-[11px] font-bold text-emerald-300">
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  {trace.verified_by_pubkey
                    ? 'JWS (Ed25519) Cryptographically Verified'
                    : 'Verification Pending'}
                </span>
                <span className="inline-flex items-center gap-1 rounded border border-slate-500/40 bg-slate-800 px-2 py-0.5 text-[11px] font-bold text-slate-300">
                  <ShieldCheck className="h-3.5 w-3.5 text-teal-400" aria-hidden="true" />
                  0% Raw PII
                </span>
              </div>
            )}
          </div>
          <button
            ref={closeRef}
            type="button"
            aria-label="Close trace certificate modal"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-[#142E47] hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {loading || !trace ? (
          <div className="py-10 text-center text-sm text-slate-300">
            Running scatter-gather trace &amp; Ed25519 JWS signing…
          </div>
        ) : (
          <>
            <div className="rounded-lg border border-[#1E3A5F] bg-[#08131E] p-2.5">
              <div className="mb-1 text-[10px] font-bold tracking-wider text-slate-400 uppercase">
                RFC 7515 Compact JWS Signature (EdDSA / Ed25519)
              </div>
              <div className="font-mono-tech break-all text-[10.5px] text-teal-300">
                {trace.jws_signature}
              </div>
            </div>

            <pre className="font-mono-tech min-h-0 flex-1 overflow-auto rounded-lg border border-[#1E3A5F] bg-[#08131E] p-3 text-[11px] leading-relaxed text-sky-200">
              {JSON.stringify(trace.iso20022_certificate, null, 2)}
            </pre>

            <div className="flex shrink-0 justify-end gap-2.5 pt-1">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-[#1E3A5F] bg-[#142E47] px-3.5 py-2 text-xs font-semibold text-slate-200 hover:bg-[#1B3B5A]"
              >
                Close
              </button>
              <button
                type="button"
                onClick={handleDownload}
                className="inline-flex items-center gap-1.5 rounded-lg border border-teal-400 bg-gradient-to-br from-[#0F6E6E] to-[#0D9488] px-3.5 py-2 text-xs font-bold text-white hover:brightness-110"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Download ISO 20022 (.json)</span>
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
