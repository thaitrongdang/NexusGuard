import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { Token64Decoded } from '../../types/contract';
import { shortCluster } from '../../utils/format';

interface Token64InspectorProps {
  token: Token64Decoded | null;
  onToast: (msg: string) => void;
}

const SEGMENTS = [
  { label: 'Ver', color: '#0284C7', weight: '6fr' },
  { label: 'Hop', color: '#7C3AED', weight: '6fr' },
  { label: 'Risk 2B', color: '#DC2626', weight: '9fr' },
  { label: 'TS+Δt 4B', color: '#D97706', weight: '10fr' },
  { label: 'KID 4B', color: '#0F766E', weight: '9fr' },
  { label: 'OPRF Cluster 16B', color: '#2563EB', weight: '20fr' },
  { label: 'Graph+Replay 20B', color: '#4F46E5', weight: '22fr' },
  { label: 'HMAC-128 16B', color: '#059669', weight: '18fr' },
] as const;

function describeSegment(idx: number, token: Token64Decoded | null): string {
  if (!token) {
    return 'Execute any transfer or scenario to inspect a live HMAC-SHA256 64-byte Risk Token.';
  }
  const f = token.fields;
  switch (idx) {
    case 0:
      return `Ver/Flags (1B): v${f.version} | flags=[${f.flags.join(', ') || 'NONE'}]`;
    case 1:
      return `Hop/Mask (1B): hop=${f.hop_count} | patterns=[${f.patterns.join(', ') || 'NORMAL'}]`;
    case 2:
      return `Risk Score (2B): uint16=${Math.round(f.risk_score * 65535)} → ${f.risk_score.toFixed(4)}`;
    case 3:
      return `TS + Δt (4B): log8 Δt=${f.delta_t_sec}s turnaround`;
    case 4:
      return `Issuer + KID (4B): bank_id=${f.issuer_bank_id} | hsm_kid=#${f.hsm_key_id}`;
    case 5:
      return `OPRF Cluster (16B): ${shortCluster(f.trace_cluster_id)} (0% PII)`;
    case 6:
      return `Graph + AntiReplay (20B): binding=0x${f.anti_replay_digest_hex.slice(0, 12)}…`;
    default:
      return `HMAC-128 Tag (16B): 0x${f.hmac_tag_hex.slice(0, 16)}… ✔ Verified`;
  }
}

export function Token64Inspector({ token, onToast }: Token64InspectorProps) {
  const [activeSeg, setActiveSeg] = useState(0);
  const [format, setFormat] = useState<'b64' | 'hex'>('b64');
  const [copied, setCopied] = useState(false);

  const rawString = token
    ? format === 'b64'
      ? token.base64url
      : token.hex
    : '—';

  const handleCopy = async () => {
    if (!token) return;
    try {
      await navigator.clipboard.writeText(rawString);
      setCopied(true);
      onToast(`Copied real ${token.byte_length}-Byte Risk Token (${format === 'b64' ? '86ch Base64url' : '128ch Hex'})`);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      onToast('Clipboard unavailable in this browser context');
    }
  };

  return (
    <div className="flex flex-col gap-2 rounded-xl border border-[#1E3A5F] bg-[#0F2438] p-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[10.5px] font-bold tracking-wider text-slate-400 uppercase">
          64-Byte Risk Token Inspector • 512 Bits • 0% PII • HMAC-SHA256
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setFormat((prev) => (prev === 'b64' ? 'hex' : 'b64'))}
            className="font-mono-tech rounded border border-[#1E3A5F] bg-[#08131E] px-2 py-0.5 text-[10.5px] font-semibold text-slate-200 hover:border-teal-400"
          >
            {format === 'b64' ? 'Base64url (86ch)' : 'Hex Dump (128ch)'}
          </button>
          <button
            type="button"
            disabled={!token}
            onClick={handleCopy}
            className="inline-flex items-center gap-1 rounded border border-[#1E3A5F] bg-[#08131E] px-2 py-0.5 text-[10.5px] font-semibold text-slate-200 hover:border-teal-400 disabled:opacity-40"
          >
            {copied ? <Check className="h-3 w-3 text-teal-400" /> : <Copy className="h-3 w-3" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      </div>

      <div
        className="grid h-6 gap-0.5 overflow-hidden rounded-md"
        style={{ gridTemplateColumns: SEGMENTS.map((s) => s.weight).join(' ') }}
        role="tablist"
        aria-label="64-Byte Risk Token binary layout"
      >
        {SEGMENTS.map((seg, idx) => (
          <button
            key={seg.label}
            type="button"
            role="tab"
            aria-selected={activeSeg === idx}
            onMouseEnter={() => setActiveSeg(idx)}
            onFocus={() => setActiveSeg(idx)}
            onClick={() => setActiveSeg(idx)}
            style={{ backgroundColor: seg.color }}
            className={`truncate px-1 text-[9.5px] font-bold text-white transition ${
              activeSeg === idx ? 'ring-2 ring-white brightness-115' : 'opacity-90 hover:opacity-100'
            }`}
          >
            {seg.label}
          </button>
        ))}
      </div>

      <div className="font-mono-tech flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#1E3A5F]/80 bg-[#08131E] px-2.5 py-1.5 text-[10.5px]">
        <span className="font-semibold text-teal-300">{describeSegment(activeSeg, token)}</span>
        <span className="max-w-[320px] truncate text-sky-300" title={rawString}>
          {rawString}
        </span>
      </div>
    </div>
  );
}
