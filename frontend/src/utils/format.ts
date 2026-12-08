export function fmtVnd(amount: number): string {
  return `${Math.round(amount).toLocaleString('en-US')} VND`;
}

export function fmtCompactVnd(amount: number): string {
  if (amount >= 1_000_000) {
    const m = amount / 1_000_000;
    return `${Number.isInteger(m) ? m.toFixed(0) : m.toFixed(1)}M`;
  }
  if (amount >= 1_000) {
    return `${(amount / 1_000).toFixed(0)}K`;
  }
  return `${amount}`;
}

export function fmtMMSS(totalSec: number): string {
  const safe = Math.max(0, Math.floor(totalSec));
  const m = Math.floor(safe / 60);
  const s = safe % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export function shortCluster(clusterId: string | null | undefined): string {
  if (!clusterId) return 'NONE';
  if (clusterId.length <= 18) return clusterId;
  return `${clusterId.slice(0, 10)}…${clusterId.slice(-6)}`;
}
