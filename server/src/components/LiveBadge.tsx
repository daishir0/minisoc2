'use client';

// Liveness freshness indicator for SSE-backed views. Shows a pulsing dot + "N秒前" that counts up every
// second since the last received update and resets to 0 on each new one — so even while waiting, the user
// can see the stream is alive. Colour: red pulse = receiving, amber = overdue (past `staleSec`, for streams
// that should tick on a fixed cadence like process snapshots), grey = reconnecting (SSE dropped).
import { useEffect, useState } from 'react';

export function LiveBadge({ connected, lastAt, staleSec, label = 'ライブ' }: { connected: boolean; lastAt: number | null; staleSec?: number; label?: string }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const i = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(i); }, []);
  const age = lastAt != null ? Math.max(0, Math.round((now - lastAt) / 1000)) : null;
  const stale = staleSec != null && age != null && age > staleSec;
  const dot = !connected ? 'bg-slate-400' : stale ? 'bg-amber-500' : 'bg-red-600';
  const text = !connected ? '再接続中…' : age == null ? '接続待ち…' : `${age}秒前`;
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-[11px] text-muted" title="最後に更新を受信してからの経過時間">
      <span className={`inline-block h-2 w-2 rounded-full ${dot} ${connected && !stale ? 'animate-pulse' : ''}`} />
      <span>{label} • {text}{stale ? '（更新待ち）' : ''}</span>
    </span>
  );
}
