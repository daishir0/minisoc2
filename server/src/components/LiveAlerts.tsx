'use client';

// Global live notifications: subscribes to the new-important-alert stream (SSE) and shows a small toast
// stack, plus a debounced router.refresh() so the server-rendered nav badges update without a reload. This
// is the always-on "web real-time notification" — email immediacy is handled separately (and throttled).
import { useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { MaskFree } from '@/components/Mask';

interface AlertEv { id: string | number; kind: string; severity: string; hostId: string | null; title: string; at: number; _k: number }

const KIND: Record<string, { label: string; href: string }> = {
  kev: { label: 'KEV', href: '/findings' },
  log: { label: 'ログ脅威', href: '/logs' },
  proc: { label: 'プロセス', href: '/processes' },
  netconn: { label: '不審な通信先', href: '/netconn' },
  crypto: { label: '暗号/鍵', href: '/crypto' },
  disk: { label: 'ストレージ', href: '/storage' },
  incident: { label: '相関', href: '/incidents' },
  stale: { label: 'ホスト停止', href: '/hosts' },
  feed: { label: 'フィード', href: '/feeds' },
  watch: { label: '監視CVE', href: '/watch' },
  scan: { label: 'スキャン', href: '/findings' },
  agent: { label: 'エージェント', href: '/hosts' },
  baseline: { label: '基準', href: '/changes' },
};
const sevCls = (s: string) => (s === 'critical' ? 'border-red-500' : s === 'high' ? 'border-orange-500' : 'border-amber-400');
const sevIcon = (s: string) => (s === 'critical' ? '🔴' : s === 'high' ? '🟠' : '🟡');

export function LiveAlerts() {
  const [toasts, setToasts] = useState<AlertEv[]>([]);
  const router = useRouter();
  const refreshT = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const es = new EventSource('/api/live/alerts');
    es.onmessage = (ev) => {
      let a: AlertEv;
      try { a = JSON.parse(ev.data); } catch { return; }
      if (!a || !a.kind) return;
      // The channel replays its recent ring buffer on connect; only pop a toast for genuinely fresh alerts
      // so opening the console doesn't storm old ones.
      if (typeof a.at === 'number' && Date.now() - a.at > 60_000) return;
      a._k = Date.now() + Math.random();
      setToasts((prev) => [a, ...prev].slice(0, 5));
      setTimeout(() => setToasts((prev) => prev.filter((t) => t._k !== a._k)), 9000);
      // Debounced refresh so the server-rendered nav badges catch up without hammering.
      if (!refreshT.current) refreshT.current = setTimeout(() => { refreshT.current = null; router.refresh(); }, 4000);
    };
    es.onerror = () => { /* EventSource reconnects automatically */ };
    return () => es.close();
  }, [router]);

  if (!toasts.length) return null;
  return (
    <div className="pointer-events-none fixed inset-x-3 bottom-3 z-50 flex flex-col gap-2 sm:left-auto sm:right-4 sm:w-96">
      {toasts.map((t) => {
        const k = KIND[t.kind] ?? { label: t.kind, href: '/alerts' };
        return (
          <a
            key={t._k}
            href={k.href}
            onClick={() => setToasts((p) => p.filter((x) => x._k !== t._k))}
            className={`pointer-events-auto block rounded-lg border-l-4 ${sevCls(t.severity)} bg-panel px-3 py-2 shadow-lg ring-1 ring-line`}
          >
            <div className="flex items-center gap-2 text-xs">
              <span className="font-semibold">{sevIcon(t.severity)} {k.label}</span>
              <span className="ml-auto text-muted">新しい検知</span>
            </div>
            <div className="mt-0.5 line-clamp-2 text-sm"><MaskFree>{t.title}</MaskFree></div>
          </a>
        );
      })}
    </div>
  );
}
