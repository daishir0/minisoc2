'use client';

// The always-on web notification surface. A header bell shows a time-ordered history of recent
// notification-worthy alerts (loaded from /api/notifications, live-appended over SSE) so the operator can
// see how often each kind/rule fires and decide whether to turn on immediate mail for it (設定 ▸ 検知ルール).
// Fresh events also pop a transient toast and debounce-refresh the nav badges. Email immediacy is separate
// and off by default, so this is where real-time awareness lives without flooding the inbox.
import { useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Masked, MaskFree } from '@/components/Mask';

interface Item { id: string; kind: string; severity: string; hostId: string | null; host?: string | null; title: string; at: string | number; rule?: string | null; _k?: number }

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
function rel(at: string | number): string {
  const d = Date.now() - new Date(at).getTime();
  if (d < 60_000) return 'たった今';
  const m = Math.floor(d / 60_000); if (m < 60) return `${m}分前`;
  const h = Math.floor(m / 60); if (h < 24) return `${h}時間前`;
  return `${Math.floor(h / 24)}日前`;
}

export function NotificationCenter() {
  const [items, setItems] = useState<Item[]>([]);
  const [toasts, setToasts] = useState<Item[]>([]);
  const [open, setOpen] = useState(false);
  const [unread, setUnread] = useState(0);
  const router = useRouter();
  const refreshT = useRef<ReturnType<typeof setTimeout> | null>(null);
  const openRef = useRef(open); openRef.current = open;

  useEffect(() => {
    fetch('/api/notifications').then((r) => (r.ok ? r.json() : { items: [] })).then((d) => setItems(d.items ?? [])).catch(() => { /* keep empty */ });
  }, []);

  useEffect(() => {
    const es = new EventSource('/api/live/alerts');
    es.onmessage = (ev) => {
      let a: Item;
      try { a = JSON.parse(ev.data); } catch { return; }
      if (!a || !a.kind) return;
      if (typeof a.at === 'number' && Date.now() - a.at > 60_000) return; // skip the channel's ring replay
      a._k = Date.now() + Math.random();
      setItems((prev) => [a, ...prev].slice(0, 100));
      setToasts((prev) => [a, ...prev].slice(0, 5));
      setTimeout(() => setToasts((prev) => prev.filter((t) => t._k !== a._k)), 9000);
      if (!openRef.current) setUnread((u) => Math.min(99, u + 1));
      if (!refreshT.current) refreshT.current = setTimeout(() => { refreshT.current = null; router.refresh(); }, 4000);
    };
    es.onerror = () => { /* EventSource reconnects automatically */ };
    return () => es.close();
  }, [router]);

  const toggle = () => setOpen((o) => { const n = !o; if (n) setUnread(0); return n; });

  const Row = ({ t, onNav }: { t: Item; onNav?: () => void }) => {
    const k = KIND[t.kind] ?? { label: t.kind, href: '/alerts' };
    return (
      <a href={k.href} onClick={onNav} className={`block border-l-4 ${sevCls(t.severity)} px-3 py-2 hover:bg-bg`}>
        <div className="flex items-center gap-2 text-[11px] text-muted">
          <span className="font-semibold text-fg">{sevIcon(t.severity)} {k.label}</span>
          {t.host && <span className="truncate"><Masked kind="host">{t.host}</Masked></span>}
          <span className="ml-auto whitespace-nowrap">{rel(t.at)}</span>
        </div>
        <div className="mt-0.5 line-clamp-2 text-sm"><MaskFree>{t.title}</MaskFree></div>
      </a>
    );
  };

  return (
    <>
      <div className="relative">
        <button type="button" onClick={toggle} aria-label="通知" className="relative rounded p-1.5 text-muted hover:bg-bg hover:text-fg">
          <span className="text-lg leading-none">🔔</span>
          {unread > 0 && <span className="absolute -right-0.5 -top-0.5 min-w-[16px] rounded-full bg-red-600 px-1 text-center text-[10px] font-bold leading-4 text-white">{unread}</span>}
        </button>
        {open && (
          <>
            <button type="button" aria-hidden className="fixed inset-0 z-40 cursor-default" onClick={() => setOpen(false)} />
            <div className="absolute right-0 z-50 mt-2 max-h-[70vh] w-80 max-w-[90vw] overflow-hidden rounded-lg border border-line bg-panel shadow-xl">
              <div className="border-b border-line px-3 py-2">
                <div className="text-sm font-semibold">通知履歴（直近7日）</div>
                <div className="mt-0.5 text-[11px] text-muted">発生頻度を見て、<a href="/settings?tab=rules" className="text-accent">検知ルール</a>でメール通知の要否を判断できます。</div>
              </div>
              <div className="max-h-[calc(70vh-3rem)] divide-y divide-line overflow-y-auto">
                {items.length === 0 ? (
                  <p className="px-3 py-6 text-center text-sm text-muted">直近7日に通知はありません。</p>
                ) : items.map((t) => <Row key={t._k ?? t.id} t={t} onNav={() => setOpen(false)} />)}
              </div>
            </div>
          </>
        )}
      </div>

      {toasts.length > 0 && (
        <div className="pointer-events-none fixed inset-x-3 bottom-3 z-50 flex flex-col gap-2 sm:left-auto sm:right-4 sm:w-96">
          {toasts.map((t) => {
            const k = KIND[t.kind] ?? { label: t.kind, href: '/alerts' };
            return (
              <a key={t._k} href={k.href} onClick={() => setToasts((p) => p.filter((x) => x._k !== t._k))} className={`pointer-events-auto block rounded-lg border-l-4 ${sevCls(t.severity)} bg-panel px-3 py-2 shadow-lg ring-1 ring-line`}>
                <div className="flex items-center gap-2 text-xs"><span className="font-semibold">{sevIcon(t.severity)} {k.label}</span><span className="ml-auto text-muted">新しい検知</span></div>
                <div className="mt-0.5 line-clamp-2 text-sm"><MaskFree>{t.title}</MaskFree></div>
              </a>
            );
          })}
        </div>
      )}
    </>
  );
}
