'use client';

// The always-on web notification surface. A header bell shows a time-ordered history of recent
// notification-worthy alerts (loaded from /api/notifications, live-appended over SSE) so the operator can
// see how often each kind/rule fires and decide whether to turn on immediate mail for it (設定 ▸ 検知ルール).
// Fresh events also pop a transient toast and debounce-refresh the nav badges. Email immediacy is separate
// and off by default, so this is where real-time awareness lives without flooding the inbox.
import { useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Masked, MaskFree } from '@/components/Mask';

interface Item { id: string; kind: string; severity: string; hostId: string | null; host?: string | null; title: string; at: string | number; rule?: string | null; href?: string; _k?: number }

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
  state: { label: '状態変化', href: '/changes' },
};
// Deep-link a notification to the FILTERED view behind it, not the bare section page. Every console page
// takes the host as `?host=<uuid>`; the pages with an AlertFocus banner (processes/netconn/crypto/incidents
// /changes) also take `&focus=<alertId>` to pin+highlight the exact alert. Host landing pages (stale/agent)
// use the `/hosts/<uuid>` path. When the host id is missing/not a UUID (e.g. a not-yet-refreshed live item)
// we fall back to the section root so the link is always valid.
const isUuid = (s?: string | null): s is string => !!s && /^[0-9a-f-]{36}$/.test(s);
const FOCUS_KINDS = new Set(['proc', 'netconn', 'crypto', 'incident', 'state']); // pages that render <AlertFocus>
function hrefFor(t: Item): string {
  // The API computes the precise path (log→web/journal, state→changes/integrity, …) from the dedupe_key it
  // alone has; prefer it. The branch below is only the client fallback for a live-SSE item that has no href
  // yet — it gets host+focus right, and the 4s refresh then replaces it with the precise server href.
  if (t.href) return t.href;
  const host = isUuid(t.hostId) ? t.hostId : null;
  // stale/agent → the host's own page (path param, no query filter on /hosts).
  if ((t.kind === 'stale' || t.kind === 'agent') && host) return `/hosts/${host}`;
  const base = (KIND[t.kind] ?? { href: '/alerts' }).href;
  if (!host) return base;
  const qs = new URLSearchParams({ host });
  // state lives on /changes; pin it there. baseline shares /changes but AlertFocus there targets state, so
  // baseline gets host-only.
  if (FOCUS_KINDS.has(t.kind) && /^\d{1,19}$/.test(t.id)) qs.set('focus', t.id);
  return `${base}?${qs.toString()}`;
}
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
  const btnRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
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
  // Keyboard/focus: Esc closes and returns focus to the bell; opening moves focus into the panel.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { setOpen(false); btnRef.current?.focus(); } };
    document.addEventListener('keydown', onKey);
    panelRef.current?.focus();
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);

  const Row = ({ t, onNav }: { t: Item; onNav?: () => void }) => {
    const k = KIND[t.kind] ?? { label: t.kind, href: '/alerts' };
    return (
      <a href={hrefFor(t)} onClick={onNav} className={`flex min-h-[44px] flex-col justify-center border-l-4 ${sevCls(t.severity)} px-3 py-2 hover:bg-bg`}>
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
        <button ref={btnRef} type="button" onClick={toggle} aria-label={unread > 0 ? `通知（未読 ${unread} 件）` : '通知'} aria-expanded={open} aria-haspopup="true" className="relative rounded p-1.5 text-muted hover:bg-bg hover:text-fg">
          <span className="text-lg leading-none">🔔</span>
          {unread > 0 && <span className="absolute -right-0.5 -top-0.5 min-w-[16px] rounded-full bg-red-600 px-1 text-center text-[10px] font-bold leading-4 text-white">{unread}</span>}
        </button>
        {open && (
          <>
            <button type="button" aria-hidden tabIndex={-1} className="fixed inset-0 z-40 cursor-default" onClick={() => setOpen(false)} />
            {/* Mobile: a viewport-anchored panel (left/right gutters) so it can never overflow the screen,
                regardless of where the bell sits in the header. sm+: the compact dropdown anchored to the bell. */}
            <div ref={panelRef} tabIndex={-1} role="region" aria-label="通知履歴"
              className="fixed inset-x-3 top-14 z-50 flex max-h-[calc(100vh-5rem)] flex-col overflow-hidden rounded-lg border border-line bg-panel shadow-xl outline-none sm:absolute sm:inset-x-auto sm:right-0 sm:top-auto sm:mt-2 sm:max-h-[70vh] sm:w-96">
              <div className="border-b border-line px-3 py-2">
                <div className="text-sm font-semibold">通知履歴 <span className="font-normal text-muted">（直近7日・{items.length}件）</span></div>
                <div className="mt-0.5 text-[11px] text-muted">発生頻度を見て、<a href="/settings?tab=rules" className="text-accent">検知ルール</a>でメール通知の要否を判断できます。</div>
              </div>
              <div className="min-h-0 flex-1 divide-y divide-line overflow-y-auto overscroll-contain">
                {items.length === 0 ? (
                  <p className="px-3 py-6 text-center text-sm text-muted">直近7日に通知はありません。</p>
                ) : items.map((t) => <Row key={t._k ?? t.id} t={t} onNav={() => setOpen(false)} />)}
              </div>
              <a href="/alerts" onClick={() => setOpen(false)} className="block border-t border-line px-3 py-2.5 text-center text-sm text-accent hover:bg-bg">すべての通知を見る →</a>
            </div>
          </>
        )}
      </div>

      {toasts.length > 0 && (
        <div className="pointer-events-none fixed inset-x-3 bottom-3 z-50 flex flex-col gap-2 sm:left-auto sm:right-4 sm:w-96">
          {toasts.map((t) => {
            const k = KIND[t.kind] ?? { label: t.kind, href: '/alerts' };
            return (
              <a key={t._k} href={hrefFor(t)} onClick={() => setToasts((p) => p.filter((x) => x._k !== t._k))} className={`pointer-events-auto block rounded-lg border-l-4 ${sevCls(t.severity)} bg-panel px-3 py-2 shadow-lg ring-1 ring-line`}>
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
