'use client';

import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { useMask } from '@/components/Mask';
import { pseudo } from '@/lib/mask';

type Item = { type: string; label: string; sub: string; href: string };

// Demo masking for search results: hosts/systems and the host list on a package hit carry identity, so
// swap in the same pseudonyms used across the UI. CVE ids and package names are not masked.
function maskItem(it: Item): Item {
  if (it.type === 'ホスト') return { ...it, label: pseudo('host', it.label) };
  if (it.type === 'システム') return { ...it, label: pseudo('system', it.label), sub: it.sub ? pseudo('host', it.sub) : it.sub };
  if (it.type === 'パッケージ') {
    const [eco, ...rest] = it.sub.split('・');
    if (!rest.length) return it;
    const hosts = rest.join('・').split('、').map((h) => pseudo('host', h)).join('、');
    return { ...it, sub: `${eco}・${hosts}` };
  }
  return it;
}

// Header search for CVEs, hosts, systems and packages. "/" focuses it on desktop.
export function GlobalSearch({ compact }: { compact?: boolean }) {
  const router = useRouter();
  const masked = useMask();
  const [q, setQ] = useState('');
  const [items, setItems] = useState<Item[]>([]);
  const [open, setOpen] = useState(false);
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName)) {
        e.preventDefault();
        input.current?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    if (timer.current) clearTimeout(timer.current);
    if (q.trim().length < 2) {
      setItems([]);
      return;
    }
    timer.current = setTimeout(async () => {
      const r = await fetch(`/api/search?q=${encodeURIComponent(q.trim())}`);
      if (r.ok) {
        setItems(await r.json());
        setSel(0);
      }
    }, 180);
  }, [q]);

  const go = (href: string) => {
    setOpen(false);
    setQ('');
    router.push(href);
  };

  // Unified search: if the query looks like a full CVE id, lead with a "CVE照会" action that opens its
  // per-host verdict page (works even for CVEs not yet known locally — where you can add it to 監視).
  // Otherwise it is the ordinary fleet search (hosts / systems / packages / known CVEs).
  const cve = q.trim().toUpperCase();
  const exactCve = /^CVE-\d{4}-\d{3,}$/.test(cve);
  const shown: Item[] = exactCve
    ? [{ type: 'CVE照会', label: cve, sub: 'Enterで判定・監視登録', href: `/cve/${cve}` }, ...items.filter((it) => it.href !== `/cve/${cve}`)]
    : items;

  return (
    <div className="relative w-full">
      <input
        ref={input}
        value={q}
        onChange={(e) => { setQ(e.target.value); setOpen(true); }}
        onFocus={() => setOpen(true)}
        onBlur={() => setTimeout(() => setOpen(false), 150)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') { e.preventDefault(); setSel((s) => Math.min(s + 1, shown.length - 1)); }
          if (e.key === 'ArrowUp') { e.preventDefault(); setSel((s) => Math.max(s - 1, 0)); }
          if (e.key === 'Enter') { e.preventDefault(); if (shown[sel]) go(shown[sel].href); else if (exactCve) go(`/cve/${cve}`); }
          if (e.key === 'Escape') setOpen(false);
        }}
        placeholder={compact ? 'CVE・ホスト・部品を検索' : 'CVE・ホスト・システム・部品を検索（/）'}
        className="input font-mono text-sm"
        autoCapitalize="none"
        autoCorrect="off"
        spellCheck={false}
        aria-label="検索"
      />
      {open && q.trim().length >= 2 && (
        <div className="absolute left-0 right-0 z-30 mt-1 max-h-96 overflow-y-auto rounded-md border border-line bg-panel shadow-lg">
          {shown.length === 0 ? (
            <p className="px-3 py-2 text-sm text-muted">見つかりません。CVE は <span className="font-mono">CVE-2026-12345</span> の形で入力すると照会・監視登録できます。</p>
          ) : (
            <ul>
              {shown.map((raw, i) => { const it = masked ? maskItem(raw) : raw; return (
                <li key={it.type + it.href}>
                  <button type="button" onMouseDown={() => go(it.href)} className={`flex w-full items-center gap-2 px-3 py-2 text-left text-sm ${i === sel ? 'bg-bg' : ''}`}>
                    <span className={`w-16 shrink-0 text-[11px] ${it.type === 'CVE照会' ? 'font-semibold text-accent' : 'text-muted'}`}>{it.type === 'CVE照会' ? '🔎 CVE' : it.type}</span>
                    <span className="min-w-0 truncate font-mono">{it.label}</span>
                    {it.sub && <span className="ml-auto truncate pl-2 text-xs text-muted">{it.sub}</span>}
                  </button>
                </li>
              ); })}
            </ul>
          )}
          <div className="flex items-center justify-between border-t border-line px-3 py-1.5 text-[11px] text-muted">
            <span>CVE番号で照会／ホスト・部品も横断</span>
            <button type="button" onMouseDown={() => go('/watch')} className="text-accent">監視リストを開く →</button>
          </div>
        </div>
      )}
    </div>
  );
}
