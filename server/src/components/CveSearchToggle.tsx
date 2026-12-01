'use client';

import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { CveSearch } from './CveSearch';

// Header CVE監視: the single CVE entry point. Tap to look up any CVE (incremental; Enter opens its per-host
// verdict page even for ids not yet known locally — where you can add it to 監視), and jump to the watch
// list. Consolidates what used to be a separate CVE照会 tool and a gear-menu "CVE監視" link.
export function CveSearchToggle() {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => { document.removeEventListener('mousedown', onDown); document.removeEventListener('keydown', onKey); };
  }, [open]);
  return (
    <div ref={box} className="relative">
      <button type="button" onClick={() => setOpen((o) => !o)} aria-label="CVE監視" aria-expanded={open} className="btn-ghost whitespace-nowrap text-sm">CVE監視</button>
      {open && (
        <div className="fixed inset-x-3 top-14 z-40 rounded-lg border border-line bg-panel p-2 shadow-lg sm:absolute sm:inset-x-auto sm:right-0 sm:top-auto sm:mt-2 sm:w-[min(90vw,26rem)]">
          <p className="mb-1 px-1 text-xs text-muted">気になるCVEを調べる（Enterで判定）。該当しそうなら「CVE監視に追加」で、出たとき・対策が出たときに通知します。</p>
          <CveSearch autoFocus />
          <div className="mt-2 border-t border-line pt-2 text-right"><Link href="/watch" onClick={() => setOpen(false)} className="text-xs text-accent">監視リストを開く →</Link></div>
        </div>
      )}
    </div>
  );
}
