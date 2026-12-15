'use client';

import { useEffect, useRef, useState } from 'react';
import { usePathname } from 'next/navigation';

// The ⚙ account dropdown. A controlled menu (not native <details>) so it closes reliably: on an outside
// click (capture-phase pointerdown, so a child's stopPropagation can't swallow it), on Escape, and on route
// change (a link inside navigates → the menu must not linger on the next page). The inner items are passed
// as children (server-rendered: MaskToggle, links, logout).
export function AccountMenu({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const path = usePathname();
  useEffect(() => { setOpen(false); }, [path]);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: Event) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('pointerdown', onDown, true);
    document.addEventListener('keydown', onKey);
    return () => { document.removeEventListener('pointerdown', onDown, true); document.removeEventListener('keydown', onKey); };
  }, [open]);
  return (
    <div ref={ref} className="relative">
      <button type="button" onClick={() => setOpen((v) => !v)} className="btn-ghost list-none" aria-label="設定とアカウント" aria-expanded={open}>⚙</button>
      {open && (
        <div className="absolute right-0 z-40 mt-2 w-60 rounded-lg border border-line bg-panel p-2 shadow-lg">
          {children}
        </div>
      )}
    </div>
  );
}
