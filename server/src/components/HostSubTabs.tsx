'use client';

import Link from 'next/link';
import { usePathname, useSearchParams } from 'next/navigation';
import { useEffect, useRef } from 'react';
import { Masked } from '@/components/Mask';

// Third-level navigation shared by the 資産 inventory tabs (プロセス / ストレージ / 暗号/鍵 / SBOM): a
// single scrollable row of hosts that drives the ?host= query param. "全ホスト" clears it. The selection
// carries across the inventory tabs (same param), so switching tab keeps the host in focus. Host names honour
// the demo mask (pseudonymised when the mask is on); "全ホスト" is a label, not a host, so it stays raw.
export function HostSubTabs({ hosts }: { hosts: { id: string; name: string; kind?: string }[] }) {
  const path = usePathname();
  const sp = useSearchParams();
  const cur = sp.get('host') ?? '';
  const scroller = useRef<HTMLDivElement>(null);
  const activeRef = useRef<HTMLAnchorElement>(null);
  // Keep every other query param (filters/focus) when switching host.
  const hrefFor = (id: string) => {
    const p = new URLSearchParams(Array.from(sp.entries()));
    if (id) p.set('host', id); else p.delete('host');
    const qs = p.toString();
    return qs ? `${path}?${qs}` : path;
  };
  useEffect(() => { activeRef.current?.scrollIntoView({ inline: 'center', block: 'nearest' }); }, [cur]);
  if (!hosts.length) return null;

  const Tab = ({ id, label, mask }: { id: string; label: string; mask?: boolean }) => {
    const active = cur === id;
    return (
      <Link
        ref={active ? activeRef : undefined}
        href={hrefFor(id)}
        scroll={false}
        className={`shrink-0 whitespace-nowrap rounded-full border px-3 py-1 text-xs ${active ? 'border-transparent bg-accent font-semibold text-white dark:text-black' : 'border-line text-muted hover:text-fg'}`}
      >
        {mask ? <Masked kind="host">{label}</Masked> : label}
      </Link>
    );
  };

  return (
    <div className="flex items-center gap-2">
      <span className="shrink-0 text-xs text-muted">ホスト:</span>
      <div ref={scroller} className="flex min-w-0 items-center gap-1.5 overflow-x-auto [scrollbar-width:none] [touch-action:pan-x] [-webkit-overflow-scrolling:touch] [&::-webkit-scrollbar]:hidden">
        <Tab id="" label="全ホスト" />
        {hosts.map((h) => <Tab key={h.id} id={h.id} label={h.name} mask />)}
      </div>
    </div>
  );
}
