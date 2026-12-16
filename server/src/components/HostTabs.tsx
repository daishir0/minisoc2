'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';

// Per-host section sub-navigation, shown on every /hosts/[id]/* page. Separates monitoring (概要・収集データ・
// 対処の記録) from operations (⚙️ 設定) so management actions no longer sit at the bottom of the overview.
export function HostTabs({ id }: { id: string }) {
  const path = usePathname();
  const base = `/hosts/${id}`;
  const tabs = [
    { href: base, label: '概要', match: (p: string) => p === base },
    { href: `${base}/data`, label: '収集データ', match: (p: string) => p.startsWith(`${base}/data`) },
    { href: `${base}/history`, label: '対処の記録', match: (p: string) => p.startsWith(`${base}/history`) },
    { href: `${base}/settings`, label: '⚙️ 設定', match: (p: string) => p.startsWith(`${base}/settings`) },
  ];
  return (
    <div className="flex items-center gap-1.5 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
      {tabs.map((t) => {
        const active = t.match(path);
        return (
          <Link
            key={t.href}
            href={t.href}
            className={`shrink-0 whitespace-nowrap rounded-full border px-3 py-1 text-xs ${active ? 'border-transparent bg-accent font-semibold text-white dark:text-black' : 'border-line text-muted hover:text-fg'}`}
          >
            {t.label}
          </Link>
        );
      })}
    </div>
  );
}
