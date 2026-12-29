import Link from 'next/link';

// Navigation shared by the two settings pages. Settings are split by what they apply to: 全体 (the whole
// installation — notifications, rules, integrations, accounts) and ホスト別 (one host — its basics, projects,
// agent, file-integrity scope and process monitoring), so a host-specific setting is never mistaken for a
// global one.
export const GLOBAL_TABS = [
  { k: 'notify', label: '通知・ルール' }, { k: 'rules', label: '検知ルール' }, { k: 'integrations', label: '連携・APIキー' }, { k: 'account', label: 'アカウント・認証' },
] as const;
export const HOST_TABS = [
  { k: 'basic', label: '基本' }, { k: 'projects', label: 'プロジェクト' }, { k: 'agent', label: 'エージェント' }, { k: 'aide', label: '改ざん監視' }, { k: 'procmon', label: 'プロセス監視' },
] as const;

export function SettingsNav({ scope, tab, host }: { scope: 'global' | 'host'; tab: string; host?: string }) {
  const seg = (on: boolean) => `rounded-md px-4 py-1.5 text-sm ${on ? 'bg-panel font-semibold shadow-sm' : 'text-muted hover:text-fg'}`;
  const tabs = scope === 'global' ? GLOBAL_TABS : HOST_TABS;
  const href = (k: string) => scope === 'global' ? `/settings?tab=${k}` : `/settings/host?${host ? `host=${host}&` : ''}tab=${k}`;
  return (
    <>
      <div className="inline-flex gap-1 rounded-lg border border-line bg-bg p-1" role="navigation" aria-label="設定の範囲">
        <Link href="/settings" aria-current={scope === 'global' ? 'page' : undefined} className={seg(scope === 'global')}>全体</Link>
        <Link href="/settings/host" aria-current={scope === 'host' ? 'page' : undefined} className={seg(scope === 'host')}>ホスト別</Link>
      </div>
      <div className="flex gap-1 overflow-x-auto border-b border-line [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
        {tabs.map((t) => (
          <Link key={t.k} href={href(t.k)} className={`-mb-px shrink-0 whitespace-nowrap border-b-2 px-3 py-2 text-sm ${tab === t.k ? 'border-accent font-semibold' : 'border-transparent text-muted hover:text-fg'}`}>{t.label}</Link>
        ))}
      </div>
    </>
  );
}
