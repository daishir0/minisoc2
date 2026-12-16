import Link from 'next/link';
import { notFound } from 'next/navigation';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import { Card, ago } from '@/components/ui';
import { Masked } from '@/components/Mask';
import { q1 } from '@/lib/db';
import { hostDataOverview } from '@/lib/hostdatacatalog';

// Per-host "collected data" hub: every dataset the agent / pull target reports for this host, with the
// per-host count, when it was last collected, who collects it, and a way in. Datasets with a dedicated screen
// deep-link to it (filtered to this host); the rest open an inline searchable page under /data/<key>.
export const dynamic = 'force-dynamic';

const SRC = { both: 'エージェント / プル', agent: 'エージェントのみ', pull: 'プル型のみ' } as const;

export default async function HostDataHub({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^[0-9a-f-]{36}$/.test(id)) notFound();
  const h = await q1<{ id: string; name: string; kind: string; last_seen_at: Date | null }>('SELECT id, name, kind, last_seen_at FROM hosts WHERE id=$1', [id]);
  if (!h) notFound();
  const isPull = h.kind === 'pull';
  const fallback = isPull
    ? (await q1<{ t: Date | null }>('SELECT last_poll_at t FROM pull_targets WHERE host_id=$1', [id]))?.t ?? null
    : h.last_seen_at;
  const rows = await hostDataOverview(id, fallback);

  return (
    <>
      <Breadcrumbs items={[CRUMB.home, CRUMB.assets, CRUMB.hosts, { label: h.name, href: `/hosts/${id}`, mask: 'host' }, { label: '収集データ' }]} />
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-xl font-semibold"><Masked kind="host">{h.name}</Masked> の収集データ</h1>
        {isPull && <span className="rounded bg-indigo-600 px-2 py-0.5 text-xs text-white">プル型（SSH）</span>}
        <Link href={`/hosts/${id}`} className="btn-ghost ml-auto text-xs">← ホスト概要</Link>
      </div>
      <Card title="このホストが出しているデータ">
        <p className="mb-3 text-xs text-muted">各エージェント／プル収集がこのホストについて集めたデータの一覧です。「開く」で中身を確認できます（専用画面があるものはそのホストに絞って開きます）。「最終収集」は行ごとの時刻が無いデータでは直近の収集時刻です。</p>
        <div className="overflow-x-auto">
          <table className="tbl text-sm">
            <thead><tr><th>データ</th><th>件数</th><th>最終収集</th><th>収集元</th><th></th></tr></thead>
            <tbody>
              {rows.map((d) => {
                const na = isPull && d.appliesTo === 'agent';
                const href = na ? null : d.linkHref ? d.linkHref(id) : d.inline ? `/hosts/${id}/data/${d.key}` : null;
                return (
                  <tr key={d.key} className={na ? 'opacity-50' : ''}>
                    <td>
                      <span className="font-medium">{d.label}</span>
                      <div className="text-xs text-muted">{d.desc}</div>
                    </td>
                    <td className="whitespace-nowrap tabular-nums">{na ? '—' : d.count.toLocaleString()}</td>
                    <td className="whitespace-nowrap text-xs">{na ? <span className="text-muted">対象外</span> : d.last ? <span title={new Date(d.last).toLocaleString('ja-JP')}>{ago(d.last)}</span> : <span className="text-muted">未収集</span>}</td>
                    <td className="whitespace-nowrap text-xs text-muted">{SRC[d.appliesTo]}</td>
                    <td className="whitespace-nowrap text-right">{href ? <Link href={href} className="text-accent">開く →</Link> : <span className="text-xs text-muted">—</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}
