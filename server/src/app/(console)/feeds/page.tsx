import Link from 'next/link';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import { Card, ago } from '@/components/ui';
import { feedOverview } from '@/lib/feedcatalog';

// Overview of all ingested "master" datasets (vulnerability feeds etc.): what each is, where it comes from,
// how many rows, and when it was last ingested. Each row links to its own searchable page.
export const dynamic = 'force-dynamic';

export default async function FeedsPage() {
  const ds = await feedOverview();
  return (
    <>
      <Breadcrumbs items={[CRUMB.home, { label: '取り込みデータ' }]} />
      <Card title="取り込みデータ（マスタ）">
        <p className="mb-3 text-xs text-muted">脆弱性情報などの外部データの取り込み状況です。各データ名を押すと中身を検索できます。「最終取り込み」はデータセット単位の更新時刻です。</p>
        <div className="overflow-x-auto">
          <table className="tbl text-sm">
            <thead><tr><th>データ</th><th>件数</th><th>最終取り込み</th><th>取得元</th></tr></thead>
            <tbody>
              {ds.map((d) => (
                <tr key={d.key}>
                  <td>
                    <Link href={`/feeds/${d.key}`} className="font-medium text-accent">{d.label}</Link>
                    <div className="text-xs text-muted">{d.desc}</div>
                  </td>
                  <td className="whitespace-nowrap tabular-nums">{d.count.toLocaleString()}</td>
                  <td className="whitespace-nowrap text-xs">{d.lastIngest ? <span title={new Date(d.lastIngest).toLocaleString('ja-JP')}>{ago(d.lastIngest)}</span> : <span className="text-muted">未取得</span>}</td>
                  <td className="text-xs text-muted">{d.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}
