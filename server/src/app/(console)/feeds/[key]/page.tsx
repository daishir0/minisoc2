import Link from 'next/link';
import { notFound } from 'next/navigation';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import { Card, Sev } from '@/components/ui';
import { findDataset, listDataset, type ColKind } from '@/lib/feedcatalog';

// One ingested dataset, searchable + paginated. Columns/search/order come from the registry (feedcatalog).
export const dynamic = 'force-dynamic';
const PER = 50;

function fmt(v: unknown, kind?: ColKind): string {
  if (v == null || v === '') return '—';
  if (kind === 'arr') return Array.isArray(v) ? v.join(', ') : String(v);
  if (kind === 'date') return new Date(v as string).toLocaleDateString('ja-JP');
  if (kind === 'datetime') return new Date(v as string).toLocaleString('ja-JP');
  if (typeof v === 'boolean') return v ? '✓' : '—';
  return String(v);
}

export default async function FeedDetail({ params, searchParams }: { params: Promise<{ key: string }>; searchParams: Promise<{ q?: string; page?: string }> }) {
  const { key } = await params;
  const d = findDataset(key);
  if (!d) notFound();
  const sp = await searchParams;
  const search = typeof sp.q === 'string' ? sp.q : '';
  const page = Math.max(0, Number(sp.page) || 0);
  const { rows, total } = await listDataset(d, search, page, PER);
  const pages = Math.max(1, Math.ceil(total / PER));
  const pageHref = (pg: number) => `/feeds/${d.key}?${new URLSearchParams({ ...(search ? { q: search } : {}), page: String(pg) })}`;
  return (
    <>
      <Breadcrumbs items={[CRUMB.home, { label: '取り込みデータ', href: '/feeds' }, { label: d.label }]} />
      <Card title={d.label}>
        <p className="mb-1 text-sm text-muted">{d.desc}</p>
        <p className="mb-3 text-xs text-muted">取得元：{d.source}</p>
        <form className="mb-3 flex flex-wrap gap-2 text-sm" action={`/feeds/${d.key}`}>
          <input name="q" defaultValue={search} placeholder="検索（CVE・製品名・slug・IP など）" className="input min-w-[220px] flex-1" autoCapitalize="none" autoCorrect="off" spellCheck={false} />
          <button className="btn">検索</button>
          {search && <Link href={`/feeds/${d.key}`} className="btn-ghost">クリア</Link>}
          <span className="ml-auto self-center text-xs text-muted">{total.toLocaleString()}件{search ? `（「${search}」で絞り込み）` : ''}</span>
        </form>
        <div className="overflow-x-auto">
          <table className="tbl text-sm">
            <thead><tr>{d.cols.map((c) => <th key={c.field}>{c.label}</th>)}</tr></thead>
            <tbody>
              {rows.length === 0 ? (
                <tr><td colSpan={d.cols.length} className="py-3 text-muted">該当なし。{total === 0 && !search ? 'まだ取り込まれていません。' : ''}</td></tr>
              ) : rows.map((r, i) => (
                <tr key={i}>
                  {d.cols.map((c) => (
                    <td key={c.field} className={`${c.kind === 'mono' ? 'whitespace-nowrap font-mono text-xs' : ''} ${c.kind === 'num' ? 'tabular-nums' : ''} ${!c.kind ? 'max-w-sm truncate' : ''}`} title={!c.kind ? String(r[c.field] ?? '') : undefined}>
                      {c.kind === 'sev' ? <Sev s={String(r[c.field] ?? '')} /> : fmt(r[c.field], c.kind)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {pages > 1 && (
          <div className="mt-3 flex items-center justify-center gap-3 text-sm">
            {page > 0 && <Link href={pageHref(page - 1)} className="btn-ghost">← 前</Link>}
            <span className="text-muted">{page + 1} / {pages}</span>
            {page < pages - 1 && <Link href={pageHref(page + 1)} className="btn-ghost">次 →</Link>}
          </div>
        )}
      </Card>
    </>
  );
}
