import Link from 'next/link';
import { notFound } from 'next/navigation';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import { Card, Sev } from '@/components/ui';
import { Masked } from '@/components/Mask';
import { q1 } from '@/lib/db';
import { findHostDataset, listHostDataset, type ColKind } from '@/lib/hostdatacatalog';

// One per-host dataset that has no dedicated screen (OS advisories / services / sys samples / seen IPs /
// collection reports), searchable + paginated. Columns/search/order come from the registry (hostdatacatalog).
export const dynamic = 'force-dynamic';
const PER = 50;

function fmt(v: unknown, kind?: ColKind): string {
  if (v == null || v === '') return '—';
  if (kind === 'arr') return Array.isArray(v) ? v.join(', ') : String(v);
  if (kind === 'date') return new Date(v as string).toLocaleDateString('ja-JP');
  if (kind === 'datetime') return new Date(v as string).toLocaleString('ja-JP');
  if (kind === 'num') return Number(v).toLocaleString();
  if (typeof v === 'boolean') return v ? '✓' : '—';
  return String(v);
}

export default async function HostDataset({ params, searchParams }: { params: Promise<{ id: string; cat: string }>; searchParams: Promise<{ q?: string; page?: string }> }) {
  const { id, cat } = await params;
  if (!/^[0-9a-f-]{36}$/.test(id)) notFound();
  const d = findHostDataset(cat);
  if (!d || !d.inline) notFound();
  const h = await q1<{ id: string; name: string }>('SELECT id, name FROM hosts WHERE id=$1', [id]);
  if (!h) notFound();
  const sp = await searchParams;
  const search = typeof sp.q === 'string' ? sp.q : '';
  const page = Math.max(0, Number(sp.page) || 0);
  const { rows, total } = await listHostDataset(d, id, search, page, PER);
  const pages = Math.max(1, Math.ceil(total / PER));
  const base = `/hosts/${id}/data/${d.key}`;
  const pageHref = (pg: number) => `${base}?${new URLSearchParams({ ...(search ? { q: search } : {}), page: String(pg) })}`;
  const canSearch = d.inline.search.length > 0;

  return (
    <>
      <Breadcrumbs items={[CRUMB.home, CRUMB.assets, CRUMB.hosts, { label: h.name, href: `/hosts/${id}`, mask: 'host' }, { label: '収集データ', href: `/hosts/${id}/data` }, { label: d.label }]} />
      <Card title={d.label}>
        <p className="mb-1 text-sm text-muted"><Masked kind="host">{h.name}</Masked> ・ {d.desc}</p>
        <p className="mb-3 text-xs text-muted">収集元：{d.collector}</p>
        <form className="mb-3 flex flex-wrap gap-2 text-sm" action={base}>
          {canSearch && <input name="q" defaultValue={search} placeholder="検索" className="input min-w-[220px] flex-1" autoCapitalize="none" autoCorrect="off" spellCheck={false} />}
          {canSearch && <button className="btn">検索</button>}
          {canSearch && search && <Link href={base} className="btn-ghost">クリア</Link>}
          <span className="ml-auto self-center text-xs text-muted">{total.toLocaleString()}件{search ? `（「${search}」で絞り込み）` : ''}</span>
        </form>
        <div className="overflow-x-auto">
          <table className="tbl text-sm">
            <thead><tr>{d.inline.cols.map((c) => <th key={c.field}>{c.label}</th>)}</tr></thead>
            <tbody>
              {rows.length === 0 ? (
                <tr><td colSpan={d.inline.cols.length} className="py-3 text-muted">該当なし。{total === 0 && !search ? 'このホストではまだ収集されていません。' : ''}</td></tr>
              ) : rows.map((r, i) => (
                <tr key={i}>
                  {d.inline!.cols.map((c) => (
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
