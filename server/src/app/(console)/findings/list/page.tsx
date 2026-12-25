import Link from 'next/link';
import { Masked } from '@/components/Mask';
import { ExploreTabs } from '@/components/ExploreTabs';
import { Card, Kev, SEV_LABEL, Sev, ago, vulnLink } from '@/components/ui';
import { q } from '@/lib/db';
import { HostSubTabs } from '@/components/HostSubTabs';
import { VEX_JUSTIFICATIONS, VEX_LABEL } from '@/lib/vex';
import { riskBucket, BUCKET_LABEL, type Bucket } from '@/lib/risk';
import { buildFindingsWhere } from '@/lib/findingsQuery';
import { suppressFinding } from '../../actions';

// 脅威 ▸ 脆弱性（絞り込み一覧）: the filterable, CSV-exportable flat list of findings. This is the deep-link
// target for "show me this exact CVE/package across hosts" from e-mail, global search, watched CVEs, the
// per-host/-system tiles and the home dashboard. The 脅威 landing (/findings) is the host tree; this list
// lives one level down so those filtered links keep working.
const BKT_CLS: Record<Bucket, string> = {
  act: 'bg-red-600 text-white',
  attend: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-200',
  track: 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-300',
};
function Bkt({ f }: { f: { kev: boolean; epss: number | null; pub: boolean; severity: string } }) {
  const b = riskBucket({ kev: f.kev, epss: f.epss, exposure: f.pub ? 'public' : '', severity: f.severity });
  return <span className={`rounded px-1.5 py-0.5 text-[10px] ${BKT_CLS[b]}`} title="優先度（KEV→公開露出→EPSS→深刻度）">{BUCKET_LABEL[b]}</span>;
}
const epssPct = (e: number | null) => (e != null ? `EPSS ${Math.round(e * 100)}%` : '');
function Patch({ fixed }: { fixed: string }) {
  return fixed
    ? <span className="rounded px-1.5 py-0.5 text-[10px] bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200" title={`修正版：${fixed}`}>パッチあり</span>
    : <span className="rounded px-1.5 py-0.5 text-[10px] bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-300" title="ベンダーからの修正版はまだ提供されていません（監視のみ。公開されれば自動で通知します）">パッチ未提供</span>;
}

const PAGE = 100;
const STATUS_LABEL: Record<string, string> = { open: '未対応', suppressed: '影響なし（VEX）', resolved: '解消済み' };
const SEV_VALUES = ['critical', 'high', 'medium', 'low', 'unknown'];

export default async function FindingsListPage({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const sp = await searchParams;
  const { status, withAcked, whereSql, params, showAll, sevParam, screenLevel } = await buildFindingsWhere(sp);
  const page = Math.max(0, Number(sp.page ?? 0) || 0);
  const total = Number((await q<{ n: string }>(`SELECT count(*) AS n FROM findings f WHERE ${whereSql}`, params))[0].n);
  const rows = await q<{
    id: string; host_id: string; host: string; vuln_id: string; ecosystem: string; pkg: string; version: string; fixed: string;
    severity: string; kev: boolean; source: string; first_seen: Date; summary: string | null; suppress_reason: string | null; suppress_note: string | null; cvss: string | null;
    epss: number | null; pub: boolean; cve_alias: string | null; status: string;
  }>(
    `SELECT f.*, h.name AS host, (SELECT v.summary FROM vulns v WHERE v.id=f.vuln_id OR f.vuln_id = ANY(v.aliases) LIMIT 1) AS summary,
       (SELECT a FROM vulns v, unnest(v.aliases) a WHERE v.id=f.vuln_id AND a LIKE 'CVE-%' LIMIT 1) AS cve_alias,
       (SELECT max(e.score) FROM epss e WHERE e.cve=f.vuln_id OR e.cve = ANY(SELECT unnest(v.aliases) FROM vulns v WHERE v.id=f.vuln_id)) AS epss,
       EXISTS(SELECT 1 FROM systems s WHERE s.host_id=f.host_id AND s.root = ANY(f.systems) AND s.exposure='public') AS pub
     FROM findings f JOIN hosts h ON h.id=f.host_id WHERE ${whereSql}
     ORDER BY f.kev DESC, pub DESC, COALESCE((SELECT max(e.score) FROM epss e WHERE e.cve=f.vuln_id OR e.cve = ANY(SELECT unnest(v.aliases) FROM vulns v WHERE v.id=f.vuln_id)),0) DESC,
       CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.cvss DESC NULLS LAST, f.first_seen DESC
     LIMIT ${PAGE} OFFSET ${page * PAGE}`,
    params,
  );
  const link = (patch: Record<string, string | undefined>) => {
    const u = new URLSearchParams(Object.entries({ ...sp, ...patch }).filter(([, v]) => v) as [string, string][]);
    return `/findings/list?${u}`;
  };

  const hostsAll = await q<{ id: string; name: string; kind: string }>('SELECT id, name, kind FROM hosts WHERE NOT disabled ORDER BY name');
  return (
    <>
      <ExploreTabs />
      <div className="my-3"><HostSubTabs hosts={hostsAll} /></div>
    <Card title={`脆弱性 一覧：${STATUS_LABEL[status]} ${total}件${!showAll && sp.kev !== '1' ? `（KEV・${SEV_LABEL[screenLevel]}以上）` : ''}`}>
      <p className="mb-2 text-xs text-muted"><Link href="/findings" className="text-accent">← ホスト別の脆弱性（ツリー）に戻る</Link></p>
      {!showAll && sp.kev !== '1' && (
        <p className="mb-3 text-xs text-muted">
          KEV と「対応ライン」（{SEV_LABEL[screenLevel]}以上）だけを表示しています。<Link className="text-accent" href={link({ all: '1', severity: undefined })}>すべての深刻度を表示</Link>
        </p>
      )}
      {showAll && !sevParam && <p className="mb-3 text-xs text-muted">すべての深刻度を表示しています。<Link className="text-accent" href={link({ all: undefined, severity: undefined })}>対応ラインに戻す</Link></p>}
      <form className="mb-4 grid grid-cols-2 gap-2 text-sm sm:flex sm:flex-wrap" action="/findings/list">
        <select name="status" defaultValue={status} className="input sm:w-auto"><option value="open">未対応</option><option value="suppressed">影響なし（VEX）</option><option value="resolved">解消済み</option></select>
        <select name="severity" defaultValue={sevParam || (showAll ? '__all__' : '__act__')} className="input sm:w-auto"><option value="__act__">深刻度：要対応（KEV・{SEV_LABEL[screenLevel]}以上）</option><option value="__all__">深刻度：すべて</option>{SEV_VALUES.map((s) => <option key={s} value={s}>{SEV_LABEL[s]}</option>)}</select>
        <select name="source" defaultValue={sp.source ?? ''} className="input sm:w-auto"><option value="">種別：すべて</option><option value="os-advisory">OSパッケージ</option><option value="osv">アプリ依存</option></select>
        <select name="fix" defaultValue={sp.fix ?? ''} className="input sm:w-auto"><option value="">パッチ：すべて</option><option value="has">パッチあり（対応可）</option><option value="none">パッチ未提供（監視）</option></select>
        <label className="flex items-center gap-1"><input type="checkbox" name="kev" value="1" defaultChecked={sp.kev === '1'} /> KEVのみ</label>
        {status === 'open' && <label className="flex items-center gap-1" title="未対応に加えて「影響なし（確認済み）」も一覧に表示します"><input type="checkbox" name="acked" value="1" defaultChecked={withAcked} /> 確認済みも表示</label>}
        <input name="q" defaultValue={sp.q ?? ''} placeholder="CVE またはパッケージ名" className="input col-span-2 sm:w-48" />
        {sp.host && <input type="hidden" name="host" value={sp.host} />}
        {sp.system && <input type="hidden" name="system" value={sp.system} />}
        <button className="btn">絞り込み</button>
        {sp.host && <Link href={link({ host: undefined, system: undefined })} className="btn-ghost">全ホスト</Link>}
        {sp.system && <Link href={link({ system: undefined })} className="btn-ghost col-span-2 truncate">システム：{sp.system === '__os__' ? 'OSパッケージ' : <Masked kind="system">{sp.system.split('/').pop() ?? ''}</Masked>} ✕</Link>}
        {status === 'suppressed' && <a href={`/api/vex${sp.host ? `?host=${sp.host}` : ''}`} className="btn-ghost">VEX（CycloneDX）を出力</a>}
        <a href={`/api/findings/csv?${new URLSearchParams(Object.entries(sp).filter(([, v]) => v) as [string, string][])}`} className="btn-ghost" title="現在の絞り込みのままCSVで出力">⬇ CSV出力</a>
      </form>
      {/* phones: one card per finding */}
      <ul className="divide-y divide-line md:hidden">
        {rows.map((f) => (
          <li key={f.id} className="py-3 text-sm">
            <div className="flex flex-wrap items-center gap-2"><Bkt f={f} /><Patch fixed={f.fixed} /><Sev s={f.severity} />{f.kev && <Kev />}{vulnLink(f.vuln_id, f.cve_alias)}{f.cvss && <span className="text-xs text-muted">CVSS {f.cvss}</span>}{f.epss != null && <span className="text-xs text-muted">{epssPct(f.epss)}</span>}{f.pub && <span className="rounded bg-red-100 px-1 text-[10px] text-red-700 dark:bg-red-950 dark:text-red-200">公開</span>}</div>
            {f.summary && <div className="mt-1 text-xs text-muted">{f.summary}</div>}
            <div className="mt-1 break-all font-mono text-xs">{f.pkg} <span className="text-muted">{f.version.slice(0, 80)}</span></div>
            {f.fixed && <div className="break-all text-xs text-muted">修正版：{f.fixed.slice(0, 80)}</div>}
            <div className="mt-1 text-xs text-muted"><Link className="text-accent" href={`/hosts/${f.host_id}`}><Masked kind="host">{f.host}</Masked></Link> · {ago(f.first_seen)}</div>
            {f.status === 'open' && (
              <details className="mt-1">
                <summary className="cursor-pointer text-xs text-accent">影響なしにする…</summary>
                <form action={suppressFinding} className="mt-2 space-y-2">
                  <input type="hidden" name="id" value={f.id} />
                  <select name="reason" className="input" required>{VEX_JUSTIFICATIONS.map((j) => <option key={j} value={j}>{VEX_LABEL[j]}</option>)}</select>
                  <input name="note" className="input" placeholder="判断の理由（メモ）" />
                  <button className="btn-ghost">影響なしとして記録</button>
                </form>
              </details>
            )}
            {f.status === 'suppressed' && (
              <form action={suppressFinding} className="mt-1 text-xs">
                <span className="text-muted">{VEX_LABEL[f.suppress_reason ?? ''] ?? f.suppress_reason}{f.suppress_note ? `: ${f.suppress_note}` : ''}</span>
                <input type="hidden" name="id" value={f.id} /><input type="hidden" name="undo" value="1" />
                <button className="ml-2 text-accent">未対応に戻す</button>
              </form>
            )}
          </li>
        ))}
      </ul>
      <div className="hidden overflow-x-auto md:block">
        <table className="tbl">
          <thead><tr><th>優先</th><th>深刻度</th><th>脆弱性</th><th>パッケージ</th><th>パッチ / 修正版</th><th>ホスト</th><th>検出</th><th></th></tr></thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.id}>
                <td className="whitespace-nowrap"><Bkt f={f} />{f.pub && <div className="mt-0.5"><span className="rounded bg-red-100 px-1 text-[10px] text-red-700 dark:bg-red-950 dark:text-red-200">公開</span></div>}</td>
                <td className="whitespace-nowrap"><Sev s={f.severity} /> {f.kev && <Kev />}{f.cvss && <div className="text-xs text-muted">CVSS {f.cvss}</div>}{f.epss != null && <div className="text-xs text-muted">{epssPct(f.epss)}</div>}</td>
                <td>{vulnLink(f.vuln_id, f.cve_alias)}{f.summary && <div className="max-w-md text-xs text-muted">{f.summary}</div>}</td>
                <td><div className="font-mono text-xs">{f.pkg}</div><div className="max-w-xs truncate text-xs text-muted" title={f.version}>{f.ecosystem} {f.version}</div></td>
                <td className="max-w-[12rem]"><Patch fixed={f.fixed} /><div className="mt-0.5 truncate font-mono text-xs text-muted" title={f.fixed}>{f.fixed || '-'}</div></td>
                <td><Link className="text-accent" href={`/hosts/${f.host_id}`}><Masked kind="host">{f.host}</Masked></Link></td>
                <td className="whitespace-nowrap text-xs">{ago(f.first_seen)}</td>
                <td>
                  {f.status === 'open' && (
                    <details>
                      <summary className="cursor-pointer text-xs text-accent">影響なしにする…</summary>
                      <form action={suppressFinding} className="mt-2 w-64 space-y-2">
                        <input type="hidden" name="id" value={f.id} />
                        <select name="reason" className="input" required>{VEX_JUSTIFICATIONS.map((j) => <option key={j} value={j}>{VEX_LABEL[j]}</option>)}</select>
                        <input name="note" className="input" placeholder="判断の理由（メモ）" />
                        <button className="btn-ghost">影響なしとして記録</button>
                      </form>
                    </details>
                  )}
                  {f.status === 'suppressed' && (
                    <form action={suppressFinding} className="text-xs">
                      <div className="text-muted">{VEX_LABEL[f.suppress_reason ?? ''] ?? f.suppress_reason}{f.suppress_note ? `: ${f.suppress_note}` : ''}</div>
                      <input type="hidden" name="id" value={f.id} /><input type="hidden" name="undo" value="1" />
                      <button className="text-accent">未対応に戻す</button>
                    </form>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="mt-4 flex gap-2 text-sm">
        {page > 0 && <Link className="btn-ghost" href={link({ page: String(page - 1) })}>前へ</Link>}
        {(page + 1) * PAGE < total && <Link className="btn-ghost" href={link({ page: String(page + 1) })}>次へ</Link>}
        <span className="ml-auto text-muted">{page + 1} / {Math.max(1, Math.ceil(total / PAGE))} ページ</span>
      </div>
    </Card>
    </>
  );
}
