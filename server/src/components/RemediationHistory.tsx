import Link from 'next/link';
import { Card, Kev, SEV_LABEL, vulnLink } from '@/components/ui';
import { q, q1 } from '@/lib/db';

// 対処履歴: when the vulnerabilities of one unit (a project, a Python environment, the OS packages) went
// away, by day. Built only from what the matcher already records on a finding when it stops matching
// (resolved_at, plus the package / version / fix known at detection) — so it shows WHEN and WHAT, not why
// (upgrade vs removal vs an advisory correction) and not the version it was upgraded to.
interface Row {
  day: string; ecosystem: string; pkg: string; version: string; fixed: string | null; n: string;
  kev: string; critical: string; high: string; medium: string; other: string; vulns: string[]; max_days: number;
}
const DAYS = 90;
const WEEK = ['日', '月', '火', '水', '木', '金', '土'];
const SEV_TONE: Record<string, string> = {
  critical: 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-200',
  high: 'bg-orange-100 text-orange-800 dark:bg-orange-950 dark:text-orange-200',
  medium: 'bg-bg text-fg', other: 'bg-bg text-muted',
};
// 'YYYY-MM-DD' (already a calendar day in the server's timezone) → 2026年12月28日（月）
function dayLabel(d: string): string {
  const [y, m, dd] = d.split('-').map(Number);
  return `${y}年${m}月${dd}日（${WEEK[new Date(Date.UTC(y, m - 1, dd)).getUTCDay()]}）`;
}
const took = (days: number) => (days < 1 ? '当日' : `${Math.round(days)}日`);

function Counts({ c }: { c: { kev: number; critical: number; high: number; medium: number; other: number } }) {
  return (
    <>
      {c.kev > 0 && <span className="inline-flex items-center gap-1"><Kev /><span className="text-xs">{c.kev}</span></span>}
      {(['critical', 'high', 'medium', 'other'] as const).map((k) => c[k] > 0 && (
        <span key={k} className={`whitespace-nowrap rounded px-1.5 py-0.5 text-[11px] ${SEV_TONE[k]}`}>{k === 'other' ? 'その他' : SEV_LABEL[k]} {c[k]}</span>
      ))}
    </>
  );
}

export async function RemediationHistory({ hostId, root, all, baseHref }: { hostId: string; root: string; all: boolean; baseHref: string }) {
  const since = all ? '' : `AND f.resolved_at >= now() - interval '${DAYS} days'`;
  const where = `f.host_id=$1 AND f.status='resolved' AND f.resolved_at IS NOT NULL AND $2 = ANY(f.systems) ${since}`;
  const sum = await q1<{ n: string; days: string; median: number | null; last: string | null }>(
    `SELECT count(*) AS n, count(DISTINCT f.resolved_at::date) AS days, to_char(max(f.resolved_at::date), 'YYYY-MM-DD') AS last,
       percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(epoch FROM f.resolved_at - f.first_seen) / 86400) AS median
     FROM findings f WHERE ${where}`, [hostId, root]);
  const rows = await q<Row>(
    `SELECT to_char(f.resolved_at::date, 'YYYY-MM-DD') AS day, f.ecosystem, f.pkg,
       string_agg(DISTINCT f.version, ', ') AS version, string_agg(DISTINCT NULLIF(f.fixed, ''), ', ') AS fixed, count(*) AS n,
       count(*) FILTER (WHERE f.kev) AS kev, count(*) FILTER (WHERE NOT f.kev AND f.severity='critical') AS critical,
       count(*) FILTER (WHERE NOT f.kev AND f.severity='high') AS high, count(*) FILTER (WHERE NOT f.kev AND f.severity='medium') AS medium,
       count(*) FILTER (WHERE NOT f.kev AND f.severity NOT IN ('critical','high','medium')) AS other,
       (array_agg(f.vuln_id ORDER BY f.kev DESC, CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, f.vuln_id))[1:3] AS vulns,
       max(EXTRACT(epoch FROM f.resolved_at - f.first_seen) / 86400)::float AS max_days
     FROM findings f WHERE ${where}
     GROUP BY 1, f.ecosystem, f.pkg
     ORDER BY 1 DESC, count(*) FILTER (WHERE f.kev) DESC, count(*) FILTER (WHERE f.severity='critical') DESC, f.pkg`, [hostId, root]);
  const byDay = new Map<string, Row[]>();
  for (const r of rows) byDay.set(r.day, [...(byDay.get(r.day) ?? []), r]);
  const total = Number(sum?.n ?? 0);
  const tile = (label: string, value: string) => (
    <div className="min-w-0 flex-1 basis-36 rounded-lg border border-line px-3 py-2.5">
      <div className="text-xs text-muted">{label}</div>
      <div className="mt-0.5 text-lg font-semibold">{value}</div>
    </div>
  );
  return (
    <Card title="対処履歴" right={
      <span className="flex items-center gap-3 text-xs">
        <span className="text-muted">{all ? 'すべての期間' : `直近${DAYS}日`}</span>
        <Link href={all ? `${baseHref}#history` : `${baseHref}?hist=all#history`} scroll={false} className="text-accent">{all ? `直近${DAYS}日に戻す` : 'すべての期間を見る'}</Link>
      </span>
    }>
      <div id="history" className="space-y-4">
        {total === 0 ? <p className="text-sm text-muted">この期間に解消した脆弱性はありません。</p> : (
          <>
            <div className="flex flex-wrap gap-3">
              {tile('解消した脆弱性', `${total}件`)}
              {tile('対処した日', `${sum?.days ?? 0}日`)}
              {tile('検出から解消まで（中央値）', sum?.median == null ? '—' : took(Number(sum.median)))}
              {tile('最後の対処', sum?.last ? dayLabel(sum.last).replace(/^\d+年/, '') : '—')}
            </div>
            <div className="space-y-2">
              {[...byDay.entries()].map(([day, list], i) => {
                const c = { kev: 0, critical: 0, high: 0, medium: 0, other: 0 };
                let n = 0;
                for (const r of list) { n += Number(r.n); for (const k of Object.keys(c) as (keyof typeof c)[]) c[k] += Number(r[k]); }
                return (
                  <details key={day} open={i === 0} className="rounded-lg border border-line px-3.5 py-2.5">
                    <summary className="flex min-h-[32px] cursor-pointer list-none flex-wrap items-center gap-2 text-sm [&::-webkit-details-marker]:hidden">
                      <span className="tri text-muted" aria-hidden="true">▸</span>
                      <span className="font-semibold">{dayLabel(day)}</span>
                      <span>解消 {n}件</span>
                      <Counts c={c} />
                      <span className="ml-auto text-xs text-muted">{list.length}パッケージ</span>
                    </summary>
                    <div className="mt-2 overflow-x-auto">
                      <table className="tbl min-w-[640px]">
                        <thead><tr><th>パッケージ</th><th>検出時の版</th><th>修正版</th><th>CVE</th><th>解消まで</th></tr></thead>
                        <tbody>
                          {list.map((r) => (
                            <tr key={`${r.ecosystem}:${r.pkg}`}>
                              <td><span className="break-all font-medium">{r.pkg}</span> <span className="text-[11px] text-muted">{r.ecosystem}</span></td>
                              <td className="break-all font-mono text-xs">{r.version || '—'}</td>
                              <td className="break-all font-mono text-xs">{r.fixed || '—'}</td>
                              <td>
                                <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                                  {r.vulns.map((v) => <span key={v}>{vulnLink(v)}</span>)}
                                  {Number(r.n) > r.vulns.length && <span className="text-xs text-muted">ほか{Number(r.n) - r.vulns.length}件</span>}
                                </span>
                              </td>
                              <td className="whitespace-nowrap">{took(r.max_days)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </details>
                );
              })}
            </div>
          </>
        )}
        <p className="text-xs text-muted">
          日付は、収集した報告で解消を確認した日です（実際の作業時刻とは収集の間隔ぶんずれることがあります）。
          解消には、更新のほかパッケージの削除や脆弱性情報の訂正も含まれます。「修正版」は検出時に分かっていた修正済みの版で、実際に更新した先の版ではありません。
        </p>
      </div>
    </Card>
  );
}
