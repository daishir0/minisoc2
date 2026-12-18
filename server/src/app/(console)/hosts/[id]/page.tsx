import Link from 'next/link';
import type { ReactNode } from 'react';
import { notFound } from 'next/navigation';
import { Masked, MaskFree } from '@/components/Mask';
import { Card, Sev, ago } from '@/components/ui';
import { HostTypeCompare } from '@/components/HostTypeCompare';
import { HostTabs } from '@/components/HostTabs';
import { StackBadge } from '@/components/StackBadge';
import { EXPOSURE } from '@/lib/systemmeta';
import { q, q1 } from '@/lib/db';
import type { HostState } from '@/lib/payload';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import { TrendChart, SparkLine, type TrendPoint } from '@/components/TrendChart';

// One remediation unit (kernel / non-kernel OS / a project env). This is the core repeated card of the
// host screen: status at a glance + one click into its remediation prompt. Kept generic (no host-specifics).
function UnitCard({ icon, title, sparkTitle, sub, kev, crit, high, total, href, badge, trend }: {
  icon: string; title: ReactNode; sparkTitle?: string; sub?: string; kev: number; crit: number; high: number; total: number; href: string; badge?: ReactNode; trend?: TrendPoint[];
}) {
  const spark = trend?.map((p) => p.kev + p.critical + p.high + p.medium + p.low);
  const tone = kev > 0 || crit > 0 ? 'border-l-red-500' : high > 0 ? 'border-l-orange-400' : total > 0 ? 'border-l-yellow-400' : 'border-l-green-500';
  return (
    <div className={`flex flex-col gap-2 rounded-lg border border-line border-l-4 ${tone} bg-bg p-4`}>
      <div className="flex min-w-0 items-center gap-2">
        <span className="text-base">{icon}</span>
        <h3 className="truncate text-sm font-semibold">{title}</h3>
        {badge}
      </div>
      {sub && <p className="text-xs text-muted">{sub}</p>}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
        {total > 0 ? (
          <>
            {kev > 0 && <span className="font-semibold text-red-600">KEV {kev}</span>}
            {crit > 0 && <span className="font-semibold text-red-600">緊急 {crit}</span>}
            {high > 0 && <span className="text-orange-600">高 {high}</span>}
            <span className="text-muted">計 {total}</span>
          </>
        ) : <span className="font-medium text-green-600">対処不要（未対応なし）</span>}
        {spark && spark.length > 1 && trend && <span className="ml-auto" title="クリックで拡大（日次の件数を表示）"><SparkLine values={spark} detail={{ points: trend, title: `${sparkTitle ?? 'このユニット'} の推移` }} /></span>}
      </div>
      <div className="mt-auto pt-1">
        <Link href={href} className={total > 0 ? 'btn text-xs' : 'btn-ghost text-xs'}>{total > 0 ? '確認する →' : '詳細 →'}</Link>
      </div>
    </div>
  );
}

export default async function HostPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^[0-9a-f-]{36}$/.test(id)) notFound();
  const h = await q1<{
    id: string; name: string; hostname: string; platform: string; os_name: string; os_version: string; kernel: string; arch: string;
    agent_version: string; enrolled_at: Date; last_seen_at: Date | null; disabled: boolean; state: Partial<HostState>; system_roots: string[]; allowed_ips: string[]; file_baseline_at: Date | null; kind: string;
    ws_seen_at: Date | null;
  }>('SELECT * FROM hosts WHERE id=$1', [id]);
  if (!h) notFound();
  const pull = h.kind === 'pull';
  const wsOnline = !!h.ws_seen_at && Date.now() - new Date(h.ws_seen_at).getTime() < 75_000;
  const fileBase = Number((await q<{ n: string }>('SELECT count(*) AS n FROM host_file_baseline WHERE host_id=$1', [id]))[0].n);
  // Per-host vulnerability trend (same stacked chart as the home page, scoped to this host).
  const htrend = await q<{ day: string; kev: string; critical: string; high: string; medium: string; low: string }>(
    `SELECT to_char(day, 'YYYY-MM-DD') AS day, sum(kev) AS kev, sum(critical) AS critical, sum(high) AS high, sum(medium) AS medium, sum(low) AS low FROM daily_snapshots ds
     WHERE host_id=$1 AND day > current_date - 90 AND NOT EXISTS (SELECT 1 FROM systems s WHERE s.host_id=ds.host_id AND s.root=ds.system_root AND s.ignored)
     GROUP BY day ORDER BY day`, [id]);
  const [hLive] = await q<{ kev: string; critical: string; high: string; medium: string; low: string }>(
    `SELECT count(*) FILTER (WHERE kev) AS kev, count(*) FILTER (WHERE NOT kev AND severity='critical') AS critical,
            count(*) FILTER (WHERE NOT kev AND severity='high') AS high, count(*) FILTER (WHERE severity='medium') AS medium,
            count(*) FILTER (WHERE severity='low') AS low FROM findings WHERE host_id=$1 AND status='open'`, [id]);
  const [{ resolved: hResolved }] = await q<{ resolved: string }>("SELECT count(*) AS resolved FROM findings WHERE host_id=$1 AND status='resolved'", [id]);
  const hToday = new Date().toISOString().slice(0, 10);
  const hPts = htrend.map((r) => ({ day: r.day, kev: Number(r.kev), critical: Number(r.critical), high: Number(r.high), medium: Number(r.medium), low: Number(r.low) }));
  if (!hPts.length || hPts[hPts.length - 1].day !== hToday) {
    hPts.push({ day: hToday, kev: Number(hLive.kev), critical: Number(hLive.critical), high: Number(hLive.high), medium: Number(hLive.medium), low: Number(hLive.low), live: true } as (typeof hPts)[number] & { live: boolean });
  }
  const fileChanges = await q<{ created_at: Date; important: boolean; title: string }>(
    "SELECT ts AS created_at, important, title FROM change_events WHERE host_id=$1 AND kind='host_state' AND title LIKE '%監視ファイル%' ORDER BY ts DESC LIMIT 6", [id]);
  // Projects on this host (for the remediation unit cards + the "candidates not yet registered" hint).
  const projects = await q<{ id: number; root: string; name: string; origin: string; exposure: string; criticality: string; stack: string; stack_version: string; ignored: boolean; k: string; c: string; hi: string; total: string }>(
    `SELECT s.id, s.root, s.name, s.origin, s.exposure, s.criticality, s.stack, s.stack_version, s.ignored,
       (SELECT count(*) FROM findings f WHERE f.host_id=s.host_id AND f.status='open' AND s.root = ANY(f.systems) AND f.kev) AS k,
       (SELECT count(*) FROM findings f WHERE f.host_id=s.host_id AND f.status='open' AND s.root = ANY(f.systems) AND NOT f.kev AND f.severity='critical') AS c,
       (SELECT count(*) FROM findings f WHERE f.host_id=s.host_id AND f.status='open' AND s.root = ANY(f.systems) AND NOT f.kev AND f.severity='high') AS hi,
       (SELECT count(*) FROM findings f WHERE f.host_id=s.host_id AND f.status='open' AND s.root = ANY(f.systems)) AS total
     FROM systems s WHERE s.host_id=$1 AND s.root <> '__os__' ORDER BY (s.origin='manual') DESC, s.name`, [id]);
  const registered = projects.filter((p) => p.origin === 'manual');
  const candidates = projects.filter((p) => p.origin !== 'manual');
  const sev = await q<{ severity: string; n: string }>("SELECT severity, count(*) AS n FROM findings WHERE host_id=$1 AND status='open' GROUP BY severity", [id]);
  const eco = await q<{ ecosystem: string; n: string }>("SELECT ecosystem, count(*) AS n FROM host_packages WHERE host_id=$1 AND ecosystem <> 'node-engine' GROUP BY ecosystem ORDER BY 2 DESC", [id]);
  const by = Object.fromEntries(sev.map((r) => [r.severity, r.n]));
  const kevN = Number((await q<{ n: string }>("SELECT count(*) AS n FROM findings WHERE host_id=$1 AND status='open' AND kev", [id]))[0].n);
  // OS (host-wide) KEV/critical, with a direct link to the OS remediation task (dnf/apt prompt).
  const osRow = (await q<{ kev: string; crit: string; sid: number | null }>("SELECT count(*) FILTER (WHERE kev) AS kev, count(*) FILTER (WHERE NOT kev AND severity='critical') AS crit, (SELECT id FROM systems s WHERE s.host_id=$1 AND s.root='__os__') AS sid FROM findings WHERE host_id=$1 AND status='open' AND '__os__' = ANY(systems)", [id]))[0];
  // OS findings split by fix method (kernel = reboot; the rest = package/bulk update) for the unit cards.
  const osSplit = await q<{ kind: string; kev: string; crit: string; hi: string; total: string }>(
    `SELECT CASE WHEN pkg ~ '^(linux|kernel)([-.]|$)' THEN 'kernel' ELSE 'other' END AS kind,
            count(*) FILTER (WHERE kev) AS kev, count(*) FILTER (WHERE NOT kev AND severity='critical') AS crit,
            count(*) FILTER (WHERE NOT kev AND severity='high') AS hi, count(*) AS total
     FROM findings WHERE host_id=$1 AND status='open' AND '__os__' = ANY(systems) GROUP BY 1`, [id]);
  const osK = osSplit.find((r) => r.kind === 'kernel');
  const osO = osSplit.find((r) => r.kind === 'other');
  const osHref = osRow.sid ? `/systems/${osRow.sid}` : `/hosts/${h.id}`;
  // Actionable-now banner: OS findings whose fix is released ("上げれば直る"), surfaced right after a
  // collection so a freshly-published patch/kernel update is obvious. watch_cves matches are highlighted.
  const fixAvail = Number((await q<{ n: string }>("SELECT count(*) AS n FROM host_os_status WHERE host_id=$1 AND status='released'", [id]))[0].n);
  const watchFixAvail = Number((await q<{ n: string }>("SELECT count(*) AS n FROM host_os_status s JOIN watch_cves w ON w.cve=s.vuln_id WHERE s.host_id=$1 AND s.status='released'", [id]))[0].n);
  // Per-unit (system_root) daily severity series — for the unit-card sparklines and their enlarge overlay.
  const unitSeries = await q<{ root: string; day: string; kev: string; critical: string; high: string; medium: string; low: string }>(
    `SELECT system_root AS root, to_char(day, 'YYYY-MM-DD') AS day, sum(kev) AS kev, sum(critical) AS critical, sum(high) AS high, sum(medium) AS medium, sum(low) AS low
     FROM daily_snapshots WHERE host_id=$1 AND day > current_date - 90 GROUP BY system_root, day ORDER BY day`, [id]);
  const seriesByRoot = new Map<string, TrendPoint[]>();
  for (const r of unitSeries) seriesByRoot.set(r.root, [...(seriesByRoot.get(r.root) ?? []), { day: r.day, kev: Number(r.kev), critical: Number(r.critical), high: Number(r.high), medium: Number(r.medium), low: Number(r.low) }]);
  const osTrend = seriesByRoot.get('__os__');
  const ports = h.state.ports ?? [];

  return (
    <>
      <Breadcrumbs items={[CRUMB.home, CRUMB.assets, CRUMB.hosts, { label: h.name, mask: 'host' }]} />
      {fixAvail > 0 && (
        <Link href={osHref} className="flex flex-wrap items-center gap-2 rounded-md border border-green-500 bg-green-50 px-3 py-2 text-sm text-green-800 hover:bg-green-100 dark:bg-green-950 dark:text-green-200 dark:hover:bg-green-900">
          <span className="text-base">✅</span>
          <span><b>適用可能な修正が {fixAvail} 件</b>あります（上げれば直る）{watchFixAvail > 0 && <span className="ml-1 rounded bg-red-600 px-1.5 py-0.5 text-[11px] text-white">うち関心CVE {watchFixAvail}</span>}</span>
          <span className="ml-auto text-xs underline">対処へ →</span>
        </Link>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-xl font-semibold"><Masked kind="host">{h.name}</Masked></h1>
        {pull && <span className="rounded bg-indigo-600 px-2 py-0.5 text-xs text-white">プル型（SSH）</span>}
        {!pull && (
          <span className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs ${wsOnline ? 'bg-green-100 text-green-700 dark:bg-green-950 dark:text-green-200' : 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-300'}`} title="制御チャネル（リアルタイム収集）の接続状態">
            <span className={`h-2 w-2 rounded-full ${wsOnline ? 'bg-green-500' : 'bg-slate-400'}`} />{wsOnline ? 'オンライン' : 'オフライン'}
          </span>
        )}
        {h.disabled && <span className="rounded bg-slate-500 px-2 py-0.5 text-xs text-white">無効</span>}
      </div>
      <HostTabs id={id} />
      {pull && (
        <details className="rounded-md border border-line bg-bg p-3 text-sm">
          <summary className="cursor-pointer text-muted">このホストは<b className="text-fg">プル型（読み取り専用SSH）</b>です — 通常ホストとの対応範囲の違いを見る</summary>
          <p className="mt-2 text-xs text-muted">プル型のため、OSパッケージの脆弱性・未適用のOS更新・auditd・稼働サービス・ログイン可能アカウントは対象外の場合があります（下表）。OSパッケージは rpm/dpkg のある Linux なら対象、FreeBSD 等は対象外です。</p>
          <div className="mt-3"><HostTypeCompare /></div>
        </details>
      )}

      <Card title="ホスト情報">
        <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-sm sm:grid-cols-[auto_1fr_auto_1fr]">
          <dt className="text-muted">ホスト名</dt><dd className="break-all"><Masked kind="addr">{h.hostname}</Masked></dd>
          <dt className="text-muted">OS</dt><dd>{h.os_name} {h.os_version} ({h.arch})</dd>
          <dt className="text-muted">カーネル</dt><dd className="break-all">{h.kernel}</dd>
          <dt className="text-muted">エージェント</dt><dd>{h.agent_version}</dd>
          <dt className="text-muted">登録日</dt><dd>{new Date(h.enrolled_at).toISOString().slice(0, 10)}</dd>
          <dt className="text-muted">最終報告</dt><dd>{ago(h.last_seen_at)}</dd>
        </dl>
      </Card>

      <Card title="このホストの脆弱性の推移（90日・深刻度別の積み上げ）" right={<Link href={`/hosts/${h.id}/history`} className="text-xs text-accent">対処の記録</Link>}>
        <TrendChart points={hPts} resolvedTotal={Number(hResolved)} />
      </Card>

      <section className="space-y-3">
        <h2 className="text-sm font-semibold">対応ユニット（直し方ごと）— プロンプトをコピーして実施 → 収集で確認</h2>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <UnitCard icon="🧩" title="カーネル" sparkTitle="カーネル" sub="要再起動・計画実行" kev={Number(osK?.kev ?? 0)} crit={Number(osK?.crit ?? 0)} high={Number(osK?.hi ?? 0)} total={Number(osK?.total ?? 0)} href={osHref} trend={osTrend} />
          <UnitCard icon="📦" title="カーネル以外のOS" sparkTitle="カーネル以外のOS" sub="一括更新・サービス再起動のみ" kev={Number(osO?.kev ?? 0)} crit={Number(osO?.crit ?? 0)} high={Number(osO?.hi ?? 0)} total={Number(osO?.total ?? 0)} href={osHref} trend={osTrend} />
          {registered.map((p) => (
            <UnitCard key={p.id} icon="🧪" title={<Masked kind="system">{p.name}</Masked>} sub={p.stack || 'プロジェクト環境'}
              kev={Number(p.k)} crit={Number(p.c)} high={Number(p.hi)} total={Number(p.total)} href={`/systems/${p.id}`} trend={seriesByRoot.get(p.root)}
              badge={<span className="flex items-center gap-1"><StackBadge stack={p.stack} version={p.stack_version} />{p.exposure === 'public' ? <span className="rounded bg-red-100 px-1.5 text-[11px] text-red-700 dark:bg-red-950 dark:text-red-200">{EXPOSURE.public}</span> : p.ignored ? <span className="rounded bg-slate-500 px-1.5 text-[11px] text-white">除外中</span> : null}</span>} />
          ))}
        </div>
        {registered.length === 0 && candidates.length > 0 && (
          <p className="text-xs text-muted">⚠ 未登録の候補が {candidates.length} 件あります。<Link href={`/hosts/${h.id}/settings`} className="text-accent">⚙️ 設定 → プロジェクトの登録</Link>で登録すると、ここにユニットとして並びます。</p>
        )}
        {registered.length === 0 && candidates.length === 0 && Number(osRow.kev) + Number(osRow.crit) + Number(osO?.total ?? 0) + Number(osK?.total ?? 0) === 0 && (
          <p className="text-xs text-muted">未対応の脆弱性はありません。</p>
        )}
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="未対応の脆弱性">
          {registered.length === 0 && candidates.length > 0 && (
            <div className="mb-3 rounded-md border border-orange-400 bg-orange-50 px-3 py-2 text-xs text-orange-900 dark:bg-orange-950 dark:text-orange-100">
              ⚠ 評価は<b>登録済みプロジェクトだけ</b>に行います。このホストは未登録の候補が{candidates.length}件あり、<b>まだ評価されていません</b>。<Link href={`/hosts/${h.id}/settings`} className="text-accent">⚙️ 設定</Link>から登録すると、依存パッケージの脆弱性がここに表示されます。
            </div>
          )}
          <div className="flex flex-wrap gap-4 text-sm">
            <Link href={`/findings?host=${h.id}&kev=1`} className={kevN ? 'font-semibold text-red-600' : ''}>KEV {kevN}</Link>
            <Link href={`/findings?host=${h.id}&severity=critical`} className="flex items-center gap-1"><Sev s="critical" /> {by.critical ?? 0}</Link>
            {['high', 'medium', 'low', 'unknown'].map((s) => (
              <Link key={s} href={`/findings?host=${h.id}&severity=${s}`} className="flex items-center gap-1"><Sev s={s} /> {by[s] ?? 0}</Link>
            ))}
          </div>
          <h3 className="mt-4 mb-1 text-xs font-semibold text-muted">インベントリ（パッケージ数）</h3>
          <ul className="text-sm">{eco.map((e) => <li key={e.ecosystem}>{e.ecosystem}: {e.n}</li>)}</ul>
          <Link href={`/sbom?host=${h.id}`} className="mt-2 inline-block text-xs text-accent">SBOM を開く →</Link>
        </Card>

        <Card title="ファイル改ざん検知（AIDE相当）" right={<Link href={`/integrity?host=${h.id}`} className="text-xs text-accent">詳細</Link>}>
          {fileBase === 0 ? (
            <p className="text-sm text-muted">{pull
              ? '「⚙️ 設定」で監視ディレクトリを設定すると、次回の収集でベースラインを確定します（未設定だと SSH鍵・crontab のみ監視）。'
              : <>まだベースラインがありません。エージェントが有効なら、次回の報告で確定します（ホスト側で <code>minisoc2-agent config --aide off</code> なら無効）。</>}</p>
          ) : (
            <>
              <p className="text-sm">
                <b>{fileBase.toLocaleString()}</b> ファイルを監視中
                {h.file_baseline_at && <span className="text-muted"> ・ ベースライン確定 {new Date(h.file_baseline_at).toISOString().slice(0, 10)}</span>}
              </p>
              {fileChanges.length > 0 ? (
                <ul className="mt-2 divide-y divide-border text-sm">
                  {fileChanges.map((e, i) => (
                    <li key={i} className="flex items-center gap-2 py-1.5">
                      {e.important && <span className="rounded bg-red-600 px-1.5 text-xs text-white">重要</span>}
                      <span className="min-w-0 flex-1 truncate"><MaskFree>{e.title}</MaskFree></span>
                      <span className="whitespace-nowrap text-xs text-muted">{ago(e.created_at)}</span>
                    </li>
                  ))}
                </ul>
              ) : <p className="mt-2 text-sm text-muted">ベースライン確定後、変化は検出されていません。</p>}
            </>
          )}
        </Card>

        {!pull && (
          <Card title={`待受ポート（${ports.length}）`}>
            <p className="mb-2 text-xs text-muted">このホストで外部からの接続を待ち受けているポートです。身に覚えのないポートは侵入やバックドアの兆候になります。</p>
            <div className="max-h-72 overflow-y-auto">
              <table className="tbl"><thead><tr><th>プロトコル</th><th>アドレス</th><th>ポート</th></tr></thead><tbody>
                {ports.map((p) => <tr key={`${p.proto}${p.addr}${p.port}`}><td>{p.proto}</td><td className="font-mono text-xs">{['0.0.0.0', '127.0.0.1', '::', '::1', '*', '[::]'].includes(p.addr) ? p.addr : <Masked kind="addr">{p.addr}</Masked>}</td><td>{p.port}</td></tr>)}
              </tbody></table>
            </div>
            <p className="mt-2 text-xs text-muted">ログイン可能なアカウント： {(h.state.users ?? []).length ? <Masked kind="generic">{(h.state.users ?? []).join(', ')}</Masked> : '-'}</p>
          </Card>
        )}
      </div>
    </>
  );
}
