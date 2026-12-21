import Link from 'next/link';
import { notFound } from 'next/navigation';
import { Masked, MaskFree } from '@/components/Mask';
import { Card, Sev, ago } from '@/components/ui';
import { HostTypeCompare } from '@/components/HostTypeCompare';
import { HostTabs } from '@/components/HostTabs';
import { q, q1 } from '@/lib/db';
import type { HostState } from '@/lib/payload';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import { TrendChart } from '@/components/TrendChart';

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
  const ports = h.state.ports ?? [];
  // Per-host THREAT summary: one open-count per 脅威 category, each linking to that tab filtered to this host,
  // so the host page is a single-host overview across both 資産 and 脅威.
  const vulnHot = Number((await q<{ n: string }>("SELECT count(*) AS n FROM findings WHERE host_id=$1 AND status='open' AND (kev OR severity IN ('critical','high'))", [id]))[0].n);
  const fileUnacked = Number((await q<{ n: string }>("SELECT count(*) AS n FROM host_file_day WHERE host_id=$1 AND sev='critical' AND acked_at IS NULL AND day > current_date - 30", [id]))[0].n);
  const ak = Object.fromEntries((await q<{ kind: string; n: string }>("SELECT kind, count(*) AS n FROM alerts WHERE host_id=$1 AND status='open' GROUP BY kind", [id])).map((r) => [r.kind, Number(r.n)]));
  const akOther = ['state', 'agent', 'baseline', 'disk', 'scan', 'stale', 'feed'].reduce((s, k) => s + (ak[k] ?? 0), 0);
  const threatTiles: { label: string; n: number; href: string }[] = [
    { label: '脆弱性（KEV/緊急/高）', n: vulnHot, href: `/findings?host=${h.id}` },
    { label: 'ファイル改ざん', n: fileUnacked, href: `/integrity?host=${h.id}` },
    { label: 'ログ異常', n: ak.log ?? 0, href: `/logs?host=${h.id}` },
    { label: '不審な通信先', n: ak.netconn ?? 0, href: `/netconn?host=${h.id}` },
    { label: '相関インシデント', n: ak.incident ?? 0, href: `/incidents?host=${h.id}` },
    { label: '不審なプロセス', n: ak.proc ?? 0, href: `/processes?host=${h.id}` },
    { label: '暗号・証明書', n: ak.crypto ?? 0, href: `/alerts?host=${h.id}` },
    { label: 'その他アラート', n: akOther, href: `/alerts?host=${h.id}` },
  ];

  return (
    <>
      <Breadcrumbs items={[CRUMB.home, CRUMB.assets, CRUMB.hosts, { label: h.name, mask: 'host' }]} />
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

      <Card title="脅威の検知状況（このホスト）">
        <p className="mb-3 text-xs text-muted">このホスト1台の未対応の検知を種別ごとに集約しています。件数を押すと、その種別の画面をこのホストで絞り込んで開きます。</p>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {threatTiles.map((t) => (
            <Link key={t.label} href={t.href} className={`flex flex-col gap-0.5 rounded-lg border p-3 ${t.n > 0 ? 'border-red-300 bg-red-50 hover:bg-red-100 dark:border-red-900 dark:bg-red-950/40' : 'border-line bg-bg hover:bg-panel'}`}>
              <span className="text-xs text-muted">{t.label}</span>
              <span className={`text-xl font-bold tabular-nums ${t.n > 0 ? 'text-red-600' : 'text-muted'}`}>{t.n}</span>
            </Link>
          ))}
        </div>
      </Card>

      <Card title="このホストの脆弱性の推移（90日・深刻度別の積み上げ）" right={<Link href={`/hosts/${h.id}/history`} className="text-xs text-accent">対処の記録</Link>}>
        <TrendChart points={hPts} resolvedTotal={Number(hResolved)} />
      </Card>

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
