import Link from 'next/link';
import { notFound } from 'next/navigation';
import { Masked } from '@/components/Mask';
import { Card, ago } from '@/components/ui';
import { HostTypeCompare } from '@/components/HostTypeCompare';
import { HostTabs } from '@/components/HostTabs';
import { q, q1 } from '@/lib/db';
import { hostThreatCounts } from '@/lib/navcounts';
import { hostRuntimes } from '@/lib/runtime';
import { getPolicy } from '@/lib/settings';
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
  // Per-host THREAT summary. Each tile uses the SAME definition as the 脅威 sub-tab it links to (host-scoped),
  // so the number equals what the destination screen shows when filtered to this host. 脆弱性 = KEV・緊急
  // (not 高), ログ = last 24h, etc. Process/crypto/health signals are inside the アラート tile (IMPORTANT_ALERT).
  const tc = await hostThreatCounts(h.id);
  const threatTiles: { label: string; n: number; href: string }[] = [
    { label: '脆弱性（KEV・緊急）', n: tc.vuln, href: `/findings/list?host=${h.id}` },
    { label: 'ログ異常（24時間）', n: tc.logThreat, href: `/logs?host=${h.id}` },
    { label: '不審な通信先', n: tc.netconn, href: `/netconn?host=${h.id}` },
    { label: '相関インシデント', n: tc.incident, href: `/incidents?host=${h.id}` },
    { label: 'アラート（プロセス・暗号・健全性 等）', n: tc.detectAlerts, href: `/alerts?host=${h.id}` },
    { label: 'ファイル改ざん（未確認重大）', n: tc.fileChange, href: `/integrity?host=${h.id}` },
  ];
  // 稼働状況（リソース健全性）: latest system resources + storage, summarised from the processes/storage data.
  const sys = (await q<{ mem_used_mb: number; mem_total_mb: number; swap_used_mb: number; swap_total_mb: number; ncpu: number }>(
    'SELECT mem_used_mb, mem_total_mb, swap_used_mb, swap_total_mb, ncpu FROM host_sys WHERE host_id=$1 ORDER BY scanned_at DESC LIMIT 1', [id]))[0];
  const procAgg = (await q<{ n: string; maxcpu: number }>(
    'SELECT count(*) AS n, COALESCE(max(cpu),0) AS maxcpu FROM host_proc WHERE host_id=$1 AND scanned_at=(SELECT max(scanned_at) FROM host_proc WHERE host_id=$1)', [id]))[0];
  const disk = (await q<{ mount: string; pct: number; avail_gb: number }>(
    'SELECT mount, round(used_kb*100.0/NULLIF(total_kb,0))::int AS pct, round(avail_kb/1048576.0,1)::float8 AS avail_gb FROM host_disk WHERE host_id=$1 AND total_kb>0 ORDER BY used_kb*1.0/NULLIF(total_kb,0) DESC LIMIT 1', [id]))[0];
  const policy = await getPolicy();
  const diskThreshold = Math.min(99, Math.max(50, policy.diskUsageAlertPercent || 90));
  // サーバーソフト（ランタイム）一覧 — EOL/最新未満/対処不要の状態付き。ホスト起点でソフトページへ辿れる導線。
  const runtimeDisabled = new Set(policy.runtimeDisabled ?? []);
  const runtimes = (await hostRuntimes(h.id)).filter((r) => !runtimeDisabled.has(r.product));
  const gb = (mb: number) => (mb / 1024).toFixed(1);
  const memPct = sys && sys.mem_total_mb ? Math.round((sys.mem_used_mb / sys.mem_total_mb) * 100) : null;
  const swapPct = sys && sys.swap_total_mb ? Math.round((sys.swap_used_mb / sys.swap_total_mb) * 100) : null;
  const procMaxCpu = Math.round(Number(procAgg?.maxcpu ?? 0));
  type ResTile = { label: string; value: string; sub?: string; tone: 'red' | 'amber' | 'ok' | 'muted'; href: string };
  const resTiles: ResTile[] = [
    { label: 'メモリ', value: memPct != null ? `${memPct}%` : '—', sub: sys ? `${gb(sys.mem_used_mb)} / ${gb(sys.mem_total_mb)} GB` : '未対応のエージェント', tone: memPct == null ? 'muted' : memPct >= 90 ? 'red' : 'ok', href: `/processes?host=${h.id}` },
    { label: 'スワップ', value: sys && sys.swap_total_mb ? `${swapPct}%` : (sys ? 'なし' : '—'), sub: sys && sys.swap_total_mb ? `${gb(sys.swap_used_mb)} / ${gb(sys.swap_total_mb)} GB` : undefined, tone: !sys ? 'muted' : sys.swap_total_mb && sys.swap_used_mb > 0 ? 'amber' : 'ok', href: `/processes?host=${h.id}` },
    { label: 'CPU', value: sys ? `${sys.ncpu} コア` : '—', sub: `上位プロセス ${procMaxCpu}%`, tone: procMaxCpu >= 90 ? 'red' : 'ok', href: `/processes?host=${h.id}` },
    { label: 'プロセス数', value: procAgg ? Number(procAgg.n).toLocaleString() : '—', tone: 'ok', href: `/processes?host=${h.id}` },
    { label: 'ストレージ（最逼迫）', value: disk ? `${disk.mount} ${disk.pct}%` : '—', sub: disk ? `空き ${disk.avail_gb} GB` : '収集待ち', tone: !disk ? 'muted' : disk.pct >= diskThreshold ? 'red' : 'ok', href: `/storage?host=${h.id}` },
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
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
          {threatTiles.map((t) => (
            <Link key={t.label} href={t.href} className={`flex flex-col gap-0.5 rounded-lg border p-3 ${t.n > 0 ? 'border-red-300 bg-red-50 hover:bg-red-100 dark:border-red-900 dark:bg-red-950/40' : 'border-line bg-bg hover:bg-panel'}`}>
              <span className="text-xs text-muted">{t.label}</span>
              <span className={`text-xl font-bold tabular-nums ${t.n > 0 ? 'text-red-600' : 'text-muted'}`}>{t.n}</span>
            </Link>
          ))}
        </div>
      </Card>

      <Card title="稼働状況（リソース）">
        <p className="mb-3 text-xs text-muted">このホストの資源の健全性です（直近の収集時点）。詰まり・満杯の兆候を一目で確認できます。押すと詳細（プロセス／ストレージ）を開きます。</p>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
          {resTiles.map((t) => {
            const cls = t.tone === 'red' ? 'border-red-300 bg-red-50 dark:border-red-900 dark:bg-red-950/40' : t.tone === 'amber' ? 'border-orange-300 bg-orange-50 dark:border-orange-900 dark:bg-orange-950/40' : 'border-line bg-bg hover:bg-panel';
            const vcls = t.tone === 'red' ? 'text-red-600' : t.tone === 'amber' ? 'text-orange-600' : t.tone === 'muted' ? 'text-muted' : 'text-fg';
            return (
              <Link key={t.label} href={t.href} className={`flex flex-col gap-0.5 rounded-lg border p-3 hover:opacity-90 ${cls}`}>
                <span className="text-xs text-muted">{t.label}</span>
                <span className={`text-lg font-bold tabular-nums ${vcls}`}>{t.value}</span>
                {t.sub && <span className="text-[11px] text-muted">{t.sub}</span>}
              </Link>
            );
          })}
        </div>
      </Card>

      {runtimes.length > 0 && (
        <Card title="サーバーソフト（ランタイム・Web/DB）">
          <p className="mb-3 text-xs text-muted">このホストで検出した PHP / Python / DB / Web サーバー等の版です。EOL（サポート終了）や最新未満は押すと詳細・更新手順・「対処不要」の登録/解除を開けます。</p>
          <ul className="divide-y divide-line text-sm">
            {runtimes.map((r) => (
              <li key={r.name} className="flex flex-wrap items-center gap-2 py-2">
                <Link href={`/hosts/${h.id}/software/${r.product}`} className="font-medium text-accent">{r.name} {r.version}</Link>
                {r.kind && <span className="rounded bg-bg px-1.5 py-0.5 text-[10px] text-muted">{r.kind}</span>}
                {r.acked && (r.status === 'eol' || r.status === 'outdated') && <span title="対処不要として登録済み。上流のEOL/最新未満という事実は表示を続けますが、脆弱性の件数・アラートからは除外されています。" className="rounded bg-bg px-1.5 py-0.5 text-[10px] text-muted">{r.status === 'eol' ? 'EOL' : `最新 ${r.latest} 未満`}（対処不要・登録済）</span>}
                {!r.acked && r.status === 'eol' && <span className="rounded bg-red-600 px-1.5 py-0.5 text-[10px] text-white">EOL（サポート終了）</span>}
                {r.status === 'distro-eol' && <span title={`上流（本家）の ${r.name} ${r.cycle} 系列は最新版未満またはEOLですが、${r.maintainedBy} が上流版番号を据え置いたままセキュリティ修正をバックポートして保守継続中（〜${r.distroEol}）。実CVEはOSアドバイザリ（USN/ALAS）経由で別途検知します。`} className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">{r.maintainedBy}が保守中（バックポート・〜{r.distroEol}）</span>}
                {!r.acked && r.status === 'outdated' && (r.severity === 'critical'
                  ? <span title={`最新 ${r.latest} は公式にセキュリティリリースとされています。未適用の修正があるため緊急です。`} className="rounded bg-red-600 px-1.5 py-0.5 text-[10px] text-white">最新 {r.latest} 未満（セキュリティ）</span>
                  : <span title={`新しい版 ${r.latest} が出ています（衛生情報。これ自体はCVE確証ではありません）。`} className="rounded bg-orange-100 px-1.5 py-0.5 text-[10px] text-orange-800 dark:bg-orange-950 dark:text-orange-200">最新 {r.latest} 未満</span>)}
                {r.status === 'ok' && <span className="text-[11px] text-green-600">最新</span>}
                {r.status === 'unknown' && <span className="text-[11px] text-muted" title="このバージョンのサポート期限/最新リリース情報をまだ取得できていません（フィード反映待ち）。危険という意味ではありません。">取得待ち</span>}
              </li>
            ))}
          </ul>
        </Card>
      )}

      <Card title="このホストの脆弱性の推移（90日・深刻度別の積み上げ）" right={<Link href={`/hosts/${h.id}/history`} className="text-xs text-accent">対処の記録</Link>}>
        <TrendChart points={hPts} resolvedTotal={Number(hResolved)} />
      </Card>

    </>
  );
}
