import Link from 'next/link';
import { Masked, MaskFree } from '@/components/Mask';
import { TrendChart } from '@/components/TrendChart';
import { Card, SEV_LABEL, ago } from '@/components/ui';
import { FleetOps } from '@/components/FleetOps';
import { q } from '@/lib/db';
import { getMail, getPolicy, getSetting } from '@/lib/settings';
import { sevInSql } from '@/lib/severity';
import { EXPOSURE } from '@/lib/systemmeta';
import { listTasks, openDetections } from '@/lib/tasks';
import { feedOverview } from '@/lib/feedcatalog';
import { BUCKET_LABEL } from '@/lib/risk';
import { dismissOnboarding } from './actions';

// Home: the state of things in 30 seconds. Only KEV / critical / detections are surfaced.
export default async function Home() {
  const policy = await getPolicy();
  const [t] = await q<{ kev: string; critical: string; actionable: string; nofix: string; stale: string; hosts: string; exposed: string; logthreat: string; filechange: string }>(
    `SELECT (SELECT count(*) FROM findings WHERE status='open' AND kev) AS kev,
            (SELECT count(*) FROM findings WHERE status='open' AND NOT kev AND severity IN (${sevInSql(policy.screenLevel)})) AS critical,
            -- Of the screened (KEV・緊急以上) findings: how many can be acted on now (a fix exists) vs are
            -- still waiting on the vendor (no released fix). Lets the home split "対応可能" from "監視のみ".
            (SELECT count(*) FROM findings WHERE status='open' AND (kev OR severity IN (${sevInSql(policy.screenLevel)})) AND fixed <> '') AS actionable,
            (SELECT count(*) FROM findings WHERE status='open' AND (kev OR severity IN (${sevInSql(policy.screenLevel)})) AND fixed = '') AS nofix,
            (SELECT count(*) FROM hosts WHERE stale_alerted AND NOT disabled) AS stale,
            (SELECT count(*) FROM hosts WHERE NOT disabled) AS hosts,
            (SELECT count(*) FROM systems WHERE exposure <> 'unknown') AS exposed,
            (SELECT count(*) FROM alerts WHERE kind='log' AND status='open' AND created_at > now() - interval '24 hours') AS logthreat,
            -- File integrity shown as the latest daily snapshot's day-over-day diff (max 1 day), details on /integrity.
            (SELECT count(*) FROM host_file_day WHERE day > current_date - 30 AND sev='critical' AND acked_at IS NULL) AS filechange`,
  );
  // Per-host connectivity for the ホスト接続 card: live (control channel up now), batch (reporting on
  // schedule — includes pull hosts, which never hold a WS), or stale (stopped / overdue beyond staleHours).
  const conn = await q<{ id: string; name: string; kind: string; state: 'live' | 'batch' | 'stale'; last_seen_at: Date | null }>(
    `SELECT id, name, kind, last_seen_at,
       CASE WHEN stale_alerted OR last_seen_at IS NULL OR last_seen_at < now() - ($1 || ' hours')::interval THEN 'stale'
            WHEN ws_seen_at IS NOT NULL AND ws_seen_at > now() - interval '75 seconds' THEN 'live'
            ELSE 'batch' END AS state
     FROM hosts WHERE NOT disabled ORDER BY name`, [String(policy.staleHours)]);
  const connUp = conn.filter((h) => h.state !== 'stale').length;
  const staleHosts = conn.filter((h) => h.state === 'stale');
  const DOT: Record<string, string> = { live: 'bg-emerald-500', batch: 'bg-sky-500', stale: 'bg-red-500' };
  const STATE_LABEL: Record<string, string> = { live: 'ライブ接続', batch: '報告中', stale: '報告停止' };

  const tasks = (await listTasks()).filter((x) => x.status !== 'hold' || x.overdue);
  const det = await openDetections(5);
  // Exclusion reviews whose review date has arrived (previously only on the removed /actions page).
  const reviews = await q<{ id: number; system_id: number; pattern: string; name: string; host: string; review: string }>(
    `SELECT e.id, e.system_id, e.pattern, s.name, h.name AS host, to_char(e.review_date, 'YYYY-MM-DD') AS review
     FROM system_excludes e JOIN systems s ON s.id=e.system_id JOIN hosts h ON h.id=s.host_id
     WHERE e.review_date IS NOT NULL AND e.review_date <= current_date ORDER BY e.review_date`,
  );
  const trend = await q<{ day: string; kev: string; critical: string; high: string; medium: string; low: string }>(
    `SELECT to_char(day, 'YYYY-MM-DD') AS day, sum(kev) AS kev, sum(critical) AS critical, sum(high) AS high, sum(medium) AS medium, sum(low) AS low FROM daily_snapshots ds
     WHERE day > current_date - 90 AND NOT EXISTS (SELECT 1 FROM systems s WHERE s.host_id=ds.host_id AND s.root=ds.system_root AND s.ignored)
     GROUP BY day ORDER BY day`,
  );
  // live "today" point: current open counts by severity (the snapshot for today isn't written until the
  // daily job runs, so overlay the live value so the chart reaches "now").
  const [liveNow] = await q<{ kev: string; critical: string; high: string; medium: string; low: string }>(
    `SELECT count(*) FILTER (WHERE kev) AS kev, count(*) FILTER (WHERE NOT kev AND severity='critical') AS critical,
            count(*) FILTER (WHERE NOT kev AND severity='high') AS high, count(*) FILTER (WHERE severity='medium') AS medium,
            count(*) FILTER (WHERE severity='low') AS low FROM findings WHERE status='open'`,
  );
  const [{ resolved: resolvedTotal }] = await q<{ resolved: string }>("SELECT count(*) AS resolved FROM findings WHERE status='resolved'");
  const today = new Date().toISOString().slice(0, 10);
  const trendPts = trend.map((r) => ({ day: r.day, kev: Number(r.kev), critical: Number(r.critical), high: Number(r.high), medium: Number(r.medium), low: Number(r.low) }));
  if (!trendPts.length || trendPts[trendPts.length - 1].day !== today) {
    trendPts.push({ day: today, kev: Number(liveNow.kev), critical: Number(liveNow.critical), high: Number(liveNow.high), medium: Number(liveNow.medium), low: Number(liveNow.low), live: true } as (typeof trendPts)[number] & { live: boolean });
  }
  // 下段左: vulnerability feeds, most-recently-fetched first (null last_success = 未取得, sorts last).
  const feeds = (await feedOverview())
    .sort((a, b) => (b.lastIngest ? b.lastIngest.getTime() : 0) - (a.lastIngest ? a.lastIngest.getTime() : 0))
    .slice(0, 8);
  // 下段右: the LATEST collection per host (one row each), newest first — not every recent report.
  const recentReports = (await q<{ host: string; kind: string; received_at: Date; package_count: number; errs: number | null }>(
    `SELECT DISTINCT ON (r.host_id) h.name AS host, h.kind, r.received_at, r.package_count, jsonb_array_length(r.errors) AS errs
     FROM reports r JOIN hosts h ON h.id=r.host_id WHERE NOT h.disabled
     ORDER BY r.host_id, r.received_at DESC`))
    .sort((a, b) => b.received_at.getTime() - a.received_at.getTime());
  const DAY_MS = 86400_000;
  const mail = await getMail();
  const onboarding = await getSetting<{ dismissed: boolean }>('onboarding', { dismissed: false });
  const steps = [
    { done: mail.enabled, label: 'メール通知を設定する', href: '/settings' },
    { done: Number(t.hosts) > 0, label: '最初のホストを追加する', href: '/enroll' },
    { done: Number(t.exposed) > 0, label: '外部に公開しているシステムの「公開区分」を設定する', href: '/findings' },
  ];
  const showOnboarding = !onboarding.dismissed && steps.some((s) => !s.done);
  const nKev = Number(t.kev), nCrit = Number(t.critical), nStale = Number(t.stale);
  const nFix = Number(t.actionable), nNoFix = Number(t.nofix);
  const nLog = Number(t.logthreat), nFile = Number(t.filechange);

  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="mr-auto text-xl font-semibold">ホーム</h1>
        <FleetOps />
      </div>
      {showOnboarding && (
        <Card title="はじめに" right={<form action={dismissOnboarding}><button className="text-xs text-muted">閉じる</button></form>}>
          <ol className="space-y-2 text-sm">
            {steps.map((s, i) => (
              <li key={i} className="flex items-center gap-2">
                <span>{s.done ? '✅' : '⬜'}</span>
                {s.done ? <span className="text-muted line-through">{s.label}</span> : <Link href={s.href} className="text-accent">{s.label}</Link>}
              </li>
            ))}
          </ol>
        </Card>
      )}

      {(tasks.length > 0 || det.length > 0) && (
        <Card title="今日やる（優先度順：KEV → 公開露出 → 緊急）" right={<Link href="/findings/list" className="text-xs text-accent">未対応の脆弱性をすべて見る</Link>}>
          <ul className="divide-y divide-line">
            {det.map((d) => (
              <li key={d.id} className="py-2 text-sm"><Link href="/alerts" className="block"><span className="mr-1">⚠</span><MaskFree>{d.title}</MaskFree></Link></li>
            ))}
            {tasks.slice(0, 3).map((x) => (
              <li key={x.key} className="py-2">
                <Link href={x.systemId ? `/systems/${x.systemId}` : `/hosts/${x.hostId}`} className="flex flex-wrap items-center gap-2">
                  <span className={`rounded px-1.5 py-0.5 text-[10px] ${x.bucket === 'act' ? 'bg-red-600 text-white' : x.bucket === 'attend' ? 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-200' : 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-300'}`}>{BUCKET_LABEL[x.bucket]}</span>
                  <span className="font-medium text-accent"><Masked kind="host">{x.host}</Masked>{x.root === '__os__' ? ' OS' : <>／<Masked kind="system">{x.name}</Masked></>}</span>
                  {x.exposure === 'public' && <span className="rounded bg-red-100 px-1.5 py-0.5 text-[11px] text-red-700 dark:bg-red-950 dark:text-red-200">{EXPOSURE.public}</span>}
                  {x.epss != null && <span className="text-[11px] text-muted">EPSS {Math.round(x.epss * 100)}%</span>}
                  <span className="ml-auto text-sm">{x.kev ? <b className="text-red-600">KEV {x.kev}</b> : null}{x.kev && x.critical ? '・' : ''}{x.critical ? <span className="text-orange-600">緊急 {x.critical}</span> : null}</span>
                  {x.protects.length > 0 && <span className="w-full break-words pl-7 text-xs text-muted">守る：{x.protects.slice(0, 3).map((p, i) => <span key={i}>{i > 0 ? '、' : ''}{p.systemId ? <Masked kind="system">{p.name}</Masked> : p.name}</span>)}{x.protects.length > 3 ? ` ほか${x.protects.length - 3}` : ''}</span>}
                </Link>
              </li>
            ))}
            {tasks.length > 3 && <li className="py-2 text-sm"><Link href="/findings/list" className="text-accent">ほか {tasks.length - 3}件の対応（未対応の脆弱性）→</Link></li>}
          </ul>
          <p className="mt-2 text-xs text-muted">各行をタップすると、その対象のページ（CVEを選んで Claude Code 用プロンプトを生成）へ移動します。</p>
        </Card>
      )}

      {reviews.length > 0 && (
        <Card title={`除外の見直し（期限到来 ${reviews.length}件）`}>
          <ul className="divide-y divide-line text-sm">
            {reviews.map((r) => (
              <li key={r.id} className="py-2"><Link href={`/systems/${r.system_id}`} className="text-accent"><Masked kind="host">{r.host}</Masked>／<Masked kind="system">{r.name}</Masked></Link>：<span className="font-mono">{r.pattern}</span><span className="ml-2 text-xs text-muted">期限 {r.review}</span></li>
            ))}
          </ul>
        </Card>
      )}

      {nKev + nCrit + nStale + nLog + nFile === 0 ? (
        <Card><p className="text-lg">🟢 KEV・緊急の未対応、ログ脅威、監視ファイルの重要な変化、報告停止はありません（全{t.hosts}台）。</p></Card>
      ) : (
        <div className="grid grid-cols-2 items-stretch gap-3 lg:grid-cols-4">
          {/* 脆弱性: 対応可能（パッチあり）を主役に、パッチ未提供を補足で併記。各行から該当フィルタへ。 */}
          <div className="flex h-full flex-col rounded-lg border border-line bg-panel p-4">
            <div className="text-xs text-muted">脆弱性（KEV・{SEV_LABEL[policy.screenLevel]}以上）</div>
            <Link href="/findings/list?fix=has" className="mt-1 flex items-baseline gap-2">
              <span className={`text-2xl font-semibold ${nFix ? 'text-red-600' : 'text-muted'}`}>{nFix || '—'}</span>
              <span className="text-xs text-muted">対応可能（パッチあり）</span>
            </Link>
            <Link href="/findings/list?fix=none" className="mt-1 flex items-baseline gap-1 text-xs">
              <span className={`font-semibold ${nNoFix ? 'text-amber-600' : 'text-muted'}`}>＋{nNoFix}</span>
              <span className="text-muted">パッチ未提供（監視のみ）</span>
            </Link>
          </div>
          <Link href="/logs" className="flex h-full flex-col rounded-lg border border-line bg-panel p-4">
            <div className="text-xs text-muted">ログ脅威（24時間）</div>
            <div className={`mt-1 text-2xl font-semibold ${nLog ? 'text-orange-500' : 'text-muted'}`}>{nLog || '—'}</div>
          </Link>
          <Link href="/integrity" className="flex h-full flex-col rounded-lg border border-line bg-panel p-4">
            <div className="text-xs text-muted">ファイル変化（前日比・重要）</div>
            <div className={`mt-1 text-2xl font-semibold ${nFile ? 'text-red-600' : 'text-muted'}`}>{nFile || '—'}</div>
          </Link>
          {/* ホスト接続: 対象ホストが正しくつながっているかを一目で。ドット＝ホスト、色＝状態。停止があれば名前を明示。 */}
          <Link href="/findings" className="flex h-full flex-col rounded-lg border border-line bg-panel p-4">
            <div className="text-xs text-muted">ホスト接続</div>
            <div className="mt-1 flex items-baseline gap-1.5">
              <span className={`text-2xl font-semibold ${nStale ? 'text-orange-500' : 'text-emerald-600'}`}>{connUp}</span>
              <span className="text-sm text-muted">/ {conn.length} 接続中</span>
            </div>
            <div className="mt-2 flex flex-wrap gap-1">
              {conn.map((h) => (
                <span key={h.id} title={`${STATE_LABEL[h.state]}${h.last_seen_at ? `・報告 ${ago(h.last_seen_at)}` : ''}`}
                  className={`inline-block h-2.5 w-2.5 rounded-full ${DOT[h.state]}`} />
              ))}
            </div>
            {staleHosts.length > 0 ? (
              <div className="mt-auto pt-2 text-xs text-red-600">
                🔴 停止 {staleHosts.length}台：{staleHosts.slice(0, 3).map((h, i) => <span key={h.id}>{i > 0 ? '、' : ''}<Masked kind="host">{h.name}</Masked></span>)}{staleHosts.length > 3 ? ` ほか${staleHosts.length - 3}` : ''}
              </div>
            ) : (
              <div className="mt-auto pt-2 text-xs text-muted"><span className="mr-2"><span className="mr-1 inline-block h-2 w-2 rounded-full bg-emerald-500 align-middle" />ライブ</span><span><span className="mr-1 inline-block h-2 w-2 rounded-full bg-sky-500 align-middle" />報告中（プル含む）</span></div>
            )}
          </Link>
        </div>
      )}

      <Card title="脆弱性の推移（90日・深刻度別の積み上げ）" right={<Link href="/changes" className="text-xs text-accent">増減の履歴</Link>}>
        <TrendChart points={trendPts} resolvedTotal={Number(resolvedTotal)} />
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* 下段左: 脆弱性情報の取得履歴 — are we fetching the latest threat intel, and when? */}
        <Card title="脆弱性情報の最近の取得履歴" right={<Link href="/feeds" className="text-xs text-accent">取り込みデータ →</Link>}>
          <ul className="divide-y divide-line text-sm">
            {feeds.map((f) => {
              const stale = f.lastIngest ? (Date.now() - f.lastIngest.getTime() > 2 * DAY_MS) : false;
              return (
                <li key={f.key} className="flex items-center gap-2 py-2">
                  <span className="min-w-0 flex-1 truncate font-medium">{f.label}</span>
                  <span className="shrink-0 font-mono text-xs tabular-nums text-muted">{f.count ? f.count.toLocaleString() + '件' : '—'}</span>
                  <span className={`w-16 shrink-0 text-right text-xs ${stale ? 'text-amber-600' : 'text-muted'}`}>{f.lastIngest ? ago(f.lastIngest) : '未取得'}</span>
                  <span className={`h-2 w-2 shrink-0 rounded-full ${f.lastIngest ? (stale ? 'bg-amber-500' : 'bg-emerald-500') : 'bg-slate-400'}`} title={f.lastIngest ? (stale ? '取得が滞っています' : '取得成功') : '未取得'} />
                </li>
              );
            })}
          </ul>
        </Card>
        {/* 下段右: ホストからの収集履歴 — which hosts reported, when, and any collection errors? */}
        <Card title="ホストからの最近の収集履歴" right={<Link href="/findings" className="text-xs text-accent">ホスト →</Link>}>
          {recentReports.length === 0 ? <p className="text-sm text-muted">まだ収集履歴はありません。</p> : (
            <ul className="divide-y divide-line text-sm">
              {recentReports.map((r, i) => (
                <li key={i} className="flex items-center gap-2 py-2">
                  <span className="min-w-0 flex-1 truncate font-medium"><Masked kind="host">{r.host}</Masked>{r.kind === 'pull' && <span className="ml-1 rounded border border-line px-1 text-[10px] text-muted">プル</span>}</span>
                  <span className="shrink-0 font-mono text-xs tabular-nums text-muted">{r.package_count.toLocaleString()} pkg</span>
                  {Number(r.errs) > 0 && <span className="shrink-0 rounded-full bg-red-100 px-1.5 text-[10px] font-semibold text-red-700 dark:bg-red-950 dark:text-red-200" title="収集エラー">!{r.errs}</span>}
                  <span className="w-16 shrink-0 text-right text-xs text-muted">{ago(r.received_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}
