import Link from 'next/link';
import { Masked, MaskFree } from '@/components/Mask';
import { Timeline } from '@/components/Timeline';
import { TrendChart } from '@/components/TrendChart';
import { Card, Stat, SEV_LABEL } from '@/components/ui';
import { FleetOps } from '@/components/FleetOps';
import { q } from '@/lib/db';
import { getMail, getPolicy, getSetting } from '@/lib/settings';
import { sevInSql } from '@/lib/severity';
import { EXPOSURE } from '@/lib/systemmeta';
import { listTasks, openDetections } from '@/lib/tasks';
import { timeline } from '@/lib/timeline';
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
  const changes = await timeline({ days: 7, importantOnly: true });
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
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          {/* One tile: 対応可能（パッチあり）を主役に、パッチ未提供を補足で併記。各行から該当フィルタへ。 */}
          <div className="rounded-lg border border-line bg-panel p-4">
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
          <Stat label="ログ脅威（24時間）" value={nLog || '—'} href="/logs" tone={nLog ? 'text-orange-500' : 'text-muted'} />
          <Stat label="ファイル変化（前日比・重要）" value={nFile || '—'} href="/integrity" tone={nFile ? 'text-red-600' : 'text-muted'} />
          <Stat label={`報告停止（全${t.hosts}台）`} value={nStale || '—'} href="/hosts" tone={nStale ? 'text-orange-500' : 'text-muted'} />
        </div>
      )}

      <Card title="脆弱性の推移（90日・深刻度別の積み上げ）" right={<Link href="/changes" className="text-xs text-accent">増減の履歴</Link>}>
        <TrendChart points={trendPts} resolvedTotal={Number(resolvedTotal)} />
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="最近の変化（7日・重要なもの）" right={<Link href="/changes" className="text-xs text-accent">履歴</Link>}>
          <Timeline groups={changes} days={7} />
        </Card>
      </div>
    </>
  );
}
