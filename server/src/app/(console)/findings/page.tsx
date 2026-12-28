import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import Link from 'next/link';
import { Masked } from '@/components/Mask';
import { Card, ago } from '@/components/ui';
import { CRITICALITY, ENVIRONMENT, EXPOSURE } from '@/lib/systemmeta';
import { q } from '@/lib/db';
import { TreeState } from '@/components/TreeState';
import { ConfirmCollect } from '@/components/ConfirmCollect';
import { StackBadge } from '@/components/StackBadge';
import { ExploreTabs } from '@/components/ExploreTabs';
import { hostRuntimes } from '@/lib/runtime';
import { projectNodes, nodeLabel } from '@/lib/projectnode';
import { getPolicy } from '@/lib/settings';
import { sevInSql } from '@/lib/severity';

// 脅威 ▸ 脆弱性: per-host vulnerability tree — each host expands to its OS, server software, shared runtime
// envs and registered projects with open KEV/緊急/高 counts, each linking to its remediation (system) page.
// This is the 脅威 section's landing. The cross-host filterable list + CSV live one level down at
// /findings/list (deep-link target for e-mail / search / watched CVEs / per-host tiles).
const isNodeStack = (stack: string): boolean => /Next\.js|Expo|React Native|Node\.js|React|Vue|Express/.test(stack);

// Lifecycle environment tag colours (display only). 'unknown' has no entry, so no tag is shown.
const ENV_TAG: Record<string, string> = {
  prod: 'bg-slate-800 text-white dark:bg-slate-200 dark:text-slate-900',
  stag: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-200',
  dev: 'bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-200',
};

export default async function FindingsPage() {
  // Row highlight follows the surfacing setting (screenLevel): a row is "hot" (red) when it has any finding
  // the setting surfaces = KEV or severity ≥ screenLevel — the same rule as the 脆弱性 nav badge. Not hardcoded
  // to KEV+critical, so raising/lowering 対応ライン changes which rows go red.
  const policy = await getPolicy();
  const SEV = sevInSql(policy.screenLevel); // safe literal list, e.g. 'critical' or 'critical','high'
  const hosts = await q<{
    id: string; name: string; hostname: string; kind: string; os_name: string; os_version: string; agent_version: string;
    last_seen_at: Date | null; ws_seen_at: Date | null; stale_alerted: boolean; disabled: boolean; c: string; k: string; total: string; hot: string; errs: number | null; cand: string;
  }>(
    `SELECT h.id, h.name, h.hostname, h.kind, h.os_name, h.os_version, h.agent_version, h.last_seen_at, h.ws_seen_at, h.stale_alerted, h.disabled,
       count(f.id) FILTER (WHERE NOT f.kev AND f.severity='critical') AS c,
       count(f.id) FILTER (WHERE f.kev) AS k, count(f.id) AS total,
       count(f.id) FILTER (WHERE f.kev OR f.severity IN (${SEV})) AS hot,
       (SELECT jsonb_array_length(errors) FROM reports r WHERE r.host_id=h.id ORDER BY received_at DESC LIMIT 1) AS errs,
       (SELECT count(*) FROM systems s WHERE s.host_id=h.id AND s.origin='auto' AND s.root<>'__os__') AS cand
     FROM hosts h LEFT JOIN findings f ON f.host_id=h.id AND f.status='open'
     GROUP BY h.id ORDER BY h.name`,
  );
  const projects = await q<{ id: number; host_id: string; name: string; root: string; exposure: string; environment: string; criticality: string; ignored: boolean; stack: string; stack_version: string; k: string; c: string; hi: string; total: string; hot: string; pkgs: string }>(
    `SELECT s.id, s.host_id, s.name, s.root, s.exposure, s.environment, s.criticality, s.ignored, s.stack, s.stack_version,
       count(f.id) FILTER (WHERE f.kev) AS k, count(f.id) FILTER (WHERE NOT f.kev AND f.severity='critical') AS c,
       count(f.id) FILTER (WHERE NOT f.kev AND f.severity='high') AS hi, count(f.id) AS total,
       count(f.id) FILTER (WHERE f.kev OR f.severity IN (${SEV})) AS hot,
       (SELECT count(*) FROM host_packages p WHERE p.host_id=s.host_id AND s.root = ANY(p.systems) AND p.ecosystem <> 'node-engine') AS pkgs
     FROM systems s LEFT JOIN findings f ON f.host_id=s.host_id AND f.status='open' AND s.root = ANY(f.systems)
     WHERE s.origin='manual' AND s.root <> '__os__'
     GROUP BY s.id ORDER BY s.name`,
  );
  const projByHost = new Map<string, typeof projects>();
  for (const p of projects) projByHost.set(p.host_id, [...(projByHost.get(p.host_id) ?? []), p]);
  const osRows = await q<{ host_id: string; sid: number; k: string; c: string; hi: string; total: string; hot: string }>(
    `SELECT s.host_id, s.id AS sid,
       count(f.id) FILTER (WHERE f.kev) AS k, count(f.id) FILTER (WHERE NOT f.kev AND f.severity='critical') AS c,
       count(f.id) FILTER (WHERE NOT f.kev AND f.severity='high') AS hi, count(f.id) AS total,
       count(f.id) FILTER (WHERE f.kev OR f.severity IN (${SEV})) AS hot
     FROM systems s LEFT JOIN findings f ON f.host_id=s.host_id AND '__os__' = ANY(f.systems) AND f.status='open'
     WHERE s.root='__os__' GROUP BY s.id`);
  const osByHost = new Map(osRows.map((r) => [r.host_id, r]));
  const runtimeByHost = new Map(await Promise.all(hosts.map(async (h) => [h.id, await hostRuntimes(h.id)] as const)));
  const runtimeDisabled = new Set(policy.runtimeDisabled ?? []);
  const nodeByHost = new Map(await Promise.all(hosts.map(async (h) => [h.id, await projectNodes(h.id)] as const)));
  const envs = await q<{ id: number; host_id: string; name: string; root: string; k: string; c: string; hi: string; total: string; hot: string }>(
    `SELECT s.id, s.host_id, s.name, s.root,
       count(f.id) FILTER (WHERE f.kev) AS k, count(f.id) FILTER (WHERE NOT f.kev AND f.severity='critical') AS c,
       count(f.id) FILTER (WHERE NOT f.kev AND f.severity='high') AS hi, count(f.id) AS total,
       count(f.id) FILTER (WHERE f.kev OR f.severity IN (${SEV})) AS hot
     FROM systems s
     JOIN (SELECT DISTINCT host_id, runtime_root FROM host_services WHERE runtime_root IS NOT NULL) rt ON rt.host_id=s.host_id AND rt.runtime_root=s.root
     LEFT JOIN findings f ON f.host_id=s.host_id AND s.root = ANY(f.systems) AND f.status='open'
     WHERE s.root <> '__os__' GROUP BY s.id ORDER BY s.name`);
  const envByHost = new Map<string, typeof envs>();
  for (const e of envs) envByHost.set(e.host_id, [...(envByHost.get(e.host_id) ?? []), e]);
  const dot = (h: typeof hosts[number]) => h.disabled ? 'bg-slate-400' : h.stale_alerted ? 'bg-orange-500' : 'bg-green-500';

  return (
    <>
      <ExploreTabs />
      <Breadcrumbs items={[CRUMB.home, { label: '脅威' }]} />
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <h1 className="mr-auto text-xl font-semibold">脅威：ホスト別の脆弱性（ホスト {hosts.length}台・登録プロジェクト {projects.length}）</h1>
        <Link className="btn-ghost" href="/findings/list">脆弱性 一覧（絞り込み・CSV）→</Link>
      </div>
      <p className="text-sm text-muted">ホストを開くと、その配下の OS・サーバーソフト・実行環境・<b>監視中プロジェクト</b>ごとの脆弱性（KEV・緊急・高）が見られます。CVE 単位の絞り込みや CSV 出力は「脆弱性 一覧」から。</p>
      {hosts.length === 0 ? (
        <Card><p className="text-sm text-muted">ホストはまだありません。<Link className="text-accent" href="/enroll">最初のホストを追加</Link>してください。</p></Card>
      ) : (
        <div className="space-y-2">
          <TreeState />
          {hosts.map((h) => {
            const projs = projByHost.get(h.id) ?? [];
            const os = osByHost.get(h.id);
            const envList = envByHost.get(h.id) ?? [];
            return (
              <details key={h.id} data-host={h.id} className={`rounded-lg border bg-panel ${Number(h.hot) > 0 ? 'border-red-300' : 'border-line'} ${h.disabled ? 'opacity-60' : ''}`}>
                <summary className={`flex cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 rounded-t-lg px-3 py-3 text-sm [&::-webkit-details-marker]:hidden ${Number(h.hot) > 0 ? 'bg-red-50' : ''}`}>
                  <span className="tri shrink-0 text-xs text-muted" aria-hidden="true">▶</span>
                  <span className={`inline-block h-2 w-2 shrink-0 rounded-full ${dot(h)}`} title={h.disabled ? '無効' : h.stale_alerted ? '報告停止' : '報告中'} />
                  <Link href={`/hosts/${h.id}`} className="font-medium text-accent"><Masked kind="host">{h.name}</Masked></Link>
                  {h.kind === 'pull' && <span className="rounded bg-indigo-600 px-1.5 text-[11px] text-white">プル型</span>}
                  <span className="text-xs text-muted">{h.os_name} {h.os_version}</span>
                  <span className="rounded bg-bg px-1.5 text-[11px] text-muted">プロジェクト {projs.length}{Number(h.cand) ? ` ／候補 ${h.cand}` : ''}</span>
                  <span className={`text-xs ${h.stale_alerted ? 'text-orange-500' : 'text-muted'}`}>{h.disabled ? '無効' : `報告 ${ago(h.last_seen_at)}`}</span>
                  {Number(h.errs) ? <span className="text-xs text-orange-500" title="直近の収集エラー">!{h.errs}</span> : null}
                  <span className="ml-auto flex items-center gap-3">
                    <span className={Number(h.k) ? 'font-semibold text-red-600' : 'text-muted'}>KEV {h.k}</span>
                    <span className={Number(h.c) ? 'font-bold text-red-600' : 'text-muted'}>緊急 {h.c}</span>
                    {!h.disabled && <ConfirmCollect hostId={h.id} pull={h.kind === 'pull'} online={!!h.ws_seen_at && Date.now() - new Date(h.ws_seen_at).getTime() < 75_000} lastSeenAt={h.last_seen_at ? new Date(h.last_seen_at).toISOString() : null} compact />}
                  </span>
                </summary>
                <div className="border-t border-line py-2 pl-7 pr-3 text-sm">
                  {os && (() => { const n = Number(os.k) + Number(os.c) + Number(os.hi); const hot = Number(os.hot) > 0; return (
                    <div className={`mb-1 flex flex-wrap items-center gap-2 pl-3 py-1 ${hot ? 'border-l-4 border-red-500 bg-red-50' : `border-l-2 ${n ? 'border-red-300' : 'border-green-300'}`}`}>
                      <Link href={os.sid ? `/systems/${os.sid}` : `/hosts/${h.id}`} className="font-medium text-accent">OS（ホスト全体）</Link>
                      <span className="text-xs text-muted">kernel・glibc・openssl 等</span>
                      <span className="ml-auto flex items-center gap-3 text-xs">
                        {Number(os.total) === 0 ? <span className="text-green-600">対処不要</span> : <>
                          <span className={Number(os.k) ? 'font-semibold text-red-600' : 'text-muted'}>KEV {os.k}</span>
                          <span className={Number(os.c) ? 'font-bold text-red-600' : 'text-muted'}>緊急 {os.c}</span>
                          <span className={Number(os.hi) ? 'text-yellow-600' : 'text-muted'}>高 {os.hi}</span>
                        </>}
                      </span>
                    </div>
                  ); })()}
                  {(runtimeByHost.get(h.id) ?? []).filter((r) => !runtimeDisabled.has(r.product)).map((r) => (
                    <div key={r.name} className={`mb-1 flex flex-wrap items-center gap-2 border-l-2 pl-3 py-1 ${r.acked ? 'border-line' : r.severity === 'critical' ? 'border-red-300' : r.severity === 'high' ? 'border-orange-300' : 'border-line'}`}>
                      <Link href={`/hosts/${h.id}/software/${r.product}`} className="font-medium text-accent">サーバーソフト：{r.name} {r.version}</Link>
                      {r.kind && <span className="rounded bg-bg px-1.5 py-0.5 text-[10px] text-muted">{r.kind}</span>}
                      {r.acked && (r.status === 'eol' || r.status === 'outdated') && <span title="対処不要として登録済み。上流のEOL/最新未満という事実は表示を続けますが、脆弱性の件数・アラートからは除外されています。" className="rounded bg-bg px-1.5 py-0.5 text-[10px] text-muted">{r.status === 'eol' ? 'EOL' : `最新 ${r.latest} 未満`}（対処不要・登録済）</span>}
                      {!r.acked && r.status === 'eol' && <span className="rounded bg-red-600 px-1.5 py-0.5 text-[10px] text-white">EOL（サポート終了）</span>}
                      {r.status === 'distro-eol' && <span title={`上流（本家）の ${r.name} ${r.cycle} 系列は最新版未満またはEOLですが、${r.maintainedBy} が上流版番号を据え置いたままセキュリティ修正をバックポートして保守継続中（〜${r.distroEol}）。上流版への到達は設計上あり得ないため「最新未満」は誤検知になります。実CVEはOSアドバイザリ（USN/ALAS）経由で別途検知します。`} className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">{r.maintainedBy}が保守中（バックポート・〜{r.distroEol}）</span>}
                      {!r.acked && r.status === 'outdated' && (r.severity === 'critical'
                        ? <span title={`最新 ${r.latest} は公式にセキュリティリリースとされています。未適用の修正があるため緊急です。`} className="rounded bg-red-600 px-1.5 py-0.5 text-[10px] text-white">最新 {r.latest} 未満（セキュリティ）</span>
                        : <span title={`新しい版 ${r.latest} が出ています（衛生情報。これ自体はCVE確証ではありません）。OSパッケージ導入なら実CVEはOSアドバイザリ経由で別途検知します。`} className="rounded bg-orange-100 px-1.5 py-0.5 text-[10px] text-orange-800 dark:bg-orange-950 dark:text-orange-200">最新 {r.latest} 未満</span>)}
                      {r.status === 'ok' && <span className="text-[11px] text-green-600">最新</span>}
                      {r.status === 'unknown' && <span className="text-[11px] text-muted" title="このバージョンのサポート期限/最新リリース情報をまだ取得できていません（フィード反映待ち）。危険という意味ではありません。">最新/EOL情報の取得待ち</span>}
                    </div>
                  ))}
                  {envList.filter((e) => Number(e.k) + Number(e.c) + Number(e.hi) > 0).map((e) => (
                    <div key={e.id} className={`mb-1 flex flex-wrap items-center gap-2 pl-3 py-1 ${Number(e.hot) > 0 ? 'border-l-4 border-red-500 bg-red-50' : 'border-l-2 border-indigo-300'}`}>
                      <Link href={`/systems/${e.id}`} className="font-medium text-accent">実行環境：<Masked kind="system">{e.name}</Masked></Link>
                      <span className="text-xs text-muted">共有ランタイム（複数プロジェクトで使用）</span>
                      <span className="ml-auto flex items-center gap-3 text-xs">
                        <span className={Number(e.k) ? 'font-semibold text-red-600' : 'text-muted'}>KEV {e.k}</span>
                        <span className={Number(e.c) ? 'font-bold text-red-600' : 'text-muted'}>緊急 {e.c}</span>
                        <span className={Number(e.hi) ? 'text-yellow-600' : 'text-muted'}>高 {e.hi}</span>
                      </span>
                    </div>
                  ))}
                  {projs.length === 0 ? (
                    <p className="border-l-2 border-line pl-3 text-xs text-muted">登録済みプロジェクトはありません。{Number(h.cand) > 0 ? <>「<Link href={`/hosts/${h.id}`} className="text-accent">未登録の候補 {h.cand}件</Link>」から登録してください。</> : 'このホストでプロジェクトは検出されていません。'}</p>
                  ) : (
                    <ul className="border-l-2 border-line">
                      {projs.map((p) => (
                        <li key={p.id} className={`flex flex-col gap-1 py-1.5 pl-3 sm:flex-row sm:items-center sm:gap-2 ${Number(p.hot) > 0 ? 'border-l-4 border-red-500 bg-red-50' : ''}`}>
                          <span className="flex min-w-0 flex-wrap items-center gap-1.5">
                            <span className="text-muted" aria-hidden="true">└</span>
                            <Link href={`/systems/${p.id}`} className="font-medium text-accent"><Masked kind="system">{p.name}</Masked></Link>
                            {p.exposure === 'public' && <span className="rounded bg-red-100 px-1.5 text-[11px] text-red-700 dark:bg-red-950 dark:text-red-200">{EXPOSURE.public}</span>}
                            {p.exposure !== 'public' && p.exposure !== 'unknown' && <span className="rounded bg-bg px-1.5 text-[11px] text-muted">{EXPOSURE[p.exposure]}</span>}
                            {ENV_TAG[p.environment] && <span title={ENVIRONMENT[p.environment]} className={`rounded px-1.5 text-[11px] ${ENV_TAG[p.environment]}`}>{p.environment}</span>}
                            {p.criticality !== 'normal' && <span className="rounded bg-bg px-1.5 text-[11px] text-muted">{CRITICALITY[p.criticality]}</span>}
                            <StackBadge stack={p.stack} version={p.stack_version} />
                            {(() => {
                              const nb = nodeByHost.get(h.id);
                              const pn = nb?.byRoot.get(p.root);
                              if (!isNodeStack(p.stack) && !(pn && (pn.declared.length || pn.actual))) return null;
                              const lab = nodeLabel(pn, nb?.hostDefault ?? '');
                              return lab ? <span title={lab.title} className="rounded bg-emerald-100 px-1.5 text-[11px] text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">{lab.text}</span> : null;
                            })()}
                            {p.ignored && <span className="rounded bg-slate-500 px-1.5 text-[11px] text-white">除外中</span>}
                          </span>
                          <span className="ml-auto flex shrink-0 items-center gap-3 pl-5 text-xs sm:pl-0">
                            <span className="text-muted">pkg {p.pkgs}</span>
                            <span className={Number(p.k) ? 'font-semibold text-red-600' : 'text-muted'}>KEV {p.k}</span>
                            <span className={Number(p.c) ? 'font-bold text-red-600' : 'text-muted'}>緊急 {p.c}</span>
                            <span className={Number(p.hi) ? 'text-yellow-600' : 'text-muted'}>高 {p.hi}</span>
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </details>
            );
          })}
        </div>
      )}
    </>
  );
}
