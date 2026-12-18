import Link from 'next/link';
import { notFound } from 'next/navigation';
import { Masked } from '@/components/Mask';
import { Card, Kev, Sev, ago, vulnLink } from '@/components/ui';
import { q, q1 } from '@/lib/db';
import { STACK_KEYS, detectStack } from '@/lib/systemmeta';
import { projectNodes, nodeLabel } from '@/lib/projectnode';
import { StackBadge } from '@/components/StackBadge';
import { addExclude, removeExclude, unregisterSystem, unsuppressVex } from '../../actions';
import { VEX_LABEL } from '@/lib/vex';
import { classifyLicense } from '@/lib/licenses';
import { purl } from '@/lib/purl';
import { SbomTable } from '@/components/SbomTable';
import { PendingButton } from '@/components/PendingButton';
import { SystemForm } from '../SystemForm';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import { RemediationPicker } from '@/components/RemediationPicker';
import { ConfirmCollect } from '@/components/ConfirmCollect';
import { CopyBlock } from '@/components/CopyBlock';

export default async function SystemPage({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Promise<{ saved?: string }> }) {
  const { id } = await params;
  const { saved } = await searchParams;
  const s = await q1<{
    id: number; host_id: string; host: string; root: string; name: string; ignored: boolean; origin: string; exposure: string; criticality: string;
    url: string; owner: string; stack: string; stack_version: string; note: string; first_seen: Date; last_seen: Date;
  }>('SELECT s.*, h.name AS host FROM systems s JOIN hosts h ON h.id=s.host_id WHERE s.id=$1', [Number(id) || 0]);
  if (!s) notFound();
  const eco = await q<{ ecosystem: string; n: string }>(
    "SELECT ecosystem, count(*) AS n FROM host_packages WHERE host_id=$1 AND $2 = ANY(systems) AND ecosystem <> 'node-engine' GROUP BY ecosystem ORDER BY 2 DESC", [s.host_id, s.root],
  );
  const node = (await projectNodes(s.host_id));
  const nodeInfo = node.byRoot.get(s.root);
  const nodeLab = nodeLabel(nodeInfo, node.hostDefault);
  const markers = await q<{ k: string }>(
    "SELECT DISTINCT ecosystem || ':' || name AS k FROM host_packages WHERE host_id=$1 AND $2 = ANY(systems) AND ecosystem || ':' || name = ANY($3::text[])",
    [s.host_id, s.root, STACK_KEYS],
  );
  // License composition of THIS project (per-project, not per-host). App ecosystems only — that is where
  // OSS obligation (copyleft) risk lives; OS packages are out of scope.
  // Full component list for the on-screen SBOM table: name/version/purl/license + a per-package vuln flag.
  const rawComps = await q<{ ecosystem: string; name: string; version: string; license: string | null; vuln: string | null }>(
    `SELECT hp.ecosystem, hp.name, hp.version, hp.license,
       (SELECT CASE WHEN bool_or(f.kev) THEN 'kev' WHEN bool_or(f.severity='critical') THEN 'crit' ELSE '' END
          FROM findings f WHERE f.host_id=hp.host_id AND f.ecosystem=hp.ecosystem AND f.pkg=hp.name AND f.status='open' AND $2 = ANY(f.systems)) AS vuln
     FROM host_packages hp WHERE hp.host_id=$1 AND $2 = ANY(hp.systems) AND hp.ecosystem <> 'node-engine'
     ORDER BY hp.ecosystem, hp.name`,
    [s.host_id, s.root],
  );
  const CLS_MAP = { strong: 'strong', weak: 'weak', permissive: 'perm', other: 'unk', unknown: 'unk' } as const;
  const comps = rawComps.map((p) => ({
    pkg: p.name, version: p.version, eco: p.ecosystem, license: p.license || '不明',
    cls: CLS_MAP[classifyLicense(p.license)], purl: purl(p.ecosystem, p.name, p.version) ?? `${p.ecosystem}:${p.name}@${p.version}`,
    vuln: (p.vuln === 'kev' ? 'kev' : p.vuln === 'crit' ? 'crit' : '') as '' | 'kev' | 'crit',
  }));
  const licByClass = { strong: 0, weak: 0, permissive: 0 } as Record<string, number>;
  for (const p of rawComps) { if (p.ecosystem === 'npm' || p.ecosystem === 'PyPI' || p.ecosystem === 'Packagist') { const c = classifyLicense(p.license); if (c === 'strong' || c === 'weak' || c === 'permissive') licByClass[c]++; } }
  const detected = detectStack(markers.map((m) => m.k), eco.map((e) => e.ecosystem));
  // A finding's `version` is aggregated across the whole host (all projects sharing the package),
  // so per-system views must show only the versions actually installed UNDER this system's root that
  // are vulnerable to this CVE — otherwise other projects' versions leak into the display/prompt.
  const sysVersion = `COALESCE((SELECT string_agg(DISTINCT p.version, ', ' ORDER BY p.version) FROM host_packages p
       WHERE p.host_id=f.host_id AND p.ecosystem=f.ecosystem AND p.name=f.pkg AND $2 = ANY(p.systems)
         AND p.version = ANY(string_to_array(f.version, ', '))), f.version)`;
  const excludes = await q<{ id: number; pattern: string; reason: string; created_by: string; created_at: Date; review: string | null; n: string }>(
    `SELECT e.id, e.pattern, e.reason, e.created_by, e.created_at, to_char(e.review_date, 'YYYY-MM-DD') AS review,
       (SELECT count(*) FROM host_packages_excluded x WHERE x.host_id=$2 AND x.system_root=$3 AND x.pattern=e.pattern) AS n
     FROM system_excludes e WHERE e.system_id=$1 ORDER BY e.pattern`,
    [s.id, s.host_id, s.root],
  );
  const services = await q<{ name: string; runtime_root: string | null; os_pkg: string | null }>(
    'SELECT name, runtime_root, os_pkg FROM host_services WHERE host_id=$1 AND system_root=$2 ORDER BY name', [s.host_id, s.root],
  );
  const cnt = async (where: string, params: unknown[]) =>
    (await q<{ kev: string; crit: string }>(`SELECT count(*) FILTER (WHERE kev) AS kev, count(*) FILTER (WHERE NOT kev AND severity='critical') AS crit FROM findings WHERE host_id=$1 AND status='open' AND (kev OR severity='critical') AND ${where}`, [s.host_id, ...params]))[0];
  const own = await cnt('$2 = ANY(systems)', [s.root]);
  const runtimes = [...new Set(services.map((x) => x.runtime_root).filter((x): x is string => !!x && x !== s.root))];
  const runtimeRows = await Promise.all(runtimes.map(async (r) => { const sr = await q1<{ id: number; name: string }>('SELECT id, name FROM systems WHERE host_id=$1 AND root=$2', [s.host_id, r]); return { root: r, sid: sr?.id ?? null, name: sr?.name ?? r, ...(await cnt('$2 = ANY(systems)', [r])) }; }));
  // The OS "system" row for this host — the breakdown rows below link to it instead of a separate task page.
  const osSysId = (await q1<{ id: number }>("SELECT id FROM systems WHERE host_id=$1 AND root='__os__'", [s.host_id]))?.id ?? null;
  const unitHref = (sid: number | null) => (sid ? `/systems/${sid}` : `/hosts/${s.host_id}`);
  const osPkgs = [...new Set(services.map((x) => x.os_pkg).filter((x): x is string => !!x))];
  const osRow = osPkgs.length ? await cnt("source='os-advisory' AND (pkg = ANY($2) OR EXISTS (SELECT 1 FROM unnest($2::text[]) o WHERE pkg LIKE o || '-%'))", [osPkgs]) : { kev: '0', crit: '0' };
  const wideRow = await cnt("source='os-advisory' AND pkg ~ '^(kernel|glibc|openssl|systemd|zlib|sudo|openssh)'", []);
  const total = await q1<{ n: string }>("SELECT count(*) AS n FROM findings WHERE host_id=$1 AND status='open' AND $2 = ANY(systems)", [s.host_id, s.root]);
  // open findings of this project + the host address, for the Claude Code remediation prompt picker
  const picks = await q<{ id: string; vuln_id: string; pkg: string; version: string; fixed: string; severity: string; kev: boolean; eco: string; cve_alias: string | null; os_status: string | null; os_fixed: string | null; summary: string | null }>(
    `SELECT f.id, f.vuln_id, f.pkg, f.ecosystem AS eco, ${sysVersion} AS version, f.fixed, f.severity, f.kev, st.status AS os_status, st.fixed AS os_fixed,
       (SELECT a FROM vulns v, unnest(v.aliases) a WHERE v.id=f.vuln_id AND a LIKE 'CVE-%' LIMIT 1) AS cve_alias,
       left(cl.data->'nvd'->>'description', 280) AS summary
     FROM findings f LEFT JOIN host_os_status st ON st.host_id=f.host_id AND st.vuln_id=f.vuln_id AND st.pkg=f.pkg
       LEFT JOIN cve_lookups cl ON cl.cve=f.vuln_id
     WHERE f.host_id=$1 AND f.status='open' AND $2 = ANY(f.systems)
     ORDER BY f.kev DESC, CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END LIMIT 300`,
    [s.host_id, s.root]);
  // Per-system "not affected" (VEX) judgments for this system (from finding_vex). The open items to
  // judge live in the remediation picker; these are the ones already marked, with an undo.
  const vexed = await q<{ id: string; vuln_id: string; pkg: string; reason: string; note: string | null }>(
    'SELECT id, vuln_id, pkg, reason, note FROM finding_vex WHERE host_id=$1 AND system_root=$2 ORDER BY vuln_id', [s.host_id, s.root]);
  const hinfo = await q1<{ hostname: string; kind: string; os_id: string | null; ssh_host: string | null; last_seen_at: Date | null; ws_seen_at: Date | null;
    agent_meta: { invoke?: string; root?: boolean } | null; agent_config: { aide?: boolean; aidePaths?: string[] } | null }>(
    'SELECT h.hostname, h.kind, h.os_id, h.last_seen_at, h.ws_seen_at, h.agent_meta, h.agent_config, pt.ssh_host FROM hosts h LEFT JOIN pull_targets pt ON pt.host_id=h.id WHERE h.id=$1', [s.host_id]);
  const address = hinfo?.kind === 'pull' ? (hinfo.ssh_host ?? '') : (hinfo?.hostname ?? '');
  const wsOnline = !!hinfo?.ws_seen_at && Date.now() - new Date(hinfo.ws_seen_at).getTime() < 75_000;
  // File-integrity coverage for this project: is its root under the host's AIDE paths? Adding a path
  // widens what the agent hashes, so (per the config-push security model) it is applied ON THE HOST
  // via SSH, not pushed from the server. We show the status and generate the exact command.
  const aideEnabled = hinfo?.kind !== 'pull' && hinfo?.agent_config?.aide !== false;
  const aidePaths = hinfo?.agent_config?.aidePaths ?? [];
  const aideCovered = s.root !== '__os__' && aidePaths.some((p) => { const b = p.replace(/\/+$/, ''); return s.root === b || s.root.startsWith(b + '/'); });
  const aideP = `${hinfo?.agent_meta?.root ? 'sudo ' : ''}${hinfo?.agent_meta?.invoke ?? 'minisoc2-agent'}`;
  const aideAddCmd = `${aideP} config --aide-paths ${[...new Set([...aidePaths, s.root])].join(',')} && ${aideP} run`;

  // Actionable-now banner (host-wide OS fixes whose update is released). Shown after a collection so a
  // freshly-published patch/kernel update is obvious here too; watch_cves matches are highlighted.
  const sysFixAvail = Number((await q<{ n: string }>("SELECT count(*) AS n FROM host_os_status WHERE host_id=$1 AND status='released'", [s.host_id]))[0].n);
  const sysWatchFix = Number((await q<{ n: string }>("SELECT count(*) AS n FROM host_os_status hs JOIN watch_cves w ON w.cve=hs.vuln_id WHERE hs.host_id=$1 AND hs.status='released'", [s.host_id]))[0].n);
  return (
    <>
      <Breadcrumbs items={[CRUMB.home, CRUMB.assets, { label: s.host, href: `/hosts/${s.host_id}`, mask: 'host' }, { label: s.name, mask: 'system' }]} />
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-xl font-semibold"><Masked kind="system">{s.name}</Masked></h1>
        <StackBadge stack={s.stack || detected} version={s.stack_version} className="px-2 py-0.5 text-xs" />
        {nodeLab && (/Next\.js|Expo|React Native|Node\.js|React|Vue|Express/.test(s.stack || detected) || (nodeInfo && (nodeInfo.declared.length || nodeInfo.actual))) &&
          <span title={nodeLab.title} className="rounded bg-emerald-100 px-2 py-0.5 text-xs text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">{nodeLab.text}</span>}
        {s.ignored && <span className="rounded bg-slate-500 px-2 py-0.5 text-xs text-white">除外中</span>}
        <span className="text-sm text-muted"><Masked kind="host">{s.host}</Masked> · {s.root === '__os__' ? 'OSのパッケージマネージャ' : <span className="break-all font-mono"><Masked kind="path">{s.root}</Masked></span>}</span>
        <div className="ml-auto flex items-center gap-2">
          <a href="#settings" className="btn-ghost text-xs">⚙️ 設定</a>
          <ConfirmCollect hostId={s.host_id} pull={hinfo?.kind === 'pull'} online={wsOnline} lastSeenAt={hinfo?.last_seen_at ? new Date(hinfo.last_seen_at).toISOString() : null} label="このホストを今すぐ収集" />
        </div>
      </div>
      {sysFixAvail > 0 && (
        <Link href={`/hosts/${s.host_id}`} className="flex flex-wrap items-center gap-2 rounded-md border border-green-500 bg-green-50 px-3 py-2 text-sm text-green-800 hover:bg-green-100 dark:bg-green-950 dark:text-green-200 dark:hover:bg-green-900">
          <span className="text-base">✅</span>
          <span>このホストに<b>適用可能な修正が {sysFixAvail} 件</b>あります（上げれば直る）{sysWatchFix > 0 && <span className="ml-1 rounded bg-red-600 px-1.5 py-0.5 text-[11px] text-white">うち関心CVE {sysWatchFix}</span>}</span>
          <span className="ml-auto text-xs underline">ホストの対処へ →</span>
        </Link>
      )}
      {saved && (
        <div className="rounded-md border border-green-500 bg-green-50 px-3 py-2 text-sm text-green-700 dark:bg-green-950 dark:text-green-200">
          保存しました。登録済みプロジェクトとして評価対象になります（次回の照合から反映）。
          <div className="mt-1 flex gap-3">
            <Link href={`/hosts/${s.host_id}`} className="text-accent">← <Masked kind="host">{s.host}</Masked> に戻る（他の候補を登録）</Link>
            <Link href="/hosts" className="text-accent">資産（ホスト一覧）へ</Link>
          </div>
        </div>
      )}
      {s.root !== '__os__' && (
        <Card title="このシステムに影響する脆弱性（KEV・緊急）">
          <ul className="divide-y divide-line text-sm">
            {[
              { label: '自前の依存', sub: 'lockfile・venv', row: own, href: unitHref(s.id), certainty: '' },
              ...runtimeRows.map((r) => ({ label: `実行環境：${r.name}`, sub: 'サービスが使用', row: r, href: unitHref(r.sid), certainty: '' })),
              ...(osPkgs.length ? [{ label: `OS：${osPkgs.join('、')}`, sub: 'サービスの実行ファイル', row: osRow, href: unitHref(osSysId), certainty: '' }] : []),
              { label: 'OS：kernel・openssl など', sub: 'ホスト全体', row: wideRow, href: unitHref(osSysId), certainty: '推定' },
            ].map((x, i) => (
              <li key={i} className="flex flex-wrap items-center gap-2 py-2">
                <span className="font-medium">{x.label}</span>
                <span className="text-xs text-muted">{x.sub}</span>
                {x.certainty && <span className="rounded bg-bg px-1.5 py-0.5 text-[11px] text-muted">{x.certainty}</span>}
                <span className="ml-auto">
                  {Number(x.row.kev) + Number(x.row.crit) === 0 ? <span className="text-muted">なし</span> : (
                    <Link href={x.href} className="text-accent">{Number(x.row.kev) ? <b className="text-red-600">KEV {x.row.kev}</b> : null}{Number(x.row.kev) && Number(x.row.crit) ? '・' : ''}{Number(x.row.crit) ? `緊急 ${x.row.crit}` : ''} → 対処へ</Link>
                  )}
                </span>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted">稼働中のサービス：{services.length ? services.map((x) => x.name.replace(/\.service$/, '')).join('、') : '見つかりません（サービスとして動いていないか、エージェントが 0.7.0 未満です）'}</p>
        </Card>
      )}

      {picks.length > 0 && (() => {
        const pf = picks.map((f) => ({ id: String(f.id), cve: f.vuln_id, cveAlias: f.cve_alias ?? undefined, pkg: f.pkg, version: f.version, fixed: f.fixed, severity: f.severity, kev: f.kev, eco: f.eco, osStatus: (f.os_status as 'pending' | 'released' | null) ?? undefined, osFixed: f.os_fixed ?? undefined, summary: f.summary ?? undefined }));
        const isOs = s.root === '__os__';
        const oid = isOs ? (hinfo?.os_id ?? '') : undefined;
        // Kernel vs the rest differ in runbook (reboot vs service restart), risk and timing, so the OS
        // picker is split into two cards with their own prompts. Same regex as RemediationPicker.
        const isKernel = (n: string) => /^(linux|kernel)([-.]|$)/.test(n);
        return (
          <Card title="Claude Code で解消（CVEを選んでプロンプト生成）">
            <p className="mb-3 text-sm text-muted">
              解消したいCVEにチェックを入れると、<b>対象ホスト上で <code>claude</code>（Claude Code）に貼り付けて実行できる</b>、バックアップ前提の安全なアップグレード提案プロンプトを生成します。内容を確認のうえ対象ホストで実行してください（minisoc2 がサーバーから実行することはありません）。
            </p>
            {isOs ? (
              <div className="space-y-6">
                <p className="text-xs text-muted">推奨順：まず<b>②その他</b>（原則ダウンタイム不要）、<b>①カーネル</b>はスナップショット取得後に計画的な再起動で。ただし KEV・緊急のカーネル脆弱性があれば①を最優先。</p>
                <RemediationPicker host={s.host} address={address} path={s.root} system={s.name} systemId={s.id} osId={oid} hostId={s.host_id}
                  title="① カーネル（要再起動・計画実行）"
                  emptyNote="現在カーネルに未解消の脆弱性はありません（対処不要）。カーネルCVEは新カーネルへの更新＋再起動で累積的に解消されます。ここに項目が戻ってきたら対応してください。"
                  findings={pf.filter((f) => isKernel(f.pkg))} />
                <RemediationPicker host={s.host} address={address} path={s.root} system={s.name} systemId={s.id} osId={oid} hostId={s.host_id} bulk
                  title="② その他のOSパッケージ（随時・サービス再起動のみ）"
                  emptyNote="現在カーネル以外のOSパッケージに未解消の脆弱性はありません（対処不要）。"
                  findings={pf.filter((f) => !isKernel(f.pkg))} />
              </div>
            ) : (
              <RemediationPicker host={s.host} address={address} path={s.root} system={s.name} systemId={s.id} osId={oid} hostId={s.host_id} findings={pf} />
            )}
          </Card>
        );
      })()}

      {vexed.length > 0 && (
        <Card title={`影響なしに登録済み（${vexed.length}）`}>
          <p className="mb-3 text-sm text-muted">このシステムで「影響なし」と判断済みのCVEです。<b>このシステムだけ</b>アラート・緊急件数から外れます（同じパッケージを使う他システムには影響しません）。判断理由は SBOM/VEX 出力に記録。「戻す」で再評価に戻せます（次回の照合で反映）。</p>
          <ul className="divide-y divide-line text-sm">
            {vexed.map((v) => (
              <li key={v.id} className="flex flex-wrap items-center gap-2 py-2">
                <span className="rounded bg-slate-500 px-1.5 py-0.5 text-[10px] text-white">影響なし</span>
                {vulnLink(v.vuln_id)}
                <span className="font-mono text-xs">{v.pkg}</span>
                <span className="text-xs text-muted">理由：{VEX_LABEL[v.reason] ?? v.reason}{v.note ? `（${v.note}）` : ''}</span>
                <form action={unsuppressVex} className="ml-auto">
                  <input type="hidden" name="id" value={v.id} /><input type="hidden" name="back" value={`/systems/${s.id}`} />
                  <button className="btn-ghost text-xs text-accent">未対応に戻す</button>
                </form>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {/* SBOM promoted to a first-class, full-width card (was buried in 設定・詳細). Component list with
          incremental search + filters; export buttons on the header. */}
      <Card title="SBOM：部品一覧">
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <p className="text-xs text-muted">自前の依存・使っている実行環境・OS の部品。name / version / purl / ライセンス。purl・versionで脆弱性照合。</p>
          <span className="ml-auto flex flex-wrap gap-2">
            <a href={`/api/sbom?system=${s.id}`} className="btn-ghost">⬇ SBOM(CycloneDX)</a>
            <a href={`/api/sbom?system=${s.id}&vex=1`} className="btn-ghost">⬇ SBOM＋VEX</a>
            <a href={`/api/findings/csv?host=${s.host_id}&system=${encodeURIComponent(s.root)}&all=1`} className="btn-ghost" title="このプロジェクトの脆弱性一覧をCSVで出力">⬇ 脆弱性CSV</a>
          </span>
        </div>
        {(licByClass.strong > 0 || licByClass.weak > 0) && (
          <p className="mb-2 text-xs">
            <span className="text-muted">ライセンス：</span>
            {licByClass.permissive > 0 && <span className="mr-1 rounded bg-green-100 px-1.5 py-0.5 text-green-700 dark:bg-green-950 dark:text-green-200">寛容 {licByClass.permissive}</span>}
            {licByClass.weak > 0 && <span className="mr-1 rounded bg-amber-100 px-1.5 py-0.5 text-amber-800 dark:bg-amber-950 dark:text-amber-200">弱 {licByClass.weak}</span>}
            {licByClass.strong > 0 && <span className="mr-1 rounded bg-red-100 px-1.5 py-0.5 text-red-700 dark:bg-red-950 dark:text-red-200">強コピーレフト {licByClass.strong} ⚠</span>}
            <Link className="text-accent" href="/sbom?license=copyleft">逆引き →</Link>
          </p>
        )}
        {comps.length === 0
          ? <p className="text-sm text-muted">部品はまだ収集されていません（収集待ち）。</p>
          : <SbomTable components={comps} />}
      </Card>

      <details id="settings" className="scroll-mt-20 rounded-lg border border-line">
        <summary className="cursor-pointer px-4 py-3 text-sm font-semibold">⚙️ 設定・詳細（登録内容／概要／除外パス／改ざん監視）</summary>
        <div className="space-y-6 border-t border-line p-4">
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <Card title="登録内容"><SystemForm v={{ ...s, hostId: s.host_id, detectedStack: detected }} /></Card>
        </div>
        <div className="space-y-6">
          <Card title="概要">
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
              <dt className="text-muted">技術スタック</dt><dd>{s.stack || detected || '-'}</dd>
              {nodeLab && <>
                <dt className="text-muted">Node.js</dt>
                <dd>
                  {nodeInfo?.actual && !nodeInfo.usesHostDefault ? <>サービス実行 <span className="font-mono">{nodeInfo.actual}</span></>
                    : nodeInfo?.declared.length ? <>宣言（{nodeInfo.declaredSource || 'engines/.nvmrc'}）<span className="font-mono">{nodeInfo.declared.join(' / ')}</span></>
                    : <>ホスト既定 <span className="font-mono">{node.hostDefault}</span><span className="text-muted">（プロジェクト固有の指定なし）</span></>}
                </dd>
              </>}
              <dt className="text-muted">パッケージ</dt><dd>{eco.map((e) => `${e.ecosystem} ${e.n}`).join(' / ') || '0'}</dd>
              <dt className="text-muted">未対応の脆弱性</dt><dd><Link className="text-accent" href={`/findings?host=${s.host_id}&system=${encodeURIComponent(s.root)}`}>{total?.n ?? 0}件</Link></dd>
              <dt className="text-muted">検出</dt><dd>{s.origin === 'manual' ? '手動登録' : '自動検出'}・初回 {ago(s.first_seen)}</dd>
              <dt className="text-muted">最終確認</dt><dd>{ago(s.last_seen)}</dd>
            </dl>
          </Card>
          {s.origin === 'manual' && s.root !== '__os__' && (
            <Card title="監視対象から外す">
              <p className="mb-2 text-xs text-muted">登録を解除すると<b>評価の対象外</b>になり、未対応の脆弱性は次回の照合で解消扱いになります。設定（除外パスなど）は保持され、<b>未登録の候補</b>に戻ります（再登録で元に戻せます）。</p>
              <form action={unregisterSystem}><input type="hidden" name="id" value={s.id} /><PendingButton className="btn-ghost text-red-600" pendingText="解除中…">監視対象から外す（登録解除）</PendingButton></form>
            </Card>
          )}
        </div>
      </div>
      {s.root !== '__os__' && (
        <Card title={`除外するパス${excludes.length ? `（${excludes.length}）` : ''}`}>
          <p className="mb-3 text-sm text-muted">
            このシステムが検証用などの目的で<b>あえて中に持っている</b>脆弱なアプリやサンプルを、場所（パス）で除外します。除外したパッケージは数えず通知もしませんが、件数は記録に残ります。反映はホストの次回の報告からです。
          </p>
          {excludes.length > 0 && (
            <ul className="mb-4 divide-y divide-line text-sm">
              {excludes.map((e) => (
                <li key={e.id} className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center">
                  <div className="min-w-0 flex-1">
                    <span className="font-mono">{e.pattern}</span>
                    <span className="ml-2 text-xs text-muted">除外中のパッケージ {e.n}件</span>
                    <div className="text-xs text-muted">理由：{e.reason} ・ <Masked kind="email">{e.created_by}</Masked> ・ {new Date(e.created_at).toLocaleDateString('ja-JP')}{e.review ? ` ・ 見直し期限 ${e.review}` : ''}</div>
                  </div>
                  <form action={removeExclude}><input type="hidden" name="id" value={e.id} /><button className="btn-ghost">解除</button></form>
                </li>
              ))}
            </ul>
          )}
          <form action={addExclude} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto_auto]">
            <input type="hidden" name="systemId" value={s.id} />
            <input name="pattern" className="input font-mono" placeholder="ルート相対（例 research/** や data/環境/**）" required />
            <input name="reason" className="input" placeholder="理由（例：検証用の脆弱なアプリ）" required />
            <input name="review" type="date" className="input" title="見直し期限（任意）" />
            <button className="btn">除外を追加</button>
          </form>
          <p className="mt-2 text-xs text-muted">書き方：<code>data/**</code>（data 配下すべて）、<code>research/**/corpus*/**</code>、<code>test-fixtures</code>。場所はこのシステムのルートからの相対パスです。</p>
        </Card>
      )}

      {s.root !== '__os__' && hinfo?.kind !== 'pull' && (
        <Card title="ファイル改ざん監視（このプロジェクト）">
          {!aideEnabled ? (
            <p className="text-sm text-muted">このホストではファイル改ざん検知が無効です（ホスト側 <code>minisoc2-agent config --aide on</code> で有効化できます）。</p>
          ) : aideCovered ? (
            <p className="text-sm text-green-600">✅ このプロジェクトのディレクトリは改ざん監視に含まれています。配下のファイルが変更・追加・削除されると検知します。</p>
          ) : (
            <>
              <p className="mb-2 text-sm text-muted">
                このプロジェクトのディレクトリは<b>まだ改ざん監視に含まれていません</b>。含めると配下のファイル改ざん（Web改ざん・Webshell 設置など）を検知できます。
                監視範囲の拡大は<b>内容をハッシュ化するため、サーバーからは配布せず</b>、ホスト上で次を実行して適用します（本システムのセキュリティ方針）。
              </p>
              <CopyBlock text={aideAddCmd} />
              <p className="mt-2 text-xs text-muted">※ 大きなデータ/ログを含むディレクトリは「除外するパス」で絞ると、スキャンの打ち切りを防げます。</p>
            </>
          )}
        </Card>
      )}
        </div>
      </details>
    </>
  );
}
