import Link from 'next/link';
import { redirect } from 'next/navigation';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Masked } from '@/components/Mask';
import { Card, ago } from '@/components/ui';
import { InlineEdit } from '@/components/InlineEdit';
import { PullTestButton } from '@/components/PullTestButton';
import { PendingButton } from '@/components/PendingButton';
import { AgentConfigCard, type AgentConfig } from '@/components/AgentConfigCard';
import { ScanScopeEditor } from '@/components/ScanScopeEditor';
import { ConfirmCollect } from '@/components/ConfirmCollect';
import { StackBadge } from '@/components/StackBadge';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import { BulkSystems, type BulkRow } from '@/components/BulkSystems';
import { ProcMonitor } from '@/components/ProcMonitor';
import { SettingsNav, HOST_TABS } from '@/components/SettingsNav';
import { CRITICALITY, EXPOSURE } from '@/lib/systemmeta';
import { LEARN_DAYS, loadProcmonView } from '@/lib/procmon';
import { q, q1 } from '@/lib/db';
import { ipAllowed } from '@/lib/ipallow';
import { agentDistDir } from '@/lib/agentdist';
import { hostAction, pollPullNow, registerSystem, savePullAide, unregisterSystem } from '../../actions';

// 設定 ▸ ホスト別: everything that is configured per host, in one place — 基本 (rename / enable-disable /
// allowed source IPs / delete), プロジェクト (scan scope, registration, classification and URL; "すべてのホスト"
// lists every host's registered projects on one screen), エージェント (config push or pull-SSH status),
// 改ざん監視 (file-integrity scope) and プロセス監視 (collect/alert mode, learned figures, alert criteria).
// The host is chosen with ?host=, the section with ?tab=.
export const dynamic = 'force-dynamic';

const BULK_SQL = `SELECT s.id, s.host_id, h.name AS host, s.root, s.name, s.exposure, s.environment, s.criticality, s.url
  FROM systems s JOIN hosts h ON h.id = s.host_id
  WHERE NOT h.disabled AND NOT s.ignored AND s.origin = 'manual' AND s.root <> '__os__'`;

export default async function HostScopedSettings({ searchParams }: { searchParams: Promise<{ host?: string; tab?: string }> }) {
  const sp = await searchParams;
  const tab = HOST_TABS.some((t) => t.k === sp.tab) ? sp.tab! : 'basic';
  const hosts = await q<{ id: string; name: string; disabled: boolean; mode: string | null }>(
    'SELECT h.id, h.name, h.disabled, p.mode FROM hosts h LEFT JOIN host_procmon p ON p.host_id = h.id ORDER BY h.name');
  const all = tab === 'projects' && sp.host === 'all';
  const id = all ? '' : (hosts.find((x) => x.id === sp.host)?.id ?? hosts[0]?.id ?? '');
  if (!all && sp.host && sp.host !== id) redirect(`/settings/host?${id ? `host=${id}&` : ''}tab=${tab}`);

  const pill = (on: boolean) => `inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-3 py-1 text-xs ${on ? 'border-transparent bg-accent font-semibold text-white dark:text-black' : 'border-line text-muted hover:text-fg'}`;
  const head = (
    <>
      <Breadcrumbs items={[CRUMB.home, CRUMB.settings, { label: 'ホスト別' }]} />
      <SettingsNav scope="host" tab={tab} host={all ? 'all' : id} />
      {hosts.length > 0 && (
        <div className="flex items-center gap-2" role="navigation" aria-label="ホスト">
          <span className="shrink-0 text-xs text-muted">ホスト:</span>
          <div className="flex min-w-0 items-center gap-1.5 overflow-x-auto [scrollbar-width:none] [touch-action:pan-x] [&::-webkit-scrollbar]:hidden">
            {tab === 'projects' && <Link href="/settings/host?host=all&tab=projects" aria-current={all ? 'page' : undefined} className={pill(all)}>すべてのホスト</Link>}
            {hosts.map((x) => (
              <Link key={x.id} href={`/settings/host?host=${x.id}&tab=${tab}`} aria-current={x.id === id ? 'page' : undefined} className={pill(x.id === id)}>
                <Masked kind="host">{x.name}</Masked>
                {x.disabled && <span className="opacity-70">（無効）</span>}
                {tab === 'procmon' && x.mode === 'collect' && <span className="opacity-80">・収集中</span>}
              </Link>
            ))}
          </div>
        </div>
      )}
    </>
  );

  if (all) {
    const rows = await q<BulkRow>(`${BULK_SQL} ORDER BY h.name, s.name`); // same order as the host tree on /findings
    return (<>{head}<BulkSystems rows={rows} /></>);
  }
  if (!id) return (<>{head}<Card><p className="p-4 text-sm text-muted">ホストがまだ登録されていません。<Link href="/enroll" className="ml-1 text-accent">ホストを追加</Link></p></Card></>);

  const h = (await q1<{
    id: string; name: string; disabled: boolean; kind: string; allowed_ips: string[]; last_ip: string | null;
    agent_version: string; agent_config: AgentConfig | null; agent_meta: { intervalHours?: number } | null;
    last_seen_at: Date | null; last_checkin_at: Date | null; ws_online: boolean;
  }>("SELECT id, name, disabled, kind, allowed_ips, last_ip, agent_version, agent_config, agent_meta, last_seen_at, last_checkin_at, COALESCE(ws_seen_at > now() - interval '75 seconds', false) AS ws_online FROM hosts WHERE id=$1", [id]))!;
  const pull = h.kind === 'pull';
  const wsOnline = h.ws_online;
  const title = (
    <div className="flex flex-wrap items-center gap-3">
      <h1 className="text-xl font-semibold"><Masked kind="host">{h.name}</Masked> の設定</h1>
      {pull && <span className="rounded bg-indigo-600 px-2 py-0.5 text-xs text-white">プル型（SSH）</span>}
      {h.disabled && <span className="rounded bg-slate-500 px-2 py-0.5 text-xs text-white">無効</span>}
      <Link href={`/hosts/${h.id}`} className="ml-auto text-xs text-accent">ホストの概要を見る</Link>
    </div>
  );

  if (tab === 'basic') {
    const seenIps = pull ? [] : await q<{ ip: string; last_seen: Date; count: string }>(
      'SELECT host(ip) AS ip, last_seen, count FROM host_seen_ips WHERE host_id=$1 ORDER BY last_seen DESC LIMIT 5', [id]);
    return (<>{head}{title}
      <Card title="管理">
        <div className="flex items-center gap-2 text-sm"><span className="text-muted">ホスト名：</span><InlineEdit action={hostAction} hidden={{ id: h.id, op: 'rename' }} field="name" value={h.name} editLabel="名前を変更" saveLabel="変更" inputClass="input h-8 w-56 text-sm" /></div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <form action={hostAction}><input type="hidden" name="id" value={h.id} /><input type="hidden" name="op" value="rematch" /><PendingButton className="btn-ghost" pendingText="再照合中…" >🔁 今すぐ再照合</PendingButton></form>
          {!pull && <ConfirmCollect hostId={h.id} online={wsOnline} lastSeenAt={h.last_seen_at ? new Date(h.last_seen_at).toISOString() : null} label="⬇ 今すぐ収集" />}
          <form action={hostAction}><input type="hidden" name="id" value={h.id} /><input type="hidden" name="op" value={h.disabled ? 'enable' : 'disable'} /><button className="btn-ghost">{h.disabled ? '有効にする' : (pull ? '無効にする（収集を停止）' : '無効にする（報告を拒否）')}</button></form>
        </div>
        <p className="mt-1 text-xs text-muted">どちらも<b>このホスト全体</b>に効きます。<b>🔁 今すぐ再照合</b>＝ホストに接続せず、取得済みデータを最新CVEで再判定（新CVE・設定変更の反映）。{!pull && <><b>⬇ 今すぐ収集</b>＝ホストに接続して最新を取り直す（SBOM・改ざん・ログ・プロセスすべて。接続中は数秒、未接続は次回チェックインで1回収集）。</>}「無効にする」＝{pull ? 'このホストの定期収集を止めます' : 'このホストからのAPI報告を拒否します'}。</p>
        {!pull && <p className="mt-1 text-xs text-muted">最終チェックイン {h.last_checkin_at ? ago(h.last_checkin_at) : '未（エージェント 0.1.5 以降で対応）'}</p>}
        {!pull && (
          <>
            <div className="mt-3">
              <span className="block text-xs font-semibold text-muted">接続元IP</span>
              {seenIps.length === 0 ? (
                <p className="mt-0.5 text-xs text-muted">まだ接続元IPを観測していません（エージェントの初回報告後に表示されます）。</p>
              ) : (
                <>
                  <p className="mt-0.5 text-xs text-muted">直近の接続元：<span className="font-mono"><Masked kind="addr">{h.last_ip ?? seenIps[0].ip}</Masked></span>（{ago(seenIps[0].last_seen)}）</p>
                  {h.allowed_ips.length > 0 && !ipAllowed(h.last_ip ?? seenIps[0].ip, h.allowed_ips) && (
                    <p className="mt-1 rounded bg-amber-50 px-2 py-1 text-xs text-amber-800 dark:bg-amber-950 dark:text-amber-100">⚠ いま許可中のIPと実際の接続元が一致していません。収集が止まる前に、下のボタンで現在の接続元を許可してください。</p>
                  )}
                  <ul className="mt-1.5 space-y-1">
                    {seenIps.map((s) => { const allowed = ipAllowed(s.ip, h.allowed_ips);
                      return (
                        <li key={s.ip} className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
                          <span className="font-mono"><Masked kind="addr">{s.ip}</Masked></span>
                          <span className="text-muted">{ago(s.last_seen)} · {Number(s.count).toLocaleString()}回</span>
                          {allowed ? <span className="text-green-600">許可済み✓</span> : (
                            <form action={hostAction}>
                              <input type="hidden" name="id" value={h.id} /><input type="hidden" name="op" value="allowip" /><input type="hidden" name="ip" value={s.ip} />
                              <PendingButton className="btn-ghost px-2 py-0.5 text-xs" pendingText="設定中…">このIPに限定</PendingButton>
                            </form>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                  <p className="mt-1 text-[11px] text-muted">「このIPに限定」＝このアドレスからのAPI報告だけを受け付けます（現在の接続元を選べば自分を締め出しません）。</p>
                </>
              )}
            </div>
            <form action={hostAction} className="mt-3 space-y-1">
              <input type="hidden" name="id" value={h.id} /><input type="hidden" name="op" value="allowips" />
              <span className="block text-xs text-muted">許可する接続元IP（手入力）。<b>エージェントを配置したホストのIP</b>を入れると、そのIPからのAPI報告だけを受け付けます。空欄=制限なし。設定すると全体の既定より優先。CIDR可（例 203.0.113.0/24）、改行区切り。</span>
              <textarea className="input font-mono text-xs" name="allowedIps" rows={2} defaultValue={(h.allowed_ips ?? []).join('\n')} placeholder="203.0.113.0/24" />
              <PendingButton className="btn-ghost" pendingText="保存中…">許可IPを保存</PendingButton>
            </form>
          </>
        )}
        <form action={hostAction} className="mt-4 flex gap-2 border-t border-line pt-3">
          <input type="hidden" name="id" value={h.id} /><input type="hidden" name="op" value="delete" />
          <input className="input" name="confirm" placeholder='確認のため delete と入力' /><button className="btn-ghost text-red-600">ホストを削除</button>
        </form>
      </Card>

    </>);
  }

  if (tab === 'projects') {
    const projects = await q<{ id: number; root: string; name: string; origin: string; exposure: string; criticality: string; stack: string; stack_version: string; ignored: boolean; pkgs: string; k: string; c: string; hi: string; total: string }>(
      `SELECT s.id, s.root, s.name, s.origin, s.exposure, s.criticality, s.stack, s.stack_version, s.ignored,
         (SELECT count(*) FROM host_packages p WHERE p.host_id=s.host_id AND s.root = ANY(p.systems)) AS pkgs,
         (SELECT count(*) FROM findings f WHERE f.host_id=s.host_id AND f.status='open' AND s.root = ANY(f.systems) AND f.kev) AS k,
         (SELECT count(*) FROM findings f WHERE f.host_id=s.host_id AND f.status='open' AND s.root = ANY(f.systems) AND NOT f.kev AND f.severity='critical') AS c,
         (SELECT count(*) FROM findings f WHERE f.host_id=s.host_id AND f.status='open' AND s.root = ANY(f.systems) AND NOT f.kev AND f.severity='high') AS hi,
         (SELECT count(*) FROM findings f WHERE f.host_id=s.host_id AND f.status='open' AND s.root = ANY(f.systems)) AS total
       FROM systems s WHERE s.host_id=$1 AND s.root <> '__os__' ORDER BY (s.origin='manual') DESC, s.name`, [id]);
    const registered = projects.filter((p) => p.origin === 'manual');
    const candidates = projects.filter((p) => p.origin !== 'manual');
    const rows = await q<BulkRow>(`${BULK_SQL} AND s.host_id = $1 ORDER BY s.name`, [id]);
    return (<>{head}{title}
      {rows.length > 0 && <BulkSystems rows={rows} heading="区分・URL" />}
      <Card title={`脆弱性・SBOM：スキャン範囲と監視プロジェクト（登録済み ${registered.length}／候補 ${candidates.length}）`}
        right={pull ? (
          <form action={pollPullNow}><input type="hidden" name="id" value={h.id} />
            <PendingButton className="btn-ghost text-xs" pendingText="収集中…（十数秒）">🔄 サーバーを再スキャンして候補を更新</PendingButton>
          </form>
        ) : undefined}>
        {!pull && h.agent_config && (
          <div className="mb-4 space-y-2 rounded border border-line p-3">
            <h3 className="text-sm font-semibold">① スキャン範囲（どこを漁るか）</h3>
            <p className="text-xs text-muted">ここに含めたディレクトリを漁って、下の「見つかったプロジェクト」を検出します。広すぎると重くなるので「除外」で絞ります。</p>
            <ScanScopeEditor scanPaths={h.agent_config.scanPaths ?? []} skipDirs={h.agent_config.skipDirs ?? []} hostId={h.id} online={wsOnline} />
          </div>
        )}
        <h3 className="text-sm font-semibold">② 見つかったプロジェクト</h3>
        <p className="mb-3 text-sm text-muted">
          {!pull && h.agent_config ? '①の範囲から自動検出されたものです。' : `${pull ? 'SSH収集' : 'エージェントのスキャン'}から自動検出したものです。`}
          評価（SBOM・脆弱性・改ざん検知）は<b>登録済みだけ</b>に対して行います。候補は内容を確認して「登録」すると評価対象になります。
          {pull && <><br />サーバー側でフォルダをアーカイブ・追加した後は、右上の「再スキャン」で候補を最新化できます（接続と収集に十数秒かかります）。</>}
          <Link href={`/systems/new?host=${h.id}`} className="ml-1 text-accent">手動でプロジェクトを追加</Link>
        </p>
        <h3 className="mb-1 text-xs font-semibold text-muted">登録済み</h3>
        {registered.length ? (
          <ul className="mb-4 divide-y divide-border text-sm">
            {registered.map((p) => (
              <li key={p.id} className="flex flex-col gap-1 py-1.5 sm:flex-row sm:items-center sm:gap-2">
                <span className="flex min-w-0 flex-wrap items-center gap-1.5">
                  <Link href={`/systems/${p.id}`} className="font-medium text-accent"><Masked kind="system">{p.name}</Masked></Link>
                  {p.exposure === 'public' && <span className="rounded bg-red-100 px-1.5 text-[11px] text-red-700 dark:bg-red-950 dark:text-red-200">{EXPOSURE.public}</span>}
                  {p.exposure !== 'public' && p.exposure !== 'unknown' && <span className="rounded bg-bg px-1.5 text-[11px] text-muted">{EXPOSURE[p.exposure]}</span>}
                  {p.criticality !== 'normal' && <span className="rounded bg-bg px-1.5 text-[11px] text-muted">{CRITICALITY[p.criticality]}</span>}
                  <StackBadge stack={p.stack} version={p.stack_version} />
                  {p.ignored && <span className="rounded bg-slate-500 px-1.5 text-[11px] text-white">除外中</span>}
                  <span className="hidden font-mono text-xs text-muted md:inline"><Masked kind="path">{p.root}</Masked></span>
                </span>
                <span className="ml-auto flex shrink-0 items-center gap-3 text-xs">
                  <span className="text-muted">pkg {p.pkgs}</span>
                  <span className={Number(p.k) ? 'font-semibold text-red-600' : 'text-muted'}>KEV {p.k}</span>
                  <span className={Number(p.c) ? 'text-orange-600' : 'text-muted'}>緊急 {p.c}</span>
                  <span className={Number(p.hi) ? 'text-yellow-600' : 'text-muted'}>高 {p.hi}</span>
                  <Link href={`/systems/${p.id}`} className="btn-ghost">編集</Link>
                  <form action={unregisterSystem}><input type="hidden" name="id" value={p.id} /><PendingButton className="btn-ghost text-red-600" pendingText="解除中…">はずす</PendingButton></form>
                </span>
              </li>
            ))}
          </ul>
        ) : <p className="mb-4 text-sm text-muted">まだ登録済みプロジェクトはありません。</p>}
        <h3 className="mb-1 text-xs font-semibold text-muted">未登録の候補</h3>
        {candidates.length ? (
          <ul className="divide-y divide-border text-sm">
            {candidates.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center gap-2 py-1.5">
                <span className="font-medium"><Masked kind="system">{p.name}</Masked></span>
                <StackBadge stack={p.stack} version={p.stack_version} />
                <span className="font-mono text-xs text-muted"><Masked kind="path">{p.root}</Masked></span>
                <span className="ml-auto text-xs text-muted">{p.pkgs} パッケージ</span>
                <Link href={`/systems/${p.id}`} className="btn-ghost">詳細</Link>
                <form action={registerSystem}><input type="hidden" name="id" value={p.id} /><PendingButton className="btn" pendingText="登録中…">登録</PendingButton></form>
              </li>
            ))}
          </ul>
        ) : <p className="text-sm text-muted">候補はありません。</p>}
      </Card>

    </>);
  }

  if (tab === 'agent') {
    let agentLatest = '';
    try { agentLatest = (JSON.parse(readFileSync(join(agentDistDir(), 'manifest.json'), 'utf8')) as { latest?: string }).latest ?? ''; } catch { /* no manifest */ }
    const pullCfg = pull ? await q1<{ ssh_host: string; ssh_port: number; ssh_user: string; auth: string; every_hours: number; last_poll_at: Date | null; last_error: string | null }>(
      'SELECT ssh_host, ssh_port, ssh_user, auth, every_hours, last_poll_at, last_error FROM pull_targets WHERE host_id=$1', [id]) : null;
    return (<>{head}{title}
      {!pull && h.agent_config && (
        <Card title="エージェント設定（ログ・収集間隔・更新）">
          <p className="mb-3 text-sm text-muted">ログ収集・収集間隔・エージェント更新を変更できます。保存すると<b>再認証のうえエージェントへ配布</b>され、エージェントが（接続中なら即座に）振る舞いを変えます。</p>
          <AgentConfigCard show="agent" cfg={h.agent_config} version={h.agent_version} latest={agentLatest} intervalHours={h.agent_meta?.intervalHours} hostId={h.id} online={wsOnline} />
        </Card>
      )}
      {!pull && !h.agent_config && <Card><p className="text-sm text-muted">エージェントからまだ設定の報告がありません（初回の報告後に表示されます）。</p></Card>}
      {pull && pullCfg && (
        <Card title="SSH接続の状態（プル型）">
          <p className="mb-2 text-xs text-muted">
            このホストはエージェントを置けないため、サーバーから<b>読み取り専用SSH</b>で定期的に収集しています。ここは<b>接続先と最終結果</b>の確認用です（収集の手動実行は「プロジェクト」タブの「🔄 再スキャン」から）。
          </p>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-muted">接続先</dt><dd className="font-mono"><Masked kind="generic">{pullCfg.ssh_user}</Masked>@<Masked kind="addr">{pullCfg.ssh_host}</Masked>:{pullCfg.ssh_port}（{pullCfg.auth === 'key' ? '鍵' : 'パスワード'}）</dd>
            <dt className="text-muted">収集間隔</dt><dd>{pullCfg.every_hours} 時間ごと</dd>
            <dt className="text-muted">最終収集</dt><dd>{ago(pullCfg.last_poll_at)}</dd>
            <dt className="text-muted">状態</dt><dd>{pullCfg.last_error ? <span className="text-red-600">エラー</span> : <span className="text-green-600">正常</span>}</dd>
            {pullCfg.last_error && <><dt className="text-red-600">詳細</dt><dd className="break-all text-red-600">{pullCfg.last_error}</dd></>}
          </dl>
          <p className="mt-2 text-xs text-muted">接続やコマンドのどこで止まるか・エラー内容をライブで確認できます（読み取り専用の収集を1回実行）。</p>
          <PullTestButton hostId={h.id} />
        </Card>
      )}
    </>);
  }

  if (tab === 'aide') {
    const pullCfg = pull ? await q1<{ aide_paths: string[]; aide_excludes: string[] }>('SELECT aide_paths, aide_excludes FROM pull_targets WHERE host_id=$1', [id]) : null;
    return (<>{head}{title}
      {!pull && h.agent_config && (
        <Card title="ファイル改ざん監視の対象">
          <p className="mb-3 text-sm text-muted">検知の結果は「ファイル改ざん」で確認できます。ここでは<b>監視対象</b>を設定します。保存すると<b>再認証のうえエージェントへ配布</b>されます。</p>
          <AgentConfigCard show="aide" cfg={h.agent_config} version={h.agent_version} latest="" intervalHours={h.agent_meta?.intervalHours} hostId={h.id} online={wsOnline} />
        </Card>
      )}
      {!pull && !h.agent_config && <Card><p className="text-sm text-muted">エージェントからまだ設定の報告がありません（初回の報告後に表示されます）。</p></Card>}
      {pull && pullCfg && (
        <Card title="ファイル改ざん検知の監視対象（AIDE相当）">
          <p className="text-xs text-muted">検知の結果は「ファイル改ざん」で確認できます。ここでは<b>監視対象のディレクトリ</b>を設定します。</p>
          <form action={savePullAide} className="mt-3 space-y-2">
            <input type="hidden" name="id" value={h.id} />
            <h3 className="text-xs font-semibold text-muted">監視ディレクトリ（複数可・改行区切り）</h3>
            <p className="text-xs text-muted">この配下のファイルを読み取り専用でハッシュし、改ざんを検知します。何本でも登録できます。例：<code>~/www/example.com</code>、<code>~/bin</code>。空欄なら SSH鍵・crontab のみ。</p>
            <textarea name="aidePaths" rows={3} className="input font-mono text-xs" defaultValue={(pullCfg.aide_paths ?? []).join('\n')} placeholder={'~/www/example.com\n~/bin'} />
            <h3 className="text-xs font-semibold text-muted">除外するサブディレクトリ・ファイル（複数可・改行区切り）</h3>
            <p className="text-xs text-muted">上の監視対象から外すパス。ディレクトリ（配下ごと）・単一ファイルのどちらも可。<b>glob 可</b>（<code>*</code>＝1階層、<code>**</code>＝全階層、<code>?</code>＝1文字）。例：<code>~/www/example.com/cache</code>、<code>**/wp-content/uploads</code>、<code>**/*.log</code>（node_modules・.git・vendor は自動除外）。</p>
            <textarea name="aideExcludes" rows={2} className="input font-mono text-xs" defaultValue={(pullCfg.aide_excludes ?? []).join('\n')} placeholder={'**/cache\n~/www/example.com/wp-content/uploads'} />
            <PendingButton className="btn-ghost" pendingText="保存中…">保存（次回の収集から反映）</PendingButton>
          </form>
        </Card>
      )}
    </>);
  }

  const view = await loadProcmonView(id);
  return (<>{head}{title}<ProcMonitor key={id} hostId={id} view={view} learnDays={LEARN_DAYS} /></>);
}
