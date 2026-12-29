import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import QRCode from 'qrcode';
import { ActionForm } from '@/components/ActionForm';
import { Card, SEV_LABEL } from '@/components/ui';
import { currentUser, getTotp, listUsers } from '@/lib/auth';
import { otpauthURL } from '@/lib/totp';
import Link from 'next/link';
import { getMail, getPolicy, getSetting, integrationStatus, INTEGRATION_ENV, type SevLevel } from '@/lib/settings';
import { RUNTIME_PRODUCT_LIST } from '@/lib/runtime';
import type { KeyCheck } from '@/lib/integrations';
import { q } from '@/lib/db';
import { Masked } from '@/components/Mask';
import { confirmTotp, disableTotp2fa, saveMail, savePolicy, startTotp, addUserAction, deleteUserAction, resetUserPasswordAction, changeUserEmailAction, deletePasskeyAction, renamePasskeyAction, saveRules, testLogLine } from '../actions';
import { getRulesForUi } from '@/lib/ruleconfig';
import { LEARN_DAYS, loadProcmonView } from '@/lib/procmon';
import { ProcMonitor } from '@/components/ProcMonitor';
import { IntegrationsPanel } from '@/components/IntegrationsPanel';
import { InlineEdit } from '@/components/InlineEdit';
import { ConfirmButton } from '@/components/ConfirmButton';
import { listPasskeys } from '@/lib/webauthn';
import { PasskeyManager } from '@/components/PasskeyManager';
import { TrustedIpEditor } from '@/components/TrustedIpEditor';

const USER_MSG: Record<string, string> = {
  deleted: 'ユーザーを削除しました。', pwreset: 'パスワードを再設定しました（対象ユーザーは次回ログインから新パスワード）。',
  self: '自分自身は削除できません。', last: '最後の管理者は削除できません。', pwerr: 'パスワードは8文字以上にしてください。',
  emailchanged: 'メールアドレスを変更しました。', emailerr: 'メールアドレスが不正か、既に使われています。',
};

// The action-line options, with the cumulative "how many findings this would make actionable" shown inline
// so the impact of each choice is visible before saving.
const LEVELS: { v: SevLevel; label: string }[] = [
  { v: 'critical', label: '緊急（CVSS 9.0以上）' }, { v: 'high', label: '高 以上' }, { v: 'medium', label: '中 以上' }, { v: 'low', label: '低 以上（すべて）' },
];
function levelSelect(name: string, value: SevLevel, cum: Record<SevLevel, number>) {
  return (
    <select name={name} defaultValue={value} className="input">
      {LEVELS.map((l) => <option key={l.v} value={l.v}>{l.label} — 対象 {cum[l.v]}件（KEV含む）</option>)}
    </select>
  );
}

function Field({ label, children, hint }: { label: string; children: React.ReactNode; hint?: string }) {
  return (
    <label className="block text-sm">
      <span className="mb-1 block text-muted">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-muted">{hint}</span>}
    </label>
  );
}

const TABS: { k: string; label: string }[] = [
  { k: 'notify', label: '通知・ルール' }, { k: 'rules', label: '検知ルール' }, { k: 'procmon', label: 'プロセス監視' }, { k: 'integrations', label: '連携・APIキー' }, { k: 'account', label: 'アカウント・認証' },
];
const RULE_SEVS: string[] = ['critical', 'high', 'medium', 'low', 'info'];
const RULE_NOTIFY: { v: string; label: string }[] = [
  { v: 'web', label: '画面に通知' }, { v: 'mail', label: '画面＋即時メール' }, { v: 'off', label: '記録のみ（通知なし）' },
];
export default async function SettingsPage({ searchParams }: { searchParams: Promise<{ totp?: string; user?: string; tab?: string; intg?: string; host?: string }> }) {
  const mail = await getMail();
  const p = await getPolicy();
  // Cumulative open-finding counts per action line, so each dropdown option shows its real impact.
  const [sc] = await q<{ kev: string; crit: string; high: string; med: string; low: string }>(
    `SELECT count(*) FILTER (WHERE kev) kev,
            count(*) FILTER (WHERE NOT kev AND severity='critical') crit,
            count(*) FILTER (WHERE NOT kev AND severity='high') high,
            count(*) FILTER (WHERE NOT kev AND severity='medium') med,
            count(*) FILTER (WHERE NOT kev AND severity='low') low
     FROM findings WHERE status='open'`);
  const n = { kev: Number(sc?.kev ?? 0), crit: Number(sc?.crit ?? 0), high: Number(sc?.high ?? 0), med: Number(sc?.med ?? 0), low: Number(sc?.low ?? 0) };
  const cum: Record<SevLevel, number> = {
    critical: n.kev + n.crit,
    high: n.kev + n.crit + n.high,
    medium: n.kev + n.crit + n.high + n.med,
    low: n.kev + n.crit + n.high + n.med + n.low,
  };
  const sp = await searchParams;
  const { totp: totpState, user: userMsg } = sp;
  const tab = TABS.some((t) => t.k === sp.tab) ? sp.tab! : 'notify';
  const rules = tab === 'rules' ? await getRulesForUi() : [];
  const pmHosts = tab === 'procmon'
    ? await q<{ id: string; name: string; mode: string | null }>('SELECT h.id, h.name, p.mode FROM hosts h LEFT JOIN host_procmon p ON p.host_id = h.id WHERE NOT h.disabled ORDER BY h.name')
    : [];
  const pmHost = pmHosts.find((h) => h.id === sp.host)?.id ?? pmHosts[0]?.id ?? '';
  const pmView = pmHost ? await loadProcmonView(pmHost) : null;
  const intg = await integrationStatus();
  const checks = await getSetting<Record<string, KeyCheck>>('integration_checks', {});
  const user = await currentUser();
  const users = await listUsers();
  const totp = user ? await getTotp(user.id) : { enabled: false, secret: '' };
  const passkeys = user ? await listPasskeys(user.id) : [];
  const qrSvg = totpState === 'setup' && user && totp.secret && !totp.enabled
    ? await QRCode.toString(otpauthURL(user.email, totp.secret), { type: 'svg', margin: 1, width: 192 })
    : '';
  return (
    <>
      <Breadcrumbs items={[CRUMB.home, { label: '設定' }]} />
    <div className="mb-4 flex flex-wrap gap-1 border-b border-line">
      {TABS.map((t) => (
        <Link key={t.k} href={`/settings?tab=${t.k}`} className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === t.k ? 'border-accent font-semibold' : 'border-transparent text-muted hover:text-fg'}`}>{t.label}</Link>
      ))}
    </div>
    <div className="grid gap-6 lg:grid-cols-2">
      {tab === 'notify' && (<>
      <Card title="メール通知（Gmail）">
        <p className="mb-4 text-sm text-muted">
          Gmail の SMTP を<b>アプリパスワード</b>で使います（Google アカウント → セキュリティ → 2段階認証プロセス → アプリパスワード）。パスワードは暗号化して保存します。
        </p>
        <ActionForm action={saveMail} className="space-y-3">
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" name="enabled" defaultChecked={mail.enabled} /> 通知をメールで送る</label>
          <div className="grid grid-cols-3 gap-3">
            <div className="col-span-2"><Field label="SMTPサーバー"><input name="host" className="input" defaultValue={mail.host} /></Field></div>
            <Field label="ポート"><input name="port" type="number" className="input" defaultValue={mail.port} /></Field>
          </div>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" name="secure" defaultChecked={mail.secure} /> SSL/TLS で接続（ポート465）。587番の STARTTLS ならオフのまま。</label>
          <Field label="Gmailアドレス（SMTPユーザー）" hint="アプリパスワードを発行したGmailアカウント。空欄なら差出人のアドレスを使います。"><input name="user" type="email" className="input" defaultValue={mail.user} placeholder={mail.from || 'you@gmail.com'} /></Field>
          <Field label="アプリパスワード" hint={mail.passwordEnc ? '保存済みです。変更しない場合は空欄のままにしてください。' : '未設定です。'}><input name="password" type="password" className="input" autoComplete="new-password" /></Field>
          <Field label="差出人（任意）"><input name="from" className="input" defaultValue={mail.from} placeholder="minisoc2 <you@gmail.com>" /></Field>
          <Field label="通知先" hint="複数ある場合はカンマ区切り。"><input name="to" className="input" defaultValue={mail.to} /></Field>
          <div className="flex gap-2">
            <button className="btn" name="test" value="0">保存</button>
            <button className="btn-ghost" name="test" value="1">保存してテストメールを送る</button>
          </div>
        </ActionForm>
      </Card>
      <Card title="検知と通知のルール">
        <ActionForm action={savePolicy} className="space-y-3">
          <div className="rounded-md border border-line bg-bg p-3">
            <p className="mb-2 text-sm font-semibold">対応レベル（深刻度ライン）</p>
            <p className="mb-3 text-xs text-muted">「これ以上の深刻度を"要対応"として扱う」ラインです。画面とメールで別々に設定できます。各選択肢に<b>今その設定なら何件が対象になるか</b>を表示しています（現在 開いている脆弱性：緊急{n.crit}・高{n.high}・中{n.med}・低{n.low}、KEV{n.kev}）。</p>
            <div className="space-y-3">
              <Field label="対応ライン（画面）" hint="ホーム「今日やる」・緊急カウント・脆弱性タブの既定・各バッジに反映。">{levelSelect('screenLevel', p.screenLevel, cum)}</Field>
              <Field label="即時メールの深刻度" hint="これ未満は日次まとめに回します。">{levelSelect('mailLevel', p.mailLevel, cum)}</Field>
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" name="notifyKev" defaultChecked={p.notifyKev} /> 悪用が確認された脆弱性（CISA KEV）は深刻度にかかわらずメール・要対応にする</label>
              <label className="flex items-start gap-2 text-sm"><input type="checkbox" name="watchAlwaysImmediate" defaultChecked={p.watchAlwaysImmediate} className="mt-1" /> <span>ウォッチ登録CVEは深刻度に関係なく即時メール<br /><span className="text-xs text-muted">オフ時：「修正版が出た／解消」のときは即時、ただの「検出」は上の即時メール深刻度に従います。</span></span></label>
            </div>
          </div>
          <Field label="日次まとめメールの時刻（時、サーバー時刻）" hint="全ホストの未対応件数（KEV/緊急/高/新規/監視）を1通にまとめ、毎日この時刻に送ります（0件のホストも表示）。-1 で停止。"><input name="digestHour" type="number" className="input" defaultValue={p.digestHour ?? 8} /></Field>
          <Field label="報告が途絶えたらアラートを出すまでの時間（時間）"><input name="staleHours" type="number" className="input" defaultValue={p.staleHours} /></Field>
          <Field label="全ホストを毎日再照合する時刻（時、サーバー時刻）" hint="ソフトが変わっていなくても、新しく公表されたCVEを拾います。"><input name="fullRematchHour" type="number" className="input" defaultValue={p.fullRematchHour} /></Field>
          <Field label="OSV照合結果のキャッシュ（時間）"><input name="osvCacheHours" type="number" className="input" defaultValue={p.osvCacheHours} /></Field>
          <Field label="生ログの保存期間（日）" hint="ログ監視で使います。集計値は期間に関係なく永続的に保存します。"><input name="logRetentionDays" type="number" className="input" defaultValue={p.logRetentionDays} /></Field>
          <div className="mt-2 border-t border-line pt-4">
            <span className="mb-1 block font-medium">信頼済みIP（分析・アラート・表示から除外）</span>
            <p className="mb-2 text-xs text-muted">会社・自宅・監視サービスなど<b>確認不要な送信元</b>をCIDR＋ラベルで登録。ログ/不審通信先/相関などの<b>分析・アラート契機・画面表示から除外</b>します（取り込みは従来どおり）。表示は各画面のトグル「信頼済みIPも表示」でON可。<b>※「既定の許可接続元IP」（下）とは別物</b>（あちらはAPI報告を受け付ける送信元の制限）。</p>
            <TrustedIpEditor initial={p.trustedIps ?? []} />
          </div>
          <Field label="既定の許可接続元IP（全ホスト共通）" hint="エージェント/SSHの接続を許可するIP・CIDR（例 203.0.113.0/24）。改行かカンマ区切り。空欄なら制限なし。ホストごとに個別設定した場合はそちらが優先されます。"><textarea name="defaultAllowedIps" rows={2} className="input font-mono" defaultValue={(p.defaultAllowedIps ?? []).join('\n')} placeholder="203.0.113.0/24&#10;2001:db8::/32" /></Field>
          <Field label="ディスク使用率の上限（%）" hint="超えると生ログの保存を一時停止します（ルール判定と集計は続けます）。"><input name="diskGuardPercent" type="number" className="input" defaultValue={p.diskGuardPercent} /></Field>
          <Field label="ストレージ逼迫アラートのしきい値（%）" hint="監視対象ホストのいずれかのボリュームの使用率がこの値以上になると『逼迫』アラート（資産▸ストレージの赤バッジ＋即時メール）を出します。下回ると自動で解消します。既定90%。"><input name="diskUsageAlertPercent" type="number" min={50} max={99} className="input" defaultValue={p.diskUsageAlertPercent ?? 90} /></Field>
          <Field label="証明書 期限警告（日）" hint="TLS証明書が失効まで何日以内になったら警告（高）を出すか。既定7日。失効済みは常に緊急。この日数より前には出しません。"><input name="certExpiryDays" type="number" min={1} max={365} className="input" defaultValue={p.certExpiryDays ?? 7} /></Field>
          <Field label="改ざん検知：SHA計算の最大ファイル数（プル型ホスト用）" hint="プル型（SSH読み取り専用）ホストの改ざん検知で、内容SHAを計算するコード/設定ファイルの上限。既定8000。全ファイルは size+mtime で常に監視するので、この上限を超えても検知のカバレッジは維持され、超過分は「内容SHAによる強検証」だけが先頭から上限まで、という意味です。大量のコードがある場合のみ引き上げを検討。※ 通常（エージェント）型には適用されません。"><input name="aideFileMax" type="number" min={100} max={200000} className="input" defaultValue={p.aideFileMax ?? 8000} /></Field>
          <Field label="プル型の収集タイムアウト（秒）" hint="プル型（SSH読み取り専用）ホスト1回の収集の最大秒数。監視対象が多く収集が長引くホストで延長します（既定180）。短すぎると収集が完了せず報告が途絶え「報告停止」になります。延長は対症療法で、根本は監視対象（aidePaths/除外）の見直しが有効。※ 通常（エージェント）型には適用されません。"><input name="pullTimeoutSec" type="number" min={30} max={1800} className="input" defaultValue={p.pullTimeoutSec ?? 180} /></Field>
          <Field label="保守ウィンドウ（分）" hint="ホストの再起動またはパッケージ更新の直後この分数は、相関インシデントの判定で『削除済みバイナリ稼働』『ログ量スパイク』を減点します（更新直後は正常挙動のため誤検知抑制）。該当アラート自体は消えません。既定60分、0で無効。"><input name="maintenanceWindowMin" type="number" min={0} max={1440} className="input" defaultValue={p.maintenanceWindowMin ?? 60} /></Field>
          <Field label="ログ量スパイク検知から除外するソース" hint="自分自身（minisoc2エージェント）の起動/停止ログなど、脅威ではない既知ノイズのソースを除外します。改行かカンマ区切り。例：journal:minisoc2-agent-wait.service。※ init.scope は既定では除外しません（正規サービスの異常な再起動を見逃さないため。必要なら journal:init.scope を追加）。"><textarea name="logSpikeIgnoreSources" rows={2} className="input font-mono" defaultValue={(p.logSpikeIgnoreSources ?? []).join('\n')} placeholder="journal:minisoc2-agent-wait.service" /></Field>
          <div className="mt-2 border-t border-line pt-4 text-sm">
            <span className="mb-2 block font-medium">サーバーソフト（監視対象）</span>
            <input type="hidden" name="runtimeSection" value="1" />
            <div className="grid grid-cols-2 gap-x-4 gap-y-2.5 sm:grid-cols-3">
              {RUNTIME_PRODUCT_LIST.map((r) => (
                <label key={r.product} className="flex items-center gap-1.5">
                  <input type="checkbox" name="runtimeEnabled" value={r.product} defaultChecked={!(p.runtimeDisabled ?? []).includes(r.product)} /> {r.label}
                </label>
              ))}
            </div>
            <span className="mt-2 block text-xs text-muted">チェックした製品の<b>本体バージョンのEOL/最新未満を検知・アラート</b>します（全ホスト共通）。外すと検知・アラートを止め、資産（ホスト）画面の一覧からも表示しません。例：Ruby を使っていなければ外す。</span>
            <span className="mt-2 block text-xs text-muted"><b>「最新未満」は"新しい版が出ている"という衛生情報</b>で、それ自体は脆弱性ではありません（既定は「高」）。PHP・Node.js のみ、公式フィードで<b>その新版がセキュリティリリース</b>と分かった場合に自動で<b>緊急</b>へ格上げします。その他の製品（Apache/Nginx/MySQL 等）の実際のCVEは、OSパッケージとして入っていれば<b>OSアドバイザリ経由で別途検知</b>されます。</span>
          </div>
          <div className="mt-2 border-t border-line pt-4"><button className="btn">保存</button></div>
        </ActionForm>
      </Card>
      </>)}

      {tab === 'rules' && (
        <Card title="検知ルール（ログ）">
          <p className="mb-3 text-sm text-muted">ログ1行ごとに評価する高シグナルの検知ルールです。各ルールの<b>有効/無効・重大度・しきい値・通知先</b>を調整でき、<b>保存すると即時反映</b>されます（再起動不要）。判定ロジック（正規表現）は安全性確保のためコード側に固定で、ここでは運用パラメータのみ変更します。各ルールの<b>直近7日の発生件数</b>を表示しているので、頻度を見て「画面のみ／即時メール」を選べます（ヘッダーの🔔通知履歴でも時系列に確認できます）。</p>
          <ActionForm action={saveRules} className="space-y-2">
            {(['web', 'log'] as const).map((catKey) => {
              const group = rules.filter((r) => r.category === catKey);
              if (!group.length) return null;
              return (
                <div key={catKey} className="space-y-2">
                  <div className="mt-2 text-xs font-semibold text-muted">{catKey === 'web' ? 'Webアクセスログ' : 'システム/認証ログ'}</div>
                  {group.map((r) => (
                    <div key={r.id} className="rounded-lg border border-line bg-bg p-3">
                      <label className="flex items-start gap-2">
                        <input type="checkbox" name={`enabled_${r.id}`} defaultChecked={r.enabled} className="mt-1" />
                        <span className="min-w-0">
                          <span className="block text-sm font-medium">{r.title}{r.overridden && <span className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 text-[10px] text-amber-800 dark:bg-amber-950 dark:text-amber-200">変更済み</span>}</span>
                          <span className="block text-[11px] text-muted">ID: {r.id}・{r.mode === 'firstseen' ? '初見で通知' : r.mode === 'threshold' ? '件数しきい値' : '都度（1時間に1回に抑制）'}・<span className={r.hits7 > 0 ? 'text-fg' : ''}>直近7日 {r.hits7}件{r.lastDay ? `（最終 ${r.lastDay}）` : ''}</span></span>
                        </span>
                      </label>
                      <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
                        <label className="flex items-center gap-1">重大度
                          <select name={`sev_${r.id}`} defaultValue={r.severity} className="input w-auto py-1 text-xs">
                            {RULE_SEVS.map((s) => <option key={s} value={s}>{SEV_LABEL[s] ?? s}</option>)}
                          </select>
                        </label>
                        {r.mode === 'threshold' && (
                          <label className="flex items-center gap-1">しきい値
                            <input name={`tc_${r.id}`} type="number" min={1} defaultValue={r.thresholdCount ?? ''} className="input w-16 py-1 text-xs" /> 件 /
                            <input name={`wm_${r.id}`} type="number" min={1} defaultValue={r.windowMin ?? ''} className="input w-16 py-1 text-xs" /> 分
                          </label>
                        )}
                        <label className="flex items-center gap-1">通知先
                          <select name={`notify_${r.id}`} defaultValue={r.notify} className="input w-auto py-1 text-xs">
                            {RULE_NOTIFY.map((o) => <option key={o.v} value={o.v}>{o.label}</option>)}
                          </select>
                        </label>
                      </div>
                    </div>
                  ))}
                </div>
              );
            })}
            <div className="mt-2 border-t border-line pt-4"><button className="btn">保存（即時反映）</button></div>
          </ActionForm>

          <div className="mt-6 border-t border-line pt-4">
            <h3 className="mb-2 text-sm font-semibold">ルールのテスト</h3>
            <p className="mb-2 text-xs text-muted">ログ1行を貼り付けると、どのルールに一致するか（現在の有効/無効を反映）を確認できます。</p>
            <ActionForm action={testLogLine} className="space-y-2">
              <input name="source" placeholder="ソース（任意・例 journal:sshd / access_log）" className="input w-full text-sm" />
              <input name="message" placeholder="ログ行を貼り付け" className="input w-full text-sm" />
              <button className="btn text-sm">テスト</button>
            </ActionForm>
          </div>
        </Card>
      )}

      {tab === 'procmon' && (
        <div className="lg:col-span-2">
          {pmHosts.length === 0 ? <Card><p className="text-sm text-muted">ホストがまだ登録されていません。</p></Card> : (<>
            <div className="mb-4 flex flex-wrap gap-1.5" role="navigation" aria-label="ホスト">
              {pmHosts.map((h) => (
                <Link key={h.id} href={`/settings?tab=procmon&host=${h.id}`} aria-current={h.id === pmHost ? 'page' : undefined}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm ${h.id === pmHost ? 'border-accent bg-panel font-semibold' : 'border-line text-muted hover:text-fg'}`}>
                  <Masked kind="host">{h.name}</Masked>
                  {h.mode === 'collect' && <span className="rounded bg-amber-100 px-1.5 text-[11px] font-normal text-amber-800 dark:bg-amber-950 dark:text-amber-200">収集中</span>}
                </Link>
              ))}
            </div>
            {pmView && <ProcMonitor key={pmHost} hostId={pmHost} view={pmView} learnDays={LEARN_DAYS} />}
          </>)}
        </div>
      )}

      {tab === 'integrations' && (
        <Card title="連携・APIキー">
          <p className="mb-3 text-sm text-muted">外部の脆弱性データベースと連携するためのキーです。<b>キーは暗号化して保存</b>し、画面には表示しません（設定済みか否かだけ表示）。環境変数（.env）で設定済みの場合はそれも使われ、ここで入力した値が優先されます。</p>
          <IntegrationsPanel status={intg} envNames={INTEGRATION_ENV} initialChecks={checks} />
        </Card>
      )}

      {tab === 'account' && (<>
      <Card title="ユーザー管理">
        <p className="mb-3 text-sm text-muted">ログインできる管理者です。<b>全員が同じ権限（管理者）</b>で、各自が自分のメール・パスワード・2段階認証を持ちます。操作は「変化の履歴（運用の記録）」に実行者付きで残ります。</p>
        {userMsg && USER_MSG[userMsg] && <p className={`mb-3 text-sm ${['self', 'last', 'pwerr', 'emailerr'].includes(userMsg) ? 'text-red-600' : 'text-green-600'}`}>{USER_MSG[userMsg]}</p>}
        <div className="overflow-x-auto">
          <table className="tbl"><thead><tr><th>メール</th><th>2FA</th><th>最終ログイン</th><th>操作</th></tr></thead><tbody>
            {users.map((uu) => (
              <tr key={uu.id}>
                <td className="break-all"><Masked kind="email">{uu.email}</Masked>{uu.id === user?.id && <span className="ml-1 text-xs text-muted">（自分）</span>}</td>
                <td className="whitespace-nowrap text-xs">{uu.totp_enabled ? '✅ 有効' : '—'}</td>
                <td className="whitespace-nowrap text-xs text-muted">{uu.last_login_at ? new Date(uu.last_login_at).toLocaleString('ja-JP') : '未ログイン'}</td>
                <td>
                  <div className="flex flex-wrap items-center gap-2">
                    <InlineEdit action={changeUserEmailAction} hidden={{ id: uu.id }} field="email" value={uu.email} type="email" editLabel="メール変更" saveLabel="変更" inputClass="input h-8 w-56 text-xs" />
                    <InlineEdit action={resetUserPasswordAction} hidden={{ id: uu.id }} field="password" type="text" revealLabel="パスワード再設定" saveLabel="設定" placeholder="新しいパスワード（8字以上）" inputClass="input h-8 w-48 text-xs" />
                    {uu.id !== user?.id && <ConfirmButton action={deleteUserAction} hidden={{ id: uu.id }} label="削除" danger />}
                  </div>
                </td>
              </tr>
            ))}
          </tbody></table>
        </div>
        <div className="mt-4 border-t border-line pt-3">
          <p className="mb-2 text-sm font-medium">ユーザーを追加</p>
          <ActionForm action={addUserAction} className="flex flex-wrap items-end gap-2">
            <Field label="メールアドレス"><input name="email" type="email" className="input" placeholder="person@example.com" autoComplete="off" /></Field>
            <Field label="仮パスワード（8文字以上）"><input name="password" type="text" className="input" autoComplete="off" /></Field>
            <button className="btn">追加</button>
          </ActionForm>
          <p className="mt-2 text-xs text-muted">追加後、本人がこの仮パスワードでログイン → パスワード変更＆2段階認証を各自で登録してください。</p>
        </div>
      </Card>
      <Card title="2段階認証（2FA）">
        <p className="mb-3 text-sm text-muted">
          ログインにパスワードに加えて認証アプリ（Google Authenticator、1Password など）の6桁コードを求めます。{user ? <>対象：<b>{user.email}</b></> : null}
        </p>
        {totpState === 'done' && <p className="mb-3 text-sm text-green-600">2段階認証を有効にしました。次回ログインからコードが必要です。</p>}
        {totpState === 'off' && <p className="mb-3 text-sm text-green-600">2段階認証を無効にしました。</p>}
        {totpState === 'bad' && <p className="mb-3 text-sm text-red-600">コードが違います。もう一度お試しください。</p>}
        {totp.enabled ? (
          <div className="space-y-3">
            <p className="text-sm"><span className="rounded bg-green-600 px-2 py-0.5 text-xs text-white">有効</span></p>
            <form action={disableTotp2fa} className="flex flex-wrap items-end gap-2">
              <label className="text-sm">
                <span className="mb-1 block text-muted">無効にするには現在の6桁コード</span>
                <input name="code" inputMode="numeric" autoComplete="one-time-code" className="input w-40 font-mono" placeholder="123456" required />
              </label>
              <button className="btn-ghost text-red-600">2段階認証を無効にする</button>
            </form>
          </div>
        ) : qrSvg ? (
          <div className="space-y-3">
            <p className="text-sm">認証アプリで下のQRコードを読み取り、表示された6桁コードを入力してください。</p>
            <div className="inline-block rounded bg-white p-2" dangerouslySetInnerHTML={{ __html: qrSvg }} />
            <p className="text-xs text-muted">QRが読めない場合の手動キー：<code className="break-all font-mono">{totp.secret}</code></p>
            <form action={confirmTotp} className="flex flex-wrap items-end gap-2">
              <label className="text-sm">
                <span className="mb-1 block text-muted">認証アプリの6桁コード</span>
                <input name="code" inputMode="numeric" autoComplete="one-time-code" className="input w-40 font-mono" placeholder="123456" required />
              </label>
              <button className="btn">有効にする</button>
            </form>
          </div>
        ) : (
          <form action={startTotp}>
            <button className="btn">2段階認証を設定する</button>
          </form>
        )}
      </Card>
      <Card title="パスキー（WebAuthn / FIDO2）">
        <p className="mb-3 text-sm text-muted">
          指紋・顔・PIN・物理キーでログインできる、フィッシング耐性のある認証です。パスワードに加えて利用でき、端末ごと（スマホ・PC・セキュリティキー）に複数登録できます。{user ? <>対象：<b>{user.email}</b></> : null}
        </p>
        <p className="mb-3 text-xs text-muted">パスワードは<b>復旧用に残ります</b>（パスキーを無くしてもログイン不能になりません）。パスキーを1つ以上登録すれば、2段階認証（TOTP）は任意です。</p>
        {passkeys.length > 0 ? (
          <ul className="mb-3 divide-y divide-line">
            {passkeys.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center gap-2 py-2 text-sm">
                <span className="font-medium">🔑</span>
                <InlineEdit action={renamePasskeyAction} hidden={{ id: p.id }} field="name" value={p.device_name || 'パスキー'} editLabel="名前を変更" saveLabel="変更" inputClass="input h-8 w-44 text-xs" />
                <span className="text-xs text-muted">登録 {new Date(p.created_at).toLocaleDateString('ja-JP')}{p.last_used_at ? `・最終 ${new Date(p.last_used_at).toLocaleDateString('ja-JP')}` : '・未使用'}</span>
                <span className="ml-auto"><ConfirmButton action={deletePasskeyAction} hidden={{ id: p.id }} label="削除" danger /></span>
              </li>
            ))}
          </ul>
        ) : <p className="mb-3 text-sm text-muted">まだパスキーは登録されていません。</p>}
        <PasskeyManager />
      </Card>
      </>)}
    </div>
    </>
  );
}
