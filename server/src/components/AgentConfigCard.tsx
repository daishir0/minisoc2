'use client';

import { useState, useTransition } from 'react';
import { applyAgentConfig, pushUpdate } from '@/app/(console)/actions';

export interface AgentConfig {
  scanPaths: string[]; skipDirs: string[]; aidePaths: string[]; aideExcludes: string[];
  logFiles: string[]; journal: boolean; useSudo: boolean; autoUpdate: boolean; aide: boolean; pin?: string;
}

// Shows the agent's effective settings, update status, and an EDITOR that pushes the full collection config
// to the agent. Because the edits can expand what the agent reads, saving requires operator
// re-authentication (password + 2FA); the push then reaches the agent over the control channel.
export function AgentConfigCard({ cfg, version, latest, intervalHours, hostId, online }: {
  cfg: AgentConfig; version: string; latest: string; intervalHours?: number; hostId: string; online: boolean;
}) {
  const [scan, setScan] = useState(cfg.scanPaths.join('\n'));
  const [skip, setSkip] = useState((cfg.skipDirs ?? []).join('\n'));
  const [aide, setAide] = useState((cfg.aidePaths ?? []).join('\n'));
  const [aideEx, setAideEx] = useState((cfg.aideExcludes ?? []).join('\n'));
  const [logs, setLogs] = useState((cfg.logFiles ?? []).join('\n'));
  const [journal, setJournal] = useState(cfg.journal);
  const [aideOn, setAideOn] = useState(cfg.aide);
  const [every, setEvery] = useState(intervalHours ?? 1);

  const [reauth, setReauth] = useState(false);
  const [pw, setPw] = useState('');
  const [totp, setTotp] = useState('');
  const [msg, setMsg] = useState<{ error?: string; ok?: boolean }>({});
  const [pending, start] = useTransition();

  const submit = () => start(async () => {
    const fd = new FormData();
    fd.set('id', hostId);
    fd.set('scanPaths', scan); fd.set('skipDirs', skip);
    fd.set('aidePaths', aide); fd.set('aideExcludes', aideEx);
    fd.set('logFiles', logs);
    fd.set('journal', journal ? 'on' : 'off'); fd.set('aide', aideOn ? 'on' : 'off');
    fd.set('intervalHours', String(every));
    fd.set('reauthPassword', pw); fd.set('reauthTotp', totp);
    const r = await applyAgentConfig(fd);
    setMsg(r);
    if (r.ok) { setReauth(false); setPw(''); setTotp(''); }
  });

  const updateState = version === latest ? 'up' : latest && version < latest ? 'old' : 'unknown';
  const row = 'grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm';
  const ta = 'input font-mono text-xs';

  return (
    <div className="space-y-5">
      {/* update status */}
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="text-muted">エージェント</span>
        <span className="font-mono">{version}</span>
        {updateState === 'up' && <span className="rounded bg-green-600 px-2 py-0.5 text-xs text-white">最新</span>}
        {updateState === 'old' && <span className="rounded bg-orange-500 px-2 py-0.5 text-xs text-white">要更新（最新 {latest}）</span>}
        {updateState === 'unknown' && latest && <span className="text-xs text-muted">最新: {latest}</span>}
        {updateState === 'old' && (
          <form action={pushUpdate}>
            <input type="hidden" name="id" value={hostId} />
            <button className="btn-ghost text-xs" title={online ? '接続中：即時更新' : '未接続：次回の定期実行で更新されます'}>最新版に更新{online ? '（即時）' : ''}</button>
          </form>
        )}
        {cfg.autoUpdate
          ? <span className="text-xs text-muted">自動更新オン：次回の収集で最新に更新されます</span>
          : <span className="text-xs text-orange-600">自動更新オフ：手動更新が必要です</span>}
      </div>

      {/* current settings (read-only) */}
      <div>
        <h3 className="mb-1 text-xs font-semibold text-muted">現在の設定（エージェントが報告）</h3>
        <dl className={row}>
          <dt className="text-muted">スキャン対象</dt><dd className="break-all font-mono text-xs">{cfg.scanPaths.join('  ') || '（なし）'}</dd>
          <dt className="text-muted">改ざん監視</dt><dd className="break-all font-mono text-xs">{cfg.aide ? (cfg.aidePaths?.join('  ') || '（既定）') : '無効'}</dd>
          <dt className="text-muted">ログ収集</dt><dd className="break-all font-mono text-xs">{cfg.journal ? 'journald + ' : ''}{cfg.logFiles?.join('  ') || '（ファイルなし）'}</dd>
          <dt className="text-muted">収集間隔</dt><dd>{intervalHours ? `${intervalHours} 時間ごと` : '不明'}</dd>
        </dl>
      </div>

      {/* editor: two purposes, clearly separated */}
      <div className="space-y-4">
        <div className="space-y-2 rounded border border-line p-3">
          <h3 className="text-sm font-semibold">🔍 脆弱性・SBOMスキャン</h3>
          <p className="text-xs text-muted">「どんな部品（パッケージ）が入っているか」を棚卸しし、脆弱性照合する<b>対象範囲</b>です。</p>
          <label className="block text-xs text-muted">対象ディレクトリ（改行区切り）<textarea className={ta} rows={2} value={scan} onChange={(e) => setScan(e.target.value)} placeholder={'/home/user/app'} /></label>
          <label className="block text-xs text-muted">除外する<b>ディレクトリ名</b>（名前で一致。例：node_modules, outputs, .git）<textarea className={ta} rows={2} value={skip} onChange={(e) => setSkip(e.target.value)} placeholder={'node_modules\noutputs'} /></label>
        </div>

        <div className="space-y-2 rounded border border-line p-3">
          <h3 className="text-sm font-semibold">🛡 ファイル改ざん監視</h3>
          <p className="text-xs text-muted">「ファイルが書き換わっていないか」をハッシュで検知する<b>対象範囲</b>です（スキャンとは別目的）。</p>
          <label className="flex items-center gap-1.5 text-xs text-muted"><input type="checkbox" checked={aideOn} onChange={(e) => setAideOn(e.target.checked)} /> 改ざん監視を有効にする</label>
          <label className="block text-xs text-muted">監視ディレクトリ（改行区切り。空欄で既定の重要領域：SSH鍵・cron・sudoers 等）<textarea className={ta} rows={2} value={aide} onChange={(e) => setAide(e.target.value)} placeholder={'/etc\n/var/www/example.com'} /></label>
          <label className="block text-xs text-muted">除外する<b>パス / glob</b>（例：**/cache、/var/www/example.com/wp-content/uploads、**/*.log）<textarea className={ta} rows={2} value={aideEx} onChange={(e) => setAideEx(e.target.value)} placeholder={'**/cache\n**/*.log'} /></label>
        </div>

        <div className="space-y-2 rounded border border-line p-3">
          <h3 className="text-sm font-semibold">🗒 ログ収集・頻度</h3>
          <label className="flex items-center gap-1.5 text-xs text-muted"><input type="checkbox" checked={journal} onChange={(e) => setJournal(e.target.checked)} /> journald（システムログ）を収集する</label>
          <label className="block text-xs text-muted">収集するログファイル（改行区切り。末尾セグメントに * 可）<textarea className={ta} rows={2} value={logs} onChange={(e) => setLogs(e.target.value)} placeholder={'/var/log/nginx/access.log'} /></label>
          <label className="block text-xs text-muted">収集間隔 <input type="number" min={1} max={168} value={every} onChange={(e) => setEvery(Number(e.target.value))} className="input ml-1 w-20" /> 時間ごと</label>
        </div>

        {/* save with mandatory re-authentication */}
        {!reauth ? (
          <button type="button" className="btn" onClick={() => { setMsg({}); setReauth(true); }}>保存（エージェントに配布）</button>
        ) : (
          <div className="space-y-2 rounded border border-accent/40 bg-bg p-3">
            <p className="text-xs">変更を<b>エージェントに配布</b>します（scan/改ざん監視/ログ等＝エージェントが読む範囲を変えます）。本人確認のため<b>再認証</b>してください。</p>
            <input type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} placeholder="ログインパスワード" className="input w-full text-sm" />
            <input value={totp} onChange={(e) => setTotp(e.target.value)} placeholder="2段階認証コード（設定している場合のみ）" inputMode="numeric" className="input w-full text-sm" />
            <div className="flex items-center gap-2">
              <button type="button" className="btn disabled:opacity-50" disabled={pending || !pw} onClick={submit}>{pending ? '配布中…' : '再認証して配布'}</button>
              <button type="button" className="btn-ghost text-xs" onClick={() => { setReauth(false); setMsg({}); }}>キャンセル</button>
              <span className={`inline-flex items-center gap-1 text-xs ${online ? 'text-green-600' : 'text-muted'}`}><span className={`h-2 w-2 rounded-full ${online ? 'bg-green-500' : 'bg-slate-400'}`} />{online ? 'オンライン：数秒で反映' : '未接続：次回接続時に反映'}</span>
            </div>
          </div>
        )}
        {msg.error && <p className="text-sm text-red-600">{msg.error}</p>}
        {msg.ok && <p className="text-sm text-green-600">配布しました（{online ? '接続中：数秒で反映' : '未接続：次回接続時に反映'}）。</p>}
        <p className="text-xs text-muted">保存すると、この画面の設定が<b>エージェントに配布され、エージェントが（接続中なら即座に）振る舞いを変えます</b>。読み取り範囲を変えうるため、配布には<b>再認証</b>が必要です。空欄の項目は変更しません。</p>
      </div>
    </div>
  );
}
