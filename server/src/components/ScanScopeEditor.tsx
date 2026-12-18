'use client';

import { useState, useTransition } from 'react';
import { applyAgentConfig } from '@/app/(console)/actions';

// Scan scope for vulnerability/SBOM discovery (scanPaths + skipDirs). Sits at the top of the unified
// "脆弱性・SBOM" card, directly above the discovered-projects list, so the cause→effect (where we look →
// what gets found) is obvious. Saving pushes to the agent and — because it can widen read scope — requires
// operator re-authentication (password + 2FA), verified server-side.
export function ScanScopeEditor({ scanPaths, skipDirs, hostId, online }: {
  scanPaths: string[]; skipDirs: string[]; hostId: string; online: boolean;
}) {
  const [scan, setScan] = useState(scanPaths.join('\n'));
  const [skip, setSkip] = useState(skipDirs.join('\n'));
  const [reauth, setReauth] = useState(false);
  const [pw, setPw] = useState('');
  const [totp, setTotp] = useState('');
  const [msg, setMsg] = useState<{ error?: string; ok?: boolean }>({});
  const [pending, start] = useTransition();
  const ta = 'input font-mono text-xs';

  const submit = () => start(async () => {
    const fd = new FormData();
    fd.set('id', hostId);
    fd.set('scanPaths', scan); fd.set('skipDirs', skip);
    fd.set('reauthPassword', pw); fd.set('reauthTotp', totp);
    const r = await applyAgentConfig(fd);
    setMsg(r);
    if (r.ok) { setReauth(false); setPw(''); setTotp(''); }
  });

  return (
    <div className="space-y-2">
      <label className="block text-xs text-muted">対象ディレクトリ（改行区切り。ここを漁ってプロジェクトを発見します）<textarea className={ta} rows={2} value={scan} onChange={(e) => setScan(e.target.value)} placeholder={'~/app'} /></label>
      <label className="block text-xs text-muted">除外する<b>ディレクトリ名</b>（名前で一致。例：node_modules, outputs, .git）<textarea className={ta} rows={2} value={skip} onChange={(e) => setSkip(e.target.value)} placeholder={'node_modules\noutputs'} /></label>
      {!reauth ? (
        <button type="button" className="btn" onClick={() => { setMsg({}); setReauth(true); }}>スキャン範囲を保存（エージェントに配布）</button>
      ) : (
        <div className="space-y-2 rounded border border-accent/40 bg-bg p-3">
          <p className="text-xs">スキャン範囲を<b>エージェントに配布</b>します（読み取る場所を変えます）。本人確認のため<b>再認証</b>してください。</p>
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
      {msg.ok && <p className="text-sm text-green-600">配布しました（{online ? '接続中：数秒で反映' : '未接続：次回接続時に反映'}）。次回収集で候補が更新されます。</p>}
    </div>
  );
}
