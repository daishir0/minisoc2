'use client';

import { useActionState, useRef, useState } from 'react';
import { addPullHost, type Result } from '../../../actions';
import { PullTestLive } from '@/components/PullTestLive';

function Field({ label, children, hint }: { label: string; children: React.ReactNode; hint?: string }) {
  return (
    <label className="block text-sm">
      <span className="mb-1 block font-medium">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-muted">{hint}</span>}
    </label>
  );
}

// Pull-host registration. Password OR PEM key; a key may be passphrase-protected (optional) and can be
// dropped in by drag & drop (or file-picked / pasted). Submits to addPullHost, which encrypts everything.
export function PullHostForm() {
  const [state, action, pending] = useActionState<Result, FormData>(addPullHost, {});
  const [auth, setAuth] = useState<'password' | 'key'>('password');
  const [secret, setSecret] = useState('');
  const [fileName, setFileName] = useState('');
  const [drag, setDrag] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const readFile = (f: File) => {
    const r = new FileReader();
    r.onload = () => { setSecret(String(r.result ?? '')); setFileName(f.name); };
    r.readAsText(f);
  };

  // After registration, run the connection test with live progress (redirect to the host on success).
  if (state.id) {
    return (
      <div className="space-y-3">
        <p className="text-sm text-green-600">{state.ok}</p>
        <PullTestLive hostId={state.id} redirectOnDone />
      </div>
    );
  }

  return (
    <form action={action} className="grid gap-4 md:grid-cols-2">
      {state.error && <p className="md:col-span-2 text-sm text-red-600">{state.error}</p>}
      <Field label="表示名"><input name="name" className="input" placeholder="さくら web1" /></Field>
      <Field label="SSHホスト"><input name="sshHost" className="input" placeholder="xxxx.sakura.ne.jp" required /></Field>
      <Field label="SSHユーザー（アカウント）"><input name="sshUser" className="input" placeholder="abc" required /></Field>
      <Field label="ポート"><input name="sshPort" type="number" className="input" defaultValue={22} /></Field>

      <Field label="認証方式">
        <select name="auth" value={auth} onChange={(e) => { setAuth(e.target.value as 'password' | 'key'); setSecret(''); setFileName(''); }} className="input">
          <option value="password">パスワード</option>
          <option value="key">PEM秘密鍵</option>
        </select>
      </Field>

      {auth === 'password' ? (
        <Field label="パスワード" hint="暗号化して保存します。">
          <input name="secret" type="password" className="input" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="off" required />
        </Field>
      ) : (
        <Field label="パスフレーズ（鍵に設定されている場合のみ・任意）" hint="暗号化されたPEM鍵のパスフレーズ。無ければ空のままで構いません。">
          <input name="passphrase" type="password" className="input" autoComplete="off" placeholder="（任意）" />
        </Field>
      )}

      {auth === 'key' && (
        <div className="md:col-span-2">
          <Field label="PEM秘密鍵（ドラッグ＆ドロップ／ファイル選択／貼り付け）" hint="暗号化して保存します。.pem ファイルをここにドロップするか、クリックして選択、または全文を貼り付けてください。">
            <div
              onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
              onDragLeave={() => setDrag(false)}
              onDrop={(e) => { e.preventDefault(); setDrag(false); const f = e.dataTransfer.files?.[0]; if (f) readFile(f); }}
              onClick={() => fileRef.current?.click()}
              className={`mb-2 cursor-pointer rounded-md border-2 border-dashed p-4 text-center text-xs ${drag ? 'border-accent bg-accent/5' : 'border-line'}`}
            >
              {fileName ? <span>読み込み済み：<b>{fileName}</b>（{secret.length} 文字）</span> : <span className="text-muted">ここに .pem をドラッグ＆ドロップ、またはクリックして選択</span>}
            </div>
            <input ref={fileRef} type="file" accept=".pem,.key,.ppk,application/x-pem-file" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; if (f) readFile(f); }} />
            <textarea name="secret" rows={4} className="input font-mono text-xs" value={secret} onChange={(e) => { setSecret(e.target.value); if (fileName) setFileName(''); }}
              placeholder="秘密鍵の全文（BEGIN〜END の行を含む）、または上に .pem をドロップ" required />
          </Field>
        </div>
      )}

      <div className="md:col-span-2">
        <Field label="SBOMを探すディレクトリ（lockfile）" hint="改行またはカンマ区切り。例：~/www、/home/USER/www。この配下の composer.lock / package-lock.json / requirements*.txt を収集します。登録後、評価対象にするにはプロジェクト登録が必要です。">
          <textarea name="scanPaths" rows={2} className="input font-mono text-xs" placeholder="~/www" />
        </Field>
      </div>
      <div className="md:col-span-2">
        <Field label="収集するログファイル" hint="改行またはカンマ区切り。日次ローテーションのファイルも可。例：~/log/*.access_log。前回以降の増加分だけを取り込みます。">
          <textarea name="logGlobs" rows={2} className="input font-mono text-xs" placeholder="~/log/access_log" />
        </Field>
      </div>
      <div className="md:col-span-2"><button className="btn" disabled={pending}>{pending ? '接続テスト中…' : '登録して接続テスト（初回収集）'}</button></div>
    </form>
  );
}
