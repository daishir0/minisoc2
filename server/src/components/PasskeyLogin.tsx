'use client';

import { useState } from 'react';
import { startAuthentication } from '@simplewebauthn/browser';

// "パスキーでログイン" button for the login page — runs the WebAuthn assertion ceremony against the API and,
// on success, follows the returned next URL. Usernameless: the browser offers any passkey registered for
// this site. The email+password form remains available alongside it.
export function PasskeyLogin({ next }: { next?: string }) {
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  async function go() {
    setErr(''); setBusy(true);
    try {
      const o = await fetch('/api/webauthn/auth/options', { method: 'POST' });
      const optionsJSON = await o.json();
      if (!o.ok) throw new Error(optionsJSON.error || 'options');
      const resp = await startAuthentication({ optionsJSON });
      const v = await fetch('/api/webauthn/auth/verify', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ response: resp, next }) });
      const vj = await v.json();
      if (!v.ok || !vj.ok) throw new Error(vj.error || '認証に失敗しました。');
      window.location.href = vj.next || '/';
    } catch (e) {
      const name = (e as { name?: string })?.name;
      setErr(name === 'NotAllowedError' || name === 'AbortError' ? 'パスキーの入力がキャンセルされました。' : ((e as Error)?.message || 'パスキーでのログインに失敗しました。'));
    } finally { setBusy(false); }
  }
  return (
    <div className="mt-4">
      <div className="mb-3 flex items-center gap-2 text-xs text-muted"><span className="h-px flex-1 bg-line" />または<span className="h-px flex-1 bg-line" /></div>
      <button type="button" onClick={go} disabled={busy} className="btn-ghost w-full">🔑 パスキーでログイン</button>
      {err && <p className="mt-2 text-sm text-red-600">{err}</p>}
    </div>
  );
}
