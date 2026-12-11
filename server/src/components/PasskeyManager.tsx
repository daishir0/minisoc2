'use client';

import { useState } from 'react';
import { startRegistration } from '@simplewebauthn/browser';

// "パスキーを追加" button for Settings — runs the WebAuthn registration ceremony for the logged-in user,
// naming the authenticator, then reloads so the new passkey appears in the list.
export function PasskeyManager() {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  async function add() {
    setErr(''); setMsg('');
    const name = (typeof window !== 'undefined' ? window.prompt('このパスキーの名前（例：MacBook / iPhone / YubiKey）', '') : '') ?? '';
    setBusy(true);
    try {
      const o = await fetch('/api/webauthn/register/options', { method: 'POST' });
      const optionsJSON = await o.json();
      if (!o.ok) throw new Error(optionsJSON.error || 'options');
      const resp = await startRegistration({ optionsJSON });
      const v = await fetch('/api/webauthn/register/verify', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ response: resp, deviceName: name }) });
      const vj = await v.json();
      if (!v.ok || !vj.ok) throw new Error(vj.error || '登録に失敗しました。');
      setMsg('パスキーを登録しました。'); setTimeout(() => window.location.reload(), 800);
    } catch (e) {
      const nm = (e as { name?: string })?.name;
      setErr(nm === 'NotAllowedError' || nm === 'AbortError' ? '登録がキャンセルされました。' : ((e as Error)?.message || '登録に失敗しました。'));
    } finally { setBusy(false); }
  }
  return (
    <div>
      <button type="button" onClick={add} disabled={busy} className="btn">パスキーを追加</button>
      {msg && <p className="mt-2 text-sm text-green-600">{msg}</p>}
      {err && <p className="mt-2 text-sm text-red-600">{err}</p>}
    </div>
  );
}
