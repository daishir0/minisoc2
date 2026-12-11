'use client';

import { useState } from 'react';
import { startRegistration } from '@simplewebauthn/browser';
import { passkeyError } from '@/lib/passkeyError';

// "パスキーを追加" for Settings. The device name is an INLINE input (never window.prompt): a prompt dialog
// steals focus, and calling navigator.credentials.create() right after it closes fails with "The document is
// not focused." (NotAllowedError). Keeping the name in the page lets the ceremony run on the click with the
// document focused. Reloads on success so the new passkey appears in the list.
export function PasskeyManager() {
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  async function add() {
    setErr(''); setMsg(''); setBusy(true);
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
      setErr(passkeyError(e, '登録'));
    } finally { setBusy(false); }
  }
  return (
    <div className="flex flex-wrap items-end gap-2">
      <label className="text-sm">
        <span className="mb-1 block text-muted">パスキーの名前（任意）</span>
        <input value={name} onChange={(e) => setName(e.target.value)} placeholder="MacBook / iPhone / YubiKey" className="input w-56" autoComplete="off" />
      </label>
      <button type="button" onClick={add} disabled={busy} className="btn">パスキーを追加</button>
      {msg && <p className="w-full text-sm text-green-600">{msg}</p>}
      {err && <p className="w-full text-sm text-red-600">{err}</p>}
    </div>
  );
}
