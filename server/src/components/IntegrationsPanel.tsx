'use client';

import { useState } from 'react';

// 連携・APIキーの設定＋検証。サーバアクション(form)の formAction が発火しない問題を避け、API ルートへ
// fetch して即時に結果を出す。キーは暗号化保存（値は画面に出さない）。各キーは set/env/未設定 を表示し、
// 入力した値はその場で「検証」できる（保存前でも可）。
const KEYS = ['wordfence', 'wpscan', 'nvd', 'github'] as const;
type K = typeof KEYS[number];
// Two groups so it's obvious which key actually unlocks a capability vs. which is purely optional.
const GROUPS: { title: string; note: string; keys: K[] }[] = [
  { title: 'WordPress の脆弱性判定', note: 'WordPress サイトを判定するためのキー。Wordfence を入れると判定が有効になります（未設定だと WordPress は棚卸しのみ）。', keys: ['wordfence', 'wpscan'] },
  { title: '任意（未設定でも問題なし）', note: '設定しなくても通常どおり動作します。外部API のレート制限を緩めて取得を速くするだけの補助キーです。', keys: ['nvd', 'github'] },
];
const TAG: Record<K, { label: string; cls: string }> = {
  wordfence: { label: '要キーで有効化', cls: 'bg-amber-500 text-black' },
  wpscan: { label: '任意（詳細強化）', cls: 'bg-bg text-muted border border-line' },
  nvd: { label: '任意', cls: 'bg-bg text-muted border border-line' },
  github: { label: '任意', cls: 'bg-bg text-muted border border-line' },
};
const INFO: Record<K, { title: string; hint: string; ph: string }> = {
  wordfence: { title: 'Wordfence Intelligence（WordPress 判定）', hint: 'WordPress のコア／プラグイン／テーマの脆弱性判定に使います。無料（個人・商用可）ですが登録が必要：wordfence.com でアカウント作成 → Integrations で API キーを発行。未設定だと WordPress は「棚卸しのみ（判定なし）」になります。', ph: 'Wordfence API キー' },
  wpscan: { title: 'WPScan（WordPress 詳細強化・任意）', hint: '任意。WordPress プラグイン/テーマの判定を補強します（Wordfence に無い項目・詳細）。無料枠は1日25回程度。wpscan.com でアカウント作成 → API Token を発行。未設定でも Wordfence だけで判定できます。', ph: 'WPScan API トークン' },
  nvd: { title: 'NVD（CVSS 取得の高速化・任意）', hint: '任意。CVE の CVSS 取得（NVD）のレート制限を緩和し取り込みを高速化（未設定でも動作・低速）。nvd.nist.gov の「Request an API Key」で無料発行。', ph: 'NVD API キー' },
  github: { title: 'GitHub（CVE 照会の制限緩和・任意）', hint: '任意。CVE 横断照会で GitHub Advisory を引く際のレート制限を緩和（未設定でも動作）。GitHub の Settings → Developer settings → Personal access tokens（権限不要・public 読み取り）で発行。', ph: 'GitHub Personal Access Token' },
};

type Check = { ok: boolean; status?: string; detail: string; at: string };

export function IntegrationsPanel({ status, envNames, initialChecks }: {
  status: Record<K, 'ui' | 'env' | 'none'>; envNames: Record<K, string>; initialChecks: Record<string, Check>;
}) {
  const [vals, setVals] = useState<Record<K, string>>({ wordfence: '', wpscan: '', nvd: '', github: '' });
  const [clr, setClr] = useState<Record<K, boolean>>({ wordfence: false, wpscan: false, nvd: false, github: false });
  const [checks, setChecks] = useState<Record<string, Check | undefined>>(initialChecks);
  const [busy, setBusy] = useState('');
  const [msg, setMsg] = useState('');

  // Validate the key; on success, persist it immediately (validate == save) so there is no "検証は通ったのに
  // 未設定" state. When the field is empty (re-checking the already-stored/env key) it only validates.
  const test = async (k: K) => {
    setBusy('test:' + k); setMsg('');
    try {
      const r = await fetch('/api/integrations/test', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: k, key: vals[k] || undefined }) });
      const j = await r.json();
      const chk = r.ok ? j : { ok: false, detail: j.error || '検証に失敗しました', at: new Date().toISOString() };
      setChecks((c) => ({ ...c, [k]: chk }));
      if (chk.ok && vals[k].trim()) {
        const s = await fetch('/api/integrations/save', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ set: { [k]: vals[k].trim() }, clear: [] }) });
        if (s.ok) { setMsg('検証に成功し、保存しました。'); setTimeout(() => window.location.reload(), 800); }
        else setMsg('検証は成功しましたが保存に失敗しました。');
      }
    } catch (e) {
      setChecks((c) => ({ ...c, [k]: { ok: false, detail: `通信エラー：${(e as Error)?.message || ''}`, at: new Date().toISOString() } }));
    } finally { setBusy(''); }
  };
  const save = async () => {
    setBusy('save'); setMsg('');
    const set: Record<string, string> = {}; const clear: string[] = [];
    for (const k of KEYS) { if (clr[k]) clear.push(k); else if (vals[k].trim()) set[k] = vals[k].trim(); }
    try {
      const r = await fetch('/api/integrations/save', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ set, clear }) });
      if (r.ok) { setMsg('保存しました。'); setTimeout(() => window.location.reload(), 700); } else setMsg('保存に失敗しました。');
    } catch { setMsg('保存に失敗しました。'); } finally { setBusy(''); }
  };

  const card = (k: K) => {
    const st = status[k];
    const badge = st === 'ui' ? <span className="rounded bg-green-600 px-1.5 py-0.5 text-[11px] text-white">設定済み（画面）</span>
      : st === 'env' ? <span className="rounded bg-sky-600 px-1.5 py-0.5 text-[11px] text-white">設定済み（環境変数 {envNames[k]}）</span>
        : <span className="rounded bg-bg px-1.5 py-0.5 text-[11px] text-muted">未設定</span>;
    const chk = checks[k];
    return (
      <div key={k} className="rounded-md border border-line p-3">
        <div className="mb-1 flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold">{INFO[k].title}</span>
          <span className={`rounded px-1.5 py-0.5 text-[11px] ${TAG[k].cls}`}>{TAG[k].label}</span>
          {badge}
        </div>
        <p className="mb-2 text-xs text-muted">{INFO[k].hint}</p>
        <input type="password" autoComplete="off" value={vals[k]} onChange={(e) => setVals((v) => ({ ...v, [k]: e.target.value }))}
          placeholder={st === 'none' ? INFO[k].ph : '変更する場合のみ入力（空欄で現状維持）'} className="input" />
        {st === 'ui' && <label className="mt-1.5 flex items-center gap-1.5 text-xs text-muted"><input type="checkbox" checked={clr[k]} onChange={(e) => setClr((c) => ({ ...c, [k]: e.target.checked }))} /> このキーを削除（環境変数があればそちらに戻る）</label>}
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <button type="button" onClick={() => test(k)} disabled={busy === 'test:' + k} className="btn text-xs disabled:opacity-50">{busy === 'test:' + k ? '検証中…' : '検証して保存'}</button>
          {chk && <span className={`text-xs ${chk.ok ? 'text-green-600 dark:text-green-400' : 'text-red-600 dark:text-red-400'}`}>{chk.ok ? '✅' : '⛔'} {chk.detail}<span className="ml-1 text-muted">（{new Date(chk.at).toLocaleString('ja-JP')}）</span></span>}
        </div>
      </div>
    );
  };

  return (
    <div className="space-y-5">
      {GROUPS.map((g) => (
        <div key={g.title} className="space-y-2">
          <div className="border-l-2 border-accent pl-2">
            <h3 className="text-sm font-semibold">{g.title}</h3>
            <p className="text-xs text-muted">{g.note}</p>
          </div>
          {g.keys.map(card)}
        </div>
      ))}
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" onClick={save} disabled={busy === 'save'} className="btn-ghost disabled:opacity-50">{busy === 'save' ? '保存中…' : '削除/検証なしで保存'}</button>
        {msg && <span className="text-sm text-green-600">{msg}</span>}
        <span className="text-xs text-muted">※ キー欄に入力して「検証して保存」すると、有効なら自動保存します。削除や検証を省いた保存はこちら。</span>
      </div>
    </div>
  );
}
