'use client';

import { useState, useTransition } from 'react';
import { useRouter } from 'next/navigation';
import { suppressSelected } from '@/app/(console)/actions';

// Lets the user mark a server-software EOL / behind-latest finding "対処不要（監視のみ）" with a reason,
// e.g. shared hosting that can't be upgraded from the CLI, or an upgrade deferred to the next release.
// Mirrors the project VEX flow but is scoped to the OS (host-wide) system where runtime findings live.
const REASONS: { code: string; label: string }[] = [
  { code: 'requires_environment', label: '① 共有ホスティング等で本体を更新できない（コントロールパネル管理）' },
  { code: 'protected_by_mitigating_control', label: '② 別の対策で守っている（WAF・アクセス制限・緩和策 等）' },
  { code: 'requires_configuration', label: '③ この構成では問題の機能を使っていない' },
  { code: 'code_not_reachable', label: '④ 外部から到達しない（内部専用・隔離 等）' },
];

export function RuntimeVex({ findings, systemRoot, back }: { findings: { id: string; label: string }[]; systemRoot: string; back: string }) {
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [reason, setReason] = useState(REASONS[0].code);
  const [note, setNote] = useState('');
  const [done, setDone] = useState(0);
  const [pending, start] = useTransition();
  const router = useRouter();
  if (!findings.length) return <p className="text-sm text-muted">この製品で未対応の検出はありません（対処不要の登録対象なし）。</p>;
  const toggle = (id: string) => setSel((s) => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n; });
  const submit = () => start(async () => {
    const r = await suppressSelected([...sel], reason, note, systemRoot, back);
    setDone(r.n); setSel(new Set()); setNote('');
    router.refresh();
  });
  return (
    <div className="space-y-3 text-sm">
      <ul className="space-y-1">
        {findings.map((f) => (
          <li key={f.id}>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={sel.has(f.id)} onChange={() => toggle(f.id)} />
              <span>{f.label}</span>
            </label>
          </li>
        ))}
      </ul>
      <label className="block">
        <span className="mb-1 block text-xs text-muted">理由（VEX区分）</span>
        <select value={reason} onChange={(e) => setReason(e.target.value)} className="w-full rounded border border-line bg-bg p-1.5 text-sm">
          {REASONS.map((r) => <option key={r.code} value={r.code}>{r.label}</option>)}
        </select>
      </label>
      <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="補足（任意）：例「さくらのコントロールパネルでPHP切替予定」" className="w-full rounded border border-line bg-bg p-1.5 text-sm" />
      <div className="flex items-center gap-3">
        <button type="button" disabled={pending || !sel.size} onClick={submit} className="btn disabled:opacity-50">対処不要として登録</button>
        {done > 0 && <span className="text-xs text-green-600">{done}件を「影響なし（対処不要）」に登録しました。</span>}
      </div>
      <p className="text-[11px] text-muted">登録すると、このホストの該当検出が緊急件数・アラートから外れます（監視は継続）。「脅威」画面の確認済み表示から元に戻せます。</p>
    </div>
  );
}
