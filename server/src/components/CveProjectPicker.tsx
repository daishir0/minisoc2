'use client';

import { useMemo, useState, useTransition } from 'react';
import { useRouter } from 'next/navigation';
import { CopyBlock } from '@/components/CopyBlock';
import { Masked } from '@/components/Mask';
import { VEX_JUSTIFICATIONS, VEX_LABEL } from '@/lib/vex';
import { cveProjectPrompt } from '@/lib/cveprompt';

// One CVE across many projects (systems) on one host: tick the projects, get a READ-ONLY cross-project
// investigation prompt, and bulk-mark the 🟢 ones "影響なし（VEX）" — the cross-project counterpart of the
// per-system picker. Already-judged projects show their justification with a re-evaluate (undo) form.
export interface CveProjectRow { root: string; name: string; exposure: string; version: string; vexId: number | null; vexReason: string | null }

export function CveProjectPicker({ cve, pkg, ecosystem, fixed, host, projects, onSuppress, undoAction, back }: {
  cve: string; pkg: string; ecosystem: string; fixed: string;
  host: { host: string; address: string; hostId: string };
  projects: CveProjectRow[];
  onSuppress: (roots: string[], reason: string, note: string) => Promise<{ n: number }>;
  undoAction: (fd: FormData) => void | Promise<void>;
  back: string;
}) {
  const router = useRouter();
  const [pending, start] = useTransition();
  const active = projects.filter((p) => p.vexId == null);
  const judged = projects.filter((p) => p.vexId != null);
  const [sel, setSel] = useState<Set<string>>(() => new Set(active.map((p) => p.root)));
  const [reason, setReason] = useState<string>(VEX_JUSTIFICATIONS[0]);
  const [note, setNote] = useState('');
  const [show, setShow] = useState(false);
  const toggle = (root: string) => setSel((s) => { const n = new Set(s); if (n.has(root)) n.delete(root); else n.add(root); return n; });
  const allOn = active.length > 0 && sel.size === active.length;
  const chosen = active.filter((p) => sel.has(p.root));

  const prompt = useMemo(() => cveProjectPrompt(cve, pkg, ecosystem, chosen[0]?.version ?? '', fixed, host,
    chosen.map((p) => ({ root: p.root, name: p.name, exposure: p.exposure }))), [cve, pkg, ecosystem, fixed, host, chosen]);

  const apply = () => start(async () => {
    const r = await onSuppress(chosen.map((p) => p.root), reason, note);
    if (r.n) router.refresh();
  });

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <label className="flex items-center gap-1.5 text-xs text-muted">
          <input type="checkbox" checked={allOn} onChange={(e) => setSel(e.target.checked ? new Set(active.map((p) => p.root)) : new Set())} /> すべて選択
        </label>
        <button type="button" onClick={() => setShow((v) => !v)} disabled={!chosen.length} className="btn text-xs disabled:opacity-50">
          {show ? '閉じる' : `📋 選択プロジェクトの横断調査プロンプト（READ-ONLY）を生成（${chosen.length}）`}
        </button>
      </div>

      <ul className="divide-y divide-line">
        {active.map((p) => (
          <li key={p.root} className="flex items-center gap-2 py-2 text-sm">
            <input type="checkbox" checked={sel.has(p.root)} onChange={() => toggle(p.root)} aria-label="対象に含める" />
            <span className="min-w-0 flex-1"><Masked kind="system">{p.name}</Masked> <span className="font-mono text-xs text-muted">{pkg} {p.version}</span></span>
            {p.exposure === 'public' && <span className="rounded bg-red-100 px-1 text-[10px] text-red-700 dark:bg-red-950 dark:text-red-200">公開</span>}
            <span className="rounded bg-red-600 px-1.5 text-[10px] text-white">緊急</span>
          </li>
        ))}
      </ul>

      {active.length > 0 && (
        <div className="flex flex-wrap items-end gap-2 rounded-lg border border-line bg-panel2 p-2">
          <label className="text-xs text-muted">影響なしの理由（VEX）
            <select value={reason} onChange={(e) => setReason(e.target.value)} className="input mt-1 block w-56 text-sm">
              {VEX_JUSTIFICATIONS.map((j) => <option key={j} value={j}>{VEX_LABEL[j] ?? j}</option>)}
            </select>
          </label>
          <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="判断の理由（メモ）" className="input w-56 text-sm" />
          <button type="button" onClick={apply} disabled={!chosen.length || pending} className="btn disabled:opacity-50">
            {pending ? '登録中…' : `影響なし（VEX）として記録（${chosen.length}）`}
          </button>
        </div>
      )}

      {show && chosen.length > 0 && (
        <CopyBlock text={prompt} mask={[{ from: host.host, kind: 'host' }, { from: host.address, kind: 'addr' }]} />
      )}

      {judged.length > 0 && (
        <div className="rounded-lg border border-line p-2">
          <div className="mb-1 text-xs font-semibold text-muted">影響なし登録済み（{judged.length}）</div>
          <ul className="divide-y divide-line">
            {judged.map((p) => (
              <li key={p.root} className="flex items-center gap-2 py-1.5 text-sm">
                <span className="min-w-0 flex-1"><Masked kind="system">{p.name}</Masked> <span className="text-xs text-green-700 dark:text-green-300">影響なし：{VEX_LABEL[p.vexReason ?? ''] ?? p.vexReason}</span></span>
                <form action={undoAction}>
                  <input type="hidden" name="id" value={p.vexId ?? ''} /><input type="hidden" name="back" value={back} />
                  <button className="btn-ghost text-xs">未対応に戻す</button>
                </form>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
