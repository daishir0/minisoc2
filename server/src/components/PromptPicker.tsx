'use client';

import { useMemo, useState } from 'react';
import { CopyBlock } from '@/components/CopyBlock';
import { Masked } from '@/components/Mask';
import { outboundPrompt } from '@/lib/outboundprompt';
import { driftPrompt } from '@/lib/driftprompt';
import { fileIntegrityPrompt } from '@/lib/fileprompt';

// One reusable picker for the detection screens (脅威インテリ / 不審な通信先 / 実行ドリフト): tick rows,
// get ONE READ-ONLY Claude Code investigation prompt per host (host-guard ⇒ one prompt = one host), copied
// via CopyBlock. Mirrors LogThreatPicker; the server page passes rows already shaped so this stays free of
// server-only imports.
export interface PickRow {
  id: string; hostId: string; host: string; address: string; label: string; sub?: string;
  ip?: string; raddr?: string; rport?: number; category?: string; source?: string; note?: string; proc?: string; exe?: string;
  // file-integrity fields (kind='file')
  path?: string; changeKind?: string; sev?: string; oldSha?: string | null; newSha?: string | null; day?: string; maint?: string;
}

function build(kind: 'netconn' | 'drift' | 'file', host: { host: string; address: string; hostId: string }, rows: PickRow[]): string {
  if (kind === 'netconn') return outboundPrompt(host, rows.map((r) => ({ raddr: r.raddr ?? '', rport: r.rport ?? 0, category: r.category ?? '', source: r.source ?? '', proc: r.proc })));
  if (kind === 'file') return fileIntegrityPrompt(host, rows.map((r) => ({ path: r.path ?? r.label, kind: r.changeKind ?? 'changed', sev: r.sev ?? 'low', category: r.category ?? 'その他', oldSha: r.oldSha, newSha: r.newSha, day: r.day, maint: r.maint })));
  return driftPrompt(host, rows.map((r) => ({ exe: r.exe ?? '', note: r.note })));
}

export function PromptPicker({ kind, rows }: { kind: 'netconn' | 'drift' | 'file'; rows: PickRow[] }) {
  const [sel, setSel] = useState<Set<string>>(() => new Set(rows.map((r) => r.id)));
  const [show, setShow] = useState(false);
  const toggle = (id: string) => setSel((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const allOn = rows.length > 0 && sel.size === rows.length;

  const groups = useMemo(() => {
    const by = new Map<string, { host: string; address: string; hostId: string; items: PickRow[] }>();
    for (const r of rows) {
      if (!sel.has(r.id)) continue;
      const g = by.get(r.hostId) ?? { host: r.host, address: r.address, hostId: r.hostId, items: [] };
      g.items.push(r); by.set(r.hostId, g);
    }
    return [...by.values()];
  }, [rows, sel]);

  if (!rows.length) return <p className="text-sm text-muted">該当なし。</p>;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <label className="flex items-center gap-1.5 text-xs text-muted">
          <input type="checkbox" checked={allOn} onChange={(e) => setSel(e.target.checked ? new Set(rows.map((r) => r.id)) : new Set())} /> すべて選択
        </label>
        <button type="button" onClick={() => setShow((v) => !v)} disabled={!sel.size} className="btn text-xs disabled:opacity-50">
          {show ? '閉じる' : `📋 選択した対象の調査プロンプトを生成（${sel.size}）`}
        </button>
        {show && groups.length > 1 && <span className="text-xs text-muted">※ 複数ホストはホストごとに分割（取り違え防止）</span>}
      </div>

      <ul className="divide-y divide-line">
        {rows.map((r) => (
          <li key={r.id} className="flex items-start gap-2 py-2 text-sm">
            <input type="checkbox" checked={sel.has(r.id)} onChange={() => toggle(r.id)} className="mt-1" aria-label="調査対象に追加" />
            <div className="min-w-0 flex-1">
              <div className="break-all font-mono text-xs">{r.label}</div>
              <div className="text-xs text-muted"><Masked kind="host">{r.host}</Masked>{r.sub ? ` · ${r.sub}` : ''}</div>
            </div>
          </li>
        ))}
      </ul>

      {show && groups.map((g) => (
        <div key={g.hostId} className="rounded-lg border border-line p-2">
          {groups.length > 1 && <div className="mb-1 text-xs font-semibold"><Masked kind="host">{g.host}</Masked>（{g.items.length}件）</div>}
          <CopyBlock text={build(kind, { host: g.host, address: g.address, hostId: g.hostId }, g.items)} mask={[{ from: g.host, kind: 'host' }, { from: g.address, kind: 'addr' }]} />
        </div>
      ))}
    </div>
  );
}
