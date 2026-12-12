'use client';

import { useState } from 'react';
import { CopyBlock } from '@/components/CopyBlock';
import { Masked, MaskFree } from '@/components/Mask';
import { alertPrompt } from '@/lib/alertprompt';

// One row per open alert that is tied to a host. The server page passes these down already-shaped (ago as
// text) so this client component stays free of server-only imports.
export interface AlertRow {
  id: string;
  host: string | null;
  hostId: string | null;
  address: string;
  kind: string;
  severity: string | null;
  title: string;
  detail: string | null;
  agoText: string;
}

// Mirrors LogThreatPicker: tick the alerts you want, get ONE copy-paste READ-ONLY Claude Code investigation
// prompt. Because the prompt opens with a host-guard (hostname must match), one prompt == one host:
// selections spanning hosts produce one prompt per host (never mixed). Alerts without a host_id cannot be
// investigated on a host, so they are not offered here.
export function AlertPromptPicker({ alerts }: { alerts: AlertRow[] }) {
  const rows = alerts.filter((a) => a.hostId);
  const [sel, setSel] = useState<Set<string>>(() => new Set());
  const [show, setShow] = useState(false);
  const toggle = (id: string) => setSel((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const allOn = rows.length > 0 && sel.size === rows.length;

  // Selected alerts grouped by host → one prompt per host.
  const byHost = new Map<string, { host: string; address: string; hostId: string; items: AlertRow[] }>();
  for (const a of rows) {
    if (!sel.has(a.id) || !a.hostId) continue;
    const g = byHost.get(a.hostId) ?? { host: a.host ?? '', address: a.address, hostId: a.hostId, items: [] };
    g.items.push(a);
    byHost.set(a.hostId, g);
  }
  const groups = [...byHost.values()];

  if (!rows.length) return null;

  return (
    <div className="mb-3 space-y-3 rounded-lg border border-line p-3">
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-xs font-semibold">調査プロンプト生成</span>
        <label className="flex items-center gap-1.5 text-xs text-muted">
          <input type="checkbox" checked={allOn} onChange={(e) => setSel(e.target.checked ? new Set(rows.map((a) => a.id)) : new Set())} />
          すべて選択
        </label>
        <button type="button" onClick={() => setShow((v) => !v)} disabled={!sel.size} className="btn text-xs disabled:opacity-50">
          {show ? '閉じる' : `📋 選択したアラートの調査プロンプトを生成（${sel.size}）`}
        </button>
        {show && groups.length > 1 && <span className="text-xs text-muted">※ 複数ホストはホストごとに分割（取り違え防止）</span>}
      </div>

      <ul className="divide-y divide-line">
        {rows.map((a) => (
          <li key={a.id} className="flex items-start gap-2 py-1.5 text-sm">
            <input type="checkbox" checked={sel.has(a.id)} onChange={() => toggle(a.id)} className="mt-1" aria-label="このアラートを選択" />
            <div className="min-w-0 flex-1">
              <div className="break-words text-xs"><MaskFree>{a.title}</MaskFree></div>
              <div className="text-xs text-muted">{a.host ? <><Masked kind="host">{a.host}</Masked> · </> : ''}{a.kind} · {a.agoText}</div>
            </div>
          </li>
        ))}
      </ul>

      {show && groups.map((g) => (
        <div key={g.hostId} className="rounded-lg border border-line p-2">
          {groups.length > 1 && <div className="mb-1 text-xs font-semibold"><Masked kind="host">{g.host}</Masked>（{g.items.length}件）</div>}
          <CopyBlock
            text={alertPrompt({ host: g.host, address: g.address, hostId: g.hostId }, g.items.map((a) => ({ kind: a.kind, severity: a.severity, title: a.title, detail: a.detail })))}
            mask={[{ from: g.host, kind: 'host' }, { from: g.address, kind: 'addr' }]}
          />
        </div>
      ))}
    </div>
  );
}
