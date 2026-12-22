'use client';

import { useState } from 'react';

// Row editor for trusted IPs: each row is an IP/CIDR plus a human label (会社 / 自宅 …). Submitted inside the
// settings form as paired trustedCidr[]/trustedLabel[] fields (guarded by trustedSection=1).
export function TrustedIpEditor({ initial }: { initial: { cidr: string; label: string }[] }) {
  const [rows, setRows] = useState<{ cidr: string; label: string }[]>(initial.length ? initial : [{ cidr: '', label: '' }]);
  const set = (i: number, k: 'cidr' | 'label', v: string) => setRows((r) => r.map((x, j) => (j === i ? { ...x, [k]: v } : x)));
  const add = () => setRows((r) => [...r, { cidr: '', label: '' }]);
  const del = (i: number) => setRows((r) => (r.length > 1 ? r.filter((_, j) => j !== i) : [{ cidr: '', label: '' }]));
  return (
    <div className="space-y-2">
      <input type="hidden" name="trustedSection" value="1" />
      <div className="grid grid-cols-[1fr_1fr_auto] items-center gap-2 text-xs text-muted">
        <span>IP / CIDR</span><span>ラベル（例：会社、自宅）</span><span />
      </div>
      {rows.map((r, i) => (
        <div key={i} className="grid grid-cols-[1fr_1fr_auto] items-center gap-2">
          <input name="trustedCidr" value={r.cidr} onChange={(e) => set(i, 'cidr', e.target.value)} placeholder="203.0.113.0/24" className="input font-mono text-sm" />
          <input name="trustedLabel" value={r.label} onChange={(e) => set(i, 'label', e.target.value)} placeholder="自宅" className="input text-sm" />
          <button type="button" onClick={() => del(i)} className="btn-ghost text-xs text-red-600" title="削除">削除</button>
        </div>
      ))}
      <button type="button" onClick={add} className="btn-ghost text-xs">＋ 行を追加</button>
    </div>
  );
}
