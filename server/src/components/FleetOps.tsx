'use client';

import { useState, useTransition } from 'react';
import { refreshAllHosts } from '@/app/(console)/actions';

// One fleet-wide "update now" button: requests a fresh collection from every agent host AND re-matches every
// host (pull hosts + feed-only changes) in a single click. Server actions revalidate silently, so we show a
// pending state and a result for visible feedback.
export function FleetOps() {
  const [pending, start] = useTransition();
  const [msg, setMsg] = useState('');

  const run = () => {
    setMsg('');
    start(async () => {
      try {
        const r = await refreshAllHosts();
        setMsg(`✅ 収集を ${r.collected}台 に要求・${r.rematched}台 を再照合しました（接続中は数秒・未接続は次回チェックインで反映）`);
      } catch {
        setMsg('⚠ 失敗しました。時間をおいて再度お試しください。');
      }
    });
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <button type="button" onClick={run} disabled={pending} className="btn-ghost disabled:opacity-60" title="全ホストに最新の収集を要求し、取得済みインベントリも含めて全ホストを再判定します">
        {pending ? '収集・再照合中…' : '全ホスト 今すぐ収集・再照合'}
      </button>
      {msg && <span className="text-xs text-green-600">{msg}</span>}
    </div>
  );
}
