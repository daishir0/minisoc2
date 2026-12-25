'use client';

import { useState } from 'react';
import { Masked } from '@/components/Mask';
import { PromptPicker, type PickRow } from '@/components/PromptPicker';

// One home for "process things that may need attention", replacing three separate cards: new binaries
// (execution drift), items to review (open process alerts), and accepted ("don't notify again"). Tabs keep
// the page short while each surface stays one click away.
interface ReviewRow { id: string; severity: string; title: string }
interface AcceptedRow { suppress_key: string; label: string | null; host: string | null }

const SEVC: Record<string, string> = {
  critical: 'bg-red-600 text-white', high: 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-200',
  medium: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-200', low: 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-300',
};

export function NoticeTabs({ drift, review, accepted, unsuppressProc }: {
  drift: PickRow[]; review: ReviewRow[]; accepted: AcceptedRow[];
  unsuppressProc: (fd: FormData) => void | Promise<void>;
}) {
  const tabs = [
    { k: 'new', label: `初見バイナリ ${drift.length}`, n: drift.length },
    { k: 'chk', label: `要確認 ${review.length}`, n: review.length },
    { k: 'ack', label: `承知済み ${accepted.length}`, n: accepted.length },
  ];
  // Open the first tab that actually has items (so the useful one is shown first).
  const [tab, setTab] = useState(tabs.find((t) => t.n > 0)?.k ?? 'new');

  return (
    <div>
      <div className="mb-3 inline-flex flex-wrap gap-1">
        {tabs.map((t) => (
          <button key={t.k} type="button" onClick={() => setTab(t.k)} aria-pressed={tab === t.k}
            className={`rounded-full border px-3 py-1 text-xs font-semibold ${tab === t.k ? 'border-transparent bg-accent text-white dark:text-black' : 'border-line text-muted hover:text-fg'} ${t.n > 0 && t.k !== 'ack' ? 'ring-1 ring-red-300' : ''}`}>
            {t.label}
          </button>
        ))}
      </div>

      {tab === 'new' && (drift.length
        ? <>
            <p className="mb-3 text-xs text-muted">このホストで過去に実行されたことのない実行ファイルです（ベースライン比較）。ドロッパ・マイナー・改ざんの可能性。対象をチェックしてREAD-ONLY調査プロンプトを生成できます。</p>
            <PromptPicker kind="drift" rows={drift} />
          </>
        : <p className="text-sm text-muted">🟢 初見バイナリはありません。</p>)}

      {tab === 'chk' && (review.length
        ? <ul className="space-y-1">
            {review.map((a) => (
              <li key={a.id} className="flex items-start gap-2 rounded-md border border-line bg-panel p-2 text-sm">
                <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${SEVC[a.severity] ?? ''}`}>{a.severity}</span>
                <span className="min-w-0 break-all">{a.title}</span>
              </li>
            ))}
          </ul>
        : <p className="text-sm text-muted">🟢 要確認のプロセスはありません。</p>)}

      {tab === 'ack' && (accepted.length
        ? <>
            <p className="mb-3 text-xs text-muted">「今後は通知しない」で受容したプロセス事象です（例：更新後に残った削除済みバイナリ・定常の高負荷）。毎日の再通知は止めています。解除すると再び通知対象に戻ります。</p>
            <ul className="divide-y divide-line">
              {accepted.map((a) => (
                <li key={a.suppress_key} className="flex flex-wrap items-center gap-2 py-2 text-sm">
                  <span className="min-w-0 flex-1 break-words">{a.host && <><Masked kind="host">{a.host}</Masked> · </>}{a.label ?? a.suppress_key}</span>
                  <form action={unsuppressProc}>
                    <input type="hidden" name="key" value={a.suppress_key} />
                    <button className="btn-ghost text-xs" title="再び通知対象に戻す">解除</button>
                  </form>
                </li>
              ))}
            </ul>
          </>
        : <p className="text-sm text-muted">承知済みのプロセスはありません。</p>)}
    </div>
  );
}
