'use client';

import { useState } from 'react';

// A two-step action button: the first click arms (shows a confirm + cancel), the second click submits the
// server action. Prevents one-click destructive actions. Consistent compact sizing / tap target.
export function ConfirmButton({ action, hidden = {}, label, confirmLabel = '本当に削除', danger }: {
  action: (fd: FormData) => void | Promise<void>;
  hidden?: Record<string, string | number>;
  label: string;
  confirmLabel?: string;
  danger?: boolean;
}) {
  const [armed, setArmed] = useState(false);
  const cls = `btn-ghost min-h-[32px] px-2 text-xs ${danger ? 'text-red-600' : ''}`;
  return (
    <form action={action} className="inline-flex items-center gap-1.5">
      {Object.entries(hidden).map(([k, v]) => <input key={k} type="hidden" name={k} value={String(v)} />)}
      {armed ? (
        <>
          <button className={cls}>{confirmLabel}</button>
          <button type="button" onClick={() => setArmed(false)} className="btn-ghost min-h-[32px] px-2 text-xs">やめる</button>
        </>
      ) : (
        <button type="button" onClick={() => setArmed(true)} className={cls}>{label}</button>
      )}
    </form>
  );
}
