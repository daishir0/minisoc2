'use client';

import { useState } from 'react';

// Click-to-edit for a single value. Read-only by default (shows the value + a ✏️編集 button); the input and
// 保存/取消 appear only after you choose to edit — so a field is never accidentally editable or committed.
// With no `value` (e.g. a password reset) it is "reveal" mode: a button shows the empty input on demand.
// Submits a server action with any extra hidden fields. Consistent compact sizing / tap target.
export function InlineEdit({ action, hidden = {}, field, value, type = 'text', editLabel = '編集', revealLabel, saveLabel = '保存', placeholder, inputClass = 'input h-8 w-48 text-xs' }: {
  action: (fd: FormData) => void | Promise<void>;
  hidden?: Record<string, string | number>;
  field: string;
  value?: string;
  type?: string;
  editLabel?: string;
  revealLabel?: string;
  saveLabel?: string;
  placeholder?: string;
  inputClass?: string;
}) {
  const [editing, setEditing] = useState(false);
  const reveal = value === undefined;
  if (!editing) {
    return (
      <span className="inline-flex items-center gap-1.5">
        {!reveal && <span className="break-all">{value || '—'}</span>}
        <button type="button" onClick={() => setEditing(true)} className="btn-ghost min-h-[32px] px-2 text-xs">{reveal ? (revealLabel ?? editLabel) : `✏️ ${editLabel}`}</button>
      </span>
    );
  }
  return (
    <form action={action} className="inline-flex flex-wrap items-center gap-1.5">
      {Object.entries(hidden).map(([k, v]) => <input key={k} type="hidden" name={k} value={String(v)} />)}
      <input name={field} type={type} defaultValue={reveal ? '' : value} placeholder={placeholder} autoComplete="off" autoFocus className={inputClass} />
      <button className="btn min-h-[32px] px-2.5 text-xs">{saveLabel}</button>
      <button type="button" onClick={() => setEditing(false)} className="btn-ghost min-h-[32px] px-2 text-xs">取消</button>
    </form>
  );
}
