'use client';

import { useState, Fragment } from 'react';
import Link from 'next/link';
import { b64urlEncode } from '@/lib/b64url';

// Inlined (not imported from @/lib/fileintegrity, which pulls server-only Node modules) so this client
// component stays client-safe.
type FileCategory = 'identity' | 'persistence' | 'executable' | 'library' | 'config' | 'boot' | 'data' | 'temp' | 'other';
const CATEGORY_LABEL: Record<FileCategory, string> = {
  identity: '認証情報', persistence: '永続化', executable: '実行ファイル', library: 'ライブラリ',
  config: '設定', boot: 'ブート', data: 'データ', temp: '一時領域', other: 'その他',
};

// Area/directory × day heatmap for one host's file-integrity changes. In directory mode, rows are the
// host's CONFIGURED watch directories (always shown, even with 0 changes) + an "others" row for changes
// outside them; each row folds by default and expands to per-subdirectory rows. In legacy mode (no
// absolute watch dirs, e.g. shared hosting), rows are the semantic path areas. Columns = days. Cell color =
// worst severity that day; number = count; a corner dot marks a sensitive (identity/persistence) change.
export interface HeatCell { n: number; sev: string; sens?: boolean }
const SEV_BG: Record<string, string> = {
  critical: 'bg-red-600 text-white',
  high: 'bg-orange-400 text-black dark:bg-orange-500/80 dark:text-black',
  medium: 'bg-yellow-300 text-black dark:bg-yellow-500/70 dark:text-black',
  low: 'bg-sky-200 text-black dark:bg-sky-500/40 dark:text-white',
};
const CAT_DOT: Record<FileCategory, string> = {
  identity: 'bg-red-500', persistence: 'bg-orange-500', executable: 'bg-amber-500', library: 'bg-violet-400',
  config: 'bg-sky-400', boot: 'bg-fuchsia-400', data: 'bg-slate-400', temp: 'bg-rose-400', other: 'bg-slate-300',
};
const md = (d: string) => { const [, m, dd] = d.split('-'); return `${Number(m)}/${Number(dd)}`; };

export function FileHeatmap({ host, range, days, rows, labels, cats, topCells, subKeys, subCells, maintDays, sel }: {
  host: string; range: number; days: string[];
  rows: string[];                                   // ordered row keys (dirs + "__other__", or legacy areas)
  labels: Record<string, string>;                   // display label per row key
  cats?: Record<string, FileCategory>;              // category dot per row (legacy area mode)
  topCells: Record<string, Record<string, HeatCell>>;
  subKeys: Record<string, string[]>;                // expandable sub-rows per row key (dir mode)
  subCells: Record<string, Record<string, Record<string, HeatCell>>>; // key → subkey → day → cell
  maintDays: Set<string>; sel?: { day?: string; area?: string };
}) {
  const [open, setOpen] = useState<Set<string>>(new Set());
  const toggle = (k: string) => setOpen((s) => { const n = new Set(s); n.has(k) ? n.delete(k) : n.add(k); return n; });
  const base = (area: string, day: string) => `/integrity?host=${host}&range=${range}&area=${b64urlEncode(area)}&day=${day}`;
  const dayHref = (day: string) => `/integrity?host=${host}&range=${range}&day=${day}`;

  const Cell = ({ c, area, d }: { c: HeatCell | undefined; area: string; d: string }) => {
    if (!c) return <td className="text-center"><span className="inline-block h-6 w-7 rounded border border-line/40 align-middle" /></td>;
    const on = sel?.day === d && sel?.area === area;
    return (
      <td className="p-0 text-center">
        <Link href={base(area, d)} scroll={false} className={`relative inline-flex h-6 w-7 items-center justify-center rounded align-middle font-semibold ${SEV_BG[c.sev] ?? SEV_BG.low} ${on ? 'ring-2 ring-accent ring-inset' : ''}`} title={`${labels[area] ?? area} ${d}：${c.n}件（最悪 ${c.sev}${c.sens ? '・認証/永続化の変化あり' : ''}）`}>
          {c.n}
          {c.sens && <span className="absolute right-0 top-0 h-1.5 w-1.5 rounded-full bg-red-600 ring-1 ring-white dark:ring-black" title="認証情報/永続化に関わる変化" />}
        </Link>
      </td>
    );
  };

  return (
    <div className="overflow-x-auto [scrollbar-width:thin]">
      <table className="border-separate border-spacing-0.5 text-[11px]">
        <thead>
          <tr>
            <th className="sticky left-0 z-10 bg-panel px-1 text-left font-normal text-muted">監視ディレクトリ＼日</th>
            {days.map((d) => (
              <th key={d} className="px-0.5 text-center font-normal whitespace-nowrap" title={`${d} — タップでこの日の全差分`}>
                <Link href={dayHref(d)} scroll={false} className={`block rounded px-0.5 ${sel?.day === d && !sel?.area ? 'bg-accent text-white dark:text-black' : 'text-muted hover:text-fg'}`}>
                  <div>{maintDays.has(d) ? '⚙' : ''}</div><div>{md(d)}</div>
                </Link>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((key) => {
            const subs = subKeys[key] ?? [];
            const expandable = subs.length > 0;
            const isOpen = open.has(key);
            const cat = cats?.[key];
            return (
              <Fragment key={key}>
                <tr>
                  <td className="sticky left-0 z-10 bg-panel py-0.5 pr-2 whitespace-nowrap">
                    <span className="inline-flex items-center gap-1">
                      {expandable
                        ? <button type="button" onClick={() => toggle(key)} className="w-3 text-muted hover:text-fg" title={isOpen ? '閉じる' : '内訳を開く'}>{isOpen ? '▾' : '▸'}</button>
                        : <span className="inline-block w-3" />}
                      {cat && <span className={`inline-block h-2 w-2 rounded-full ${CAT_DOT[cat]}`} title={CATEGORY_LABEL[cat]} />}
                      <span className="font-mono">{labels[key] ?? key}</span>
                    </span>
                  </td>
                  {days.map((d) => <Cell key={d} c={topCells[key]?.[d]} area={key} d={d} />)}
                </tr>
                {isOpen && subs.map((sk) => (
                  <tr key={`${key}|${sk}`} className="bg-bg/40">
                    <td className="sticky left-0 z-10 bg-panel py-0.5 pr-2 pl-5 whitespace-nowrap text-muted">
                      <span className="font-mono">└ {sk}</span>
                    </td>
                    {days.map((d) => <Cell key={d} c={subCells[key]?.[sk]?.[d]} area={`${key}|${sk}`} d={d} />)}
                  </tr>
                ))}
              </Fragment>
            );
          })}
        </tbody>
      </table>
      <p className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[10px] text-muted">
        <span>🔴重大 🟧高 🟨中 🟦低 / 数字=件数 / ⚙=OS更新・再起動 / 右上の赤点=認証・永続化の変化 / ▸=内訳を開く</span>
      </p>
    </div>
  );
}
