import Link from 'next/link';
import { CATEGORY_LABEL, type FileCategory } from '@/lib/fileintegrity';

// Area × day heatmap for one host's file-integrity changes. Rows = path areas (sensitive subtrees split
// out), columns = days (oldest→newest). Each cell links to ?host=&day=&area= so the detail below renders
// server-side for that cell. Color = worst severity that day in that area; number = change count. A ⚙ marks
// days with a confirmed OS update / reboot. Horizontal-scroll on mobile; the area column stays readable.
export interface HeatCell { n: number; sev: string }
const SEV_BG: Record<string, string> = {
  critical: 'bg-red-600 text-white',
  high: 'bg-orange-400 text-black dark:bg-orange-500/80 dark:text-black',
  medium: 'bg-yellow-300 text-black dark:bg-yellow-500/70 dark:text-black',
  low: 'bg-sky-200 text-black dark:bg-sky-500/40 dark:text-white',
};
const AREA_CAT: Record<string, FileCategory> = {
  'etc/ssh': 'identity', 'etc/sudoers': 'identity', cron: 'persistence', systemd: 'persistence', 'ssh-keys': 'persistence',
  bin: 'executable', sbin: 'executable', lib: 'library', etc: 'config', boot: 'boot', var: 'data', home: 'data', root: 'data', opt: 'data', tmp: 'temp',
};
const CAT_DOT: Record<FileCategory, string> = {
  identity: 'bg-red-500', persistence: 'bg-orange-500', executable: 'bg-amber-500', library: 'bg-violet-400',
  config: 'bg-sky-400', boot: 'bg-fuchsia-400', data: 'bg-slate-400', temp: 'bg-rose-400', other: 'bg-slate-300',
};
const md = (d: string) => { const [, m, dd] = d.split('-'); return `${Number(m)}/${Number(dd)}`; };

export function FileHeatmap({ host, range, areas, days, cells, maintDays, sel }: {
  host: string; range: number; areas: string[]; days: string[];
  cells: Record<string, Record<string, HeatCell>>; maintDays: Set<string>; sel?: { day?: string; area?: string };
}) {
  const href = (area: string, day: string) => `/integrity?host=${host}&range=${range}&area=${encodeURIComponent(area)}&day=${day}`;
  const dayHref = (day: string) => `/integrity?host=${host}&range=${range}&day=${day}`;
  return (
    <div className="overflow-x-auto [scrollbar-width:thin]">
      <table className="border-separate border-spacing-0.5 text-[11px]">
        <thead>
          <tr>
            <th className="sticky left-0 z-10 bg-panel px-1 text-left font-normal text-muted">領域＼日</th>
            {days.map((d) => {
              const dayOn = sel?.day === d && !sel?.area;
              return (
                <th key={d} className="px-0.5 text-center font-normal whitespace-nowrap" title={`${d} — タップでこの日の全差分`}>
                  <Link href={dayHref(d)} scroll={false} className={`block rounded px-0.5 ${dayOn ? 'bg-accent text-white dark:text-black' : 'text-muted hover:text-fg'}`}>
                    <div>{maintDays.has(d) ? '⚙' : ''}</div><div>{md(d)}</div>
                  </Link>
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {areas.map((area) => {
            const cat = AREA_CAT[area] ?? 'other';
            return (
              <tr key={area}>
                <td className="sticky left-0 z-10 bg-panel py-0.5 pr-2 whitespace-nowrap">
                  <span className="inline-flex items-center gap-1">
                    <span className={`inline-block h-2 w-2 rounded-full ${CAT_DOT[cat]}`} title={CATEGORY_LABEL[cat]} />
                    <span className="font-mono">{area}</span>
                  </span>
                </td>
                {days.map((d) => {
                  const c = cells[area]?.[d];
                  const on = sel?.day === d && sel?.area === area;
                  if (!c) return <td key={d} className="text-center"><span className="inline-block h-6 w-7 rounded border border-line/40 align-middle" /></td>;
                  return (
                    <td key={d} className="p-0 text-center">
                      <Link href={href(area, d)} scroll={false} className={`inline-flex h-6 w-7 items-center justify-center rounded align-middle font-semibold ${SEV_BG[c.sev] ?? SEV_BG.low} ${on ? 'ring-2 ring-accent ring-inset' : ''}`} title={`${area} ${d}：${c.n}件（最悪 ${c.sev}）`}>
                        {c.n}
                      </Link>
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
      <p className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[10px] text-muted">
        <span>🔴重大 🟧高 🟨中 🟦低 / 数字=件数 / ⚙=OS更新・再起動あり</span>
      </p>
    </div>
  );
}
