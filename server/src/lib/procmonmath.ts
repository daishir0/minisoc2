// Pure helpers for process monitoring (no DB access), shared by the worker, the settings screen and tests.

export type ProcMode = 'collect' | 'alert';

// Interpreters whose executable alone says nothing about what is running: identify by the script too.
const INTERP = /^(?:node(?:js)?(?:-?[0-9.]+)?|bun|deno|python[0-9.]*|php[0-9.]*|perl|ruby|java|bash|sh|dash|zsh|ksh)$/;

// Stable identity of a process for the "normal list": the executable path (or the command's first word when
// the executable is unknown), plus the first non-option argument for interpreters. Kernel threads, which
// have no executable and a bracketed name, collapse into one entry.
export function procIdent(exe: string | null | undefined, cmd: string): string {
  const c = (cmd ?? '').trim();
  const e = (exe ?? '').trim();
  if (!e && c.startsWith('[')) return '[kernel]';
  const toks = c.split(/\s+/).filter(Boolean);
  const first = e || toks[0] || '?';
  const base = first.replace(/.*\//, '');
  if (INTERP.test(base)) {
    // Inline code (-c / -e) has no script to name; the code itself varies run to run, so stop at the flag.
    if (/^-(?:c|e)$/.test(toks[1] ?? '')) return `${base} ${toks[1]}`;
    const arg = toks.slice(1).find((t) => !t.startsWith('-'));
    if (arg) return `${base} ${arg}`.slice(0, 200);
  }
  return first.slice(0, 200);
}

// Back-test of a CPU criterion over a per-minute series (value in %, -1 = no sample for that minute): the
// number of separate episodes in which the value stayed at/above `threshold` for at least `minutes`. A gap of
// up to 2 missing minutes does not end an episode (a missed scan is not a recovery).
export function countEpisodes(series: number[], threshold: number, minutes: number): number {
  let n = 0, run = 0, gap = 0, counted = false;
  for (const v of series) {
    if (v < 0) {
      if (++gap > 2) { run = 0; counted = false; }
      continue;
    }
    gap = 0;
    if (v >= threshold) {
      run++;
      if (run >= minutes && !counted) { n++; counted = true; }
    } else { run = 0; counted = false; }
  }
  return n;
}

// Collect mode silences mail for process alerts on that host only; every other kind is unaffected.
export function mutedByCollect(a: { kind: string; host_id: string | null }, collectHosts: Set<string>): boolean {
  return a.kind === 'proc' && !!a.host_id && collectHosts.has(a.host_id);
}

// A starting point for the CPU threshold derived from the learned figures: twice the "busy" level (95th
// percentile), kept within a sensible band.
export function suggestThreshold(p95: number): number {
  return Math.min(95, Math.max(50, Math.round(p95 * 2)));
}
