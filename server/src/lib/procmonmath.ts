// Pure helpers for process monitoring (no DB access), shared by the worker, the settings screen and tests.

export type ProcMode = 'collect' | 'alert';

// Interpreters whose executable alone says nothing about what is running: identify by the script too.
const INTERP = /^(?:node(?:js)?(?:-?[0-9.]+)?|bun|deno|python[0-9.]*|php[0-9.]*|perl|ruby|java|bash|sh|dash|zsh|ksh)$/;

// Commands that only run another command (as another user, with a time limit, per input line ...). Their
// own name says nothing about what ran — "sudo" covers everything ever run through sudo — so the identity
// continues into the command they wrap.
const WRAP = /^(?:sudo|su|doas|runuser|env|nohup|timeout|nice|ionice|setsid|stdbuf|xargs|chrt|taskset|flock|time)$/;
// Options of those commands that take a separate value (which must not be mistaken for the wrapped command).
const WRAP_VAL: Record<string, RegExp> = {
  sudo: /^-[ughpCDRrtTU]$/, doas: /^-[uC]$/, runuser: /^-[ugGsw]$/, env: /^-[uC]$/, timeout: /^-[ks]$/, nice: /^-n$/,
  ionice: /^-[cnp]$/, stdbuf: /^-[ioe]$/, xargs: /^-[nPIdaELs]$/, taskset: /^-c$/, flock: /^-[wE]$/, time: /^-[fo]$/,
};

// The words of the command a wrapper runs, or null when it runs none that can be named (`sudo -i`, `su -`,
// a bare `xargs`). `ps` output has lost the quoting, so a `-c "cmd args"` string is already split into words.
function wrappedCommand(base: string, toks: string[]): string[] | null {
  if (base === 'su' || base === 'runuser' || base === 'flock') {
    const c = toks.indexOf('-c');
    if (c > 0) return toks.length > c + 1 ? toks.slice(c + 1) : null;
    if (base === 'su') return null; // `su user` without -c is an interactive shell
  }
  const val = WRAP_VAL[base];
  let i = 1, positional = base === 'flock' ? 1 : 0; // flock: the lock file comes before the command
  let numeric = base === 'timeout' || base === 'chrt' || base === 'taskset' ? 1 : 0; // duration / priority / CPU mask
  for (; i < toks.length; i++) {
    const t = toks[i];
    if (t === '--') { i++; break; }
    if (val?.test(t)) { i++; continue; }
    if (t.startsWith('-')) continue;
    if ((base === 'env' || base === 'sudo' || base === 'doas') && /^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) continue;
    if (numeric && /\d/.test(t) && /^(?:0x)?[0-9a-f.,-]+[smhd]?$/i.test(t)) { numeric--; continue; }
    if (positional) { positional--; continue; }
    break;
  }
  return i < toks.length ? toks.slice(i) : null;
}

// Stable identity of a process for the "normal list": the executable path (or the command's first word when
// the executable is unknown), plus the first non-option argument for interpreters, plus the wrapped command
// for wrappers (`sudo grep`, `timeout bash run.sh`). Kernel threads, which have no executable and a bracketed
// name, collapse into one entry. Arguments beyond that are deliberately not part of the identity.
export function procIdent(exe: string | null | undefined, cmd: string, depth = 0): string {
  const c = (cmd ?? '').trim();
  const e = (exe ?? '').trim();
  if (!e && c.startsWith('[')) return '[kernel]';
  const toks = c.split(/\s+/).filter(Boolean);
  // Inside a wrapper only the typed word is known, and "./x" there is the same program as "x".
  const first = e || (depth ? toks[0]?.replace(/^(?:\.\/+)+(?=.)/, '') : toks[0]) || '?';
  const base = first.replace(/.*\//, '');
  if (WRAP.test(base) && depth < 3) {
    const inner = wrappedCommand(base, toks);
    return (inner ? `${first} ${procIdent(null, inner.join(' '), depth + 1)}` : first).slice(0, 200);
  }
  if (INTERP.test(base)) {
    // Inline code (-c / -e) has no script to name; the code itself varies run to run, so stop at the flag.
    if (/^-(?:c|e)$/.test(toks[1] ?? '')) return `${base} ${toks[1]}`;
    // A leading "./" is only how the script was invoked, not a different script: `bash ./x.sh` == `bash x.sh`.
    const arg = toks.slice(1).find((t) => !t.startsWith('-'))?.replace(/^(?:\.\/+)+(?=.)/, '');
    if (arg) return `${base} ${arg}`.slice(0, 200);
  }
  return first.slice(0, 200);
}

// --- reading an identity back (for the "is this one fine?" card and the alert mail) ---------------------------
const baseName = (x: string) => x.replace(/.*\//, '');

// Peel the wrappers off an identity: "/usr/bin/sudo env bash run.sh" -> wraps [sudo, env], rest "bash run.sh".
export function unwrap(ident: string): { wraps: string[]; rest: string } {
  const wraps: string[] = [];
  let rest = ident;
  for (;;) {
    const i = rest.indexOf(' ');
    const head = baseName(i < 0 ? rest : rest.slice(0, i));
    if (!WRAP.test(head)) break;
    wraps.push(head);
    rest = i < 0 ? '' : rest.slice(i + 1);
    if (!rest) break;
  }
  return { wraps, rest };
}

// Split an identity into interpreter + script ("bash run.sh") or a bare executable ("/usr/sbin/httpd").
export function identParts(ident: string): { interp: string; script: string } {
  const i = ident.indexOf(' ');
  if (i > 0 && INTERP.test(baseName(ident.slice(0, i)))) return { interp: ident.slice(0, i), script: ident.slice(i + 1) };
  return { interp: '', script: ident };
}

// An identity that cannot tell one program from another: inline code (bash -c / python -c), a bare
// interpreter or shell with no script, or an unknown command. Treating one as normal hides everything run
// that way, so the screen warns before it is registered.
export function identOpaque(ident: string): boolean {
  const w = unwrap(ident);
  if (w.wraps.length) return !w.rest || identOpaque(w.rest); // a bare wrapper, or one around something opaque
  const { interp, script } = identParts(ident);
  if (interp) return /^-(?:c|e)$/.test(script);
  return ident === '?' || INTERP.test(baseName(ident));
}

// Two different identities that are probably the same program reached another way: the same script under
// another interpreter version or directory, or the same executable name in another directory.
export function identSimilar(a: string, b: string): boolean {
  if (a === b || identOpaque(a) || identOpaque(b) || a.startsWith('[') || b.startsWith('[')) return false;
  // Run through a wrapper is a different thing from run directly: only compare like with like.
  const wa = unwrap(a), wb = unwrap(b);
  if (wa.wraps.join(' ') !== wb.wraps.join(' ')) return false;
  if (wa.wraps.length) return wa.rest === wb.rest || identSimilar(wa.rest, wb.rest);
  const x = identParts(a), y = identParts(b);
  if (!!x.interp !== !!y.interp) return false;
  const bx = baseName(x.script), by = baseName(y.script);
  return !!bx && bx === by;
}

// The text to look for in a command line when collecting the snapshots that belong to an identity.
export function identNeedle(ident: string): string {
  const w = unwrap(ident);
  if (w.wraps.length) return w.rest ? identNeedle(w.rest) : ident;
  const { interp, script } = identParts(ident);
  return interp ? script : ident;
}

export type ProcRisk = 'tmp' | 'deleted' | 'root' | 'opaque';
const TMP_DIR = /^(?:\/tmp|\/var\/tmp|\/dev\/shm|\/run\/shm)\//;

// Signs that call for a second look before a process is treated as normal. Derived only from what the
// agent already collects (no working directory, so a relative script path cannot be located).
export function procRisks(p: { ident: string; usr: string; exe?: string | null; deleted?: boolean | null }): ProcRisk[] {
  const out: ProcRisk[] = [];
  const { script } = identParts(p.ident);
  if (TMP_DIR.test(p.exe ?? '') || TMP_DIR.test(script)) out.push('tmp');
  if (p.deleted) out.push('deleted');
  if (p.usr === 'root') out.push('root');
  if (identOpaque(p.ident)) out.push('opaque');
  return out;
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

// A bare wrapper name with nothing after it, as identities were built before wrappers were followed.
export const isBareWrapper = (ident: string): boolean => !ident.includes(' ') && WRAP.test(baseName(ident));
