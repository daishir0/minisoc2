// Register periodic runs with the OS scheduler: crontab (Linux).
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { minisoc2Home } from './config.js';
import { run } from './util.js';

const MARK = '# minisoc2-agent';
const CHECKIN_MARK = '# minisoc2-agent-checkin';
// Lightweight check-in cadence (minutes) for on-demand collection. This is only a FALLBACK: when the
// resident `wait` control channel is connected, an on-demand collection is pushed instantly over the socket,
// and the hourly `run` refreshes all state regardless — so the cron check-in matters only while the channel
// is down. Each cron invocation opens a PAM session (pam_systemd), which starts+stops the root user manager
// (user@0.service) and writes ~28 journal lines; at a 5-minute cadence that was ~8k self-noise lines/day and
// tripped the log-volume spike detector. A 30-minute fallback cuts that ~83% with no practical loss of
// immediacy (the socket carries it in real time, the hourly run is the backstop).
const CHECKIN_MIN = 30;

// --- resident `wait` singleton -----------------------------------------------------------------------
// The control-channel (`wait`) is meant to be a single resident process. A self-update used to leave the
// old-version `wait` running alongside the new one (wasted memory). These keep exactly one alive.

// PIDs of OTHER `minisoc2.mjs wait` processes for THIS install (any version), excluding our own PID AND our
// parent PID. Excluding the parent is CRUCIAL: when the entry dispatcher is older than a downloaded build
// (self-update writes versions/ but never the entry file), `main()` hands off to the newer build with a
// BLOCKING spawnSync — so the launcher parent is itself a `minisoc2.mjs wait` process sitting as this
// service's Main PID. Without the ppid guard, the handed-off child would kill its own launcher; systemd then
// sees Main PID exit, tears down the cgroup (killing the child too) and restarts — a ~continuous flap. The
// parent launcher is not a competing resident channel, so sparing it is always correct; genuine old-version
// duplicates are never our parent and are still collapsed.
function otherWaitPids(): number[] {
  const r = spawnSync('ps', ['-eo', 'pid=,args='], { encoding: 'utf8' });
  if (r.status !== 0 || !r.stdout) return [];
  const home = minisoc2Home();
  const self = process.pid;
  const parent = process.ppid;
  const out: number[] = [];
  for (const line of r.stdout.split('\n')) {
    const m = line.trim().match(/^(\d+)\s+(.*)$/);
    if (!m) continue;
    const pid = Number(m[1]);
    if (pid === self || pid === parent) continue;
    const args = m[2];
    // our agent's wait: references this install's home (dispatcher or a versioned copy) and ends in `wait`
    if (args.includes(home) && /minisoc2\.mjs"?\s+wait\b/.test(args)) out.push(pid);
  }
  return out;
}

// Kill any other `wait` processes (called when a fresh `wait` starts → collapses duplicates to one).
export function killOtherWaits(): void {
  for (const pid of otherWaitPids()) { try { process.kill(pid, 'SIGTERM'); } catch { /* already gone */ } }
}

// The resident `wait` records its pid+version here so `run` can tell whether the running control channel is
// the CURRENT version (a resident `wait` never self-updates, so after an upgrade it must be restarted).
function waitStatePath(): string { return join(minisoc2Home(), 'wait.json'); }
export function writeWaitState(version: string): void {
  try { writeFileSync(waitStatePath(), JSON.stringify({ pid: process.pid, version }) + '\n', { mode: 0o600 }); } catch { /* ignore */ }
}
function readWaitState(): { pid: number; version: string } | null {
  try { return JSON.parse(readFileSync(waitStatePath(), 'utf8')); } catch { return null; }
}
const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch { return false; } };

// Ensure a resident `wait` is running — but do NOT spawn a competitor when one is already alive, even if it
// is an OLDER version. A resident wait (0.1.31+) upgrades itself (its self-update exits so its supervisor
// restarts it into the newer build), so spawning a second "current" wait here only created a sibling that
// raced the resident via killOtherWaits — the restart flap seen on fleet upgrades. We only start one when
// none is alive (the genuine self-heal case: the channel is down). Called from each `run`.
export function ensureWait(_version: string): void {
  const st = readWaitState();
  if (st && alive(st.pid)) return; // a wait is resident (any version); it self-upgrades — never race it
  const self = join(minisoc2Home(), 'minisoc2.mjs');
  if (!existsSync(self)) return;
  killOtherWaits(); // no live resident per wait.json → retire any straggler, then start one
  try {
    const child = spawn(nodeBinary(), [self, 'wait'], { detached: true, stdio: 'ignore' });
    child.unref();
  } catch { /* best-effort */ }
}

// Prefer a stable "node" on PATH that points at the running binary (e.g. /usr/bin/node rather than
// /usr/bin/node-24) so the schedule survives Node.js upgrades.
export function nodeBinary(): string {
  const self = realpathSync(process.execPath);
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    const cand = join(dir, 'node');
    try {
      if (existsSync(cand) && realpathSync(cand) === self) return cand;
    } catch {
      /* ignore */
    }
  }
  return process.execPath;
}

function cronLine(target: string, hours: number): string {
  const minute = Math.floor(Math.random() * 60); // spread load across hosts
  const h = Math.max(1, Math.min(24, Math.round(hours)));
  const hourField = h >= 24 ? String(Math.floor(Math.random() * 24)) : `*/${h}`;
  const log = join(minisoc2Home(), 'agent.log');
  const env = process.env.MINISOC2_HOME ? `MINISOC2_HOME="${process.env.MINISOC2_HOME}" ` : '';
  return `${minute} ${hourField} * * * ${env}"${nodeBinary()}" "${target}" run >> "${log}" 2>&1 ${MARK}`;
}

function checkinLine(target: string): string {
  const log = join(minisoc2Home(), 'agent.log');
  const env = process.env.MINISOC2_HOME ? `MINISOC2_HOME="${process.env.MINISOC2_HOME}" ` : '';
  return `*/${CHECKIN_MIN} * * * * ${env}"${nodeBinary()}" "${target}" checkin >> "${log}" 2>&1 ${CHECKIN_MARK}`;
}

async function readCrontab(): Promise<string> {
  const r = await run('crontab', ['-l'], 10_000);
  return r.ok ? r.stdout : '';
}

function writeCrontab(text: string): void {
  const r = spawnSync('crontab', ['-'], { input: text });
  if (r.status !== 0) throw new Error(`crontab write failed: ${String(r.stderr)}`);
}

export async function scheduleInstall(target: string, hours: number): Promise<void> {
  const kept = (await readCrontab()).split('\n').filter((l) => l && !l.includes(MARK) && !l.includes(CHECKIN_MARK));
  const line = cronLine(target, hours);
  const chk = checkinLine(target);
  writeCrontab([...kept, line, chk].join('\n') + '\n');
  console.log(`scheduled (crontab): ${line}`);
  console.log(`scheduled (crontab): ${chk}`);
}

export async function scheduleRemove(): Promise<void> {
  const kept = (await readCrontab()).split('\n').filter((l) => l && !l.includes(MARK) && !l.includes(CHECKIN_MARK));
  writeCrontab(kept.length ? kept.join('\n') + '\n' : '');
  console.log('removed minisoc2-agent from crontab');
}

// Add the check-in cron if it is missing, OR migrate an existing one whose cadence no longer matches the
// current CHECKIN_MIN (self-heal). Called from every `run`, so a cadence change in a new build propagates to
// already-installed hosts on their next hourly run — not only to fresh installs.
export async function ensureCheckin(target: string): Promise<void> {
  const cur = await readCrontab();
  const lines = cur.split('\n');
  const existing = lines.find((l) => l.includes(CHECKIN_MARK));
  if (existing) {
    // Compare only the leading "*/N" cadence field; a differing node path / env prefix must not force a
    // needless rewrite. If it already matches, leave the crontab untouched.
    const m = existing.trim().match(/^\*\/(\d+)\s/);
    if (m && Number(m[1]) === CHECKIN_MIN) return;
  }
  const kept = lines.filter((l) => l && !l.includes(CHECKIN_MARK));
  try {
    writeCrontab([...kept, checkinLine(target)].join('\n') + '\n');
  } catch {
    /* best effort */
  }
}

export async function scheduleShow(): Promise<void> {
  const lines = (await readCrontab()).split('\n').filter((l) => l.includes(MARK) || l.includes(CHECKIN_MARK));
  console.log(lines.length ? lines.join('\n') : 'not scheduled');
}

// The current collection interval in hours, parsed from the crontab line ("*/N ..." or a fixed hour).
export async function scheduleIntervalHours(): Promise<number | undefined> {
  const line = (await readCrontab()).split('\n').find((l) => l.includes(MARK));
  if (!line) return undefined;
  const hourField = line.trim().split(/\s+/)[1] ?? '';
  const m = hourField.match(/^\*\/(\d+)$/);
  if (m) return Number(m[1]);
  return /^\d+$/.test(hourField) ? 24 : undefined;
}
