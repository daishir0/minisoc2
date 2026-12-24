// Continuous process monitoring for pull hosts over ONE persistent SSH session per host (not a fresh login
// each poll — that spammed the remote's auth log and re-paid the handshake cost every time). A single login
// runs a `ps` loop at a fixed cadence; each sample is persisted to host_proc (so procscan detects on fresh
// data, viewing-independent) and published to the live 'procs' channel (so a viewer sees it too). On drop,
// it reconnects with backoff. One session per enabled pull host; sessions for removed/disabled hosts stop.
import type { ChildProcess } from 'node:child_process';
import { q, q1 } from '../src/lib/db';
import { spawnSshSession, parseProc, persistProcFrame, type PullTarget, type LiveProcFrame } from '../src/lib/pullssh';
import { publish } from './live-hub';

const SAMPLE_SEC = 60;         // continuous cadence (operator-chosen)
const RECONNECT_MS = 10_000;   // backoff before re-dialing after a dropped session
const log = (...a: unknown[]) => console.log(new Date().toISOString(), '[pullstream]', ...a);

// The sample loop, fed to `sh -s` over the session's stdin (NOT `sh -c <arg>` — ssh space-joins remote
// argv and the remote shell re-parses it, which would split the quoted script). @@E@@ delimits each frame.
const LOOP = `while :; do echo @@P@@; ps -axww -o pid,ppid,user,pcpu,rss,vsz,stat,etime,args 2>/dev/null | head -n 2000; echo @@M@@; cat /proc/meminfo 2>/dev/null | grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):'; echo @@C@@; (nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null); echo @@E@@; sleep ${SAMPLE_SEC}; done\n`;

function parseFrame(block: string): LiveProcFrame | null {
  if (!block.includes('@@P@@')) return null;
  const pSec = block.split('@@M@@')[0].split('@@P@@')[1] ?? '';
  const mSec = (block.split('@@M@@')[1] ?? '').split('@@C@@')[0] ?? '';
  const cSec = ((block.split('@@C@@')[1] ?? '').split('@@E@@')[0] ?? '').trim();
  const procs = parseProc(pSec).map((p) => ({ pid: p.pid, ppid: p.ppid, user: p.user, cpu: p.cpu, rss: p.rss, cmd: p.cmd, etime: p.etime }));
  const mem: Record<string, number> = {};
  for (const line of mSec.split('\n')) { const m = line.match(/^(\w+):\s*(\d+)/); if (m) mem[m[1]] = Number(m[2]); }
  const ncpu = Number(cSec.split('\n')[0]) || 0;
  const sys = mem.MemTotal
    ? { memTotalKb: mem.MemTotal, memUsedKb: mem.MemTotal - (mem.MemAvailable ?? 0), swapTotalKb: mem.SwapTotal ?? 0, swapUsedKb: (mem.SwapTotal ?? 0) - (mem.SwapFree ?? 0), ncpu }
    : null;
  return { scannedAt: new Date().toISOString(), sys, procs };
}

interface Stream { child: ChildProcess | null; cleanup: () => void; stop: boolean; reconnect: ReturnType<typeof setTimeout> | null }
const streams = new Map<string, Stream>();

async function startStream(hostId: string): Promise<void> {
  if (streams.has(hostId)) return;
  const t = await q1<PullTarget>('SELECT * FROM pull_targets WHERE host_id=$1', [hostId]);
  if (!t) return;
  const st: Stream = { child: null, cleanup: () => {}, stop: false, reconnect: null };
  streams.set(hostId, st);
  const connect = () => {
    if (st.stop) return;
    let buf = '';
    const { child, cleanup } = spawnSshSession(t, ['sh', '-s']);
    st.child = child; st.cleanup = cleanup;
    try { child.stdin?.write(LOOP); child.stdin?.end(); } catch { /* */ }
    log(`session ${t.ssh_host} (1 login, ${SAMPLE_SEC}s)`);
    child.stdout?.on('data', (d: Buffer) => {
      buf += d.toString();
      let i: number;
      while ((i = buf.indexOf('@@E@@')) >= 0) {
        const block = buf.slice(0, i + 5); buf = buf.slice(i + 5);
        const f = parseFrame(block);
        if (f && f.procs.length) { void persistProcFrame(hostId, f).catch(() => {}); try { publish('procs', hostId, f); } catch { /* */ } }
      }
      if (buf.length > 1_000_000) buf = buf.slice(-100_000); // never let a stuck stream grow unbounded
    });
    let errBuf = '';
    const t0 = Date.now();
    child.stderr?.on('data', (d: Buffer) => { errBuf = (errBuf + d.toString()).slice(-400); });
    const onEnd = (code?: number | null) => {
      cleanup();
      if (st.stop) return;
      log(`session ${t.ssh_host} ended after ${Date.now() - t0}ms code=${code} stderr=${errBuf.trim().slice(0, 200) || '(none)'}`);
      st.reconnect = setTimeout(connect, RECONNECT_MS); // backoff re-dial (new login only on a real drop)
    };
    child.on('close', (code) => onEnd(code));
    child.on('error', () => onEnd(-1));
  };
  connect();
}

function stopStream(hostId: string): void {
  const s = streams.get(hostId);
  if (!s) return;
  s.stop = true;
  if (s.reconnect) clearTimeout(s.reconnect);
  try { s.child?.kill('SIGKILL'); } catch { /* */ }
  s.cleanup();
  streams.delete(hostId);
  log(`stopped ${hostId.slice(0, 8)}`);
}

// Keep exactly one live session per enabled pull host; called at startup and periodically so added/removed
// hosts are picked up without a worker restart.
export async function reconcilePullStreams(): Promise<void> {
  let ids: string[] = [];
  try { ids = (await q<{ host_id: string }>("SELECT t.host_id FROM pull_targets t JOIN hosts h ON h.id=t.host_id WHERE NOT h.disabled")).map((r) => r.host_id); }
  catch { return; }
  const want = new Set(ids);
  for (const id of want) if (!streams.has(id)) void startStream(id);
  for (const id of [...streams.keys()]) if (!want.has(id)) stopStream(id);
}
