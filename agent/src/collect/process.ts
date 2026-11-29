// Point-in-time process snapshot via ps (Linux + FreeBSD). The server keeps the snapshots so it can track
// a PID over time (CPU / memory trend), flag suspicious processes (exec from /tmp, deleted exe, reverse
// shell, miners) and spot ones never seen before. Read-only; best-effort (missing fields are fine).
import { readlinkSync } from 'node:fs';
import type { CollectError, ProcInfo } from '../types.js';
import { run } from '../util.js';

const MAX_PROCS = 4000;
const MAX_CMD = 1024;

export async function collectProcesses(errors: CollectError[]): Promise<ProcInfo[]> {
  const fbsd = process.platform === 'freebsd';
  // 8 single-token fields then the full command last, so parsing is just "first 8 tokens + rest".
  const args = fbsd
    ? ['-axww', '-o', 'pid,ppid,user,pcpu,rss,vsz,stat,etime,command']
    : ['-eww', '-o', 'pid=,ppid=,user=,pcpu=,rss=,vsz=,stat=,etime=,args='];
  const r = await run('ps', args, 30_000);
  if (!r.ok || !r.stdout) {
    if (r.stderr) errors.push({ step: 'processes', message: `ps: ${r.stderr.slice(0, 200)}` });
    return [];
  }
  const lines = r.stdout.split('\n').filter(Boolean);
  if (fbsd && lines.length && /^\s*PID\b/i.test(lines[0])) lines.shift(); // FreeBSD prints a header row
  const out: ProcInfo[] = [];
  for (const line of lines) {
    const t = line.trim().split(/\s+/);
    if (t.length < 9) continue;
    const pid = Number(t[0]) || 0;
    if (!pid) continue;
    const p: ProcInfo = {
      pid, ppid: Number(t[1]) || 0, user: t[2].slice(0, 32),
      cpu: Number(t[3]) || 0, rss: Number(t[4]) || 0, vsz: Number(t[5]) || 0,
      stat: t[6].slice(0, 8), etime: t[7], cmd: t.slice(8).join(' ').slice(0, MAX_CMD),
    };
    if (!fbsd) {
      try {
        const ex = readlinkSync(`/proc/${pid}/exe`);
        if (ex.endsWith(' (deleted)')) { p.deleted = true; p.exe = ex.slice(0, -' (deleted)'.length); }
        else p.exe = ex;
      } catch { /* kernel thread or unreadable (not root): leave exe unset */ }
    }
    out.push(p);
    if (out.length >= MAX_PROCS) break;
  }
  return out;
}
