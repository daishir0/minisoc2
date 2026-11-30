// Point-in-time process snapshot via ps (Linux + FreeBSD). The server keeps the snapshots so it can track
// a PID over time (CPU / memory trend), flag suspicious processes (exec from /tmp, deleted exe, reverse
// shell, miners) and spot ones never seen before. Read-only; best-effort (missing fields are fine).
import { readlinkSync, readFileSync } from 'node:fs';
import { cpus } from 'node:os';
import type { CollectError, ProcInfo, SysInfo } from '../types.js';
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

// System memory/swap/CPU-core snapshot. Linux reads /proc/meminfo (authoritative MemAvailable + swap);
// FreeBSD falls back to sysctl + swapinfo. Best-effort: returns undefined if nothing usable is found so
// the dashboard simply omits the MAX line / swap for that host.
export async function collectSys(errors: CollectError[]): Promise<SysInfo | undefined> {
  const ncpu = Math.max(1, cpus().length || 1);
  try {
    if (process.platform === 'linux') {
      const mi = readFileSync('/proc/meminfo', 'utf8');
      const kb = (key: string) => { const m = mi.match(new RegExp(`^${key}:\\s+(\\d+)`, 'm')); return m ? Number(m[1]) : 0; };
      const memTotalKb = kb('MemTotal');
      if (!memTotalKb) return undefined;
      // MemAvailable is present on modern kernels; fall back to free+buffers+cached if absent.
      const memAvailableKb = kb('MemAvailable') || (kb('MemFree') + kb('Buffers') + kb('Cached'));
      return { memTotalKb, memAvailableKb, swapTotalKb: kb('SwapTotal'), swapFreeKb: kb('SwapFree'), ncpu };
    }
    if (process.platform === 'freebsd') {
      const sysctl = async (name: string) => { const r = await run('sysctl', ['-n', name], 5_000); return r.ok ? Number(r.stdout.trim()) || 0 : 0; };
      const pageSize = (await sysctl('hw.pagesize')) || 4096;
      const memTotalKb = Math.round((await sysctl('hw.physmem')) / 1024);
      if (!memTotalKb) return undefined;
      const freePages = (await sysctl('vm.stats.vm.v_free_count')) + (await sysctl('vm.stats.vm.v_inactive_count')) + (await sysctl('vm.stats.vm.v_cache_count'));
      const memAvailableKb = Math.round(freePages * pageSize / 1024);
      let swapTotalKb = 0, swapFreeKb = 0;
      const sw = await run('swapinfo', ['-k'], 5_000); // "Device 1K-blocks Used Avail Capacity" (totals on last line)
      if (sw.ok) {
        const last = sw.stdout.trim().split('\n').filter(Boolean).pop() ?? '';
        const t = last.trim().split(/\s+/);
        if (t.length >= 4 && /^\d+$/.test(t[1])) { swapTotalKb = Number(t[1]) || 0; swapFreeKb = Number(t[3]) || 0; }
      }
      return { memTotalKb, memAvailableKb, swapTotalKb, swapFreeKb, ncpu };
    }
  } catch (e) {
    errors.push({ step: 'sys', message: `sys: ${String(e).slice(0, 160)}` });
  }
  return undefined;
}
