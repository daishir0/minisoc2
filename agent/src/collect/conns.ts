// Established outbound TCP connections from /proc/net/tcp{,6} (ESTABLISHED = state 01). Remote endpoints
// are matched server-side against threat-intel feeds (ID8). pid/exe attribution is best-effort: we build an
// inode→pid map from /proc/<pid>/fd (root sees all; unprivileged sees its own). Read-only, bounded, and
// fully best-effort — any failure just yields fewer rows. Dependency-free.
import { readFileSync, readdirSync, readlinkSync } from 'node:fs';
import type { ConnInfo } from '../types.js';

const MAX_CONNS = 2000;
const MAX_PIDS = 4000;

function hexToIp(hex: string): string | null {
  if (hex.length === 8) return [3, 2, 1, 0].map((i) => parseInt(hex.slice(i * 2, i * 2 + 2), 16)).join('.');
  if (hex.length === 32) {
    // /proc stores 4 little-endian 32-bit words. Build the 16 bytes in network order.
    const bytes: number[] = [];
    for (let w = 0; w < 4; w++) { const word = hex.slice(w * 8, w * 8 + 8); for (let b = 3; b >= 0; b--) bytes.push(parseInt(word.slice(b * 2, b * 2 + 2), 16)); }
    // IPv4-mapped (::ffff:a.b.c.d): first 10 bytes 0, bytes 10-11 = 0xff → return dotted IPv4 so it matches feeds.
    if (bytes.slice(0, 10).every((x) => x === 0) && bytes[10] === 0xff && bytes[11] === 0xff) return bytes.slice(12).join('.');
    const g: string[] = [];
    for (let i = 0; i < 16; i += 2) g.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
    return g.join(':').replace(/(^|:)0{1,3}/g, '$1');
  }
  return null;
}
const isLocalV4 = (ip: string) => ip === '0.0.0.0' || ip.startsWith('127.') || ip === '::' || ip === '::1' || ip.startsWith('fe80');

function parseEstablished(file: string): { raddr: string; rport: number; laddr: string; lport: number; inode: string }[] {
  let text = '';
  try { text = readFileSync(file, 'utf8'); } catch { return []; }
  const out: { raddr: string; rport: number; laddr: string; lport: number; inode: string }[] = [];
  for (const line of text.split('\n').slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 10) continue;
    if (f[3] !== '01') continue; // ESTABLISHED
    const [lhex, lph] = f[1].split(':');
    const [rhex, rph] = f[2].split(':');
    const raddr = hexToIp(rhex); const laddr = hexToIp(lhex);
    if (!raddr || isLocalV4(raddr)) continue;
    const lport = parseInt(lph, 16); const rport = parseInt(rph, 16);
    // Keep only likely-OUTBOUND (this host is the client): local port ephemeral and higher than the remote
    // service port. This drops server-accepted (inbound) sockets so httpd's clients aren't shown as "C2".
    if (!(lport >= 32768 && rport < lport)) continue;
    out.push({ raddr, rport, laddr: laddr ?? '', lport, inode: f[9] });
    if (out.length >= MAX_CONNS) break;
  }
  return out;
}

// Build inode → pid for the inodes we care about (stop once all are found or the budget is spent).
function inodePidMap(want: Set<string>): Map<string, number> {
  const map = new Map<string, number>();
  if (!want.size) return map;
  let pids: string[] = [];
  try { pids = readdirSync('/proc').filter((p) => /^\d+$/.test(p)); } catch { return map; }
  let scanned = 0;
  for (const pid of pids) {
    if (map.size >= want.size || scanned >= MAX_PIDS) break;
    scanned++;
    let fds: string[] = [];
    try { fds = readdirSync(`/proc/${pid}/fd`); } catch { continue; }
    for (const fd of fds) {
      let target = '';
      try { target = readlinkSync(`/proc/${pid}/fd/${fd}`); } catch { continue; }
      const m = /^socket:\[(\d+)\]$/.exec(target);
      if (m && want.has(m[1]) && !map.has(m[1])) { map.set(m[1], Number(pid)); if (map.size >= want.size) break; }
    }
  }
  return map;
}

export function collectConnections(): ConnInfo[] {
  if (process.platform !== 'linux') return [];
  const conns = [...parseEstablished('/proc/net/tcp'), ...parseEstablished('/proc/net/tcp6')].slice(0, MAX_CONNS);
  if (!conns.length) return [];
  const pidByInode = inodePidMap(new Set(conns.map((c) => c.inode).filter((i) => i && i !== '0')));
  const seen = new Set<string>();
  const out: ConnInfo[] = [];
  for (const c of conns) {
    const pid = pidByInode.get(c.inode);
    const key = `${c.raddr}:${c.rport}:${pid ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const info: ConnInfo = { raddr: c.raddr, rport: c.rport, laddr: c.laddr, lport: c.lport };
    if (pid) {
      info.pid = pid;
      try { info.exe = readlinkSync(`/proc/${pid}/exe`); } catch { /* unreadable */ }
      try { info.cmd = readFileSync(`/proc/${pid}/comm`, 'utf8').trim().slice(0, 64); } catch { /* */ }
    }
    out.push(info);
  }
  return out;
}
