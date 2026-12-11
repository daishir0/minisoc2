// Mounted-filesystem usage via df (Linux + FreeBSD). Read-only, best-effort. One entry per real
// filesystem; pseudo/virtual/overlay mounts (tmpfs, devtmpfs, proc, sysfs, cgroup, overlay, squashfs,
// container layers, …) are excluded so the dashboard shows only storage that can actually fill up.
import type { CollectError, DiskInfo } from '../types.js';
import { run } from '../util.js';

// Filesystem *types* that are never real on-disk storage.
const SKIP_FSTYPE = /^(tmpfs|devtmpfs|devfs|proc|procfs|sysfs|cgroup2?|overlay|squashfs|ramfs|autofs|mqueue|debugfs|tracefs|securityfs|pstore|bpf|configfs|fusectl|nsfs|binfmt_misc|efivarfs|fuse\.(lxcfs|gvfsd-fuse|portal))$/i;
// Mount points that are virtual even when their fstype is generic.
const SKIP_MOUNT = /^\/(proc|sys|dev|run)(\/|$)/;

function keep(fstype: string, mount: string): boolean {
  if (!mount || !mount.startsWith('/')) return false;
  if (SKIP_FSTYPE.test(fstype)) return false;
  if (SKIP_MOUNT.test(mount)) return false;
  return true;
}

export async function collectDisk(errors: CollectError[]): Promise<DiskInfo[]> {
  const fbsd = process.platform === 'freebsd';
  // -k: 1K blocks (portable units). -P: POSIX one-line-per-fs (Linux; avoids wrapped long device names).
  // -T: print fstype in a column (both GNU and FreeBSD support it; column layout differs, handled below).
  const args = fbsd ? ['-k', '-T'] : ['-kPT'];
  const r = await run('df', args, 10_000);
  if (!r.ok || !r.stdout) {
    if (r.stderr) errors.push({ step: 'disk', message: `df: ${r.stderr.slice(0, 200)}` });
    return [];
  }
  const lines = r.stdout.split('\n').map((l) => l.trim()).filter(Boolean);
  if (lines.length && /^(Filesystem|Device)\b/i.test(lines[0])) lines.shift(); // drop header
  const out: DiskInfo[] = [];
  const seen = new Set<string>();
  for (const line of lines) {
    // Columns: Filesystem Type 1K-blocks Used Available Capacity Mounted-on
    // The mount point is the LAST token; fstype is the 2nd. Device names never contain spaces here
    // because -P / FreeBSD df keep one fs per line.
    const t = line.split(/\s+/);
    if (t.length < 7) continue;
    const mount = t[t.length - 1];
    const fstype = t[1];
    const total = Number(t[2]) || 0;
    const used = Number(t[3]) || 0;
    const avail = Number(t[4]) || 0;
    if (!total) continue; // zero-size pseudo fs
    if (!keep(fstype, mount)) continue;
    if (seen.has(mount)) continue; // a device bind-mounted twice → keep the first
    seen.add(mount);
    out.push({ mount, fstype: (fstype || '').slice(0, 32), totalKb: total, usedKb: used, availKb: avail });
    if (out.length >= 64) break; // defensive cap
  }
  // Largest filesystems first so the dashboard leads with the ones that matter.
  out.sort((a, b) => b.totalKb - a.totalKb);
  return out;
}
