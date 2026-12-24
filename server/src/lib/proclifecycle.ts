// Derive process lifecycle events (start / still-running / ended) from the host_proc snapshots. For each
// host's newest snapshot we upsert one row per process instance (keyed by host+pid+start-minute, with the
// start computed from ps etime so it is accurate even for pre-existing processes), and close any previously
// open instance that is no longer present. Runs on the worker; read-only w.r.t. hosts.
import { q } from './db';

// ps etime → seconds. Formats: "SS"? no; "MM:SS", "HH:MM:SS", "D-HH:MM:SS".
export function etimeSec(e: string): number | null {
  const m = e.trim().match(/^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)$/);
  if (!m) return null;
  const d = Number(m[1] || 0), h = Number(m[2] || 0), mi = Number(m[3]), s = Number(m[4]);
  return ((d * 24 + h) * 60 + mi) * 60 + s;
}

// Skip hosts whose newest snapshot has not advanced since last run (cheap no-op between snapshots).
const lastProcessed = new Map<string, number>();

export async function procLifecycle(): Promise<number> {
  const hosts = await q<{ host_id: string; m: Date }>('SELECT host_id, max(scanned_at) m FROM host_proc GROUP BY host_id');
  let touched = 0;
  for (const h of hosts) {
    const sMs = h.m.getTime();
    if (lastProcessed.get(h.host_id) === sMs) continue;
    // Record only processes that survived into a SECOND snapshot (≥~60s): a process present now but not in
    // the previous snapshot is skipped this round (picked up next round if it persists). This drops the
    // ephemeral churn — the sampler's own ps/head, short shell pipelines, momentary backends — so the
    // history holds meaningful, lasting processes. Detection is unaffected (it uses the raw snapshots).
    const scans = await q<{ scanned_at: Date }>('SELECT DISTINCT scanned_at FROM host_proc WHERE host_id=$1 ORDER BY scanned_at DESC LIMIT 2', [h.host_id]);
    if (scans.length < 2) { lastProcessed.set(h.host_id, sMs); continue; } // need a prior snapshot to confirm persistence
    const prev = new Set((await q<{ pid: number }>('SELECT pid FROM host_proc WHERE host_id=$1 AND scanned_at=$2', [h.host_id, scans[1].scanned_at])).map((r) => r.pid));
    const all = await q<{ pid: number; ppid: number; usr: string; cmd: string; etime: string }>(
      'SELECT pid, ppid, usr, cmd, etime FROM host_proc WHERE host_id=$1 AND scanned_at=$2', [h.host_id, h.m]);
    const procs = all.filter((p) => prev.has(p.pid));
    if (!procs.length) { lastProcessed.set(h.host_id, sMs); continue; }
    const sIso = h.m.toISOString();
    const started = procs.map((p) => {
      const sec = etimeSec(p.etime);
      const ms = sec != null ? sMs - sec * 1000 : sMs;
      return new Date(Math.floor(ms / 60000) * 60000).toISOString(); // minute-truncated ISO for a stable key
    });
    await q(
      `INSERT INTO host_proc_event(host_id, pid, ppid, usr, cmd, started_at, last_seen)
       SELECT $1, u.pid, u.ppid, u.usr, u.cmd, u.started::timestamptz, $2::timestamptz
       FROM unnest($3::int[], $4::int[], $5::text[], $6::text[], $7::text[]) AS u(pid, ppid, usr, cmd, started)
       ON CONFLICT (host_id, pid, started_at) DO UPDATE SET last_seen=$2::timestamptz, ppid=EXCLUDED.ppid, usr=EXCLUDED.usr, cmd=EXCLUDED.cmd, ended_at=NULL`,
      [h.host_id, sIso, procs.map((p) => p.pid), procs.map((p) => p.ppid), procs.map((p) => p.usr), procs.map((p) => (p.cmd || '').slice(0, 1024)), started],
    );
    // Close instances that were running but are absent from this snapshot (ended since their last_seen).
    await q('UPDATE host_proc_event SET ended_at=last_seen WHERE host_id=$1 AND ended_at IS NULL AND last_seen < $2::timestamptz', [h.host_id, sIso]);
    lastProcessed.set(h.host_id, sMs);
    touched++;
  }
  return touched;
}

// Housekeeping: drop long-ended events (the running ones and recent history stay).
export async function pruneProcEvents(): Promise<void> {
  try { await q("DELETE FROM host_proc_event WHERE ended_at IS NOT NULL AND ended_at < now() - interval '30 days'"); } catch { /* best effort */ }
}
