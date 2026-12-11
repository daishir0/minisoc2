// Execution-drift scan (ID5): a binary running that this host has never run before. The first time a host is
// seen, its current executables seed the baseline silently; afterwards any new executable path raises a
// kind='proc' alert (surfaced on the プロセス view) and joins the baseline so it alerts once. Push hosts with
// root resolve /proc/exe (host_proc.exe); unprivileged/pull hosts have no exe and are naturally skipped —
// their "unexpected new thing" is caught by listening-port/service drift instead (handled elsewhere).
import { q } from './db';
import { raiseAlert } from './alerts';

const RISKY = /^(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/|\/run\/)/;

export async function scanDrift(): Promise<number> {
  const hosts = await q<{ id: string; name: string }>(
    `SELECT h.id, h.name FROM hosts h WHERE NOT h.disabled
       AND EXISTS (SELECT 1 FROM host_proc p WHERE p.host_id=h.id AND p.exe IS NOT NULL AND p.exe<>'')`);
  let n = 0;
  // Accepted findings ("今後は通知しない"): a first-seen binary a user has marked known/benign stays silent
  // even if the baseline is later reset. Shares the proc_ack store with the suspicious-process scan.
  const accepted = new Set((await q<{ suppress_key: string }>('SELECT suppress_key FROM proc_ack')).map((r) => r.suppress_key));
  for (const h of hosts) {
    const latest = (await q<{ t: Date }>(`SELECT max(scanned_at) t FROM host_proc WHERE host_id=$1`, [h.id]))[0]?.t;
    if (!latest) continue;
    const cur = (await q<{ exe: string }>(
      `SELECT DISTINCT exe FROM host_proc WHERE host_id=$1 AND scanned_at=$2 AND exe IS NOT NULL AND exe<>''`, [h.id, latest]))
      .map((r) => r.exe);
    if (!cur.length) continue;
    const base = new Set((await q<{ exe: string }>(`SELECT exe FROM host_exe_baseline WHERE host_id=$1`, [h.id])).map((r) => r.exe));
    const seeding = base.size === 0; // first time → seed silently, no alerts
    const fresh = cur.filter((e) => !base.has(e));
    if (fresh.length) {
      await q(`INSERT INTO host_exe_baseline(host_id, exe) SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`, [h.id, fresh]);
    }
    if (seeding) continue;
    for (const exe of fresh) {
      if (accepted.has(`drift:${h.id}:${exe}`)) continue;
      const risky = RISKY.test(exe) || exe.endsWith('(deleted)');
      await raiseAlert({
        kind: 'proc', severity: risky ? 'high' : 'medium', hostId: h.id,
        title: `[${h.name}] 初見の実行ファイル：${exe}`,
        detail: `このホストで過去に実行されたことのないバイナリです${risky ? '（一時領域/削除済み＝特に注意）' : ''}。ドロッパ/マイナー/改ざんの可能性。READ-ONLY調査を推奨。`,
        dedupeKey: `drift:${h.id}:${exe}`,
      });
      n++;
    }
  }
  return n;
}
