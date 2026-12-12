// Correlation (ID7): group a host's OPEN alerts within a recent window into one scored incident, and raise a
// kind='incident' alert when dangerous signals co-occur (a kill chain). Server-side over the existing alerts
// table — no new collection, host-type agnostic (pull hosts' alerts correlate too). Benign operational combos
// (e.g. cert-expiry + package-change) score low and never become an incident; the weights below only escalate
// when active-threat signals (netconn/proc/log/file) line up.
import { q } from './db';
import { raiseAlert } from './alerts';
import { getPolicy } from './settings';

const WINDOW_H = 6;
// Per-signal-kind weight. Active-threat kinds are heavy; pure operational kinds (crypto/state/baseline) are
// light so they never form an incident on their own.
const WEIGHT: Record<string, number> = { netconn: 4, proc: 3, log: 2, file: 3, state: 1, crypto: 1, disk: 1 };
const ACTIVE = new Set(['netconn', 'proc', 'log', 'file']);
const KIND_JA: Record<string, string> = { netconn: '不審な通信先', proc: '不審プロセス/初見バイナリ', log: 'ログ脅威', file: 'ファイル改ざん', state: 'ホスト状態変化', crypto: '暗号/証明書', disk: 'ディスク逼迫' };

export async function correlateIncidents(): Promise<number> {
  const today = new Date().toISOString().slice(0, 10);
  // Open alerts in the window, by host. 'file' is represented via host_file_day criticals folded in below.
  const rows = await q<{ host_id: string; name: string; kind: string; title: string; dedupe_key: string; created_at: Date }>(
    `SELECT a.host_id, h.name, a.kind, a.title, a.dedupe_key, a.created_at
     FROM alerts a JOIN hosts h ON h.id=a.host_id
     WHERE a.status='open' AND a.host_id IS NOT NULL AND a.kind<>'incident'
       AND a.created_at > now() - ($1 || ' hours')::interval AND NOT h.disabled`, [String(WINDOW_H)]);

  // Maintenance-window suppression: right after a reboot or package upgrade, a "deleted binary running"
  // (proc) and a "log volume spike" (log) are the normal side-effects of maintenance, not an attack. Within
  // the window we drop ONLY those two benign sub-signals from the score (not the whole kind), so a genuine
  // threat co-occurring during maintenance still correlates via its other signals. The base alerts are left
  // untouched (still visible); only their contribution to the incident score is removed.
  const winMin = (await getPolicy()).maintenanceWindowMin ?? 60;
  const maint = new Set<string>();
  if (winMin > 0) {
    const hostIds = [...new Set(rows.map((r) => r.host_id))];
    if (hostIds.length) {
      const mr = await q<{ id: string }>(
        `SELECT id FROM hosts WHERE id = ANY($1::uuid[])
           AND (boot_at > now() - ($2 || ' minutes')::interval OR os_pkg_changed_at > now() - ($2 || ' minutes')::interval)`,
        [hostIds, String(winMin)]);
      for (const m of mr) maint.add(m.id);
    }
  }
  const benignInMaint = (kind: string, dedupe: string, title: string) =>
    (kind === 'proc' && /:deleted-exe:/.test(dedupe)) ||
    (kind === 'log' && (/^(spike|logack):/.test(dedupe) || /ログ量/.test(title)));

  const byHost = new Map<string, { name: string; kinds: Map<string, string[]> }>();
  for (const r of rows) {
    if (maint.has(r.host_id) && benignInMaint(r.kind, r.dedupe_key, r.title)) continue; // maintenance side-effect
    const g = byHost.get(r.host_id) ?? { name: r.name, kinds: new Map() };
    const arr = g.kinds.get(r.kind) ?? [];
    if (arr.length < 3) arr.push(r.title);
    g.kinds.set(r.kind, arr);
    byHost.set(r.host_id, g);
  }
  let n = 0;
  for (const [hostId, g] of byHost) {
    const kinds = [...g.kinds.keys()];
    const hasActive = kinds.some((k) => ACTIVE.has(k));
    const distinctActive = kinds.filter((k) => ACTIVE.has(k)).length;
    const score = kinds.reduce((s, k) => s + (WEIGHT[k] ?? 1), 0);
    // Require at least two distinct signal kinds, at least one active-threat kind, and a meaningful score.
    if (kinds.length < 2 || !hasActive || score < 6) continue;
    const sev = score >= 9 || distinctActive >= 2 ? 'critical' : 'high';
    const kindList = kinds.map((k) => KIND_JA[k] ?? k).join('・');
    const detail = kinds.map((k) => `【${KIND_JA[k] ?? k}】${(g.kinds.get(k) ?? []).join(' / ')}`).join('\n');
    await raiseAlert({
      kind: 'incident', severity: sev, hostId,
      title: `[${g.name}] 相関インシデント：${kindList}（スコア${score}）`,
      detail: `過去${WINDOW_H}時間で複数の兆候が連鎖（キルチェーンの疑い）。一括のREAD-ONLY調査を推奨。\n${detail}`,
      dedupeKey: `incident:${hostId}:${today}`,
    });
    n++;
  }
  return n;
}
