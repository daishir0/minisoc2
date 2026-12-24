import { currentUser } from '@/lib/auth';
import { q } from '@/lib/db';
import { alertPath } from '@/lib/alerts';

// Recent "notification-worthy" alerts for the notification centre's time-ordered history — the same set
// that pops a live toast (raiseAlert's toastWorthy), so the operator can review how often each kind/rule
// fires and decide whether to turn on immediate mail for it. Last 7 days, newest first.
const TOAST_KINDS = "'kev','watch','stale','feed','disk','proc','crypto','netconn','incident','scan','log','baseline','agent'";

export async function GET() {
  if (!(await currentUser())) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const rows = await q<{ id: string; kind: string; severity: string; host_id: string | null; host: string | null; title: string; created_at: Date; dedupe_key: string }>(
    `SELECT a.id, a.kind, a.severity, a.host_id, h.name AS host, a.title, a.created_at, a.dedupe_key
     FROM alerts a LEFT JOIN hosts h ON h.id=a.host_id
     WHERE a.created_at > now() - interval '7 days'
       AND a.status <> 'resolved'
       AND a.kind <> 'vuln'
       AND (a.severity IN ('critical','high') OR a.kind IN (${TOAST_KINDS}))
     ORDER BY a.created_at DESC LIMIT 100`);
  // rule id for log alerts (dedupe key `log:<ruleId>:...`) so the UI can group by rule.
  const items = rows.map((r) => ({
    id: String(r.id), kind: r.kind, severity: r.severity, hostId: r.host_id, host: r.host,
    title: r.title, at: r.created_at, rule: r.kind === 'log' ? (r.dedupe_key.split(':')[1] ?? null) : null,
    // Deep-link to the filtered screen where this event is actually visible (same routing as the e-mail
    // links). Needs dedupe_key + title, which only the server has, so it is computed here, not in the bell.
    href: alertPath(r.kind, r.host_id, { id: String(r.id), dedupe_key: r.dedupe_key, title: r.title }),
  }));
  return Response.json({ items });
}
