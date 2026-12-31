import Link from 'next/link';
import { q } from '@/lib/db';
import { Sev, ago } from '@/components/ui';
import { Masked } from '@/components/Mask';

// Prominent "the event this notification is about" banner, pinned to the top of a detection page when it
// was opened from an alert mail (the deep-link carries ?host=<id> and usually &focus=<alertId>). It shows
// ONLY that host's open alerts of the relevant kind(s), severity-tinted, with the just-notified one ringed —
// so clicking a mail link lands the reader straight on the anomaly instead of a full, flat cross-host list.
// Renders nothing without a host context (normal browsing); shows a "resolved" note when the host is given
// but nothing is open (the alert was acked / cleared by a re-collection), so a stale link is never confusing.
interface Row { id: string; severity: string; title: string; detail: string | null; created_at: Date; host: string | null; dedupe_key: string }

const TINT: Record<string, string> = {
  critical: 'border-red-400 bg-red-50 dark:border-red-700 dark:bg-red-950/50',
  high: 'border-orange-400 bg-orange-50 dark:border-orange-700 dark:bg-orange-950/50',
  medium: 'border-yellow-400 bg-yellow-50 dark:border-yellow-600 dark:bg-yellow-950/40',
  low: 'border-sky-400 bg-sky-50 dark:border-sky-700 dark:bg-sky-950/40',
};
const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export async function AlertFocus({
  hostId, kinds, focus, dedupeLike, dedupeNotLike, label = 'この通知の事象', onSuppress, suppressLabel = '🔕 今後は通知しない（承知）',
}: { hostId?: string; kinds: string[]; focus?: string; dedupeLike?: string; dedupeNotLike?: string; label?: string;
     onSuppress?: (fd: FormData) => void | Promise<void>; suppressLabel?: string }) {
  if (!hostId || !/^[0-9a-f-]{36}$/.test(hostId) || kinds.length === 0) return null;
  const focused = !!focus && /^\d{1,19}$/.test(focus); // alert id is a bigint, not a uuid
  const params: unknown[] = [kinds, hostId];
  const where = ["a.status='open'", 'a.kind = ANY($1)', 'a.host_id=$2'];
  // One-time info notices (enrollment / baseline established) are history, not an anomaly to act on — keep
  // them out of this banner. The exception is an alert the reader clicked in a mail (focus): always show it.
  if (focused) { params.push(focus); where.push(`(a.severity <> 'info' OR a.id::text = $${params.length})`); }
  else where.push(`a.severity <> 'info'`);
  if (dedupeLike) { params.push(dedupeLike); where.push(`a.dedupe_key LIKE $${params.length}`); }
  if (dedupeNotLike) { params.push(dedupeNotLike); where.push(`a.dedupe_key NOT LIKE $${params.length}`); }
  const rows = await q<Row>(
    `SELECT a.id, a.severity, a.title, a.detail, a.created_at, a.dedupe_key, h.name AS host
       FROM alerts a LEFT JOIN hosts h ON h.id=a.host_id
      WHERE ${where.join(' AND ')}
      ORDER BY a.created_at DESC LIMIT 20`, params);

  const hostName = rows[0]?.host ?? null;

  // Normal browsing (no notification deep-link): don't take over the page. Stay silent when nothing is open;
  // show only a slim one-line pointer when there are genuine (non-info) open alerts for this host.
  if (!focused) {
    if (rows.length === 0) return null;
    return (
      <Link href={`/alerts?host=${hostId}`} className="flex flex-wrap items-center gap-2 rounded-md border border-amber-400 bg-amber-50 px-3 py-2 text-xs text-amber-900 hover:bg-amber-100 dark:border-amber-700 dark:bg-amber-950/40 dark:text-amber-100">
        <span>⚠ 未対応のアラート {rows.length}件{rows[0] ? `（最新 ${ago(rows[0].created_at)}）` : ''}</span>
        <span className="ml-auto underline">一覧へ →</span>
      </Link>
    );
  }

  if (rows.length === 0) {
    return (
      <div className="rounded-lg border border-emerald-400 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-700 dark:bg-emerald-950/40 dark:text-emerald-100">
        ✅ この通知の事象は解消済みです（対応済み、または再収集で解消されました）。以下は現在の状況です。
      </div>
    );
  }

  // Put the just-notified alert first, then tint the banner by the worst open severity.
  const sorted = [...rows].sort((a, b) =>
    (b.id === focus ? 1 : 0) - (a.id === focus ? 1 : 0) || (RANK[b.severity] ?? 0) - (RANK[a.severity] ?? 0));
  const worst = sorted.reduce((w, r) => ((RANK[r.severity] ?? 0) > (RANK[w] ?? 0) ? r.severity : w), 'low');

  return (
    <div className={`rounded-lg border-2 ${TINT[worst] ?? TINT.low}`}>
      <div className="flex items-center gap-2 border-b border-black/10 px-4 py-2.5 dark:border-white/10">
        <span className="text-sm font-semibold">⚠ {label}{hostName ? <>（<Masked kind="host">{hostName}</Masked>）</> : null}</span>
        <span className="ml-auto text-xs text-muted">{sorted.length}件</span>
      </div>
      <ul className="divide-y divide-black/10 dark:divide-white/10">
        {sorted.map((r) => {
          const isFocus = r.id === focus;
          return (
            <li key={r.id} className={`px-4 py-3 ${isFocus ? 'ring-2 ring-accent ring-inset' : ''}`}>
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <Sev s={r.severity} />
                <span className="font-medium">{r.title.replace(/^\[[^\]]+\]\s*/, '')}</span>
                {isFocus && <span className="rounded bg-accent px-1.5 py-0.5 text-[11px] font-semibold text-white">今回の通知</span>}
                <span className="ml-auto text-xs text-muted">{ago(r.created_at)}</span>
              </div>
              {r.detail && <pre className="mt-1.5 whitespace-pre-wrap break-words text-xs text-muted">{r.detail}</pre>}
              {/^procmon:[0-9a-f-]+:unknown:/.test(r.dedupe_key) && (
                <Link href={`?host=${hostId}&focus=${r.id}`} className="mt-1.5 inline-block text-xs underline">判断材料を見て、平時として登録する →</Link>
              )}
              {onSuppress && !r.dedupe_key.startsWith('procmon:') && (
                <form action={onSuppress} className="mt-1.5">
                  <input type="hidden" name="id" value={r.id} />
                  <button className="btn-ghost text-[11px]" title="この既知事象を今後は通知しない（毎日の再通知を止める）。状況が変われば自動で再浮上します。">{suppressLabel}</button>
                </form>
              )}
            </li>
          );
        })}
      </ul>
      <p className="px-4 py-2 text-[11px] text-muted">↓ 下に同じ対象の詳細（調査プロンプト・時系列など）があります。</p>
    </div>
  );
}
