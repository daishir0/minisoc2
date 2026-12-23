// Log ingestion: store raw lines in daily partitions, keep permanent daily aggregates,
// run the detection rules and raise alerts.
import { createHash } from 'node:crypto';
import { raiseAlert } from './alerts';
import { q, q1, tx } from './db';
import type { HostRow } from './ingest';
import type { LogBatch } from './payload';
import { recordEvent } from './events';
import { matchLine, type Hit } from './rules';
import { getSigmaRules, matchSigma } from './sigma';
import { getRuleOverrides, type RuleOverride } from './ruleconfig';
import { getPolicy, getSetting } from './settings';
import { isTrusted } from './ipallow';

const partitions = new Set<string>();

function utcDay(d: Date): string {
  return d.toISOString().slice(0, 10);
}

// ---- access-log (CLF/combined) parsing for the daily web analytics ----
// Both push agents and pull collection label web logs as source="file:<path>". We decode the request
// line to a (day, vhost, status, response-bytes, client IP) tuple so the daily job can flag traffic /
// error-rate spikes and large single-IP transfers. The day comes from the log line itself (not ingest
// time), so pull hosts — which send lines without a per-line timestamp — still bucket on the right day.
// Web access logs are detected by CONTENT (a line that parses as CLF/combined), not by filename, so logs
// named e.g. site-2026-12-07.log / front-2026-12-07.log are analysed just like *access_log.
const CLF = /^(\S+) \S+ \S+ \[(\d{2})\/([A-Za-z]{3})\/(\d{4}):[^\]]*\] "[A-Z]+ \S+ [^"]*" (\d{3}) (\d+|-)/;
const MON: Record<string, string> = { Jan: '01', Feb: '02', Mar: '03', Apr: '04', May: '05', Jun: '06', Jul: '07', Aug: '08', Sep: '09', Oct: '10', Nov: '11', Dec: '12' };

// Turn an access-log source path into a stable site label: basename, without .gz or a trailing date.
function vhostOf(source: string): string {
  let b = source.replace(/^file:/, '');
  b = b.slice(b.lastIndexOf('/') + 1).replace(/\.gz$/, '');
  // Strip a rotation date (YYYY-MM-DD / YYYY_MM_DD / YYYYMMDD / YYYYMM) whether at the end or just before the
  // extension, so each day's file collapses to one stable site label (e.g. site-2026-12-07.log → site.log).
  b = b.replace(/[-._](\d{4}-\d{2}-\d{2}|\d{4}_\d{2}_\d{2}|\d{8}|\d{6})(?=(\.[A-Za-z0-9]+)?$)/, '');
  return b.slice(0, 200);
}

export async function ensurePartition(day: string): Promise<void> {
  if (partitions.has(day)) return;
  const name = `raw_logs_${day.replace(/-/g, '')}`;
  const next = utcDay(new Date(Date.parse(`${day}T00:00:00Z`) + 86400_000));
  try {
    await q(`CREATE TABLE IF NOT EXISTS ${name} PARTITION OF raw_logs FOR VALUES FROM ('${day} 00:00:00+00') TO ('${next} 00:00:00+00')`);
  } catch (e) {
    // a concurrent request may have created it between IF NOT EXISTS and CREATE
    if (!/already exists/.test(String(e))) throw e;
  }
  partitions.add(day);
}

export async function rawIngestPaused(): Promise<boolean> {
  return (await getSetting<{ paused: boolean }>('raw_ingest', { paused: false })).paused;
}

// Content hash of a log line (ts + source + message) — stable across re-sends of the same line.
function lineHash(e: { t?: string; s: string; m: string }): string {
  return createHash('md5').update(`${e.t ?? ''}\u0000${e.s}\u0000${e.m}`).digest('hex');
}

// Idempotency gate: record each line's hash in log_seen and return only the lines NOT seen before, so a
// re-sent batch never double-counts. Deduped within the batch first, then against the recent window in the
// DB (ON CONFLICT DO NOTHING RETURNING = the rows that were actually new). Fail-open: on any error the
// original entries are returned (never silently drop real logs because the gate had a problem).
type LEntry = { t?: string; s: string; m: string };
async function dropAlreadySeen(hostId: string, entries: LEntry[]): Promise<LEntry[]> {
  if (!entries.length) return entries;
  try {
    const byHash = new Map<string, LEntry>();
    for (const e of entries) byHash.set(lineHash(e), e); // intra-batch dedup (last wins)
    const hashes = [...byHash.keys()];
    const fresh = new Set<string>();
    for (let i = 0; i < hashes.length; i += 5000) {
      const ch = hashes.slice(i, i + 5000);
      const rows = await q<{ h: string }>(
        `INSERT INTO ingest_dedup(host_id, hash) SELECT $1, decode(x.h, 'hex') FROM unnest($2::text[]) AS x(h)
         ON CONFLICT (host_id, hash) DO NOTHING RETURNING encode(hash, 'hex') AS h`,
        [hostId, ch],
      );
      for (const r of rows) fresh.add(r.h);
    }
    return [...byHash.entries()].filter(([h]) => fresh.has(h)).map(([, e]) => e);
  } catch {
    return entries; // fail-open
  }
}

// Housekeeping: the dedup window only needs to cover an agent's retry/backlog span (a few days).
export async function pruneLogSeen(days = 3): Promise<void> {
  await q(`DELETE FROM ingest_dedup WHERE seen_at < now() - ($1 || ' days')::interval`, [String(days)]);
}

export async function ingestLogs(host: HostRow, batch: LogBatch): Promise<{ lines: number; storedRaw: boolean; hits: number }> {
  const now = new Date();
  let entries = batch.entries.filter((e) => e && typeof e.m === 'string' && typeof e.s === 'string');
  // Idempotent ingestion: drop lines already seen recently (same ts+source+message). An agent whose cursor
  // could not be committed (e.g. an upload hit the server mid-restart) re-sends overlapping windows; without
  // this gate those re-sends double-count into log_daily/rules/web and fire false "N倍" spike alerts.
  entries = await dropAlreadySeen(host.id, entries);
  const paused = await rawIngestPaused();
  // The first 30 minutes of a host's logs only build the "seen" baseline (an upload is split into
  // several batches, and the initial backlog contains every normal login).
  const first = await q1<{ t: Date | null }>('SELECT min(received_at) AS t FROM log_batches WHERE host_id=$1', [host.id]);
  const firstBatch = !first?.t || Date.now() - new Date(first.t).getTime() < 30 * 60_000;

  // 1. raw lines (skipped while the disk guard is active; aggregates and rules still run)
  if (!paused && entries.length) {
    await ensurePartition(utcDay(now));
    for (let i = 0; i < entries.length; i += 5000) {
      const ch = entries.slice(i, i + 5000);
      await q(
        `INSERT INTO raw_logs(host_id, received_at, ts, source, message)
         SELECT $1, $2, t, s, m FROM unnest($3::timestamptz[], $4::text[], $5::text[]) AS x(t, s, m)`,
        [host.id, now, ch.map((e) => (e.t && !Number.isNaN(Date.parse(e.t)) ? e.t : null)), ch.map((e) => e.s.slice(0, 300)), ch.map((e) => e.m.replace(/\u0000/g, ''))],
      );
    }
  }

  // 2. permanent daily aggregates per source
  const agg = new Map<string, { day: string; source: string; lines: number; bytes: number }>();
  for (const e of entries) {
    const day = utcDay(e.t && !Number.isNaN(Date.parse(e.t)) ? new Date(e.t) : now);
    const k = `${day}\u0000${e.s}`;
    const a = agg.get(k) ?? { day, source: e.s.slice(0, 300), lines: 0, bytes: 0 };
    a.lines++;
    a.bytes += e.m.length;
    agg.set(k, a);
  }
  if (agg.size) {
    const rows = [...agg.values()];
    await q(
      `INSERT INTO log_daily(host_id, day, source, lines, bytes)
       SELECT $1, d, s, l, b FROM unnest($2::date[], $3::text[], $4::bigint[], $5::bigint[]) AS x(d, s, l, b)
       ON CONFLICT (host_id, day, source) DO UPDATE SET lines = log_daily.lines + EXCLUDED.lines, bytes = log_daily.bytes + EXCLUDED.bytes`,
      [host.id, rows.map((r) => r.day), rows.map((r) => r.source), rows.map((r) => r.lines), rows.map((r) => r.bytes)],
    );
  }

  // 2b. web analytics: per-vhost status/byte counts + per-IP transfer, for access-log sources only.
  await ingestWeb(host.id, entries);

  // 3. detection rules: the curated high-signal rules plus compiled Sigma (SigmaHQ) rules
  const sigma = await getSigmaRules();
  const overrides = await getRuleOverrides();
  const disabled = new Set<string>();
  for (const [id, o] of overrides) if (!o.enabled) disabled.add(id);
  const hits: Hit[] = [];
  for (const e of entries) {
    const ts = e.t && !Number.isNaN(Date.parse(e.t)) ? new Date(e.t) : now;
    hits.push(...matchLine(e.s, e.m, ts, disabled));
    if (sigma.length) hits.push(...matchSigma(sigma, e.s, e.m, ts));
  }
  if (hits.length) await handleHits(host, hits, firstBatch, overrides);

  await q('INSERT INTO log_batches(host_id, lines, bytes, stored_raw, truncated) VALUES ($1,$2,$3,$4,$5)', [
    host.id, entries.length, entries.reduce((s, e) => s + e.m.length, 0), !paused, Math.max(0, Number(batch.truncated) || 0),
  ]);
  if (batch.truncated) {
    await raiseAlert({ kind: 'agent', severity: 'low', hostId: host.id, title: `[${host.name}] ログが1回の上限を超えたため一部を次回に繰り越しました`, dedupeKey: `logtrunc:${host.id}:${utcDay(now)}` });
  }
  return { lines: entries.length, storedRaw: !paused, hits: hits.length };
}

// Parse access-log lines and upsert the per-vhost and per-IP daily web aggregates. No-op for hosts that
// ship no access log (the maps stay empty), so non-web hosts never get web_daily rows.
async function ingestWeb(hostId: string, entries: { s: string; m: string }[]): Promise<void> {
  type W = { day: string; vhost: string; req: number; c3: number; c4: number; c5: number; c401: number; c403: number; c404: number; bytes: number };
  type I = { day: string; vhost: string; ip: string; req: number; bytes: number };
  const web = new Map<string, W>();
  const byIp = new Map<string, I>();
  for (const e of entries) {
    // Content-based: any line that parses as an access-log entry counts, regardless of the file's name.
    const m = CLF.exec(e.m);
    if (!m) continue;
    const [, ip, dd, mon, yy, st, bytes] = m;
    const mm = MON[mon];
    if (!mm) continue;
    const day = `${yy}-${mm}-${dd}`;
    const vhost = vhostOf(e.s);
    const status = Number(st);
    const nb = bytes === '-' ? 0 : Number(bytes) || 0;
    const wk = `${day}\u0000${vhost}`;
    const w = web.get(wk) ?? { day, vhost, req: 0, c3: 0, c4: 0, c5: 0, c401: 0, c403: 0, c404: 0, bytes: 0 };
    w.req++; w.bytes += nb;
    if (status >= 300 && status < 400) w.c3++;
    else if (status >= 400 && status < 500) { w.c4++; if (status === 401) w.c401++; else if (status === 403) w.c403++; else if (status === 404) w.c404++; }
    else if (status >= 500) w.c5++;
    web.set(wk, w);
    const ik = `${wk}\u0000${ip}`;
    const iv = byIp.get(ik) ?? { day, vhost, ip: ip.slice(0, 100), req: 0, bytes: 0 };
    iv.req++; iv.bytes += nb;
    byIp.set(ik, iv);
  }
  if (web.size) {
    const r = [...web.values()];
    await q(
      `INSERT INTO web_daily(host_id, day, vhost, req, c3xx, c4xx, c5xx, c401, c403, c404, bytes)
       SELECT $1, d, v, rq, e, f, g, i, j, k, b FROM unnest($2::date[], $3::text[], $4::bigint[], $5::bigint[], $6::bigint[], $7::bigint[], $8::bigint[], $9::bigint[], $10::bigint[], $11::bigint[]) AS x(d, v, rq, e, f, g, i, j, k, b)
       ON CONFLICT (host_id, day, vhost) DO UPDATE SET req=web_daily.req+EXCLUDED.req, c3xx=web_daily.c3xx+EXCLUDED.c3xx, c4xx=web_daily.c4xx+EXCLUDED.c4xx, c5xx=web_daily.c5xx+EXCLUDED.c5xx, c401=web_daily.c401+EXCLUDED.c401, c403=web_daily.c403+EXCLUDED.c403, c404=web_daily.c404+EXCLUDED.c404, bytes=web_daily.bytes+EXCLUDED.bytes`,
      [hostId, r.map((x) => x.day), r.map((x) => x.vhost), r.map((x) => x.req), r.map((x) => x.c3), r.map((x) => x.c4), r.map((x) => x.c5), r.map((x) => x.c401), r.map((x) => x.c403), r.map((x) => x.c404), r.map((x) => x.bytes)],
    );
  }
  if (byIp.size) {
    const r = [...byIp.values()];
    await q(
      `INSERT INTO web_ip_daily(host_id, day, vhost, ip, req, bytes)
       SELECT $1, d, v, p, rq, b FROM unnest($2::date[], $3::text[], $4::text[], $5::bigint[], $6::bigint[]) AS x(d, v, p, rq, b)
       ON CONFLICT (host_id, day, vhost, ip) DO UPDATE SET req=web_ip_daily.req+EXCLUDED.req, bytes=web_ip_daily.bytes+EXCLUDED.bytes`,
      [hostId, r.map((x) => x.day), r.map((x) => x.vhost), r.map((x) => x.ip), r.map((x) => x.req), r.map((x) => x.bytes)],
    );
  }
}

async function logEvent(host: HostRow, severity: string, title: string, sample: string): Promise<void> {
  await recordEvent({ hostId: host.id, kind: 'log', important: severity === 'critical', title: title.replace(/^\[[^\]]+\] /, `${host.name}：`), detail: sample.slice(0, 500) });
}

async function handleHits(host: HostRow, hits: Hit[], firstBatch: boolean, overrides: Map<string, RuleOverride>): Promise<void> {
  await tx(async (c) => {
    for (let i = 0; i < hits.length; i += 2000) {
      const ch = hits.slice(i, i + 2000);
      await c.query(
        `INSERT INTO log_hits(host_id, rule_id, ts, grp, sample) SELECT $1, r, t, g, s FROM unnest($2::text[], $3::timestamptz[], $4::text[], $5::text[]) AS x(r, t, g, s)`,
        [host.id, ch.map((h) => h.rule.id), ch.map((h) => h.ts), ch.map((h) => h.grp), ch.map((h) => h.sample)],
      );
    }
    const daily = new Map<string, number>();
    for (const h of hits) {
      const k = `${utcDay(h.ts)}\u0000${h.rule.id}`;
      daily.set(k, (daily.get(k) ?? 0) + 1);
    }
    for (const [k, n] of daily) {
      const [day, rule] = k.split('\u0000');
      await c.query(
        `INSERT INTO log_rule_daily(host_id, day, rule_id, hits) VALUES ($1,$2,$3,$4)
         ON CONFLICT (host_id, day, rule_id) DO UPDATE SET hits = log_rule_daily.hits + EXCLUDED.hits`,
        [host.id, day, rule, n],
      );
    }
  });

  // group hits per rule + group value
  const trusted = (await getPolicy()).trustedIps ?? [];
  // A rule alerts unless the operator set it to notify='off'; when no override exists the code's
  // `alert` flag decides (fail2ban_ban / kernel_segfault record hits only). trustedIps still suppress.
  const alertOff = (ruleId: string, codeAlert?: boolean) => {
    const o = overrides.get(ruleId);
    return o?.notify != null ? o.notify === 'off' : codeAlert === false;
  };
  const groups = new Map<string, Hit[]>();
  for (const h of hits) {
    if (alertOff(h.rule.id, h.rule.alert) || isTrusted(h.grp, trusted)) continue;
    const k = `${h.rule.id}\u0000${h.grp}`;
    groups.set(k, [...(groups.get(k) ?? []), h]);
  }
  for (const list of groups.values()) {
    const { rule, grp } = list[0];
    const last = list[list.length - 1];
    const o = overrides.get(rule.id);
    const sev = (o?.severity ?? rule.severity) as Hit['rule']['severity'];
    const thr = o?.thresholdCount != null && o?.windowMin != null
      ? { count: o.thresholdCount, windowMin: o.windowMin }
      : rule.threshold;
    const label = `[${host.name}] ${rule.title}${grp ? `：${grp}` : ''}`;
    if (rule.firstSeen) {
      const r = await q1<{ inserted: boolean }>(
        `INSERT INTO log_seen(host_id, kind, value) VALUES ($1,$2,$3)
         ON CONFLICT (host_id, kind, value) DO UPDATE SET last_seen=now() RETURNING (xmax = 0) AS inserted`,
        [host.id, rule.firstSeen, grp],
      );
      if (r?.inserted && !firstBatch) {
        await logEvent(host, sev, label, last.sample);
        await raiseAlert({ kind: 'log', severity: sev, hostId: host.id, title: label, detail: last.sample, dedupeKey: `log:${rule.id}:${host.id}:${grp}` });
      }
    } else if (thr) {
      const { count, windowMin } = thr;
      const n = await q1<{ n: string }>(
        "SELECT count(*) AS n FROM log_hits WHERE host_id=$1 AND rule_id=$2 AND grp=$3 AND ts > $4::timestamptz - ($5 || ' minutes')::interval",
        [host.id, rule.id, grp, last.ts, String(windowMin)],
      );
      if (Number(n?.n ?? 0) >= count) {
        const bucket = Math.floor(last.ts.getTime() / (windowMin * 60_000));
        await logEvent(host, sev, `${label}（${windowMin}分で${n?.n}件）`, last.sample);
        await raiseAlert({ kind: 'log', severity: sev, hostId: host.id, title: `${label}（${windowMin}分で${n?.n}件）`, detail: last.sample, dedupeKey: `log:${rule.id}:${host.id}:${grp}:${bucket}` });
      }
    } else {
      const hour = Math.floor(last.ts.getTime() / 3600_000);
      await logEvent(host, sev, list.length > 1 ? `${label}（${list.length}件）` : label, last.sample);
      await raiseAlert({ kind: 'log', severity: sev, hostId: host.id, title: list.length > 1 ? `${label}（${list.length}件）` : label, detail: last.sample, dedupeKey: `log:${rule.id}:${host.id}:${grp}:${hour}` });
    }
  }
}

// Retention: drop whole daily partitions older than the configured number of days.
export async function dropOldPartitions(retentionDays: number): Promise<string[]> {
  const parts = await q<{ name: string }>(
    "SELECT c.relname AS name FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid JOIN pg_class p ON p.oid=i.inhparent WHERE p.relname='raw_logs'",
  );
  const cutoff = utcDay(new Date(Date.now() - retentionDays * 86400_000)).replace(/-/g, '');
  const dropped: string[] = [];
  for (const { name } of parts) {
    const m = name.match(/^raw_logs_(\d{8})$/);
    if (m && m[1] < cutoff) {
      await q(`DROP TABLE IF EXISTS ${name}`);
      partitions.delete(`${m[1].slice(0, 4)}-${m[1].slice(4, 6)}-${m[1].slice(6)}`);
      dropped.push(name);
    }
  }
  return dropped;
}
