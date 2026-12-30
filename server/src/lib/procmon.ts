// Process monitoring with a per-host collect/alert mode.
//  - learnProc():   every pass, record one total-CPU sample per scan and update the per-host "normal list".
//  - scanProcmon(): apply the operator's criteria (CPU sustained above a threshold; a process outside the
//                   normal list) and raise kind:'proc' alerts under the 'procmon:' dedupe prefix, which the
//                   existing proc reconcile (scoped to 'proc:%') leaves alone.
//  - Collect mode only silences mail (see notifyPending); learning continues in both modes.
// Read-only w.r.t. the hosts.
import { q, q1 } from './db';
import { raiseAlert } from './alerts';
import { procIdent, suggestThreshold, type ProcMode } from './procmonmath';

export const LEARN_DAYS = 14;

export interface ProcmonConfig { mode: ProcMode; modeSince: Date | null; cpuOn: boolean; cpuThreshold: number; cpuMinutes: number; notifyUnknown: boolean }
const DEFAULTS: ProcmonConfig = { mode: 'alert', modeSince: null, cpuOn: false, cpuThreshold: 80, cpuMinutes: 10, notifyUnknown: false };

interface CfgRow { host_id: string; mode: ProcMode; mode_since: Date; cpu_on: boolean; cpu_threshold: number; cpu_minutes: number; notify_unknown: boolean }
const toCfg = (r: CfgRow): ProcmonConfig => ({ mode: r.mode, modeSince: r.mode_since, cpuOn: r.cpu_on, cpuThreshold: r.cpu_threshold, cpuMinutes: r.cpu_minutes, notifyUnknown: r.notify_unknown });

export async function getProcmon(hostId: string): Promise<ProcmonConfig> {
  const r = await q1<CfgRow>('SELECT * FROM host_procmon WHERE host_id=$1', [hostId]);
  return r ? toCfg(r) : { ...DEFAULTS };
}

export async function collectModeHosts(): Promise<Set<string>> {
  return new Set((await q<{ host_id: string }>("SELECT host_id FROM host_procmon WHERE mode='collect'")).map((r) => r.host_id));
}

// --- learning ------------------------------------------------------------------------------------------
export async function learnProc(): Promise<number> {
  // 1) one CPU sample per finished scan not sampled yet (20s grace so a scan still being written is skipped).
  await q(
    `WITH m AS (SELECT host_id, max(scanned_at) AS m FROM host_cpu_sample GROUP BY host_id),
          n AS (SELECT DISTINCT ON (host_id) host_id, ncpu FROM host_sys WHERE ncpu > 0 ORDER BY host_id, scanned_at DESC)
     INSERT INTO host_cpu_sample(host_id, scanned_at, cpu_pct, procs)
     SELECT hp.host_id, hp.scanned_at,
            LEAST(100, sum(hp.cpu) / GREATEST(1, COALESCE(NULLIF(max(hs.ncpu), 0), max(n.ncpu), 1))), count(*)
     FROM host_proc hp
     LEFT JOIN m ON m.host_id = hp.host_id
     LEFT JOIN host_sys hs ON hs.host_id = hp.host_id AND hs.scanned_at = hp.scanned_at
     LEFT JOIN n ON n.host_id = hp.host_id
     WHERE hp.scanned_at < now() - interval '20 seconds' AND (m.m IS NULL OR hp.scanned_at > m.m)
     GROUP BY hp.host_id, hp.scanned_at
     ON CONFLICT DO NOTHING`);

  // 2) normal list from the latest scan of each host that has not been learned yet.
  const rows = await q<{ host_id: string; scanned_at: Date; usr: string; cpu: number; rss_kb: string; exe: string | null; cmd: string }>(
    `WITH l AS (SELECT host_id, max(scanned_at) AS m FROM host_proc WHERE scanned_at < now() - interval '20 seconds' GROUP BY host_id),
          k AS (SELECT host_id, max(last_seen) AS m FROM host_proc_known GROUP BY host_id)
     SELECT hp.host_id, hp.scanned_at, hp.usr, hp.cpu, hp.rss_kb, hp.exe, hp.cmd
     FROM host_proc hp JOIN l ON l.host_id = hp.host_id AND hp.scanned_at = l.m
     JOIN hosts h ON h.id = hp.host_id LEFT JOIN k ON k.host_id = hp.host_id
     WHERE NOT h.disabled AND (k.m IS NULL OR l.m > k.m)`);
  if (!rows.length) return 0;
  const cfgs = new Map((await q<CfgRow>('SELECT * FROM host_procmon')).map((r) => [r.host_id, toCfg(r)]));
  const learned = new Set((await q<{ host_id: string }>('SELECT DISTINCT host_id FROM host_proc_known')).map((r) => r.host_id));
  const byHost = new Map<string, { at: Date; agg: Map<string, { ident: string; usr: string; cpu: number; rss: number }> }>();
  for (const r of rows) {
    let h = byHost.get(r.host_id);
    if (!h) { h = { at: r.scanned_at, agg: new Map() }; byHost.set(r.host_id, h); }
    const ident = procIdent(r.exe, r.cmd), usr = r.usr ?? '';
    const key = `${ident}\u0000${usr}`;
    const a = h.agg.get(key) ?? { ident, usr, cpu: 0, rss: 0 };
    a.cpu += Number(r.cpu) || 0; a.rss += Number(r.rss_kb) || 0;
    h.agg.set(key, a);
  }
  for (const [hostId, h] of byHost) {
    const cfg = cfgs.get(hostId) ?? DEFAULTS;
    // A newcomer counts as "not normal" only while the operator has asked to be told about unknown processes
    // in alert mode. Otherwise (collect mode, the option off, or a host's very first pass) it is learned.
    const newNormal = !(learned.has(hostId) && cfg.mode === 'alert' && cfg.notifyUnknown);
    const a = [...h.agg.values()];
    await q(
      `INSERT INTO host_proc_known(host_id, ident, usr, first_seen, last_seen, seen_scans, cpu_sum, cpu_max, rss_max_kb, normal)
       SELECT $1::uuid, t.i, t.u, $2, $2, 1, t.c, t.c, t.r, $7
       FROM unnest($3::text[], $4::text[], $5::float8[], $6::bigint[]) AS t(i, u, c, r)
       ON CONFLICT (host_id, ident, usr) DO UPDATE SET last_seen = EXCLUDED.last_seen, seen_scans = host_proc_known.seen_scans + 1,
         cpu_sum = host_proc_known.cpu_sum + EXCLUDED.cpu_sum, cpu_max = GREATEST(host_proc_known.cpu_max, EXCLUDED.cpu_max),
         rss_max_kb = GREATEST(host_proc_known.rss_max_kb, EXCLUDED.rss_max_kb)`,
      [hostId, h.at, a.map((x) => x.ident), a.map((x) => x.usr), a.map((x) => x.cpu), a.map((x) => Math.round(x.rss)), newNormal]);
  }
  return byHost.size;
}

// --- detection -----------------------------------------------------------------------------------------
const SAMPLE_SLACK_S = 30;

export async function scanProcmon(): Promise<number> {
  let n = 0;
  const hosts = await q<CfgRow & { name: string }>(
    'SELECT p.*, h.name FROM host_procmon p JOIN hosts h ON h.id = p.host_id WHERE NOT h.disabled AND (p.cpu_on OR p.notify_unknown)');
  for (const h of hosts) {
    // CPU: every sample of the last N minutes at/above the threshold (with enough samples to mean it). Samples
    // arrive about once a minute and are recorded a little late, so the window is counted back from the newest
    // sample (not from now) with half an interval of slack — otherwise a 1–2 minute duration could never
    // collect the two samples it needs. `fresh` below still requires that newest sample to be recent.
    const cpuStem = `procmon:${h.host_id}:cpu:`;
    if (h.cpu_on) {
      const s = await q1<{ c: string; mn: number | null; last: Date | null; cur: number | null }>(
        `SELECT count(*) AS c, min(cpu_pct) AS mn, max(scanned_at) AS last,
                (SELECT cpu_pct FROM host_cpu_sample WHERE host_id=$1 ORDER BY scanned_at DESC LIMIT 1) AS cur
         FROM host_cpu_sample WHERE host_id=$1
           AND scanned_at >= (SELECT max(scanned_at) FROM host_cpu_sample WHERE host_id=$1) - ($2 || ' seconds')::interval`, [h.host_id, String(h.cpu_minutes * 60 + SAMPLE_SLACK_S)]);
      const need = Math.max(2, Math.ceil(h.cpu_minutes * 0.6));
      const fresh = !!s?.last && Date.now() - new Date(s.last).getTime() < 5 * 60_000;
      const over = !!s && fresh && Number(s.c) >= need && Number(s.mn) >= h.cpu_threshold;
      const open = await q1<{ id: string }>("SELECT id FROM alerts WHERE status='open' AND dedupe_key LIKE $1 LIMIT 1", [cpuStem + '%']);
      if (over && !open) {
        const top = await q<{ exe: string | null; cmd: string; usr: string; cpu: number }>(
          `SELECT exe, cmd, usr, cpu FROM host_proc WHERE host_id=$1 AND scanned_at=(SELECT max(scanned_at) FROM host_proc WHERE host_id=$1) ORDER BY cpu DESC LIMIT 3`, [h.host_id]);
        // Name the offenders by identity only: a full command line can carry secrets, and this text is mailed.
        const ok = await raiseAlert({
          kind: 'proc', severity: 'high', hostId: h.host_id,
          title: `[${h.name}] CPU使用率が基準を超過（${h.cpu_threshold}%以上が${h.cpu_minutes}分継続）`,
          detail: `直近${h.cpu_minutes}分の最小値 ${Math.round(Number(s!.mn))}%｜基準 ${h.cpu_threshold}%\nCPU上位:\n${top.map((t) => `  ${Math.round(t.cpu)}%  ${t.usr}  ${procIdent(t.exe, t.cmd)}`).join('\n')}`,
          dedupeKey: cpuStem + Math.floor(Date.now() / 60_000),
        });
        if (ok) n++;
      } else if (open && fresh && s?.cur != null && Number(s.cur) < h.cpu_threshold) {
        await q("UPDATE alerts SET status='resolved' WHERE status='open' AND dedupe_key LIKE $1", [cpuStem + '%']);
      }
    } else {
      await q("UPDATE alerts SET status='resolved' WHERE status='open' AND dedupe_key LIKE $1", [cpuStem + '%']);
    }

    // Unknown process: one outside the normal list that is running now (seen in at least two passes, so a
    // one-off short-lived command does not alert). Alert mode only — collect mode just learns.
    const unkStem = `procmon:${h.host_id}:unknown:`;
    const running = h.mode === 'alert' && h.notify_unknown
      ? await q<{ ident: string; usr: string; cpu_max: number; first_seen: Date }>(
        `SELECT ident, usr, cpu_max, first_seen FROM host_proc_known
         WHERE host_id=$1 AND NOT normal AND seen_scans >= 2
           AND last_seen >= (SELECT max(last_seen) FROM host_proc_known WHERE host_id=$1) - interval '3 minutes'`, [h.host_id])
      : [];
    const day = new Date().toISOString().slice(0, 10);
    const current: string[] = [];
    for (const p of running) {
      const stem = `${unkStem}${p.ident}|${p.usr}:`;
      current.push(stem);
      const ok = await raiseAlert({
        kind: 'proc', severity: 'high', hostId: h.host_id,
        title: `[${h.name}] 平時のリストにないプロセスが稼働：${p.ident.slice(0, 80)}`,
        detail: `ユーザー ${p.usr || '(不明)'}｜初回確認 ${new Date(p.first_seen).toISOString()}｜CPU最大 ${Math.round(p.cpu_max)}%\n問題なければ 設定 ▸ プロセス監視 の「平時のプロセスリスト」で平時として登録してください。`,
        dedupeKey: stem + day,
      });
      if (ok) n++;
    }
    const openUnk = await q<{ id: string; dedupe_key: string }>("SELECT id, dedupe_key FROM alerts WHERE status='open' AND dedupe_key LIKE $1", [unkStem + '%']);
    const gone = openUnk.filter((a) => !current.some((c) => a.dedupe_key.startsWith(c))).map((a) => a.id);
    if (gone.length) await q("UPDATE alerts SET status='resolved' WHERE id = ANY($1::bigint[])", [gone]);
  }
  return n;
}

export async function pruneProcmon(): Promise<void> {
  await q("DELETE FROM host_cpu_sample WHERE scanned_at < now() - interval '30 days'");
  await q("DELETE FROM host_proc_known WHERE normal AND last_seen < now() - interval '60 days'");
}

// --- settings screen -----------------------------------------------------------------------------------
export interface ProcmonView {
  config: ProcmonConfig;
  samples: number; days: number; p50: number; p95: number; max: number; suggested: number;
  hours: { h: number; p50: number; p95: number }[];
  series: number[];                 // per-minute CPU % over the learning window, -1 = no sample
  known: { ident: string; usr: string; share: number; avg: number; max: number; rssMb: number; normal: boolean; running: boolean }[];
  normalCount: number; newIn7d: number;
}

export async function loadProcmonView(hostId: string): Promise<ProcmonView> {
  const config = await getProcmon(hostId);
  const win = `${LEARN_DAYS} days`;
  const st = await q1<{ c: string; first: Date | null; p50: number | null; p95: number | null; mx: number | null }>(
    `SELECT count(*) AS c, min(scanned_at) AS first, percentile_cont(0.5) WITHIN GROUP (ORDER BY cpu_pct) AS p50,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY cpu_pct) AS p95, max(cpu_pct) AS mx
     FROM host_cpu_sample WHERE host_id=$1 AND scanned_at > now() - $2::interval`, [hostId, win]);
  const hrs = await q<{ h: number; p50: number; p95: number }>(
    `SELECT extract(hour FROM scanned_at)::int AS h, percentile_cont(0.5) WITHIN GROUP (ORDER BY cpu_pct) AS p50,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY cpu_pct) AS p95
     FROM host_cpu_sample WHERE host_id=$1 AND scanned_at > now() - $2::interval GROUP BY 1`, [hostId, win]);
  const mins = await q<{ m: string; v: number }>(
    `SELECT floor(extract(epoch FROM scanned_at) / 60)::bigint AS m, max(cpu_pct) AS v
     FROM host_cpu_sample WHERE host_id=$1 AND scanned_at > now() - $2::interval GROUP BY 1 ORDER BY 1`, [hostId, win]);
  const series: number[] = [];
  if (mins.length) {
    const start = Number(mins[0].m);
    const len = Math.min(LEARN_DAYS * 1440 + 5, Number(mins[mins.length - 1].m) - start + 1);
    for (let i = 0; i < len; i++) series.push(-1);
    for (const r of mins) { const i = Number(r.m) - start; if (i >= 0 && i < len) series[i] = Math.round(Number(r.v)); }
  }
  const kn = await q<{ ident: string; usr: string; seen_scans: number; cpu_sum: number; cpu_max: number; rss_max_kb: string; normal: boolean; last_seen: Date; first_seen: Date }>(
    'SELECT ident, usr, seen_scans, cpu_sum, cpu_max, rss_max_kb, normal, last_seen, first_seen FROM host_proc_known WHERE host_id=$1', [hostId]);
  const passes = Math.max(1, ...kn.map((k) => k.seen_scans));
  const latest = Math.max(0, ...kn.map((k) => new Date(k.last_seen).getTime()));
  const earliest = Math.min(...kn.map((k) => new Date(k.first_seen).getTime()));
  const known = kn.map((k) => ({
    ident: k.ident, usr: k.usr, share: Math.min(100, Math.round((k.seen_scans / passes) * 100)),
    avg: Number(k.cpu_sum) / Math.max(1, k.seen_scans), max: Number(k.cpu_max), rssMb: Math.round(Number(k.rss_max_kb) / 1024),
    normal: k.normal, running: latest - new Date(k.last_seen).getTime() < 3 * 60_000,
  })).sort((a, b) => Number(a.normal) - Number(b.normal) || b.avg - a.avg || b.max - a.max);
  const weekAgo = Date.now() - 7 * 86400_000;
  const newIn7d = kn.filter((k) => { const t = new Date(k.first_seen).getTime(); return t > weekAgo && t > earliest + 3600_000; }).length;
  const samples = Number(st?.c ?? 0);
  const p95 = Number(st?.p95 ?? 0);
  return {
    config, samples, days: st?.first ? Math.max(1, Math.ceil((Date.now() - new Date(st.first).getTime()) / 86400_000)) : 0,
    p50: Number(st?.p50 ?? 0), p95, max: Number(st?.mx ?? 0), suggested: suggestThreshold(p95),
    hours: Array.from({ length: 24 }, (_, h) => { const r = hrs.find((x) => x.h === h); return { h, p50: Number(r?.p50 ?? 0), p95: Number(r?.p95 ?? 0) }; }),
    series, known, normalCount: known.filter((k) => k.normal).length, newIn7d,
  };
}
