// Process monitoring with a per-host collect/alert mode.
//  - learnProc():   every pass, record one total-CPU sample per scan and update the per-host "normal list".
//  - scanProcmon(): apply the operator's criteria (CPU sustained above a threshold; a process outside the
//                   normal list) and raise kind:'proc' alerts under the 'procmon:' dedupe prefix, which the
//                   existing proc reconcile (scoped to 'proc:%') leaves alone.
//  - Collect mode only silences mail (see notifyPending); learning continues in both modes.
// Read-only w.r.t. the hosts.
import { q, q1 } from './db';
import { raiseAlert } from './alerts';
import { identNeedle, identSimilar, isBareWrapper, procIdent, procRisks, suggestThreshold, type ProcMode, type ProcRisk } from './procmonmath';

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

// --- one-time re-keying -----------------------------------------------------------------------------------
// Identities used to stop at a wrapper's own name ("/usr/bin/sudo" for everything run through sudo); they now
// continue into the wrapped command ("/usr/bin/sudo grep"). Without this step every wrapped command on a host
// whose wrapper was already learned as normal would look new and be reported. So, once: rebuild the entries
// of each old bare-wrapper row from the raw snapshots still kept, letting the new entries inherit its
// normal / not-normal state, and drop the old row unless the bare form itself was seen or an operator decided it.
let rekeyed = false;
export async function rekeyWrappedProcs(): Promise<number> {
  if (rekeyed) return 0;
  if (await q1("SELECT 1 FROM settings WHERE key='procmon_rekey_wrapped'")) { rekeyed = true; return 0; }
  const old = (await q<{ host_id: string; ident: string; usr: string; normal: boolean; decided: boolean }>(
    "SELECT host_id, ident, usr, normal, decided_at IS NOT NULL AS decided FROM host_proc_known WHERE position(' ' in ident) = 0")).filter((r) => isBareWrapper(r.ident));
  let made = 0;
  for (const o of old) {
    const raw = await q<{ scanned_at: Date; cpu: number; rss_kb: string; exe: string | null; cmd: string }>(
      `SELECT scanned_at, cpu, rss_kb, exe, cmd FROM host_proc
       WHERE host_id=$1 AND COALESCE(usr, '') = $2 AND (exe = $3 OR split_part(ltrim(cmd), ' ', 1) = $3)`, [o.host_id, o.usr, o.ident]);
    const agg = new Map<string, { scans: Set<number>; first: Date; last: Date; sum: number; max: number; rss: number }>();
    let bareSeen = false;
    for (const r of raw) {
      const id = procIdent(r.exe, r.cmd);
      if (id === o.ident) { bareSeen = true; continue; }
      const a = agg.get(id) ?? { scans: new Set<number>(), first: r.scanned_at, last: r.scanned_at, sum: 0, max: 0, rss: 0 };
      const cpu = Number(r.cpu) || 0;
      a.scans.add(new Date(r.scanned_at).getTime()); a.sum += cpu; a.max = Math.max(a.max, cpu); a.rss = Math.max(a.rss, Number(r.rss_kb) || 0);
      if (r.scanned_at < a.first) a.first = r.scanned_at;
      if (r.scanned_at > a.last) a.last = r.scanned_at;
      agg.set(id, a);
    }
    for (const [id, a] of agg) {
      await q(
        `INSERT INTO host_proc_known(host_id, ident, usr, first_seen, last_seen, seen_scans, cpu_sum, cpu_max, rss_max_kb, normal)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (host_id, ident, usr) DO UPDATE SET normal = CASE WHEN host_proc_known.decided_at IS NULL THEN EXCLUDED.normal ELSE host_proc_known.normal END`,
        [o.host_id, id, o.usr, a.first, a.last, a.scans.size, a.sum, a.max, Math.round(a.rss), o.normal]);
      made++;
    }
    if (!bareSeen && !o.decided) await q('DELETE FROM host_proc_known WHERE host_id=$1 AND ident=$2 AND usr=$3', [o.host_id, o.ident, o.usr]);
  }
  await q("INSERT INTO settings(key, value) VALUES ('procmon_rekey_wrapped', $1) ON CONFLICT (key) DO NOTHING", [JSON.stringify({ at: new Date().toISOString(), entries: made })]);
  rekeyed = true;
  return made;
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
      ? await q<{ ident: string; usr: string; cpu_max: number; fs: string }>(
        `SELECT ident, usr, cpu_max, to_char(first_seen, 'MM/DD HH24:MI') AS fs FROM host_proc_known
         WHERE host_id=$1 AND NOT normal AND seen_scans >= 2
           AND last_seen >= (SELECT max(last_seen) FROM host_proc_known WHERE host_id=$1) - interval '3 minutes'`, [h.host_id])
      : [];
    const day = new Date().toISOString().slice(0, 10);
    const current: string[] = [];
    for (const p of running) {
      const stem = `${unkStem}${p.ident}|${p.usr}:`;
      current.push(stem);
      if (await q1('SELECT 1 FROM alerts WHERE dedupe_key=$1', [stem + day])) continue; // already told today
      // What the reader needs to judge it, by identity only (a full command line can carry secrets and this
      // text is mailed): who started it, and whether something that looks the same is already normal.
      const j = await loadProcJudge(h.host_id, p.ident, p.usr).catch(() => null);
      const lines = [`ユーザー ${p.usr || '(不明)'}｜初回確認 ${p.fs}｜CPU最大 ${Math.round(p.cpu_max)}%`];
      if (j?.chain.length) lines.push(`起動元：${j.chain.map((c) => c.ident.slice(0, 60)).join(' → ')}`);
      const sim = (j?.similar ?? []).filter((x) => x.normal).slice(0, 2);
      if (sim.length) lines.push(`似た登録済み：${sim.map((x) => x.ident.slice(0, 80)).join('、')}（平時）`);
      if (j?.risks.length) lines.push(`注意点：${j.risks.map((r) => RISK_LABEL[r]).join('、')}`);
      lines.push('リンク先で起動元と過去の出現を確認し、問題なければ「平時として登録」してください（以後は通知しません）。');
      const ok = await raiseAlert({
        kind: 'proc', severity: 'high', hostId: h.host_id,
        title: `[${h.name}] 平時のリストにないプロセスが稼働：${p.ident.slice(0, 80)}`,
        detail: lines.join('\n'),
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

// --- "is this process fine?" -----------------------------------------------------------------------------
// Everything shown before an operator treats a process as normal: what it is, who started it, when it has
// appeared, what already-known entries look like it, and the signs that call for a second look.
export const RISK_LABEL: Record<ProcRisk, string> = {
  tmp: '一時領域（/tmp など）から実行', deleted: '実行ファイルが削除済み', root: 'root 権限で実行', opaque: '中身を区別できない名前',
};
export const procUnknownKey = (dedupeKey: string): { ident: string; usr: string } | null => {
  const m = /^procmon:[0-9a-f-]{36}:unknown:([\s\S]*)\|([^|]*):\d{4}-\d{2}-\d{2}$/.exec(dedupeKey);
  return m ? { ident: m[1], usr: m[2] } : null;
};

// A short opaque handle for one normal-list entry. Forms and links carry this instead of the identity: a
// process identity is a command line ("python3 /srv/x.py"), and a web application firewall in front of the
// console may reject a request that contains one as a command-injection attempt.
export const KNOWN_KEY = "md5(ident || '|' || usr)";
export async function procKnownByKey(hostId: string, key: string): Promise<{ ident: string; usr: string } | null> {
  if (!/^[0-9a-f]{32}$/.test(key)) return null;
  return q1<{ ident: string; usr: string }>(`SELECT ident, usr FROM host_proc_known WHERE host_id=$1 AND ${KNOWN_KEY} = $2`, [hostId, key]);
}

export interface ProcJudge {
  key: string; ident: string; usr: string; normal: boolean; running: boolean;
  firstSeen: string; lastSeen: string; seenScans: number; cpuMax: number; rssMb: number;
  decidedBy: string | null; decidedAt: string | null; note: string | null;
  latest: { at: string; pid: number; exe: string | null; cmd: string; etime: string | null; deleted: boolean } | null;
  chain: { ident: string; usr: string; cmd: string }[];      // top-most ancestor first, the process itself excluded
  children: { ident: string; usr: string; cmd: string }[];
  days: { day: string; from: string; to: string; scans: number; runs: number }[]; // newest first, last 7 days
  similar: { ident: string; usr: string; normal: boolean; lastSeen: string }[];
  risks: ProcRisk[];
  otherOpen: number;                                            // other open process alerts on the host
}

export async function loadProcJudge(hostId: string, ident: string, usr: string): Promise<ProcJudge | null> {
  const k = await q1<{ key: string; normal: boolean; first_seen: Date; fs: string; ls: string; seen_scans: number; cpu_max: number; rss_max_kb: string;
    decided_by: string | null; da: string | null; note: string | null }>(
    `SELECT ${KNOWN_KEY} AS key, normal, first_seen, to_char(first_seen, 'YYYY/MM/DD HH24:MI') AS fs, to_char(last_seen, 'YYYY/MM/DD HH24:MI') AS ls, seen_scans, cpu_max,
            rss_max_kb, decided_by, to_char(decided_at, 'YYYY/MM/DD HH24:MI') AS da, note
     FROM host_proc_known WHERE host_id=$1 AND ident=$2 AND usr=$3`, [hostId, ident, usr]);
  if (!k) return null;
  // Raw snapshots are kept about a week. Narrow by user and by the script / executable text in SQL, then
  // keep only the rows whose identity is exactly this one.
  type Raw = { scanned_at: Date; d: string; t: string; pid: number; ppid: number; exe: string | null; cmd: string; etime: string | null; deleted: boolean | null };
  const raw = (await q<Raw>(
    `SELECT scanned_at, to_char(scanned_at, 'MM/DD') AS d, to_char(scanned_at, 'HH24:MI') AS t, pid, ppid, exe, cmd, etime, deleted
     FROM host_proc
     WHERE host_id=$1 AND COALESCE(usr, '') = $2 AND scanned_at > now() - interval '7 days' AND scanned_at >= $3::timestamptz - interval '5 minutes'
       AND (exe = $4 OR position($5 in cmd) > 0)
     ORDER BY scanned_at DESC LIMIT 20000`, [hostId, usr, k.first_seen, ident, identNeedle(ident)])).filter((r) => procIdent(r.exe, r.cmd) === ident);
  const top = raw[0] ?? null;
  const days: ProcJudge['days'] = [];
  for (const r of raw) {
    let d = days[days.length - 1];
    if (!d || d.day !== r.d) { d = { day: r.d, from: r.t, to: r.t, scans: 0, runs: 0 }; days.push(d); }
    d.from = r.t; // rows are newest first, so the last one seen is the earliest
  }
  for (const d of days) {
    const rs = raw.filter((r) => r.d === d.day);
    d.scans = new Set(rs.map((r) => new Date(r.scanned_at).getTime())).size;
    d.runs = new Set(rs.map((r) => r.pid)).size;
  }
  const chain: ProcJudge['chain'] = [];
  let children: ProcJudge['children'] = [], running = false;
  if (top) {
    const snap = await q<{ pid: number; ppid: number; usr: string | null; exe: string | null; cmd: string }>(
      'SELECT pid, ppid, usr, exe, cmd FROM host_proc WHERE host_id=$1 AND scanned_at=$2', [hostId, top.scanned_at]);
    const by = new Map(snap.map((r) => [r.pid, r]));
    const show = (r: { usr: string | null; exe: string | null; cmd: string }) => ({ ident: procIdent(r.exe, r.cmd), usr: r.usr ?? '', cmd: (r.cmd ?? '').slice(0, 300) });
    for (let p = by.get(top.ppid), i = 0; p && i < 6; p = by.get(p.ppid), i++) { chain.unshift(show(p)); if (p.pid === p.ppid) break; }
    children = snap.filter((r) => r.ppid === top.pid).slice(0, 8).map(show);
    const newest = await q1<{ m: Date | null }>('SELECT max(scanned_at) AS m FROM host_proc WHERE host_id=$1', [hostId]);
    running = !!newest?.m && new Date(newest.m).getTime() - new Date(top.scanned_at).getTime() < 3 * 60_000
      && Date.now() - new Date(newest.m).getTime() < 10 * 60_000;
  }
  const others = await q<{ ident: string; usr: string; normal: boolean; ls: string }>(
    `SELECT ident, usr, normal, to_char(last_seen, 'MM/DD HH24:MI') AS ls FROM host_proc_known WHERE host_id=$1 ORDER BY normal DESC, last_seen DESC`, [hostId]);
  const similar = others.filter((o) => identSimilar(ident, o.ident)).slice(0, 5).map((o) => ({ ident: o.ident, usr: o.usr, normal: o.normal, lastSeen: o.ls }));
  const open = await q1<{ c: string }>(
    "SELECT count(*) AS c FROM alerts WHERE host_id=$1 AND kind='proc' AND status='open' AND dedupe_key NOT LIKE 'procmon:%' AND dedupe_key NOT LIKE 'drift:%'", [hostId]);
  return {
    key: k.key, ident, usr, normal: k.normal, running, firstSeen: k.fs, lastSeen: k.ls, seenScans: k.seen_scans, cpuMax: Number(k.cpu_max),
    rssMb: Math.round(Number(k.rss_max_kb) / 1024), decidedBy: k.decided_by, decidedAt: k.da, note: k.note,
    latest: top ? { at: `${top.d} ${top.t}`, pid: top.pid, exe: top.exe, cmd: top.cmd ?? '', etime: top.etime, deleted: !!top.deleted } : null,
    chain, children, days, similar, risks: procRisks({ ident, usr, exe: top?.exe, deleted: top?.deleted }), otherOpen: Number(open?.c ?? 0),
  };
}

// --- settings screen -----------------------------------------------------------------------------------
export interface ProcmonView {
  config: ProcmonConfig;
  samples: number; days: number; p50: number; p95: number; max: number; suggested: number;
  hours: { h: number; p50: number; p95: number }[];
  series: number[];                 // per-minute CPU % over the learning window, -1 = no sample
  known: { key: string; ident: string; usr: string; share: number; avg: number; max: number; rssMb: number; normal: boolean; running: boolean }[];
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
  const kn = await q<{ key: string; ident: string; usr: string; seen_scans: number; cpu_sum: number; cpu_max: number; rss_max_kb: string; normal: boolean; last_seen: Date; first_seen: Date }>(
    `SELECT ${KNOWN_KEY} AS key, ident, usr, seen_scans, cpu_sum, cpu_max, rss_max_kb, normal, last_seen, first_seen FROM host_proc_known WHERE host_id=$1`, [hostId]);
  const passes = Math.max(1, ...kn.map((k) => k.seen_scans));
  const latest = Math.max(0, ...kn.map((k) => new Date(k.last_seen).getTime()));
  const earliest = Math.min(...kn.map((k) => new Date(k.first_seen).getTime()));
  const known = kn.map((k) => ({
    key: k.key, ident: k.ident, usr: k.usr, share: Math.min(100, Math.round((k.seen_scans / passes) * 100)),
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
