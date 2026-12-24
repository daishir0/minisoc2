// Suspicious-process detection over the host_proc snapshots. Point-in-time heuristics (run from /tmp,
// deleted exe, reverse shell, miner) on the latest snapshot, plus time-series anomalies (CPU pegged,
// memory leak) across recent snapshots. Thresholds are set from the measured baseline (normal CPU ≤~25%,
// RSS ≤~1GB). Raises kind:'proc' alerts, deduped per host+pid+rule+day. Read-only w.r.t. the hosts.
import { q } from './db';
import { raiseAlert } from './alerts';

const RECON_PATH = /^\/(tmp|dev\/shm|var\/tmp)\//;
// World-writable / temp locations where a self-deleting dropper actually runs. A deleted exe ANYWHERE else
// (system paths, app install dirs, node_modules, vendor, …) is a package/dependency/build update applied in
// place — benign and by far the common case — so deleted-exe only alerts for an exe under one of these.
const SUSPICIOUS_EXE = /^\/(tmp|dev\/shm|var\/tmp|run)\//;
const REVERSE_SHELL = /\/dev\/tcp\/|\bbash\s+-i\b|\bsh\s+-i\b|\bnc\b[^|]*\s-e\b|0>&1|python[0-9.]*\s+-c\b[^\n]*socket/i;
const MINER = /xmrig|minerd|cpuminer|cgminer|\bminero|stratum\+tcp|--donate-level|cryptonight|nicehash/i;
// Unexpected parent→child: a server/DB process spawning a shell or download/network tool is a classic
// webshell / RCE / reverse-shell precursor. Matched on the executable/command basename.
const WEBSVC = /^(?:httpd|apache2?|nginx|php-fpm[0-9.]*|php[0-9.]*|node|java|mysqld|mariadbd|postgres|postmaster|redis-server|caddy|lighttpd|tomcat|gunicorn|uwsgi|puma|unicorn)$/i;
const SHELLY = /^(?:bash|sh|dash|zsh|ksh|nc|ncat|netcat|socat|curl|wget|python[0-9.]*|perl|ruby|telnet|lua|xterm)$/i;

interface Proc { host_id: string; name: string; pid: number; ppid: number; usr: string; cpu: number; rss_kb: number; exe: string | null; deleted: boolean; cmd: string }
const baseName = (p: Proc) => (((p.exe && p.exe.trim()) || p.cmd.split(' ')[0] || '').replace(/.*\//, '')).slice(0, 60);

type Sev = 'critical' | 'high' | 'medium' | 'low';
function classify(p: Proc): { rule: string; label: string; sev: Sev } | null {
  if (REVERSE_SHELL.test(p.cmd)) return { rule: 'reverse-shell', label: 'リバースシェルの疑い', sev: 'critical' };
  if (MINER.test(p.cmd) || MINER.test(p.exe ?? '')) return { rule: 'miner', label: '暗号通貨マイナーの疑い', sev: 'critical' };
  if (RECON_PATH.test(p.exe ?? '') || RECON_PATH.test(p.cmd.split(' ')[0] ?? '')) return { rule: 'exec-from-tmp', label: '一時ディレクトリから実行', sev: 'high' };
  // Deleted exe: a running process whose executable file was unlinked. In a standard system path this is
  // almost always a package/library update applied without a restart (benign) — the dominant, useless case,
  // so we do NOT alert on it. Only a deleted exe running from a NON-system / world-writable location (a
  // dropper that removed itself) is suspicious → alert (high). Unknown exe (e.g. unprivileged pull) is skipped.
  if (p.deleted) {
    const ex = (p.exe ?? '').trim();
    if (!SUSPICIOUS_EXE.test(ex)) return null; // update/build in place (incl. node_modules, app dirs) — benign
    return { rule: 'deleted-exe', label: '削除済みバイナリが稼働中（書込可能領域）', sev: 'high' };
  }
  return null;
}

// Stable identity for a process finding: the executable path when known (pid-independent across restarts),
// otherwise the first token of the command. Used to build a dedupe/suppress stem that survives a changed pid
// and a new day, so "今後は通知しない（承知）" (proc_ack) can silence a known/benign finding for good.
const procId = (exe: string | null, cmd: string) => ((exe && exe.trim()) ? exe.trim() : (cmd.split(' ')[0] || '?')).slice(0, 200);

export async function scanProcesses(): Promise<number> {
  let n = 0;
  // Accepted findings ("今後は通知しない"): skip any whose dedupe stem is listed, so a known/benign process
  // (e.g. a legitimately long-running "deleted" binary) does not re-alert every day.
  const accepted = new Set((await q<{ suppress_key: string }>('SELECT suppress_key FROM proc_ack')).map((r) => r.suppress_key));
  // Latest snapshot per host.
  const latest = await q<Proc>(
    `WITH l AS (SELECT host_id, max(scanned_at) m FROM host_proc GROUP BY host_id)
     SELECT hp.host_id, h.name, hp.pid, hp.ppid, hp.usr, hp.cpu, hp.rss_kb, hp.exe, hp.deleted, hp.cmd
     FROM host_proc hp JOIN l ON l.host_id=hp.host_id AND hp.scanned_at=l.m JOIN hosts h ON h.id=hp.host_id
     WHERE NOT h.disabled`);
  const classified = new Set<string>(); // host:pid already flagged, so parent→child does not double-alert
  // dedupe_key is STABLE per finding (NO scan date) so a persistent process is one alert, not a new one each
  // day. Every current finding's stem is collected (even accepted/suppressed ones); afterwards, open proc
  // alerts for scanned hosts whose stem is no longer current are auto-resolved (process gone / condition
  // cleared). Scoped to 'proc:%' so driftscan's 'drift:%' alerts are left untouched.
  const currentKeys = new Set<string>();
  for (const p of latest) {
    const c = classify(p);
    if (!c) continue;
    classified.add(`${p.host_id}:${p.pid}`);
    const stem = `proc:${p.host_id}:${c.rule}:${procId(p.exe, p.cmd)}`;
    currentKeys.add(stem);
    if (accepted.has(stem)) continue;
    await raiseAlert({
      kind: 'proc', severity: c.sev, hostId: p.host_id,
      title: `[${p.name}] ${c.label}：${p.cmd.split(' ')[0].slice(0, 60)}（pid ${p.pid}）`,
      detail: `ユーザー ${p.usr}｜pid ${p.pid}｜exe ${p.exe ?? '(不明)'}\ncmd: ${p.cmd.slice(0, 300)}`,
      dedupeKey: stem,
    });
    n++;
  }
  // Unexpected parent→child: a web/app server or DB spawning a shell or network/download tool.
  const byHost = new Map<string, Map<number, Proc>>();
  for (const p of latest) { let m = byHost.get(p.host_id); if (!m) { m = new Map(); byHost.set(p.host_id, m); } m.set(p.pid, p); }
  for (const p of latest) {
    if (classified.has(`${p.host_id}:${p.pid}`)) continue; // already a stronger finding
    const parent = p.ppid ? byHost.get(p.host_id)?.get(p.ppid) : undefined;
    if (!parent) continue;
    if (!WEBSVC.test(baseName(parent)) || !SHELLY.test(baseName(p))) continue;
    const stem = `proc:${p.host_id}:suspicious-parent:${procId(p.exe, p.cmd)}`;
    currentKeys.add(stem);
    if (accepted.has(stem)) continue;
    await raiseAlert({
      kind: 'proc', severity: 'high', hostId: p.host_id,
      title: `[${p.name}] サーバが不審な子プロセスを起動：${baseName(parent)} → ${baseName(p)}（pid ${p.pid}）`,
      detail: `親 ${baseName(parent)}（pid ${parent.pid}）が ${baseName(p)} を起動。Webシェル/RCEの典型です。\n親cmd: ${parent.cmd.slice(0, 200)}\n子cmd: ${p.cmd.slice(0, 300)}｜ユーザー ${p.usr}`,
      dedupeKey: stem,
    });
    n++;
  }
  // CPU pegged: a pid at >=90% CPU in each of its last 2 snapshots (miner-like). Sustained, not a spike.
  const pegged = await q<{ host_id: string; name: string; pid: number; cmd: string; usr: string; exe: string | null; cnt: string; mn: number }>(
    `WITH recent AS (
       SELECT host_id, scanned_at FROM (
         SELECT DISTINCT host_id, scanned_at, rank() OVER (PARTITION BY host_id ORDER BY scanned_at DESC) r FROM host_proc) t WHERE r <= 2)
     SELECT hp.host_id, h.name, hp.pid, max(hp.cmd) cmd, max(hp.usr) usr, max(hp.exe) exe, count(*) cnt, min(hp.cpu) mn
     FROM host_proc hp JOIN recent rc ON rc.host_id=hp.host_id AND rc.scanned_at=hp.scanned_at JOIN hosts h ON h.id=hp.host_id
     WHERE NOT h.disabled GROUP BY hp.host_id, h.name, hp.pid HAVING count(*) >= 2 AND min(hp.cpu) >= 90`);
  for (const p of pegged) {
    const stem = `proc:${p.host_id}:cpu-pegged:${procId(p.exe, p.cmd)}`;
    currentKeys.add(stem);
    if (accepted.has(stem)) continue;
    await raiseAlert({
      kind: 'proc', severity: 'medium', hostId: p.host_id,
      title: `[${p.name}] CPU張り付き（${Math.round(p.mn)}%以上が継続）：${p.cmd.split(' ')[0].slice(0, 50)}（pid ${p.pid}）`,
      detail: `ユーザー ${p.usr}｜pid ${p.pid}｜直近2スキャンとも CPU ≥90%。マイナー等の疑い。\ncmd: ${p.cmd.slice(0, 300)}`,
      dedupeKey: stem,
    });
    n++;
  }
  // Memory leak: a pid's RSS strictly rising across its last >=4 snapshots, at least doubled, and now >=256MB.
  const leaks = await q<{ host_id: string; name: string; pid: number; cmd: string; usr: string; exe: string | null; lo: string; hi: string }>(
    `WITH recent AS (
       SELECT host_id, scanned_at FROM (
         SELECT DISTINCT host_id, scanned_at, rank() OVER (PARTITION BY host_id ORDER BY scanned_at DESC) r FROM host_proc) t WHERE r <= 5),
     p AS (
       SELECT hp.host_id, hp.pid, hp.rss_kb,
         count(*) OVER w AS c,
         rss_kb - lag(rss_kb) OVER (PARTITION BY hp.host_id,hp.pid ORDER BY hp.scanned_at) AS d,
         max(hp.cmd) OVER w AS cmd, max(hp.usr) OVER w AS usr, max(hp.exe) OVER w AS exe
       FROM host_proc hp JOIN recent rc ON rc.host_id=hp.host_id AND rc.scanned_at=hp.scanned_at
       WINDOW w AS (PARTITION BY hp.host_id,hp.pid))
     SELECT p.host_id, h.name, p.pid, max(p.cmd) cmd, max(p.usr) usr, max(p.exe) exe, min(p.rss_kb) lo, max(p.rss_kb) hi
     FROM p JOIN hosts h ON h.id=p.host_id
     WHERE NOT h.disabled AND p.c >= 4
     GROUP BY p.host_id, h.name, p.pid
     HAVING bool_and(p.d IS NULL OR p.d > 0) AND max(p.rss_kb) >= 2 * min(p.rss_kb) AND max(p.rss_kb) >= 262144`);
  for (const p of leaks) {
    const loMb = Math.round(Number(p.lo) / 1024), hiMb = Math.round(Number(p.hi) / 1024);
    const stem = `proc:${p.host_id}:mem-leak:${procId(p.exe, p.cmd)}`;
    currentKeys.add(stem);
    if (accepted.has(stem)) continue;
    await raiseAlert({
      kind: 'proc', severity: 'low', hostId: p.host_id,
      title: `[${p.name}] メモリ右肩上がり（${loMb}→${hiMb}MB）：${p.cmd.split(' ')[0].slice(0, 50)}（pid ${p.pid}）`,
      detail: `ユーザー ${p.usr}｜pid ${p.pid}｜直近スキャンで RSS が単調増加（${loMb}MB→${hiMb}MB）。リーク/異常の疑い。\ncmd: ${p.cmd.slice(0, 300)}`,
      dedupeKey: stem,
    });
    n++;
  }
  // Reconcile: open proc alerts for a scanned host whose stem is no longer among the current findings are
  // resolved (process exited, CPU/RSS back to normal, dropper gone). Scoped to 'proc:%' so driftscan's
  // 'drift:%' alerts are untouched, and guarded on having scanned at least one host so a transient empty
  // snapshot never mass-resolves.
  const scannedHosts = [...new Set(latest.map((p) => p.host_id))];
  if (scannedHosts.length) {
    await q("UPDATE alerts SET status='resolved' WHERE kind='proc' AND status='open' AND dedupe_key LIKE 'proc:%' AND host_id = ANY($1) AND dedupe_key <> ALL($2)", [scannedHosts, [...currentKeys]]);
  }
  return n;
}
