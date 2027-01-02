// minisoc2 worker: background jobs (vulnerability feeds, matching, stale hosts, notifications).
// Runs as its own process: `npm run worker` (systemd unit or docker compose service).
import 'dotenv/config';
import { notifyPending, raiseAlert } from '../src/lib/alerts';
import { q, q1, tx } from '../src/lib/db';
import { migrate } from './migrate';
import { pathSeverity } from '../src/lib/fileintegrity';
import { statfs } from 'node:fs/promises';
import { gunzipSync } from 'node:zlib';
import { syncKev } from '../src/lib/feeds';
import { syncWordfence } from '../src/lib/wordfence';
import { syncWpscanEnrich } from '../src/lib/wpscan';
import { syncSigma } from '../src/lib/sigma';
import { syncRuntimeReleases, syncPhpReleases, syncNodeReleases } from '../src/lib/runtime';
import { pollPull } from '../src/lib/pullssh';
import { reconcilePullStreams } from './pullstream';
import { procLifecycle, pruneProcEvents } from '../src/lib/proclifecycle';
import { fetchExternal, lookupCve } from '../src/lib/cvelookup';
import { dropOldPartitions, ensurePartition, pruneLogSeen } from '../src/lib/logs';
import { matchHost } from '../src/lib/match';
import { enrichLicenses } from '../src/lib/licenses';
import { analyzeWebDay, renderBreakdown, WEB_CLASS_LABEL, RECON_RE } from '../src/lib/webanalyze';
import { scanProcesses } from '../src/lib/procscan';
import { learnProc, pruneProcmon, rekeyWrappedProcs, scanProcmon } from '../src/lib/procmon';
import { scanCrypto } from '../src/lib/cryptoscan';
import { refreshIocFeeds } from '../src/lib/ioc';
import { scanOutbound } from '../src/lib/outboundscan';
import { correlateIncidents } from '../src/lib/correlate';
import { recordEvent } from '../src/lib/events';
import { sendDigest } from '../src/lib/digest';
import { NVD_DELAY_MS, nvdStep } from '../src/lib/nvd';
import { getPolicy, getSetting, setSetting } from '../src/lib/settings';
import { startWsHub } from './ws-hub';
import { ubuntuVerdict, UBUNTU_CODENAME } from '../src/lib/distro';
import { getUsnMap, usnCveFor } from '../src/lib/usn';
import { latestAgentVersion, agentVersionBehind } from '../src/lib/agentdist';

const PUBLIC_URL = (process.env.PUBLIC_URL ?? '').replace(/\/+$/, '');
const log = (...a: unknown[]) => console.log(new Date().toISOString(), ...a);
const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));

async function matchPending() {
  const hosts = await q<{ id: string; name: string }>('SELECT id, name FROM hosts WHERE needs_match AND NOT disabled ORDER BY last_seen_at');
  for (const h of hosts) {
    const t = Date.now();
    try {
      const r = await matchHost(h.id);
      log(`match ${h.name}: open=${r.open} new=${r.added} resolved=${r.resolved} (${Date.now() - t}ms)`);
    } catch (e) {
      log(`match ${h.name} failed: ${errMsg(e)}`);
    }
  }
}

async function feeds() {
  const kev = await q1<{ last_success: Date | null }>("SELECT last_success FROM feed_status WHERE name='kev'");
  if (!kev?.last_success || Date.now() - kev.last_success.getTime() > 24 * 3600_000) {
    try {
      const n = await syncKev();
      log(`kev synced: ${n} entries`);
      await recordEvent({ kind: 'feed', important: false, count: n, title: `CISA KEV 同期：${n}件` });
      await q("UPDATE hosts SET needs_match=true WHERE NOT disabled AND baseline_done"); // KEV flags may change
    } catch (e) {
      log(`kev sync failed: ${errMsg(e)}`);
    }
  }
  // WordPress vulnerability feed (Wordfence; optional WPScan enrichment). syncWordfence self-throttles by
  // attempt time (24h on success, back-off on failure) so this 10-min loop never re-pulls the rate-limited
  // feed. Only re-match + enrich when it actually pulled fresh rows.
  try {
    const n = await syncWordfence();
    if (n > 0) {
      log(`wordfence synced: ${n} rows`);
      const we = await syncWpscanEnrich();
      if (we) log(`wpscan enriched: ${we} rows`);
      await q("UPDATE hosts SET needs_match=true WHERE NOT disabled AND baseline_done AND EXISTS(SELECT 1 FROM host_packages p WHERE p.host_id=hosts.id AND p.ecosystem LIKE 'WordPress%')");
    }
  } catch (e) {
    log(`wordfence sync failed: ${errMsg(e)}`);
  }
  // Language-runtime release/EOL data (endoflife.date) for raw interpreters (php/python/…). Refreshed once a
  // day; re-matches hosts that carry a runtime so new EOL / behind-latest findings surface promptly.
  try {
    const rr = await getSetting<{ at: number }>('runtime_releases_run', { at: 0 });
    if (Date.now() - (rr.at || 0) > 24 * 3600_000) {
      await setSetting('runtime_releases_run', { at: Date.now() });
      const n = await syncRuntimeReleases();
      if (n > 0) {
        log(`runtime releases synced: ${n} cycles`);
        await q("UPDATE hosts SET needs_match=true WHERE NOT disabled AND baseline_done AND EXISTS(SELECT 1 FROM host_packages p WHERE p.host_id=hosts.id AND p.ecosystem='runtime')");
      }
    }
  } catch (e) {
    log(`runtime releases sync failed: ${errMsg(e)}`);
  }
  // PHP patch releases ship on php.net immediately (endoflife.date lags days), so refresh PHP's "latest" from
  // php.net on a shorter cadence to catch same-day security releases (e.g. 8.4.29). Re-match PHP hosts when a
  // cycle's latest advances so the new "最新未満" surfaces without waiting for the daily endoflife run.
  try {
    const pr = await getSetting<{ at: number }>('php_releases_run', { at: 0 });
    if (Date.now() - (pr.at || 0) > 6 * 3600_000) {
      await setSetting('php_releases_run', { at: Date.now() });
      const np = await syncPhpReleases();
      const nn = await syncNodeReleases();
      if (np > 0 || nn > 0) {
        log(`vendor releases synced: php ${np} cycles, node ${nn} cycles`);
        // Re-match hosts carrying php/node so a new security release (critical escalation) surfaces promptly.
        await q("UPDATE hosts SET needs_match=true WHERE NOT disabled AND baseline_done AND EXISTS(SELECT 1 FROM host_packages p WHERE p.host_id=hosts.id AND p.ecosystem='runtime' AND p.name IN ('php','node','nodejs'))");
      }
    }
  } catch (e) {
    log(`vendor releases sync failed: ${errMsg(e)}`);
  }
  // Stale feeds silently produce false negatives (the Trivy DB lesson), so they are alerts — but the
  // threshold must match each feed's own cadence. Sigma rules are synced weekly, so 48h is a false
  // alarm for it; use a feed-specific staleness window.
  const STALE_HOURS: Record<string, number> = { sigma: 24 * 10 }; // weekly feed → alert only after ~10 days
  const DEFAULT_STALE = 48;
  const label = (h: number) => (h % 24 === 0 ? `${h / 24}日` : `${h}時間`);
  for (const f of await q<{ name: string; last_success: Date | null; last_error: string | null }>('SELECT name, last_success, last_error FROM feed_status')) {
    const h = STALE_HOURS[f.name] ?? DEFAULT_STALE;
    if (f.last_success && Date.now() - f.last_success.getTime() > h * 3600_000) {
      const day = new Date().toISOString().slice(0, 10);
      const title = `脆弱性フィード「${f.name}」が${label(h)}以上更新されていません`;
      if (await raiseAlert({ kind: 'feed', severity: 'high', title, detail: f.last_error ?? '', dedupeKey: `feed:${f.name}:${day}` })) {
        await recordEvent({ kind: 'health', important: true, title });
      }
    }
  }
}

async function pollPullHosts() {
  const due = await q<{ host_id: string; name: string }>(
    `SELECT t.host_id, h.name FROM pull_targets t JOIN hosts h ON h.id=t.host_id
     WHERE NOT h.disabled AND (t.last_poll_at IS NULL OR t.last_poll_at < now() - (t.every_hours || ' hours')::interval)`,
  );
  for (const d of due) {
    try {
      const r = await pollPull(d.host_id);
      log(`pull ${d.name}: ${r.ok ? `packages=${r.packages} logs=${r.logs}` : `failed: ${r.error}`}`);
    } catch (e) {
      log(`pull ${d.name} failed: ${errMsg(e)}`);
    }
  }
}

// Watched CVEs: re-check each against distro/advisory data (fast path, ahead of NVD) and alert the
// moment a host is confirmed affected — including OS/kernel CVEs that only distro trackers map.
async function watchCveAlerts() {
  // Only actively-watched CVEs incur the per-CVE external lookup. 'resolved' (dealt with) and 'archived'
  // (retired) ones are skipped, so a watched CVE stops costing HTTP once it is cleared.
  const cves = await q<{ cve: string }>("SELECT cve FROM watch_cves WHERE status='watching'");
  for (const { cve } of cves) {
    try {
      const v = await lookupCve(cve);
      const crit = (v.external.nvd?.score ?? 0) >= 9 || v.external.nvd?.severity === 'critical';
      for (const h of v.hosts) {
        // Persist distro-tracker OS vulns as a candidate source so they become standing findings on
        // __os__ (not just a one-off alert) — this covers Ubuntu/Debian OS CVEs missing from OSV.
        const desired = h.state === 'affected' ? (h.osVulns ?? []) : [];
        const cur = await q<{ pkg: string; installed: string; fixed: string }>('SELECT pkg, installed, fixed FROM host_distro_cves WHERE host_id=$1 AND vuln_id=$2', [h.hostId, cve]);
        const same = cur.length === desired.length && desired.every((d) => cur.some((c) => c.pkg === d.pkg && c.installed === d.installed && c.fixed === d.fixed));
        if (!same) {
          await q('DELETE FROM host_distro_cves WHERE host_id=$1 AND vuln_id=$2', [h.hostId, cve]);
          for (const d of desired) await q('INSERT INTO host_distro_cves(host_id, vuln_id, pkg, installed, fixed) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING', [h.hostId, cve, d.pkg, d.installed, d.fixed]);
          await q('UPDATE hosts SET needs_match=true WHERE id=$1 AND NOT disabled', [h.hostId]);
        }
        if (h.state !== 'affected') continue;
        if (await raiseAlert({
          kind: 'watch', severity: crit ? 'critical' : 'high', hostId: h.hostId,
          title: `[${h.host}] 監視中の ${cve} に影響あり（配布元勧告で確認）`,
          detail: h.reasons.slice(0, 3).join('\n'),
          dedupeKey: `watch-distro:${cve}:${h.hostId}`,
        })) {
          await recordEvent({ hostId: h.hostId, kind: 'vuln_new', important: true, title: `${h.host}：監視中の ${cve} に影響あり（配布元勧告）` });
        }
      }
    } catch (e) {
      log(`watch lookup ${cve} failed: ${errMsg(e)}`);
    }
  }
}

// Ubuntu/Debian OS CVEs from OSV often lack a fixed version → shown as open even when already patched.
// Consult the vendor tracker (authority) and record CVEs confirmed FIXED on the host so matching can
// suppress those OSV false positives. Only "already fixed" is recorded; genuinely-vulnerable stay.
async function syncUbuntuOs() {
  const hosts = await q<{ id: string; os_version: string }>("SELECT id, os_version FROM hosts WHERE os_id IN ('ubuntu','debian') AND NOT disabled AND baseline_done");
  if (!hosts.length) return;
  // One cached USN DB (~45 MB, ~daily) covers every release/CVE for all hosts — replaces the old
  // per-CVE ubuntu.com fetch, which was ~800 KB each and unreachable from some networks.
  const codenames = [...new Set(hosts.map((h) => UBUNTU_CODENAME[h.os_version]).filter(Boolean))];
  if (!codenames.length) return;
  const usn = await getUsnMap(codenames);
  log(`syncUbuntuOs: usn map sizes ${codenames.map((c) => `${c}=${usn.get(c)?.size ?? 0}`).join(' ')}`); // diag: catch the source of host_os_fixed oscillation
  // If the USN DB could not be fetched/parsed this pass (intermittent network), skip entirely:
  // rebuilding host_os_fixed from an empty map would WIPE valid suppressions and reopen already-handled
  // findings. Keep the previous state and try again next pass.
  if (![...usn.values()].some((m) => m.size >= 1000)) { log('syncUbuntuOs: USN DB unavailable/too small this pass — keeping existing suppressions'); return; }
  for (const h of hosts) {
    const codename = UBUNTU_CODENAME[h.os_version];
    if (!codename) continue;
    if ((usn.get(codename)?.size ?? 0) < 1000) continue; // partial/empty USN for this release — don't wipe its suppressions
    // Judge EACH finding's own package (single-package verdict) so a different kernel line's leftover
    // package can't make a flavor-fixed CVE look vulnerable.
    // Include 'resolved' too, not just 'open': once this function suppresses a CVE (via host_os_fixed),
    // matching marks that finding resolved, so an 'open'-only query would stop seeing it next pass and
    // compute a smaller fixed-set, dropping the suppression and reopening it — a 476<->9 oscillation.
    // host_os_fixed must be a stable function of (installed packages, USN), independent of finding status.
    const findings = await q<{ vuln_id: string; pkg: string; version: string }>("SELECT vuln_id, pkg, version FROM findings WHERE host_id=$1 AND status IN ('open','resolved') AND (ecosystem LIKE 'Ubuntu:%' OR ecosystem='os') AND '__os__' = ANY(systems)", [h.id]);
    const fixed: { vuln_id: string; pkg: string }[] = [];
    const status: { vuln_id: string; pkg: string; status: string; fixed: string }[] = [];
    for (const f of findings) {
      const cve = f.vuln_id.replace(/^(UBUNTU|DEBIAN)-/, '');
      if (!/^CVE-\d{4}-\d+$/.test(cve)) continue;
      const uc = usnCveFor(usn, codename, cve);
      if (!uc) continue;
      const ver = f.version.split(',')[0].trim();
      const v = ubuntuVerdict(codename, [{ name: f.pkg, version: ver }], uc);
      if (!v.matched) continue;
      if (!v.red.length && v.green.length) { fixed.push({ vuln_id: f.vuln_id, pkg: f.pkg }); continue; } // vendor says this pkg is fixed at <= installed
      if (v.red.length) {
        // still open: pending = fix未リリース (待つしかない); released = 修正版あり (上げれば直る)
        const vv = v.vulns[0];
        status.push({ vuln_id: f.vuln_id, pkg: f.pkg, status: vv?.pending ? 'pending' : 'released', fixed: vv?.fixed || '' });
      }
    }
    const cur = (await q<{ vuln_id: string; pkg: string }>('SELECT vuln_id, pkg FROM host_os_fixed WHERE host_id=$1', [h.id])).map((r) => `${r.vuln_id}\u0000${r.pkg}`);
    const want = fixed.map((x) => `${x.vuln_id}\u0000${x.pkg}`);
    const same = cur.length === want.length && want.every((x) => cur.includes(x));
    // Anti-collapse backstop: confirmed-fixed CVEs don't un-fix, so an established set never legitimately
    // shrinks by half. If a rebuild would (a partial USN map that still passed the size guard, a transient
    // verdict miss), treat it as bad input and keep the existing suppressions rather than reopen findings.
    if (!same && cur.length >= 20 && want.length < cur.length / 2) {
      log(`syncUbuntuOs ${h.id.slice(0, 8)}: ${want.length} fixed vs existing ${cur.length} — suspicious collapse, keeping existing`);
    } else if (!same) {
      await q('DELETE FROM host_os_fixed WHERE host_id=$1', [h.id]);
      for (const x of fixed) await q('INSERT INTO host_os_fixed(host_id, vuln_id, pkg) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING', [h.id, x.vuln_id, x.pkg]);
      await q('UPDATE hosts SET needs_match=true WHERE id=$1', [h.id]);
      log(`ubuntu-os ${h.id.slice(0, 8)}: ${fixed.length} OS findings already-fixed per vendor (suppressing OSV false positives)`);
    }
    // Reconcile the pending/released colour-coding (display-only, no rematch needed).
    const curS = (await q<{ vuln_id: string; pkg: string; status: string; fixed: string }>('SELECT vuln_id, pkg, status, fixed FROM host_os_status WHERE host_id=$1', [h.id])).map((r) => `${r.vuln_id}\u0000${r.pkg}\u0000${r.status}\u0000${r.fixed}`);
    const wantS = status.map((x) => `${x.vuln_id}\u0000${x.pkg}\u0000${x.status}\u0000${x.fixed}`);
    const sameS = curS.length === wantS.length && wantS.every((x) => curS.includes(x));
    if (!sameS) {
      await q('DELETE FROM host_os_status WHERE host_id=$1', [h.id]);
      for (const x of status) await q('INSERT INTO host_os_status(host_id, vuln_id, pkg, status, fixed) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (host_id, vuln_id, pkg) DO UPDATE SET status=EXCLUDED.status, fixed=EXCLUDED.fixed, updated_at=now()', [h.id, x.vuln_id, x.pkg, x.status, x.fixed]);
      const pend = status.filter((x) => x.status === 'pending').length;
      log(`ubuntu-os ${h.id.slice(0, 8)}: ${status.length} open OS findings classified (${pend} pending / ${status.length - pend} released)`);
    }
  }
}

// RPM hosts (Amazon Linux / RHEL / Fedora): dnf updateinfo is the fix-version authority and only lists
// RELEASED advisories, so any open OS finding that maps to a host_os_advisories row has a shipped fix
// the host can apply right now → 'released' (上げれば直る). Findings without an advisory are left
// unclassified (no badge): dnf simply has no update for them, which is not the same as "pending".
// Pure SQL, no network — cheap enough to run every tick.
async function syncRpmOsStatus() {
  const hosts = await q<{ id: string }>("SELECT id FROM hosts WHERE os_id IN ('amzn','rhel','fedora','centos','rocky','almalinux') AND NOT disabled AND baseline_done");
  for (const h of hosts) {
    const want = await q<{ vuln_id: string; pkg: string; fixed: string }>(
      `SELECT DISTINCT f.vuln_id, f.pkg, COALESCE(a.fixed,'') AS fixed
       FROM findings f JOIN host_os_advisories a ON a.host_id=f.host_id AND a.vuln_id=f.vuln_id AND a.pkg=f.pkg
       WHERE f.host_id=$1 AND f.status='open' AND f.ecosystem='rpm' AND '__os__'=ANY(f.systems)`, [h.id]);
    const cur = (await q<{ vuln_id: string; pkg: string; status: string; fixed: string }>('SELECT vuln_id, pkg, status, fixed FROM host_os_status WHERE host_id=$1', [h.id])).map((r) => `${r.vuln_id}\u0000${r.pkg}\u0000${r.status}\u0000${r.fixed}`);
    const wantK = want.map((x) => `${x.vuln_id}\u0000${x.pkg}\u0000released\u0000${x.fixed}`);
    const same = cur.length === wantK.length && wantK.every((x) => cur.includes(x));
    if (same) continue;
    await q('DELETE FROM host_os_status WHERE host_id=$1', [h.id]);
    if (want.length) await q(
      `INSERT INTO host_os_status(host_id, vuln_id, pkg, status, fixed)
       SELECT $1, u.vuln_id, u.pkg, 'released', u.fixed
       FROM unnest($2::text[], $3::text[], $4::text[]) AS u(vuln_id, pkg, fixed)
       ON CONFLICT (host_id, vuln_id, pkg) DO UPDATE SET status='released', fixed=EXCLUDED.fixed, updated_at=now()`,
      [h.id, want.map((x) => x.vuln_id), want.map((x) => x.pkg), want.map((x) => x.fixed)]);
    log(`rpm-os ${h.id.slice(0, 8)}: ${want.length} open OS findings classified released (dnf advisory available)`);
  }
}

// EPSS (exploit probability) daily sync, bounded to the CVEs that actually appear in this environment
// (a few thousand), so we never store the full ~300k-row catalog. Display/sort only — no rematch needed.
async function syncEpss() {
  const last = await getSetting<{ at: string }>('epss_synced_at', { at: '' });
  if (last.at && Date.now() - new Date(last.at).getTime() < 20 * 3600_000) return;
  const rows = await q<{ cve: string }>(
    `SELECT vuln_id AS cve FROM findings WHERE vuln_id LIKE 'CVE-%'
     UNION SELECT unnest(aliases) FROM vulns WHERE id IN (SELECT DISTINCT vuln_id FROM findings)`);
  const want = new Set(rows.map((r) => r.cve).filter((c) => /^CVE-\d{4}-\d+$/.test(c)));
  if (!want.size) { await setSetting('epss_synced_at', { at: new Date().toISOString() }); return; }
  const res = await fetch('https://epss.cyentia.com/epss_scores-current.csv.gz', { headers: { 'user-agent': 'minisoc2' } });
  if (!res.ok) throw new Error(`EPSS HTTP ${res.status}`);
  const csv = gunzipSync(Buffer.from(await res.arrayBuffer())).toString('utf8');
  const out: { cve: string; score: number; pct: number | null }[] = [];
  for (const line of csv.split('\n')) {
    if (!line || line[0] === '#') continue;
    const [cve, score, pct] = line.split(',');
    if (cve === 'cve' || !want.has(cve)) continue;
    const s = Number(score);
    if (!Number.isFinite(s)) continue;
    out.push({ cve, score: s, pct: pct != null && pct !== '' ? Number(pct) : null });
  }
  for (let i = 0; i < out.length; i += 2000) {
    const b = out.slice(i, i + 2000);
    await q(
      `INSERT INTO epss(cve, score, pct) SELECT * FROM unnest($1::text[], $2::real[], $3::real[])
       ON CONFLICT (cve) DO UPDATE SET score=EXCLUDED.score, pct=EXCLUDED.pct, updated_at=now()`,
      [b.map((x) => x.cve), b.map((x) => x.score), b.map((x) => x.pct)]);
  }
  await setSetting('epss_synced_at', { at: new Date().toISOString() });
  await recordEvent({ kind: 'feed', important: false, count: out.length, title: `EPSS 同期：${out.length}件更新（対象 ${want.size}）` });
  log(`epss: ${out.length} CVEs scored (of ${want.size} tracked)`);
}

async function sigmaSync() {
  const f = await q1<{ last_success: Date | null }>("SELECT last_success FROM feed_status WHERE name='sigma'");
  if (f?.last_success && Date.now() - f.last_success.getTime() < 7 * 24 * 3600_000) return;
  try {
    const r = await syncSigma();
    await recordEvent({ kind: 'feed', important: false, count: r.kept, title: `SigmaHQ 同期：${r.kept}ルール（全${r.total}）` });
    log(`sigma synced: ${r.kept} rules compiled of ${r.total} linux rules`);
  } catch (e) {
    log(`sigma sync failed: ${errMsg(e)}`);
  }
}

async function dailyRematch() {
  const policy = await getPolicy();
  const now = new Date();
  const today = now.toISOString().slice(0, 10);
  const last = await getSetting<{ date: string }>('last_full_rematch', { date: '' });
  if (now.getHours() >= policy.fullRematchHour && last.date !== today) {
    await q('UPDATE hosts SET needs_match=true WHERE NOT disabled AND baseline_done');
    await setSetting('last_full_rematch', { date: today });
    log('daily re-match of all hosts scheduled');
  }
}

// Daily file-integrity snapshot + day-over-day diff. Once a day (at fullRematchHour) the continuous
// baseline is captured into host_file_snap and compared against the previous capture; the net change is
// written to host_file_day so the UI shows "what changed in the last day" at a fixed cadence (max 1 day).
// This is the view layer; the per-report real-time alerts (fileintegrity.ts) stay for security.
async function fileDailySnapshot() {
  const policy = await getPolicy();
  const now = new Date();
  const today = now.toISOString().slice(0, 10);
  const last = await getSetting<{ date: string }>('last_file_snapshot', { date: '' });
  if (now.getHours() < policy.fullRematchHour || last.date === today) return;
  const hosts = await q<{ id: string; name: string }>('SELECT id, name FROM hosts WHERE NOT disabled');
  for (const h of hosts) {
    const base = await q<{ path: string; sha: string; size: string; mtime: string }>('SELECT path, sha, size, mtime FROM host_file_baseline WHERE host_id=$1', [h.id]);
    if (!base.length) continue;
    const snap = new Map((await q<{ path: string; sha: string; size: string; mtime: string }>('SELECT path, sha, size, mtime FROM host_file_snap WHERE host_id=$1', [h.id]))
      .map((r) => [r.path, { sha: r.sha, size: Number(r.size), mtime: Number(r.mtime) }]));
    // Changed = SHA differs (hashed code subset) or size/mtime moved (everything else) — same rule as the
    // real-time detection, so the daily heatmap catches content edits on large/binary files too.
    const moved = (p: { sha: string; size: number; mtime: number }, b: { sha: string; size: number; mtime: number }) =>
      (p.sha && b.sha) ? p.sha !== b.sha : (p.size !== b.size || p.mtime !== b.mtime);
    if (snap.size) { // skip the diff on the very first capture for a host
      const diffs: { path: string; kind: string; sev: string; old: string; neu: string }[] = [];
      const seen = new Set<string>();
      const addedD: { path: string; sha: string; size: number; mtime: number }[] = [];
      for (const b of base) {
        seen.add(b.path);
        const cur = { sha: b.sha, size: Number(b.size), mtime: Number(b.mtime) };
        const prev = snap.get(b.path);
        if (prev === undefined) addedD.push({ path: b.path, ...cur });
        else if (moved(prev, cur)) diffs.push({ path: b.path, kind: 'changed', sev: pathSeverity(b.path), old: prev.sha, neu: b.sha });
      }
      const removedD = [...snap].filter(([p]) => !seen.has(p)).map(([p, s]) => ({ path: p, sha: s.sha, size: s.size, mtime: s.mtime }));
      // Rename fold: a removed+added pair with the SAME content identity (SHA, else size+mtime) is one file
      // whose path string wobbled between captures (non-ASCII U+FFFD decode drift / NFC↔NFD), not a real
      // delete+add. Collapse it so the daily heatmap stops showing spurious add+remove pairs. O(n).
      const idKey = (sha: string, size: number, mtime: number): string | null =>
        sha ? `h:${sha}` : (size > 0 || mtime > 0) ? `m:${size}:${mtime}` : null;
      const remIdx = new Map<string, typeof removedD>();
      for (const r of removedD) { const k = idKey(r.sha, r.size, r.mtime); if (k) (remIdx.get(k) ?? remIdx.set(k, []).get(k)!).push(r); }
      const consumed = new Set<string>(); let renames = 0;
      for (const a of addedD) {
        const k = idKey(a.sha, a.size, a.mtime);
        const m = k ? remIdx.get(k)?.find((r) => !consumed.has(r.path)) : undefined;
        if (m) { consumed.add(m.path); renames++; }
        else diffs.push({ path: a.path, kind: 'added', sev: pathSeverity(a.path), old: '', neu: a.sha });
      }
      for (const r of removedD) if (!consumed.has(r.path)) diffs.push({ path: r.path, kind: 'removed', sev: pathSeverity(r.path), old: r.sha, neu: '' });
      if (renames) log(`file-daily ${h.id.slice(0, 8)}: folded ${renames} rename(s) (same content, new name)`);
      await q('DELETE FROM host_file_day WHERE host_id=$1 AND day=$2', [h.id, today]);
      for (let i = 0; i < diffs.length; i += 2000) {
        const c = diffs.slice(i, i + 2000);
        await q(
          `INSERT INTO host_file_day(host_id, day, path, kind, sev, old_sha, new_sha)
           SELECT $1, $2, * FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::text[])
           ON CONFLICT (host_id, day, path) DO UPDATE SET kind=EXCLUDED.kind, sev=EXCLUDED.sev, old_sha=EXCLUDED.old_sha, new_sha=EXCLUDED.new_sha`,
          [h.id, today, c.map((x) => x.path), c.map((x) => x.kind), c.map((x) => x.sev), c.map((x) => x.old), c.map((x) => x.neu)],
        );
      }
      if (diffs.length) log(`file-daily ${h.id.slice(0, 8)}: ${diffs.length} changes vs yesterday`);
    }
    // Capture today's baseline as the reference for tomorrow.
    await tx(async (c) => {
      await c.query('DELETE FROM host_file_snap WHERE host_id=$1', [h.id]);
      for (let i = 0; i < base.length; i += 2000) {
        const ch = base.slice(i, i + 2000);
        await c.query('INSERT INTO host_file_snap(host_id, path, sha, size, mtime) SELECT $1, * FROM unnest($2::text[], $3::text[], $4::bigint[], $5::bigint[])',
          [h.id, ch.map((x) => x.path), ch.map((x) => x.sha), ch.map((x) => Number(x.size)), ch.map((x) => Number(x.mtime))]);
      }
    });
  }
  await q("DELETE FROM host_file_day WHERE day < current_date - 90");
  await setSetting('last_file_snapshot', { date: today });
  log('file daily snapshot done');
}

async function staleHosts() {
  const policy = await getPolicy();
  const rows = await q<{ id: string; name: string; last_seen_at: Date | null }>(
    `UPDATE hosts SET stale_alerted=true
     WHERE NOT disabled AND NOT stale_alerted AND COALESCE(last_seen_at, enrolled_at) < now() - ($1 || ' hours')::interval
     RETURNING id, name, last_seen_at`,
    [String(policy.staleHours)],
  );
  for (const h of rows) {
    await recordEvent({ hostId: h.id, kind: 'health', important: true, title: `${h.name}：${policy.staleHours}時間以上報告がありません` });
    await raiseAlert({
      kind: 'stale', severity: 'high', hostId: h.id,
      title: `[${h.name}] ${policy.staleHours}時間以上報告がありません`,
      detail: `最終報告：${h.last_seen_at?.toLocaleString('ja-JP') ?? 'なし'}。エージェントの停止、定期実行の解除、サーバーへの通信不可などが考えられます。`,
      dedupeKey: `stale:${h.id}:${h.last_seen_at?.toISOString() ?? 'never'}`,
    });
  }
}

// Daily summary mail at the configured hour (once per day).
async function digest() {
  const policy = await getPolicy();
  if (policy.digestHour < 0) return;
  const now = new Date();
  const today = now.toISOString().slice(0, 10);
  const last = await getSetting<{ date: string; at?: string }>('last_digest', { date: '' });
  if (now.getHours() < policy.digestHour || last.date === today) return;
  const since = last.at ? new Date(last.at) : new Date(Date.now() - 86400_000);
  const r = await sendDigest(since);
  await setSetting('last_digest', { date: today, at: now.toISOString() });
  log(`digest: ${r}`);
}

async function housekeeping() {
  await pruneProcEvents();
  await q("DELETE FROM change_events WHERE ts < now() - interval '180 days'");
  await q("DELETE FROM reports WHERE received_at < now() - interval '180 days'");
  await q("DELETE FROM log_batches WHERE received_at < now() - interval '180 days'");
  await q("DELETE FROM web_ip_daily WHERE day < now()::date - 35"); // per-IP transfer: short window; web_daily is kept
  // vuln/kev/watch alerts are one-shot transition notifications (the standing lists are `findings` and the
  // CVE監視 page). Once notified, resolve them so the alerts view/badge reflect current detection & health
  // signals, not a growing pile of already-handled rows. The dedupe key keeps a resolved transition from
  // re-opening on the next scan.
  await q("UPDATE alerts SET status='resolved' WHERE status='open' AND kind IN ('vuln','kev','watch') AND notified_at IS NOT NULL");
  // Real-time important file-change alerts are one-shot "possible tampering" notifications (emailed at once).
  // File integrity is reviewed and acknowledged on the ファイル改ざん tab (host_file_day), so resolve the
  // notified alert rows instead of letting them pile up in the generic alerts view. Non-file state alerts
  // (e.g. a new listening port) are left alone — they have no other home.
  await q("UPDATE alerts SET status='resolved' WHERE status='open' AND kind='state' AND notified_at IS NOT NULL AND title LIKE '%監視ファイル%'");
  // Event-style alerts (a one-time log threat / correlated incident / host-state change) have no scan that
  // re-asserts them and no reconcile to close them, so without an age-out they accumulate indefinitely and
  // inflate the bell and badges. Resolve open ones older than 7 days — the raw evidence (logs, incidents,
  // change log) remains on its own page; this only clears the notification surface of stale, handled events.
  await q("UPDATE alerts SET status='resolved' WHERE status='open' AND kind IN ('log','incident','state') AND created_at < now() - interval '7 days'");
  // Baseline alerts are created already-resolved (kind='baseline', status='resolved' in match.ts); clear any
  // legacy open ones left from before that change so they stop showing as active.
  await q("UPDATE alerts SET status='resolved' WHERE status='open' AND kind='baseline'");
  await q('DELETE FROM sessions WHERE expires_at < now()');
}

// Hourly process peak rollup: for every (host, hour) present in the recent host_proc detail, record the
// busiest scan (max total %CPU) and its top offenders into host_proc_peak. Idempotent: on conflict it keeps
// the higher peak, so re-running over the retained window only refines each hour. Runs often so the long
// trend includes the current hour within minutes; housekeeping also calls it right before pruning.
async function rollupProcPeaks() {
  await q(
    `WITH scan_tot AS (
       SELECT host_id, scanned_at, date_trunc('hour', scanned_at) AS hr,
              sum(cpu)::int AS cpu_total, count(*)::int AS procs, sum(rss_kb)::bigint AS rss_total
       FROM host_proc GROUP BY host_id, scanned_at
     ),
     peak AS (
       SELECT DISTINCT ON (host_id, hr) host_id, hr, scanned_at, cpu_total, procs, rss_total
       FROM scan_tot ORDER BY host_id, hr, cpu_total DESC, scanned_at DESC
     ),
     top AS (
       SELECT p.host_id, p.hr, p.scanned_at, COALESCE((
         SELECT jsonb_agg(t) FROM (
           SELECT pid, usr, cmd, round(cpu::numeric, 1) AS cpu, rss_kb
           FROM host_proc hp WHERE hp.host_id = p.host_id AND hp.scanned_at = p.scanned_at
           ORDER BY cpu DESC LIMIT 8
         ) t), '[]'::jsonb) AS top
       FROM peak p
     )
     INSERT INTO host_proc_peak(host_id, hour, scanned_at, cpu_total, ncpu, procs, rss_total_kb, mem_used_mb, mem_total_mb, swap_used_mb, top)
     SELECT p.host_id, p.hr, p.scanned_at, p.cpu_total, COALESCE(s.ncpu, 0), p.procs, p.rss_total,
            COALESCE(s.mem_used_mb, 0), COALESCE(s.mem_total_mb, 0), COALESCE(s.swap_used_mb, 0), t.top
     FROM peak p
     LEFT JOIN top t ON t.host_id = p.host_id AND t.hr = p.hr
     LEFT JOIN host_sys s ON s.host_id = p.host_id AND s.scanned_at = p.scanned_at
     ON CONFLICT (host_id, hour) DO UPDATE SET
       scanned_at = EXCLUDED.scanned_at, cpu_total = EXCLUDED.cpu_total, ncpu = EXCLUDED.ncpu,
       procs = EXCLUDED.procs, rss_total_kb = EXCLUDED.rss_total_kb, mem_used_mb = EXCLUDED.mem_used_mb,
       mem_total_mb = EXCLUDED.mem_total_mb, swap_used_mb = EXCLUDED.swap_used_mb, top = EXCLUDED.top
     WHERE EXCLUDED.cpu_total >= host_proc_peak.cpu_total`);
}

// Raw logs: drop partitions past the retention period and pre-create tomorrow's.
async function logRetention() {
  const policy = await getPolicy();
  const dropped = await dropOldPartitions(policy.logRetentionDays);
  if (dropped.length) log(`dropped raw log partitions: ${dropped.join(', ')}`);
  await q("DELETE FROM log_hits WHERE ts < now() - ($1 || ' days')::interval", [String(Math.max(policy.logRetentionDays, 90))]);
  // Raw process snapshots are taken every ~60s on every host, so the full per-process detail is kept only
  // for a recent window (live view + detection + the fine-grained trend/breakdown use these scans). The
  // long-term record is the compact host_proc_event lifecycle and the hourly host_proc_peak rollup
  // (busiest scan per hour + its offenders), so a spike weeks ago can still be explained without paying the
  // 60s-cadence volume for every process. Roll up BEFORE pruning so no finished hour is lost.
  await rollupProcPeaks();
  await q("DELETE FROM host_proc WHERE scanned_at < now() - interval '7 days'");
  await q("DELETE FROM host_sys WHERE scanned_at < now() - interval '7 days'");
  await q("DELETE FROM host_proc_peak WHERE hour < now() - interval '90 days'");
  await pruneProcmon();
  await q("DELETE FROM disk_daily WHERE day < now()::date - 400"); // storage trend: ~13 months of daily points
  await pruneLogSeen();
  await ensurePartition(new Date(Date.now() + 86400_000).toISOString().slice(0, 10));
}

// Watched CVEs the user cares about that do NOT currently affect any host (so the per-host watch-fixable
// alert never fires): poll the upstream advisory sources and e-mail once when a fix is published, so the
// user still hears "the thing you're watching now has a patch". fetchExternal() does not touch cve_lookups,
// so this background poll never pollutes the /explore recent-lookups list.
async function watchUpstreamFix() {
  const watched = await q<{ cve: string }>("SELECT cve FROM watch_cves WHERE status='watching'");
  for (const { cve } of watched) {
    const open = await q1<{ n: string }>(
      "SELECT count(*) AS n FROM findings f WHERE f.status='open' AND (f.vuln_id=$1 OR EXISTS (SELECT 1 FROM vulns v WHERE v.id=f.vuln_id AND $1 = ANY(v.aliases)))", [cve]);
    if (Number(open?.n ?? 0) > 0) continue; // host-impacting → handled by the per-host watch-fixable alert
    let fix: { name: string; patched: string } | undefined;
    try {
      const ext = await fetchExternal(cve);
      const p = ext.ghsa.flatMap((g) => g.packages).find((x) => x.patched);
      if (p?.patched) fix = { name: p.name, patched: p.patched };
    } catch { continue; }
    if (fix) {
      await raiseAlert({
        kind: 'watch', severity: 'high', hostId: null,
        title: `監視中CVE ${cve} に対処可能：上流で修正が公開されました（${fix.name} → ${fix.patched}）`,
        detail: '関心登録されたCVEです（現在どのホストにも影響は検出されていません）。',
        dedupeKey: `watch-upstream-fix:${cve}:${fix.patched}`,
      });
    }
  }
}

// Retire / revive watched CVEs automatically. A CVE that was detected on some host and is now cleared
// everywhere becomes 'resolved' (dropping it from the heavy external-lookup loops); if an open finding for
// a 'resolved' watch re-appears, it flips back to 'watching'. 'archived' (user-retired) is left untouched.
// Never-detected watched CVEs stay 'watching' — that is the point of watching them.
const WATCH_MATCH = (col: string) =>
  `(f.vuln_id=${col} OR EXISTS (SELECT 1 FROM vulns v WHERE v.id=f.vuln_id AND ${col} = ANY(v.aliases)))`;
async function watchLifecycle() {
  await q(
    `UPDATE watch_cves w SET status='resolved', resolved_at=now()
     WHERE w.status='watching'
       AND EXISTS (SELECT 1 FROM findings f WHERE ${WATCH_MATCH('w.cve')})
       AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.status='open' AND ${WATCH_MATCH('w.cve')})`);
  await q(
    `UPDATE watch_cves w SET status='watching', resolved_at=NULL
     WHERE w.status='resolved'
       AND EXISTS (SELECT 1 FROM findings f WHERE f.status='open' AND ${WATCH_MATCH('w.cve')})`);
}

// Disk guard: above the threshold, raw logs are not stored (rules and aggregates keep running).
async function diskGuard() {
  const policy = await getPolicy();
  const st = await statfs(process.env.DISK_GUARD_PATH || '/');
  const used = Math.round(100 * (1 - st.bavail / st.blocks));
  const cur = await getSetting<{ paused: boolean }>('raw_ingest', { paused: false });
  const paused = used >= policy.diskGuardPercent;
  if (paused !== cur.paused) {
    await setSetting('raw_ingest', { paused, used, at: new Date().toISOString() });
    const hour = new Date().toISOString().slice(0, 13);
    const detail = `上限 ${policy.diskGuardPercent}%（設定で変更できます）。ルール判定と集計は続けています。`;
    if (paused) {
      await raiseAlert({ kind: 'disk', severity: 'high', title: `ディスク使用率 ${used}% のため生ログの保存を停止しました`, detail, dedupeKey: `disk:true:${hour}` });
    } else {
      // Recovery is a self-resolving state transition: close the still-open 逼迫 alert (the condition it
      // reported is over, so it must leave the 要対応 board), and raise the 復旧 notice as an already-acked
      // info item — the mail still goes out (notifyPending ignores status) but it never sits in 重要.
      await q("UPDATE alerts SET status='resolved' WHERE kind='disk' AND status='open' AND dedupe_key LIKE 'disk:true:%'");
      await raiseAlert({ kind: 'disk', severity: 'info', title: `ディスク使用率 ${used}% に下がったため生ログの保存を再開しました`, detail, dedupeKey: `disk:false:${hour}` });
      await q("UPDATE alerts SET status='ack' WHERE kind='disk' AND status='open' AND dedupe_key LIKE 'disk:false:%'");
    }
    await recordEvent({ kind: 'health', important: paused, title: paused ? `ディスク使用率 ${used}% のため生ログの保存を停止` : `ディスク使用率 ${used}% で生ログの保存を再開` });
    log(`disk guard: used=${used}% paused=${paused}`);
  }
}

// Per-host storage-pressure alert: any monitored host's filesystem at/above diskUsageAlertPercent raises a
// self-clearing kind='disk' alert (immediate mail + 資産▸ストレージ red badge). dedupe is stable per
// host+mount (diskusage:<host>:<mount>) so it alerts/mails once; on recovery (with 5-point hysteresis so it
// never flaps) the row is deleted, which both clears the badge and re-arms it for a future crossing.
async function scanDisk() {
  const policy = await getPolicy();
  const thr = Math.min(99, Math.max(50, policy.diskUsageAlertPercent || 90));
  const gb = (kb: number) => { const g = kb / 1024 / 1024; return g >= 10 ? `${Math.round(g)}GB` : `${g.toFixed(1)}GB`; };
  const rows = await q<{ host_id: string; name: string; mount: string; total_kb: string; used_kb: string }>(
    `SELECT hd.host_id, h.name, hd.mount, hd.total_kb, hd.used_kb
       FROM host_disk hd JOIN hosts h ON h.id=hd.host_id
      WHERE NOT h.disabled AND hd.total_kb > 0`);
  for (const r of rows) {
    const total = Number(r.total_kb), used = Number(r.used_kb);
    if (!total) continue;
    const pct = Math.round((used * 100) / total);
    const key = `diskusage:${r.host_id}:${r.mount}`;
    if (pct >= thr) {
      const raised = await raiseAlert({
        kind: 'disk', severity: 'high', hostId: r.host_id,
        title: `[${r.name}] ストレージ逼迫：${r.mount} ${pct}%`,
        detail: `${r.mount}：使用率 ${pct}%（使用 ${gb(used)} / 全体 ${gb(total)}、しきい値 ${thr}%）。空き容量の確保を検討してください。`,
        dedupeKey: key,
      });
      if (raised) await recordEvent({ hostId: r.host_id, kind: 'health', important: true, title: `${r.name}：ストレージ逼迫 ${r.mount} ${pct}%` });
    } else if (pct < thr - 5) {
      await q("DELETE FROM alerts WHERE kind='disk' AND dedupe_key=$1", [key]);
    }
  }
}

// Once a day: sources and rules whose volume yesterday was 3x+ their 7-day average.
async function logSpikes() {
  const y = new Date(Date.now() - 86400_000).toISOString().slice(0, 10);
  const last = await getSetting<{ day: string }>('last_spike_check', { day: '' });
  if (last.day === y) return;
  const pol = await getPolicy();
  // Most log sources need a high floor (100) to call a 3x day a "spike"; fail2ban bans are low-volume, so
  // they use a lower floor. Fetch at the lowest floor, then apply the per-key floor below.
  const floorFor = (key: string) => (key === 'rule:fail2ban_ban' ? pol.fail2banBanFloor : 100);
  const minFloor = Math.min(100, pol.fail2banBanFloor);
  const spikes = await q<{ host_id: string; name: string; key: string; n: string; avg: string }>(
    `WITH t AS (
       SELECT host_id, 'source:' || source AS key, day, lines AS n FROM log_daily WHERE day BETWEEN $1::date - 7 AND $1::date
       UNION ALL
       SELECT host_id, 'rule:' || rule_id, day, hits FROM log_rule_daily WHERE day BETWEEN $1::date - 7 AND $1::date
     )
     SELECT t.host_id, h.name, t.key, max(n) FILTER (WHERE day = $1::date) AS n, avg(n) FILTER (WHERE day < $1::date) AS avg
     FROM t JOIN hosts h ON h.id=t.host_id GROUP BY t.host_id, h.name, t.key
     HAVING count(*) FILTER (WHERE day < $1::date) >= 3
        AND max(n) FILTER (WHERE day = $1::date) >= $2 * avg(n) FILTER (WHERE day < $1::date)
        AND max(n) FILTER (WHERE day = $1::date) >= $3`,
    [y, pol.webSpikeMult, minFloor],
  ).then((rs) => rs.filter((s) => Number(s.n) >= floorFor(s.key)));
  // Exclude configured noisy sources (default: minisoc2's own agent/server units) so the monitor does not
  // flag its own journal churn as a threat. Keyed 'source:<source>'; init.scope is intentionally NOT excluded
  // by default (that would hide a genuinely flapping service) but an operator can add it to the list.
  const ignoreSrc = new Set(pol.logSpikeIgnoreSources ?? []);
  const kept = spikes.filter((s) => !(s.key.startsWith('source:') && ignoreSrc.has(s.key.slice('source:'.length))));
  const reviewed = new Set((await q<{ topic: string }>('SELECT topic FROM log_threat_review')).map((r) => r.topic));
  for (const s of kept) {
    const mult = (Number(s.n) / Math.max(1, Number(s.avg))).toFixed(1);
    // If a log-volume spike is just HTTP access lines full of scanner probes (.env/.git/phpinfo), it is the
    // same reconnaissance seen on the web side — classify it as 偵察, not a threat (item 5).
    let recon = false;
    if (s.key.startsWith('source:')) {
      const src = s.key.slice('source:'.length);
      const sample = await q<{ message: string }>(
        `SELECT message FROM raw_logs WHERE host_id=$1 AND source=$2 AND received_at >= $3::date AND received_at < $3::date + 2 LIMIT 2000`,
        [s.host_id, src, y]);
      const http = sample.filter((r) => /"[A-Z]+ \S+ HTTP\//.test(r.message));
      const rc = http.filter((r) => RECON_RE.test(r.message)).length;
      if (http.length >= 10 && rc >= 0.3 * http.length) recon = true;
    }
    // recon spikes are the downgradeable (benign) ones. Topic = dedupe stem (without date), host-scoped.
    const stem = `spike:${s.host_id}:${s.key}:recon`;
    const ack = recon && reviewed.has(stem);
    await raiseAlert({
      kind: 'log', severity: ack ? 'info' : recon ? 'info' : 'medium', hostId: s.host_id,
      title: `[${s.name}] ${recon ? 'ログ量増（偵察・スキャナ由来）' : 'ログ量が平常の' + mult + '倍'}：${s.key}`,
      detail: [`${y}: ${s.n}件（直近7日平均 ${Math.round(Number(s.avg))}件）`,
        ...(recon ? ['内容はHTTPアクセスログで、.env/.git/phpinfo 等の探索が大半（同一の偵察が別ソースに記録されたもの）。実害は内訳で確認してください。'] : []),
        ...(ack ? ['※この種別は「確認済み（benign）」登録済みのため格下げ（日次のみ）。'] : [])].join('\n'),
      dedupeKey: ack ? `logack:${s.host_id}:${s.key}:recon:${y}` : `spike:${s.host_id}:${s.key}${recon ? ':recon' : ''}:${y}`,
    });
  }
  await setSetting('last_spike_check', { day: y });
  if (kept.length) log(`log spikes: ${kept.length}${kept.length !== spikes.length ? ` (${spikes.length - kept.length} ignored)` : ''}`);
}

// Daily web-traffic analytics (push + pull hosts alike, from web_daily/web_ip_daily). Compares the latest
// completed day to the trailing 7-day average for request volume and 4xx/5xx error rates, flags a traffic
// blackout, and flags any single IP that pulled a lot of data. Runs once per day like logSpikes.
async function webDaily() {
  const y = new Date(Date.now() - 86400_000).toISOString().slice(0, 10);
  const last = await getSetting<{ day: string }>('last_web_check', { day: '' });
  if (last.day === y) return;
  const pol = await getPolicy();
  // Ignored source IPs (own servers / monitoring / E2E) must not look like a traffic change: subtract their
  // per-day request count from the request-spike/blackout check, and exclude them from the per-IP transfer
  // alert. 4xx/5xx stay on web_daily (no per-IP status breakdown to net out).
  const ignore = pol.ignoreIps ?? [];
  const rows = await q<{ host_id: string; name: string; vhost: string; pull: boolean; hist: string;
    req: string; areq: string; c4: string; a4: string; c5: string; a5: string }>(
    `WITH ig AS (
       SELECT host_id, vhost, day, sum(req) AS ireq FROM web_ip_daily
       WHERE day BETWEEN $1::date - 7 AND $1::date AND ip = ANY($2::text[]) GROUP BY host_id, vhost, day)
     SELECT w.host_id, h.name, w.vhost, EXISTS(SELECT 1 FROM pull_targets pt WHERE pt.host_id=w.host_id) AS pull,
       count(*) FILTER (WHERE w.day < $1::date) AS hist,
       coalesce(max(greatest(w.req - coalesce(ig.ireq,0),0)) FILTER (WHERE w.day = $1::date), 0) AS req,
       avg(greatest(w.req - coalesce(ig.ireq,0),0)) FILTER (WHERE w.day < $1::date) AS areq,
       coalesce(max(w.c4xx) FILTER (WHERE w.day = $1::date), 0) AS c4,   avg(w.c4xx) FILTER (WHERE w.day < $1::date) AS a4,
       coalesce(max(w.c5xx) FILTER (WHERE w.day = $1::date), 0) AS c5,   avg(w.c5xx) FILTER (WHERE w.day < $1::date) AS a5
     FROM web_daily w JOIN hosts h ON h.id=w.host_id
       LEFT JOIN ig ON ig.host_id=w.host_id AND ig.vhost=w.vhost AND ig.day=w.day
     WHERE w.day BETWEEN $1::date - 7 AND $1::date
     GROUP BY w.host_id, h.name, w.vhost`,
    [y, ignore],
  );
  const mult = pol.webSpikeMult;
  // Benign-confirmed topics (item 7): recurring reviewed spikes are downgraded to digest-only.
  const reviewed = new Set((await q<{ topic: string }>('SELECT topic FROM log_threat_review')).map((r) => r.topic));
  // One raw-log analysis per host (shared across its vhosts), lazily.
  const analysisByHost = new Map<string, Map<string, import('../src/lib/webanalyze').WebDayAnalysis>>();
  const sev: Record<string, 'info' | 'low' | 'medium' | 'high'> = { breach: 'high', auth: 'medium', traffic: 'medium', 'app-errors': 'low', recon: 'info' };
  let n = 0;
  for (const r of rows) {
    const hist = Number(r.hist);
    // Correlate the req / 4xx / 5xx spikes of one vhost+day into a SINGLE event (item 1).
    const spikes: string[] = [];
    const req = Number(r.req), areq = Number(r.areq) || 0;
    const c4 = Number(r.c4), a4 = Number(r.a4) || 0;
    const c5 = Number(r.c5), a5 = Number(r.a5) || 0;
    if (hist >= 3 && req >= pol.webReqFloor && req >= mult * Math.max(areq, 1)) spikes.push(`リクエスト ${(req / Math.max(areq, 1)).toFixed(1)}倍(${req}件/平常${Math.round(areq)})`);
    if (hist >= 3 && c4 >= pol.web4xxFloor && c4 >= mult * Math.max(a4, 1)) spikes.push(`4xx ${(c4 / Math.max(a4, 1)).toFixed(1)}倍(${c4}件/平常${Math.round(a4)})`);
    if (hist >= 3 && c5 >= pol.web5xxFloor && c5 >= mult * Math.max(a5, 1)) spikes.push(`5xx ${(c5 / Math.max(a5, 1)).toFixed(1)}倍(${c5}件/平常${Math.round(a5)})`);
    if (spikes.length) {
      if (!analysisByHost.has(r.host_id)) analysisByHost.set(r.host_id, await analyzeWebDay(r.host_id, y).catch(() => new Map()));
      const a = analysisByHost.get(r.host_id)!.get(r.vhost);
      // classify: prefer the raw-log breakdown; fall back to counts when raw logs are unavailable.
      const cls = a?.cls ?? (c5 > 0 ? 'traffic' : c4 >= 0.5 * Math.max(req, 1) ? 'app-errors' : 'traffic');
      const label = WEB_CLASS_LABEL[cls];
      const base = sev[cls] ?? 'medium';
      // 5xx always matters; breach already high.
      const severity = c5 >= pol.web5xxFloor && base === 'info' ? 'low' : base;
      // Topic = the alert's dedupe stem without the date (host-scoped), so a benign review downgrades every
      // future recurrence of the SAME vhost+class. recon / app-errors are the downgradeable (benign) classes.
      const stem = `web:${r.host_id}:${r.vhost}:${cls}`;
      const isBenignCls = cls === 'recon' || cls === 'app-errors';
      const ack = isBenignCls && reviewed.has(stem);
      const detailLines = [`${y}：${spikes.join(' / ')}`, ...(a ? renderBreakdown(a) : ['（生ログ未保持のため内訳なし）']), '', `▶ 生ログ: ${PUBLIC_URL.replace(/\/+$/, '')}/logs?host=${r.host_id}&vhost=${encodeURIComponent(r.vhost)}&day=${y}`];
      if (ack) detailLines.push('※この種別は「確認済み（benign）」登録済みのため格下げ（日次のみ）。');
      await raiseAlert({
        kind: 'log', severity: ack ? 'info' : severity, hostId: r.host_id,
        title: `[${r.name}] Web異常（${label}）：${r.vhost}`,
        detail: detailLines.join('\n'),
        // logack:* is digest-only (immediate() skips it, like web-gap). Otherwise one event per vhost+day.
        dedupeKey: ack ? `logack:${r.host_id}:${r.vhost}:${cls}:${y}` : `${stem}:${y}`,
      });
      n++;
    }
    // Traffic blackout: an established site (7-day avg >= 100 req) served nothing yesterday.
    if (hist >= 3 && Number(r.areq) >= 100 && Number(r.req) === 0) {
      const avg = Math.round(Number(r.areq));
      await raiseAlert({
        kind: 'log', severity: 'info', hostId: r.host_id,
        title: `[${r.name}] ${r.vhost} のアクセスが ${y} は 0件（平常 約${avg}件/日）`,
        detail: `${r.vhost}：${y} のアクセスは 0件でした（直近7日の平常は 1日あたり約 ${avg}件）。このサイトを停止・公開終了・移転・DNS変更したのであれば、ログが出ないのは正常です。心当たりがなければサイトがダウンしていないか確認してください。`,
        dedupeKey: `web-gap:${r.host_id}:${r.vhost}:${y}`,
      });
      n++;
    }
  }
  // Large single-IP transfer in a day. Pull hosts read logs in capped chunks, so their byte totals are a
  // lower bound — flag anyway, but say so in the detail.
  const floorBytes = pol.webTransferMB * 1024 * 1024;
  const ips = await q<{ host_id: string; name: string; vhost: string; ip: string; bytes: string; pull: boolean }>(
    `SELECT wi.host_id, h.name, wi.vhost, wi.ip, wi.bytes,
       EXISTS(SELECT 1 FROM pull_targets pt WHERE pt.host_id=wi.host_id) AS pull
     FROM web_ip_daily wi JOIN hosts h ON h.id=wi.host_id
     WHERE wi.day = $1::date AND wi.bytes >= $2 AND NOT (wi.ip = ANY($3::text[]))`,
    [y, floorBytes, ignore],
  );
  for (const r of ips) {
    await raiseAlert({
      kind: 'log', severity: 'medium', hostId: r.host_id,
      title: `[${r.name}] Web 1つのIPへ ${(Number(r.bytes) / 1048576).toFixed(0)}MB 送信：${r.vhost}`,
      detail: `${y}: ${r.ip}${r.pull ? '（PULL型のため実際はこれ以上の可能性・参考値）' : ''}。正当な閲覧か持ち出しか確認。`,
      dedupeKey: `web-xfer:${r.host_id}:${r.vhost}:${r.ip}:${y}`,
    });
    n++;
  }
  await setSetting('last_web_check', { day: y });
  if (n) log(`web daily: ${n} alerts`);
}

// B1: agent version drift. A host whose self-update never took — because the control channel (`wait`) was
// crash-looping on an old build, or any other reason — keeps reporting its OLD agent version while a fixed
// release sits unused. Silent before: the loop exited 0 so neither systemd nor minisoc2 saw an "error".
// Now we flag any live host left behind the current signed release, so "shipped a fix but it never reached
// the fleet" surfaces as an alert instead of lingering for thousands of restarts.
async function agentVersionDrift() {
  const latest = latestAgentVersion();
  if (!latest) return; // no usable release published yet
  const policy = await getPolicy();
  const rows = await q<{ id: string; name: string; agent_version: string }>(
    `SELECT id, name, agent_version FROM hosts
     WHERE NOT disabled AND kind <> 'pull'
       AND COALESCE(last_seen_at, enrolled_at) > now() - ($1 || ' hours')::interval`,
    [String(policy.staleHours)],
  );
  let n = 0;
  const current: string[] = []; // hosts that have caught up (at/above latest)
  for (const h of rows) {
    if (!agentVersionBehind(h.agent_version, latest)) { current.push(h.id); continue; }
    const raised = await raiseAlert({
      kind: 'agent', severity: 'medium', hostId: h.id,
      title: `[${h.name}] エージェントが旧版のままです：${h.agent_version}（最新 ${latest}）`,
      detail: `公開済みの最新ビルド ${latest} に自動更新できていません。自己更新の失敗や制御チャネル(wait)の再起動ループが疑われます。コンソールの「最新エージェントへの更新」、または手動差し替えで解消してください。`,
      dedupeKey: `agentver:${h.id}:${latest}`,
    });
    if (raised) n++;
  }
  // Auto-resolve: a host that has caught up to the latest build clears ALL its open drift alerts (incl. ones
  // raised for earlier `latest` versions), so the list reflects current state instead of piling up history.
  if (current.length) await q("UPDATE alerts SET status='resolved' WHERE kind='agent' AND status='open' AND host_id = ANY($1)", [current]);
  if (n) log(`agentVersionDrift: ${n} hosts behind ${latest}`);
}

async function tick(n: number) {
  const steps: [string, () => Promise<unknown>, number][] = [
    ['matchPending', matchPending, 1],
    ['staleHosts', staleHosts, 5],
    ['agentVersionDrift', agentVersionDrift, 60],
    ['feeds', feeds, 10],
    ['sigmaSync', sigmaSync, 60],
    ['syncRpmOsStatus', syncRpmOsStatus, 10],
    // syncUbuntuOs / watchCveAlerts do hundreds of per-CVE ubuntu.com lookups (each up to 10s). They run
    // in their own detached loop (see main) so a slow upstream can never stall matchPending — the job
    // that turns a fresh collection into updated findings — and delay remediation showing as resolved.
    ['pollPullHosts', pollPullHosts, 5],
    ['pullStreams', reconcilePullStreams, 5], // keep one persistent ps-streaming SSH session per pull host
    ['dailyRematch', dailyRematch, 10],
    ['fileDailySnapshot', fileDailySnapshot, 10],
    ['notify', async () => {
      const r = await notifyPending(PUBLIC_URL);
      if (r.sent || r.error) log(`notify: sent=${r.sent} skipped=${r.skipped}${r.error ? ' error=' + r.error : ''}`);
    }, 1],
    ['housekeeping', housekeeping, 360],
    ['logRetention', logRetention, 60],
    ['watchUpstreamFix', watchUpstreamFix, 180],
    ['watchLifecycle', watchLifecycle, 5],
    ['diskGuard', diskGuard, 10],
    ['scanDisk', scanDisk, 30],
    ['logSpikes', logSpikes, 30],
    ['webDaily', webDaily, 30],
    ['procScan', async () => { const n = await scanProcesses(); if (n) log(`procScan: ${n} alerts`); }, 3],
    ['procLifecycle', async () => { const n = await procLifecycle(); if (n) log(`procLifecycle: ${n} hosts updated`); }, 2],
    ['rollupProcPeaks', rollupProcPeaks, 15],
    ['procLearn', async () => { const rk = await rekeyWrappedProcs(); if (rk) log(`procmon: re-keyed ${rk} wrapped entries`); await learnProc(); const n = await scanProcmon(); if (n) log(`procmon: ${n} alerts`); }, 1],
    ['cryptoScan', async () => { const n = await scanCrypto(); if (n) log(`cryptoScan: ${n} alerts`); }, 60],
    ['iocRefresh', async () => { const n = await refreshIocFeeds(); if (n) log(`iocRefresh: ${n} indicators`); }, 180],
    ['outboundScan', async () => { const n = await scanOutbound(); if (n) log(`outboundScan: ${n} alerts`); }, 15],
    ['correlate', async () => { const n = await correlateIncidents(); if (n) log(`correlate: ${n} incidents`); }, 10],
    ['digest', digest, 5],
  ];
  for (const [name, fn, every] of steps) {
    if (n % every !== 0) continue;
    try {
      await fn();
    } catch (e) {
      log(`${name} failed: ${errMsg(e)}`);
    }
  }
}

async function main() {
  const applied = await migrate();
  if (applied.length) log(`migrations applied: ${applied.join(', ')}`);
  try { await startWsHub(); } catch (e) { log(`ws hub failed to start: ${errMsg(e)}`); }
  log('worker started');
  let n = 0;
  let stopping = false;
  for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => { stopping = true; });
  // NVD backfill / incremental runs beside the regular jobs (requests can take a minute each)
  void (async () => {
    let pages = 0;
    while (!stopping) {
      let more = false;
      try {
        more = await nvdStep();
      } catch (e) {
        log(`nvd failed: ${errMsg(e)}`);
      }
      if (more && ++pages % 10 === 0) {
        await q('UPDATE hosts SET needs_match=true WHERE NOT disabled AND baseline_done'); // pick up new scores
        await recordEvent({ kind: 'feed', important: false, title: `NVD スコア取り込み：${pages}ページ` });
        log(`nvd: ${pages} pages synced`);
      }
      for (let i = 0; i < (more ? NVD_DELAY_MS : 600_000) / 1000 && !stopping; i++) await new Promise((r) => setTimeout(r, 1000));
    }
  })();
  // Vendor-tracker lookups (Ubuntu) are hundreds of per-CVE HTTP calls; keep them off the tick loop so
  // they can never block matchPending. ~30 min cadence; failures are logged and retried next pass.
  void (async () => {
    while (!stopping) {
      try { await syncUbuntuOs(); } catch (e) { log(`syncUbuntuOs failed: ${errMsg(e)}`); }
      try { await watchCveAlerts(); } catch (e) { log(`watchCveAlerts failed: ${errMsg(e)}`); }
      try { await syncEpss(); } catch (e) { log(`syncEpss failed: ${errMsg(e)}`); }
      for (let i = 0; i < 1800 && !stopping; i++) await new Promise((r) => setTimeout(r, 1000));
    }
  })();
  // Component license enrichment (deps.dev / Packagist): its own loop so the slow vendor-tracker jobs
  // above can never starve it. Backfills missing licenses in bounded batches until caught up.
  void (async () => {
    while (!stopping) {
      let fetched = 0;
      try { const r = await enrichLicenses(); fetched = r.fetched; if (fetched) log(`enrichLicenses: fetched=${fetched}`); }
      catch (e) { log(`enrichLicenses failed: ${errMsg(e)}`); }
      // While still backfilling, loop quickly; once caught up, idle 30 min.
      const wait = fetched > 0 ? 30 : 1800;
      for (let i = 0; i < wait && !stopping; i++) await new Promise((r) => setTimeout(r, 1000));
    }
  })();
  while (!stopping) {
    await tick(n++);
    for (let i = 0; i < 60 && !stopping; i++) await new Promise((r) => setTimeout(r, 1000));
  }
  log('worker stopped');
  process.exit(0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
