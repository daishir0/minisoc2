import { q } from './db';
import { getPolicy } from './settings';
import { sevInSql } from './severity';

// An alert "needs attention" when it is an open monitoring / detection signal. Vulnerability alerts
// (vuln/kev) are only e-mail triggers — the standing vulnerability list is `findings` (the 脆弱性 tab,
// counted from finding status), so they are excluded here to avoid double-counting and the stale pile-up
// of alert rows whose findings were long resolved.
export const IMPORTANT_ALERT = "kind NOT IN ('vuln','kev') AND (severity='critical' OR kind IN ('watch','stale','feed','disk','proc','crypto','netconn','incident','scan'))";

// Counts shown as navigation badges, gathered in one query so the layout and the sub-tab strip can both
// show "how much needs attention" before the user drills in. All generic (no host-specifics).
export interface NavCounts {
  detectAlerts: number; // open important alerts (アラート sub-tab)
  staleHosts: number;   // hosts that stopped reporting (top-level 資産)
  vuln: number;         // open KEV・緊急 findings (脆弱性 sub-tab)
  logThreat: number;    // log threats in the last 24h (ログ脅威 sub-tab)
  fileChange: number;   // un-acked CRITICAL file changes (identity/keys/sudoers) in the recent window (ファイル改ざん sub-tab)
  cryptoIssues: number; // open crypto/TLS alerts (資産 ▸ 暗号/鍵 sub-tab badge)
  diskRed: number;      // open storage-pressure alerts (資産 ▸ ストレージ sub-tab badge)
  netconn: number;      // open 不審な通信先 hits (脅威 ▸ 不審な通信先)
  incident: number;     // open 相関インシデント (脅威 ▸ 相関)
  // Top-level 脅威 badge = the SUM of the 脅威 section's sub-tab badges, so the headline number always equals
  // what the user sees when they add up the sub-tabs (脆弱性 + ログ + 不審な通信先 + 相関 + アラート + ファイル改ざん).
  // Note this intentionally re-counts items that also appear in the アラート badge (netconn/incident/critical
  // logs are inside detectAlerts too) — the badge mirrors the displayed sub-tab totals, not a de-duped set.
  threatTotal: number;
  // Top-level 資産 badge = the SUM of the 資産 sub-tab badges that carry one: ホスト (stopped reporting) +
  // ストレージ (disk pressure) + 暗号/鍵. プロセス/SBOM have no badge. Same mirroring principle as threatTotal.
  assetTotal: number;
}

// Same metrics as navCounts, scoped to one host — so the per-host overview tiles use the EXACT definitions
// the 脅威 sub-tabs/badges use (e.g. 脆弱性 = KEV・緊急 only; ログ = last 24h). Each tile then equals what its
// destination screen shows when filtered to this host.
export interface HostThreatCounts { vuln: number; logThreat: number; fileChange: number; netconn: number; incident: number; detectAlerts: number }
export async function hostThreatCounts(hostId: string): Promise<HostThreatCounts> {
  const policy = await getPolicy();
  const [r] = await q<{ v: string; l: string; f: string; nc: string; inc: string; d: string }>(
    `SELECT
       (SELECT count(*) FROM findings WHERE host_id=$1 AND status='open' AND (kev OR severity IN (${sevInSql(policy.screenLevel)}))) AS v,
       (SELECT count(*) FROM alerts WHERE host_id=$1 AND kind='log' AND status='open' AND created_at > now() - interval '24 hours') AS l,
       (SELECT count(*) FROM host_file_day WHERE host_id=$1 AND day > current_date - 30 AND sev='critical' AND acked_at IS NULL) AS f,
       (SELECT count(*) FROM alerts WHERE host_id=$1 AND kind='netconn' AND status='open') AS nc,
       (SELECT count(*) FROM alerts WHERE host_id=$1 AND kind='incident' AND status='open') AS inc,
       (SELECT count(*) FROM alerts WHERE host_id=$1 AND status='open' AND ${IMPORTANT_ALERT}) AS d`,
    [hostId]);
  return { vuln: Number(r?.v ?? 0), logThreat: Number(r?.l ?? 0), fileChange: Number(r?.f ?? 0), netconn: Number(r?.nc ?? 0), incident: Number(r?.inc ?? 0), detectAlerts: Number(r?.d ?? 0) };
}

export async function navCounts(): Promise<NavCounts> {
  const policy = await getPolicy();
  const [r] = await q<{ d: string; s: string; v: string; l: string; f: string; c: string; nc: string; inc: string; dr: string }>(
    `SELECT
       (SELECT count(*) FROM alerts WHERE status='open' AND ${IMPORTANT_ALERT}) AS d,
       (SELECT count(*) FROM hosts WHERE stale_alerted AND NOT disabled) AS s,
       (SELECT count(*) FROM findings WHERE status='open' AND (kev OR severity IN (${sevInSql(policy.screenLevel)}))) AS v,
       (SELECT count(*) FROM alerts WHERE kind='log' AND status='open' AND created_at > now() - interval '24 hours') AS l,
       (SELECT count(*) FROM host_file_day WHERE day > current_date - 30 AND sev='critical' AND acked_at IS NULL) AS f,
       (SELECT count(*) FROM alerts WHERE kind='crypto' AND status='open') AS c,
       (SELECT count(*) FROM alerts WHERE kind='netconn' AND status='open') AS nc,
       (SELECT count(*) FROM alerts WHERE kind='incident' AND status='open') AS inc,
       (SELECT count(*) FROM alerts WHERE kind='disk' AND status='open' AND dedupe_key LIKE 'diskusage:%') AS dr`,
  );
  const detectAlerts = Number(r?.d ?? 0), vuln = Number(r?.v ?? 0), logThreat = Number(r?.l ?? 0);
  const fileChange = Number(r?.f ?? 0), netconn = Number(r?.nc ?? 0), incident = Number(r?.inc ?? 0);
  return {
    detectAlerts, staleHosts: Number(r?.s ?? 0), vuln, logThreat, fileChange,
    cryptoIssues: Number(r?.c ?? 0), diskRed: Number(r?.dr ?? 0), netconn, incident,
    // Mirror ExploreTabs: the badges shown there are vuln・logThreat・netconn・incident・detectAlerts・fileChange.
    threatTotal: vuln + logThreat + netconn + incident + detectAlerts + fileChange,
    // Mirror AssetTabs badged sub-tabs: ホスト(staleHosts) + ストレージ(diskRed) + 暗号/鍵(cryptoIssues).
    assetTotal: Number(r?.s ?? 0) + Number(r?.dr ?? 0) + Number(r?.c ?? 0),
  };
}
