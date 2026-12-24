// WordPress vulnerability feed sync + version-range matching. Base source: the free Wordfence Intelligence
// production feed (CVE-tagged, covers core/plugins/themes). Rows land in wp_vulns and are matched against the
// app-fingerprint packages (ecosystem WordPress / WordPress:plugin / WordPress:theme). Generic/portable.
import { q, tx } from './db';
import { markFeed } from './feeds';
import { compareVersions } from './version';
import { integrationKey, getSetting, setSetting } from './settings';
import type { Severity } from './severity';

// Wordfence Intelligence v3 production feed. Free for personal & commercial use, but now requires a free
// API key (wordfence.com account → Integrations → create key), sent as a Bearer token. Without the key the
// feed returns 401, so WordPress plugins/themes stay inventory-only until WORDFENCE_API_KEY is set.
const FEED = 'https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production';

export function sevFromCvss(s: number | null | undefined): Severity {
  if (s == null) return 'medium';
  if (s >= 9) return 'critical';
  if (s >= 7) return 'high';
  if (s >= 4) return 'medium';
  return 'low';
}

// Is `ver` within [from,to] with the given inclusivity? '*' means unbounded.
export function versionInRange(ver: string, r: { from_version: string; from_incl: boolean; to_version: string; to_incl: boolean }): boolean {
  if (!ver) return false;
  try {
    if (r.from_version && r.from_version !== '*') { const c = compareVersions(ver, r.from_version); if (c < 0 || (c === 0 && !r.from_incl)) return false; }
    if (r.to_version && r.to_version !== '*') { const c = compareVersions(ver, r.to_version); if (c > 0 || (c === 0 && !r.to_incl)) return false; }
    return true;
  } catch { return false; }
}

interface WfSoftware { type?: string; slug?: string; affected_versions?: Record<string, { from_version?: string; from_inclusive?: boolean; to_version?: string; to_inclusive?: boolean }>; patched_versions?: string[] | string }
interface WfEntry { id?: string; title?: string; description?: string; cve?: string; cves?: string[]; cvss?: { score?: number } | number; software?: WfSoftware[] }

type Row = [string, string, string, string, string, boolean, string, boolean, string, string, number | null, string, string];

// The production feed is a large full download and Wordfence rate-limits it hard, so this must run rarely.
// Throttle by ATTEMPT time (not just success): after a success wait 24h, after a failure (e.g. 429) still
// back off — otherwise the 10-min feeds() loop would re-pull on every failure and trip the rate limit.
const SUCCESS_H = 24, FAIL_H = 6;
export async function syncWordfence(): Promise<number> {
  const key = await integrationKey('wordfence');
  if (!key) return 0; // not configured: WordPress plugins/themes stay inventory-only (no feed, no failing-feed alert)
  const run = await getSetting<{ at: number; ok: boolean; s429?: boolean }>('wordfence_run', { at: 0, ok: false });
  const ageH = (Date.now() - (run.at || 0)) / 3600_000;
  // On a 429 (rate limit / daily quota) back off a full day like a success — the Wordfence free feed is a
  // daily pull, so a 6h retry just re-trips the limit. Other failures keep the shorter FAIL_H retry.
  const coolH = run.ok ? SUCCESS_H : (run.s429 ? SUCCESS_H : FAIL_H);
  if (run.at && ageH < coolH) return 0; // throttled — do not hit the feed yet
  await setSetting('wordfence_run', { at: Date.now(), ok: false }); // record the attempt BEFORE fetching
  try {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 120_000);
    let data: Record<string, WfEntry>;
    try {
      const res = await fetch(FEED, { signal: ac.signal, headers: { 'user-agent': 'minisoc2', Authorization: `Bearer ${key}` } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      data = (await res.json()) as Record<string, WfEntry>;
    } finally { clearTimeout(timer); }

    const rows: Row[] = [];
    for (const key of Object.keys(data)) {
      const v = data[key];
      if (!v || typeof v !== 'object') continue;
      const cve = String(v.cve || (Array.isArray(v.cves) && v.cves[0]) || '');
      const cvss = typeof v.cvss === 'number' ? v.cvss : (typeof v.cvss?.score === 'number' ? v.cvss!.score! : null);
      const sev = sevFromCvss(cvss);
      const title = String(v.title || v.description || '').slice(0, 300);
      const id = String(v.id || key);
      for (const sw of v.software ?? []) {
        const type = sw.type === 'core' ? 'core' : sw.type === 'theme' ? 'theme' : sw.type === 'plugin' ? 'plugin' : '';
        if (!type) continue;
        const slug = (type === 'core' ? 'wordpress' : String(sw.slug || '')).slice(0, 128);
        if (!slug) continue;
        const patched = (Array.isArray(sw.patched_versions) ? sw.patched_versions.find(Boolean) : sw.patched_versions) || '';
        const avs = sw.affected_versions || {};
        const labels = Object.keys(avs);
        if (!labels.length) continue;
        for (const label of labels) {
          const r = avs[label] || {};
          rows.push([
            'wordfence', id, type, slug,
            String(r.from_version || '*'), r.from_inclusive !== false,
            String(r.to_version || '*'), !!r.to_inclusive,
            String(patched || ''), cve, cvss, sev, title,
          ]);
          if (rows.length > 400_000) break;
        }
      }
    }
    if (!rows.length) throw new Error('feed parsed to 0 rows (format change?)');

    await tx(async (c) => {
      await c.query("DELETE FROM wp_vulns WHERE source='wordfence'");
      for (let i = 0; i < rows.length; i += 2000) {
        const ch = rows.slice(i, i + 2000);
        await c.query(
          `INSERT INTO wp_vulns(source, id, software_type, slug, from_version, from_incl, to_version, to_incl, fixed, cve, cvss, severity, title)
           SELECT * FROM unnest($1::text[],$2::text[],$3::text[],$4::text[],$5::text[],$6::bool[],$7::text[],$8::bool[],$9::text[],$10::text[],$11::numeric[],$12::text[],$13::text[])
           ON CONFLICT DO NOTHING`,
          [ch.map((r) => r[0]), ch.map((r) => r[1]), ch.map((r) => r[2]), ch.map((r) => r[3]), ch.map((r) => r[4]), ch.map((r) => r[5]),
            ch.map((r) => r[6]), ch.map((r) => r[7]), ch.map((r) => r[8]), ch.map((r) => r[9]), ch.map((r) => r[10]), ch.map((r) => r[11]), ch.map((r) => r[12])],
        );
      }
    });
    await setSetting('wordfence_run', { at: Date.now(), ok: true }); // success → 24h cooldown
    await markFeed('wordfence', true, { count: rows.length });
    return rows.length;
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    // Record whether this was a 429 so the throttle backs off a full day (not FAIL_H) before retrying.
    await setSetting('wordfence_run', { at: Date.now(), ok: false, s429: /\b429\b/.test(msg) });
    await markFeed('wordfence', false, { error: msg });
    throw e;
  }
}
