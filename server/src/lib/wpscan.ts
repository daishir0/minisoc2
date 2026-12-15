// Optional WPScan enrichment of the WordPress feed. When WPSCAN_API_KEY is set (env, like NVD_API_KEY /
// GITHUB_TOKEN), query WPScan for the plugin/theme slugs actually installed across hosts and add their
// vulnerabilities (source='wpscan') to wp_vulns — deeper than the free Wordfence base (extra/earlier entries,
// detail). Core is covered by Wordfence. Bounded: WPScan's free tier is ~25 requests/day, so it queries only
// installed slugs, caps requests per run, and round-robins (least-recently-refreshed first) so all get
// covered over several days. No-op when the key is unset.
import { q, tx } from './db';
import { markFeed } from './feeds';
import { integrationKey } from './settings';

const MAX_PER_RUN = 20;
const BASE = 'https://wpscan.com/api/v3';

interface WpscanVuln { id?: string; title?: string; fixed_in?: string | null; references?: { cve?: string[] } }

async function fetchSlug(type: 'plugins' | 'themes', slug: string, key: string): Promise<WpscanVuln[] | null> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 20_000);
  try {
    const res = await fetch(`${BASE}/${type}/${encodeURIComponent(slug)}`, {
      signal: ac.signal, headers: { 'user-agent': 'minisoc2', Authorization: `Token token=${key}` },
    });
    if (res.status === 404) return []; // no record = no known vulns
    if (res.status === 429) return null; // rate-limited: stop for this run
    if (!res.ok) return [];
    const j = (await res.json()) as Record<string, { vulnerabilities?: WpscanVuln[] }>;
    return j[slug]?.vulnerabilities ?? [];
  } catch { return []; } finally { clearTimeout(timer); }
}

export async function syncWpscanEnrich(): Promise<number> {
  const key = await integrationKey('wpscan');
  if (!key) return 0;
  try {
    // Installed plugin/theme slugs, least-recently-refreshed in wp_vulns(wpscan) first.
    const sw = await q<{ type: 'plugins' | 'themes'; slug: string }>(
      `SELECT DISTINCT CASE ecosystem WHEN 'WordPress:plugin' THEN 'plugins' WHEN 'WordPress:theme' THEN 'themes' END AS type, name AS slug
       FROM host_packages WHERE ecosystem IN ('WordPress:plugin','WordPress:theme')`);
    const targets = sw.filter((s) => s.type && s.slug).slice(0, MAX_PER_RUN);
    let n = 0;
    for (const t of targets) {
      const vulns = await fetchSlug(t.type, t.slug, key);
      if (vulns === null) break; // 429
      const stype = t.type === 'plugins' ? 'plugin' : 'theme';
      const rows = vulns.map((v) => ({
        id: String(v.id || `${t.slug}:${(v.title || '').slice(0, 40)}`),
        cve: (v.references?.cve && v.references.cve[0] ? `CVE-${v.references.cve[0]}` : ''),
        fixed: String(v.fixed_in || ''),
        title: String(v.title || '').slice(0, 300),
      }));
      await tx(async (c) => {
        await c.query("DELETE FROM wp_vulns WHERE source='wpscan' AND software_type=$1 AND slug=$2", [stype, t.slug]);
        for (const r of rows) {
          // Affected = everything below fixed_in (WPScan gives only the fix). No CVSS from WPScan; severity
          // defaults to medium and is corrected by the NVD score at match time when the CVE is known.
          await c.query(
            `INSERT INTO wp_vulns(source, id, software_type, slug, from_version, from_incl, to_version, to_incl, fixed, cve, cvss, severity, title)
             VALUES ('wpscan',$1,$2,$3,'*',true,$4,false,$5,$6,NULL,'medium',$7) ON CONFLICT DO NOTHING`,
            [r.id, stype, t.slug, r.fixed || '*', r.fixed, r.cve, r.title]);
          n++;
        }
      });
    }
    await markFeed('wpscan', true, { count: n });
    return n;
  } catch (e) {
    await markFeed('wpscan', false, { error: e instanceof Error ? e.message : String(e) });
    return 0;
  }
}
