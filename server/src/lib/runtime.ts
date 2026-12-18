// Language-runtime posture for raw interpreters (php/python/ruby/nodejs/…) that are collected as
// ecosystem 'runtime' (e.g. a shared-hosting PHP that is not an OS package and has no OSV entry).
// We cannot map individual CVEs to such interpreters from free feeds, but we CAN reliably flag a host as
// exposed when its runtime is PAST end-of-life (no security support) or BEHIND the cycle's latest release
// (which carries the security fixes). Data comes from endoflife.date. Generic/portable.
import { q, q1 } from './db';
import { compareVersions } from './version';

// host_packages 'runtime' name → endoflife.date product id (server software: interpreters + web/DB).
// composer and other tools are not tracked here.
export const RUNTIME_PRODUCTS: Record<string, string> = {
  php: 'php', python: 'python', python3: 'python', ruby: 'ruby',
  node: 'nodejs', nodejs: 'nodejs', go: 'go', perl: 'perl',
  apache: 'apache-http-server', nginx: 'nginx', mysql: 'mysql', mariadb: 'mariadb',
  postgresql: 'postgresql', redis: 'redis',
};

// Canonical product id → display label, for the "監視対象" settings UI (one row per product). Opt-out:
// a product listed in policy.runtimeDisabled is not matched/alerted (its version is still shown as 対象外).
export const RUNTIME_PRODUCT_LIST: { product: string; label: string }[] = [
  { product: 'php', label: 'PHP' }, { product: 'python', label: 'Python' }, { product: 'ruby', label: 'Ruby' },
  { product: 'nodejs', label: 'Node.js' }, { product: 'go', label: 'Go' }, { product: 'perl', label: 'Perl' },
  { product: 'apache-http-server', label: 'Apache' }, { product: 'nginx', label: 'Nginx' },
  { product: 'mysql', label: 'MySQL' }, { product: 'mariadb', label: 'MariaDB' },
  { product: 'postgresql', label: 'PostgreSQL' }, { product: 'redis', label: 'Redis' },
];

interface Cycle { cycle: string; latest?: string; eol?: string | boolean; support?: string | boolean }

// Fetch endoflife.date for every runtime product currently inventoried, and cache each cycle's latest patch
// and EOL. Called from the worker on a slow cadence.
// Products that have their own authoritative, immediate release feed (syncPhpReleases / syncNodeReleases).
// endoflife.date lags these, so it must NOT overwrite their `latest`/`security` — only their EOL/support
// dates. Otherwise a daily endoflife run would revert PHP's latest from 8.4.29 back to 8.4.28.
const VENDOR_MANAGED_LATEST = new Set(['php', 'nodejs']);

export async function syncRuntimeReleases(): Promise<number> {
  const names = (await q<{ name: string }>("SELECT DISTINCT name FROM host_packages WHERE ecosystem='runtime'")).map((r) => r.name.toLowerCase());
  const products = [...new Set(names.map((n) => RUNTIME_PRODUCTS[n]).filter(Boolean))];
  let n = 0;
  for (const product of products) {
    const vendor = VENDOR_MANAGED_LATEST.has(product);
    try {
      const res = await fetch(`https://endoflife.date/api/${product}.json`, { signal: AbortSignal.timeout(20_000), headers: { 'user-agent': 'minisoc2' } });
      if (!res.ok) continue;
      const cycles = (await res.json()) as Cycle[];
      for (const c of cycles) {
        if (!c.cycle) continue;
        // For vendor-managed products, seed `latest` on first insert but never clobber it on update (the
        // vendor feed owns it); always refresh EOL/support from endoflife.
        await q(
          vendor
            ? `INSERT INTO runtime_releases(product, cycle, latest, eol, support, fetched_at)
               VALUES ($1,$2,$3,$4,$5, now())
               ON CONFLICT (product, cycle) DO UPDATE SET eol=EXCLUDED.eol, support=EXCLUDED.support, fetched_at=now()`
            : `INSERT INTO runtime_releases(product, cycle, latest, eol, support, fetched_at)
               VALUES ($1,$2,$3,$4,$5, now())
               ON CONFLICT (product, cycle) DO UPDATE SET latest=EXCLUDED.latest, eol=EXCLUDED.eol, support=EXCLUDED.support, fetched_at=now()`,
          [product, String(c.cycle), String(c.latest ?? ''), String(c.eol ?? ''), String(c.support ?? '')],
        );
        n++;
      }
    } catch { /* leave the previous cache in place on a transient failure */ }
  }
  return n;
}

// php.net publishes each new patch release (which carries the security fixes) the moment it ships, whereas
// endoflife.date lags it by hours to days. For PHP we therefore override each active cycle's cached `latest`
// with php.net's authoritative value, so a same-day security release (e.g. 8.4.29) is flagged "最新未満"
// immediately instead of looking "最新". EOL/support dates still come from endoflife.date. PHP-specific;
// other runtimes keep using endoflife.date (add an analogous override only where an official fast feed exists).
export async function syncPhpReleases(): Promise<number> {
  const cycles = await q<{ cycle: string; latest: string; eol: string }>("SELECT cycle, latest, eol FROM runtime_releases WHERE product='php'");
  let n = 0;
  for (const c of cycles) {
    if (eolPassed(c.eol)) continue; // EOL branches receive no further releases
    if (!/^\d+\.\d+$/.test(c.cycle)) continue;
    try {
      const res = await fetch(`https://www.php.net/releases/index.php?json&version=${encodeURIComponent(c.cycle)}&max=1`, { signal: AbortSignal.timeout(15_000), headers: { 'user-agent': 'minisoc2' } });
      if (!res.ok) continue;
      const data = (await res.json()) as Record<string, { tags?: string[] }>;
      const ver = Object.keys(data)[0];
      if (!ver || !/^\d+\.\d+\.\d+/.test(ver)) continue;
      const security = (data[ver]?.tags ?? []).includes('security'); // php.net flags security releases
      if (c.latest && compareVersions(ver, c.latest) < 0) continue; // never move latest backward
      // Update latest when it advanced; always refresh the security flag for the current latest.
      await q("UPDATE runtime_releases SET latest=$2, security=$3, fetched_at=now() WHERE product='php' AND cycle=$1", [c.cycle, ver, security]);
      n++;
    } catch { /* keep the endoflife.date value on a transient failure */ }
  }
  return n;
}

// Node.js publishes nodejs.org/dist/index.json with a per-release `security` boolean and the authoritative
// latest (endoflife.date lags here too). For each active cycle we set the cycle's latest and whether that
// latest is a security release, so a Node security release escalates "最新未満" to critical the same day.
export async function syncNodeReleases(): Promise<number> {
  let rels: { version: string; security?: boolean }[];
  try {
    const res = await fetch('https://nodejs.org/dist/index.json', { signal: AbortSignal.timeout(20_000), headers: { 'user-agent': 'minisoc2' } });
    if (!res.ok) return 0;
    rels = (await res.json()) as { version: string; security?: boolean }[];
  } catch { return 0; }
  // Newest stable (non-prerelease) release per major cycle.
  const byCycle = new Map<string, { version: string; security: boolean }>();
  for (const r of rels) {
    const m = r.version.match(/^v(\d+)\.\d+\.\d+$/); // skip prereleases (e.g. v27.0.0-alpha)
    if (!m) continue;
    const cycle = m[1];
    const ver = r.version.slice(1);
    const cur = byCycle.get(cycle);
    if (!cur || compareVersions(ver, cur.version) > 0) byCycle.set(cycle, { version: ver, security: !!r.security });
  }
  const existing = await q<{ cycle: string; latest: string; eol: string }>("SELECT cycle, latest, eol FROM runtime_releases WHERE product='nodejs'");
  let n = 0;
  for (const e of existing) {
    if (eolPassed(e.eol)) continue;
    const nd = byCycle.get(e.cycle);
    if (!nd) continue;
    if (e.latest && compareVersions(nd.version, e.latest) < 0) continue;
    await q("UPDATE runtime_releases SET latest=$2, security=$3, fetched_at=now() WHERE product='nodejs' AND cycle=$1", [e.cycle, nd.version, nd.security]);
    n++;
  }
  return n;
}

export type RuntimeStatus = 'eol' | 'outdated' | 'ok' | 'unknown';
export interface RuntimePosture {
  name: string; product: string; version: string; kind: string; // kind = PHP SAPI (mod_php/php-fpm/cli) or ''
  status: RuntimeStatus; severity: 'critical' | 'high' | 'low' | 'unknown';
  latest: string; eol: string; cycle: string;
  security: boolean; // the cycle's latest is a security release (behind-latest is then treated as critical)
}

const eolPassed = (eol: string): boolean => {
  if (!eol) return false;
  if (eol === 'true') return true;
  if (eol === 'false') return false;
  const d = Date.parse(eol);
  return Number.isFinite(d) && d < Date.now();
};

// Posture of one interpreter version against the cached release cycles.
export function posture(name: string, product: string, version: string, rows: { cycle: string; latest: string; eol: string; security?: boolean }[], kind = '', forceCritical = false): RuntimePosture {
  const base: RuntimePosture = { name, product, version, kind, status: 'unknown', severity: 'unknown', latest: '', eol: '', cycle: '', security: false };
  const v = version.trim();
  if (!v) return base;
  // Match the cycle that is a prefix of the installed version (longest match first: "8.3" before "8").
  const cyc = rows
    .filter((r) => v === r.cycle || v.startsWith(r.cycle + '.'))
    .sort((a, b) => b.cycle.length - a.cycle.length)[0];
  if (!cyc) return base;
  const security = !!cyc.security;
  const out: RuntimePosture = { ...base, cycle: cyc.cycle, latest: cyc.latest, eol: cyc.eol, security };
  if (eolPassed(cyc.eol)) return { ...out, status: 'eol', severity: 'critical' };
  if (cyc.latest && compareVersions(v, cyc.latest) < 0) {
    // Behind the cycle's latest. Normally hygiene (high); but if that latest is a security release — or the
    // user marked this product critical-on-outdated — it carries unpatched fixes, so treat it as critical.
    return { ...out, status: 'outdated', severity: (security || forceCritical) ? 'critical' : 'high' };
  }
  return { ...out, status: 'ok', severity: 'low' };
}

// Per-host runtime posture (used by matching + the host list UI). `criticalProducts` are products the user
// opted to treat as critical when behind-latest (for software that has no security-release feed of its own).
export async function hostRuntimes(hostId: string, criticalProducts: string[] = []): Promise<RuntimePosture[]> {
  const pkgs = await q<{ name: string; version: string; sources: string[] }>("SELECT name, version, sources FROM host_packages WHERE host_id=$1 AND ecosystem='runtime' ORDER BY name", [hostId]);
  const crit = new Set(criticalProducts);
  const out: RuntimePosture[] = [];
  for (const p of pkgs) {
    const product = RUNTIME_PRODUCTS[p.name.toLowerCase()];
    if (!product) continue;
    const kind = (p.sources ?? []).find((s) => s && s !== 'cli') ?? ''; // PHP SAPI (mod_php/php-fpm) etc.
    const rows = await q<{ cycle: string; latest: string; eol: string; security: boolean }>('SELECT cycle, latest, eol, security FROM runtime_releases WHERE product=$1', [product]);
    out.push(posture(p.name, product, p.version, rows, kind, crit.has(product)));
  }
  return out;
}

// Whether a host is OS-package-managed (self-managed Linux: rpm/dpkg) vs shared hosting (interpreters only).
// Drives the remediation path: self-managed → OS-update prompt; shared hosting → control-panel note.
export async function hostOsManaged(hostId: string): Promise<boolean> {
  const r = await q1<{ n: string }>("SELECT count(*) n FROM host_packages WHERE host_id=$1 AND (ecosystem='rpm' OR ecosystem LIKE 'Ubuntu%' OR ecosystem LIKE 'Debian%' OR ecosystem LIKE 'Alpine%')", [hostId]);
  return Number(r?.n ?? 0) > 0;
}
