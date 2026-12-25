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

// Linux distributions whose support window tells us an upstream-EOL interpreter is still backported. Fetched
// from endoflife.date like any other product; each cycle's `eol` is the distro's maintained-until date.
const DISTRO_PRODUCTS = ['amazon-linux', 'ubuntu', 'debian'];
// /etc/os-release ID → endoflife.date distro product id.
const DISTRO_PRODUCT: Record<string, string> = { amzn: 'amazon-linux', ubuntu: 'ubuntu', debian: 'debian' };

export async function syncRuntimeReleases(): Promise<number> {
  const names = (await q<{ name: string }>("SELECT DISTINCT name FROM host_packages WHERE ecosystem='runtime'")).map((r) => r.name.toLowerCase());
  // Always include the distros (every host has one) so distro-maintained EOL interpreters can be identified.
  const products = [...new Set([...names.map((n) => RUNTIME_PRODUCTS[n]).filter(Boolean), ...DISTRO_PRODUCTS])];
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

// 'distro-eol' = upstream is EOL BUT the OS distro still backports security fixes for this interpreter
// (e.g. AL2023 maintains python 3.9 to 2028). Not a real risk — real distro CVEs still arrive via the
// OS-advisory path — so it is informational, not critical. Only applied when the distro is in support.
export type RuntimeStatus = 'eol' | 'distro-eol' | 'outdated' | 'ok' | 'unknown';
export interface RuntimePosture {
  name: string; product: string; version: string; kind: string; // kind = PHP SAPI (mod_php/php-fpm/cli) or ''
  status: RuntimeStatus; severity: 'critical' | 'high' | 'low' | 'unknown';
  latest: string; eol: string; cycle: string;
  security: boolean; // the cycle's latest is a security release (behind-latest is then treated as critical)
  maintainedBy?: string; // for distro-eol: the distro that backports (e.g. "Amazon Linux 2023")
  distroEol?: string;    // for distro-eol: the distro's own support-end date
  acked?: boolean;       // the host has a finding_vex ("対処不要") for this runtime: finding is resolved,
                         // so the status badge is shown muted instead of alarming (match.ts already dropped it)
}

const eolPassed = (eol: string): boolean => {
  if (!eol) return false;
  if (eol === 'true') return true;
  if (eol === 'false') return false;
  const d = Date.parse(eol);
  return Number.isFinite(d) && d < Date.now();
};

// Posture of one interpreter version against the cached release cycles.
export function posture(name: string, product: string, version: string, rows: { cycle: string; latest: string; eol: string; security?: boolean }[], kind = ''): RuntimePosture {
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
    // Behind the cycle's latest. This is hygiene ("a newer release exists"), not a confirmed vulnerability,
    // so it is high — UNLESS a feed tells us that latest is a SECURITY release (php.net / nodejs), in which
    // case it carries unpatched fixes and is critical. Real CVEs for OS-package server software arrive
    // separately via the OS-advisory path; we never assert "critical" on a bare version gap.
    return { ...out, status: 'outdated', severity: security ? 'critical' : 'high' };
  }
  return { ...out, status: 'ok', severity: 'low' };
}

const DISTRO_LABEL: Record<string, string> = { 'amazon-linux': 'Amazon Linux', ubuntu: 'Ubuntu', debian: 'Debian' };

// Is the host's OS distribution still within its own support window? If so, an upstream-EOL *system*
// interpreter is backported by the distro (real CVEs still surface via the OS-advisory path). Returns the
// distro cycle + its support-end date, or null when the distro/version is unknown OR the distro itself is
// EOL (AL2 past 2025-06 / Ubuntu past standard support) — in which case upstream-EOL handling is kept.
export async function distroSupport(host: { os_id?: string; os_version?: string }): Promise<{ label: string; eol: string } | null> {
  const prod = DISTRO_PRODUCT[(host.os_id ?? '').trim().toLowerCase()];
  const ver = (host.os_version ?? '').trim();
  if (!prod || !ver) return null;
  const rows = await q<{ cycle: string; eol: string }>('SELECT cycle, eol FROM runtime_releases WHERE product=$1', [prod]);
  const cyc = rows
    .filter((r) => r.cycle && (ver === r.cycle || ver.startsWith(r.cycle + '.') || ver.startsWith(r.cycle + ' ')))
    .sort((a, b) => b.cycle.length - a.cycle.length)[0];
  if (!cyc || eolPassed(cyc.eol)) return null; // unknown distro, or the distro itself is EOL → keep flagging
  return { label: `${DISTRO_LABEL[prod] ?? prod} ${cyc.cycle}`, eol: String(cyc.eol) };
}

// Per-host runtime posture (used by matching + the host list UI).
export async function hostRuntimes(hostId: string): Promise<RuntimePosture[]> {
  const pkgs = await q<{ name: string; version: string; sources: string[] }>("SELECT name, version, sources FROM host_packages WHERE host_id=$1 AND ecosystem='runtime' ORDER BY name", [hostId]);
  // Distro-maintained context: only a self-managed (rpm/dpkg) host whose distro is still supported gets the
  // upstream-EOL → distro-eol downgrade. Shared hosting / unknown / EOL distro keep the strict EOL signal.
  const h = await q1<{ os_id: string; os_version: string }>('SELECT os_id, os_version FROM hosts WHERE id=$1', [hostId]);
  const ds = (await hostOsManaged(hostId)) ? await distroSupport(h ?? {}) : null;
  // Runtimes the operator has registered 対処不要 (finding_vex) for — host-wide (__os__), synthetic RUNTIME-*
  // findings. The finding itself is already resolved by matching; we carry the ack so the status badge is
  // shown muted ("対処不要・登録済") instead of alarming red/orange across the UI.
  const acked = new Set((await q<{ pkg: string }>(
    "SELECT DISTINCT lower(pkg) AS pkg FROM finding_vex WHERE host_id=$1 AND ecosystem='runtime'", [hostId],
  )).map((r) => r.pkg));
  const out: RuntimePosture[] = [];
  for (const p of pkgs) {
    const product = RUNTIME_PRODUCTS[p.name.toLowerCase()];
    if (!product) continue;
    const kind = (p.sources ?? []).find((s) => s && s !== 'cli') ?? ''; // PHP SAPI (mod_php/php-fpm) etc.
    const rows = await q<{ cycle: string; latest: string; eol: string; security: boolean }>('SELECT cycle, latest, eol, security FROM runtime_releases WHERE product=$1', [product]);
    const pos = posture(p.name, product, p.version, rows, kind);
    // Distro-backported: the OS pins the upstream version and backports security fixes into its own
    // revision (e.g. Ubuntu apache2 2.4.52-1ubuntuX.Y, AL python 3.9.*), so it NEVER reaches the upstream
    // "latest" and NEVER leaves upstream-EOL by version number. Both the 'eol' (past upstream EOL) and
    // 'outdated' (behind upstream latest) heuristics are then permanent false positives — the user cannot
    // upgrade past what the distro ships. Collapse both to an informational 'distro-eol' when the host is
    // OS-package-managed AND its distro is in support; match.ts raises no finding (it only acts on
    // 'eol'/'outdated'). Real unpatched CVEs for this package still surface via the OS-advisory path
    // (USN/ALAS → host_os_advisories/OSV), so nothing is hidden.
    const ack = acked.has(p.name.toLowerCase());
    if ((pos.status === 'eol' || pos.status === 'outdated') && ds) out.push({ ...pos, status: 'distro-eol', severity: 'low', maintainedBy: ds.label, distroEol: ds.eol, acked: ack });
    else out.push({ ...pos, acked: ack });
  }
  return out;
}

// Whether a host is OS-package-managed (self-managed Linux: rpm/dpkg) vs shared hosting (interpreters only).
// Drives the remediation path: self-managed → OS-update prompt; shared hosting → control-panel note.
export async function hostOsManaged(hostId: string): Promise<boolean> {
  const r = await q1<{ n: string }>("SELECT count(*) n FROM host_packages WHERE host_id=$1 AND (ecosystem='rpm' OR ecosystem LIKE 'Ubuntu%' OR ecosystem LIKE 'Debian%' OR ecosystem LIKE 'Alpine%')", [hostId]);
  return Number(r?.n ?? 0) > 0;
}
