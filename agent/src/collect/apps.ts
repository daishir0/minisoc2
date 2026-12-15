// Application-core fingerprinting: detect installed web applications whose own version does NOT appear in a
// language lockfile or OS package (so the normal inventory misses them), and emit them as synthetic packages
// so they flow through the same matching. Read-only, best-effort, bounded. Currently WordPress (core +
// plugins + themes) and EC-CUBE (core). Generic / OS-agnostic — no host-specific paths.
import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import type { CollectError, Pkg } from '../types.js';

const MAX_DIRS = 60_000, MAX_MS = 60_000, MAX_DEPTH = 10, MAX_APPS = 300;
const SKIP = new Set(['node_modules', 'vendor', '.git', '.svn', 'cache', 'logs', 'log', 'tmp', 'uploads', 'upload', 'backup', 'bk']);

function head(f: string, bytes = 8192): string {
  try { const b = readFileSync(f); return b.toString('utf8', 0, Math.min(b.length, bytes)); } catch { return ''; }
}
const clean = (v: string) => (v || '').trim().replace(/^v/, '').match(/[0-9][0-9A-Za-z.\-+_]*/)?.[0] ?? '';

function wpCore(root: string): string | null {
  const m = head(join(root, 'wp-includes/version.php')).match(/\$wp_version\s*=\s*'([^']+)'/);
  return m ? m[1] : null;
}
function wpComponents(root: string, kind: 'plugins' | 'themes'): Pkg[] {
  const base = join(root, 'wp-content', kind);
  const out: Pkg[] = [];
  let slugs: string[]; try { slugs = readdirSync(base); } catch { return out; }
  for (const slug of slugs) {
    if (slug.startsWith('.') || slug.length > 128) continue;
    const dir = join(base, slug);
    try { if (!statSync(dir).isDirectory()) continue; } catch { continue; }
    let ver = '';
    if (kind === 'themes') { ver = clean(head(join(dir, 'style.css')).match(/^\s*Version:\s*(.+)$/mi)?.[1] ?? ''); }
    else {
      let phps: string[]; try { phps = readdirSync(dir).filter((f) => f.endsWith('.php')).slice(0, 30); } catch { phps = []; }
      for (const f of phps) { const m = head(join(dir, f)).match(/^[\s*]*Version:\s*(.+)$/mi); if (m) { ver = clean(m[1]); if (ver) break; } }
    }
    if (ver) out.push({ ecosystem: `WordPress:${kind === 'plugins' ? 'plugin' : 'theme'}`, name: slug, version: ver, source: dir });
    if (out.length >= MAX_APPS) break;
  }
  return out;
}
function eccubeCore(root: string): string | null {
  const c = head(join(root, 'src/Eccube/Common/Constant.php')).match(/const\s+VERSION\s*=\s*'([^']+)'/);
  if (c) return c[1];
  const cj = head(join(root, 'composer.json'));
  if (/"name"\s*:\s*"ec-cube\/ec-cube"/.test(cj)) { const v = cj.match(/"version"\s*:\s*"v?([^"]+)"/); if (v) return v[1]; }
  return null;
}

// Detect an app rooted at `dir`. Returns packages + true if this dir is an app root (so the caller prunes).
function detect(dir: string): { pkgs: Pkg[]; isRoot: boolean } {
  const pkgs: Pkg[] = [];
  let isRoot = false;
  if (existsSync(join(dir, 'wp-includes/version.php')) && existsSync(join(dir, 'wp-content'))) {
    isRoot = true;
    const core = wpCore(dir);
    if (core) pkgs.push({ ecosystem: 'WordPress', name: 'wordpress', version: core, source: join(dir, 'wp-includes/version.php') });
    pkgs.push(...wpComponents(dir, 'plugins'), ...wpComponents(dir, 'themes'));
  }
  if (existsSync(join(dir, 'src/Eccube/Common/Constant.php')) || /"name"\s*:\s*"ec-cube\/ec-cube"/.test(head(join(dir, 'composer.json'), 2048))) {
    isRoot = true;
    const ver = eccubeCore(dir);
    if (ver) pkgs.push({ ecosystem: 'Packagist', name: 'ec-cube/ec-cube', version: ver, source: join(dir, 'composer.json') });
  }
  return { pkgs, isRoot };
}

export function collectApps(scanPaths: string[], skipDirs: string[], errors: CollectError[]): { packages: Pkg[]; roots: string[] } {
  const skip = new Set([...SKIP, ...skipDirs]);
  const packages: Pkg[] = [];
  const roots: string[] = [];
  const deadline = Date.now() + MAX_MS;
  let dirs = 0, stopped = false;
  const walk = (dir: string, depth: number) => {
    if (stopped || depth > MAX_DEPTH || roots.length >= MAX_APPS) return;
    if (++dirs > MAX_DIRS || Date.now() > deadline) { if (!stopped) { stopped = true; errors.push({ step: 'apps', message: `app scan stopped early after ${dirs} dirs` }); } return; }
    const d = detect(dir);
    if (d.isRoot) { roots.push(dir); packages.push(...d.pkgs); return; } // prune: do not descend into an app root
    let entries; try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (!e.isDirectory() || e.name.startsWith('.') || skip.has(e.name)) continue;
      walk(join(dir, e.name), depth + 1);
    }
  };
  for (const root of scanPaths) {
    try { if (existsSync(root) && statSync(root).isDirectory()) walk(root, 0); } catch { /* unreadable scan root */ }
  }
  return { packages, roots };
}
