// Server-software inventory: the interpreters and web/DB programs themselves (php/python/apache/nginx/db …)
// with their version and, for PHP, the SAPI (how it runs — mod_php / php-fpm / cli). Reported as ecosystem
// 'runtime'; the server matches these by EOL / latest-release. Mirrors the pull-type @@RUNTIME@@ collection so
// agent and pull hosts behave the same. Generic/portable (no host specifics).
import type { CollectError, Pkg } from '../types.js';
import { run } from '../util.js';

// name (→ endoflife.date product, mapped server-side) → how to read its version.
const PROBES: [string, string, string[]][] = [
  ['php', 'php', ['--version']], ['python', 'python3', ['--version']], ['python', 'python', ['--version']],
  ['node', 'node', ['--version']], ['ruby', 'ruby', ['--version']], ['perl', 'perl', ['--version']],
  ['go', 'go', ['version']],
  ['apache', 'httpd', ['-v']], ['apache', 'apache2', ['-v']], ['nginx', 'nginx', ['-v']],
  ['mysql', 'mysql', ['--version']], ['mariadb', 'mariadb', ['--version']],
  ['postgresql', 'psql', ['--version']], ['redis', 'redis-server', ['--version']],
];

const verOf = (s: string): string => (s.match(/(\d+\.\d+(?:\.\d+)?)/) ?? [])[1] ?? '';

async function phpSapi(): Promise<string> {
  // mod_php wins if an Apache php module is loaded (that is the exposed web surface).
  for (const c of ['httpd', 'apachectl', 'apache2ctl']) {
    const m = await run(c, ['-M'], 8_000);
    if (m.ok && /php[0-9_]*_module/i.test(m.stdout)) return 'mod_php';
  }
  const fpm = (await run('sh', ['-c', 'command -v php-fpm || ls /usr/sbin/php-fpm* /usr/local/sbin/php-fpm* 2>/dev/null'], 5_000)).stdout.trim();
  return fpm ? 'php-fpm' : 'cli';
}

export async function collectSoftware(errors: CollectError[]): Promise<Pkg[]> {
  const out: Pkg[] = [];
  const seen = new Set<string>();
  try {
    for (const [name, cmd, args] of PROBES) {
      if (seen.has(name)) continue; // first successful probe per product wins (e.g. python3 before python)
      const r = await run(cmd, args, 8_000);
      if (!r.ok) continue;
      const v = verOf((r.stdout || r.stderr).split('\n')[0] || '');
      if (!v) continue;
      seen.add(name);
      out.push({ ecosystem: 'runtime', name, version: v, source: 'cli' });
    }
    const php = out.find((p) => p.name === 'php');
    if (php) php.source = await phpSapi(); // kind travels in `source` → server reads it as the PHP SAPI
  } catch (e) {
    errors.push({ step: 'software', message: e instanceof Error ? e.message : String(e) });
  }
  return out;
}
