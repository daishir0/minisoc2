import { join } from 'node:path';
import { readFileSync } from 'node:fs';

// Directory filled by `npm run agent:release` at the repository root. The path is resolved at runtime
// from an env var; turbopackIgnore stops the bundler from tracing the whole project because of it
// (the dynamic join would otherwise be flagged and fail the production build).
export function agentDistDir(): string {
  const p = process.env.AGENT_DIST_DIR || 'data/agent';
  return p.startsWith('/') ? p : join(/*turbopackIgnore: true*/ process.cwd(), p);
}

// The current signed release version the fleet should converge to, from the dist manifest. '' when no
// usable release is published yet (callers skip drift checks in that case).
export function latestAgentVersion(): string {
  try {
    const v = (JSON.parse(readFileSync(join(agentDistDir(), 'manifest.json'), 'utf8')) as { latest?: string }).latest ?? '';
    return /^\d+\.\d+\.\d+$/.test(v) ? v : '';
  } catch {
    return '';
  }
}

// True when semantic version `ver` (X.Y.Z) is older than `latest` (X.Y.Z). Non-semver inputs → false, so a
// pull-ssh host ('pull-ssh') or an unreported agent ('') is never flagged as behind.
export function agentVersionBehind(ver: string, latest: string): boolean {
  if (!/^\d+\.\d+\.\d+$/.test(ver) || !/^\d+\.\d+\.\d+$/.test(latest)) return false;
  const a = ver.split('.').map(Number);
  const b = latest.split('.').map(Number);
  for (let i = 0; i < 3; i++) { if (a[i] !== b[i]) return a[i] < b[i]; }
  return false;
}
