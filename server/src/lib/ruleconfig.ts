// Tunable overrides for the built-in log rules (rules.ts), read from the rule_config table.
// The matcher's regex/test logic stays in code; this layer only tweaks enabled / severity / threshold /
// notify at evaluation time. An absent row (or a NULL column) means "use the code default", so with an
// empty table detection behaves exactly as the hardcoded RULES do.
import { q } from './db';

export type RuleSev = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type RuleNotify = 'web' | 'mail' | 'off';

export interface RuleOverride {
  enabled: boolean;
  severity: RuleSev | null;
  thresholdCount: number | null;
  windowMin: number | null;
  notify: RuleNotify | null;
}

interface Row {
  id: string;
  enabled: boolean;
  severity: string | null;
  threshold_count: number | null;
  window_min: number | null;
  notify: string | null;
}

const TTL_MS = 15_000;
let cache: Map<string, RuleOverride> | null = null;
let cachedAt = 0;

// Fail-open: on a DB error keep the last good cache, or fall back to an empty map (= all code defaults),
// so a transient problem never silences detection.
export async function getRuleOverrides(): Promise<Map<string, RuleOverride>> {
  if (cache && Date.now() - cachedAt < TTL_MS) return cache;
  try {
    const rows = await q<Row>(
      'SELECT id, enabled, severity, threshold_count, window_min, notify FROM rule_config WHERE is_builtin',
    );
    const m = new Map<string, RuleOverride>();
    for (const r of rows) {
      m.set(r.id, {
        enabled: r.enabled,
        severity: (r.severity as RuleSev | null) ?? null,
        thresholdCount: r.threshold_count,
        windowMin: r.window_min,
        notify: (r.notify as RuleNotify | null) ?? null,
      });
    }
    cache = m;
    cachedAt = Date.now();
  } catch {
    if (!cache) cache = new Map();
  }
  return cache;
}

// Called after a rule-config save so the next detection cycle (in any process) reloads immediately.
export function invalidateRuleCache(): void {
  cache = null;
  cachedAt = 0;
}
