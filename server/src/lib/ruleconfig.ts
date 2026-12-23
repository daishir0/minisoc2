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

// ---- UI support: merge the built-in rule metadata (code) with the stored overrides ----
import { RULES } from './rules';

export type RuleMode = 'firstseen' | 'threshold' | 'rate';
export interface RuleUi {
  id: string;
  title: string;
  category: 'log' | 'web';
  mode: RuleMode;
  enabled: boolean;
  severity: RuleSev;
  thresholdCount: number | null;
  windowMin: number | null;
  notify: RuleNotify;
  overridden: boolean; // an operator has changed it from the code default
  hits7: number;       // how many times it fired in the last 7 days (across hosts) — informs the mail toggle
  lastDay: string | null;
  def: { severity: RuleSev; thresholdCount: number | null; windowMin: number | null; notify: RuleNotify };
}

export function builtinDefaults(id: string): { severity: RuleSev; thresholdCount: number | null; windowMin: number | null; notify: RuleNotify; mode: RuleMode; category: 'log' | 'web'; title: string } | null {
  const r = RULES.find((x) => x.id === id);
  if (!r) return null;
  return {
    severity: r.severity as RuleSev,
    thresholdCount: r.threshold?.count ?? null,
    windowMin: r.threshold?.windowMin ?? null,
    notify: r.alert === false ? 'off' : 'web',
    mode: r.firstSeen ? 'firstseen' : r.threshold ? 'threshold' : 'rate',
    category: r.source ? 'web' : 'log',
    title: r.title,
  };
}

// Reads the raw rows fresh (no cache) so the settings screen always reflects the latest save.
export async function getRulesForUi(): Promise<RuleUi[]> {
  let rows = new Map<string, RuleOverride>();
  try {
    const r = await q<Row>('SELECT id, enabled, severity, threshold_count, window_min, notify FROM rule_config WHERE is_builtin');
    for (const x of r) rows.set(x.id, { enabled: x.enabled, severity: (x.severity as RuleSev | null) ?? null, thresholdCount: x.threshold_count, windowMin: x.window_min, notify: (x.notify as RuleNotify | null) ?? null });
  } catch { rows = new Map(); }
  // Recent firing frequency per rule (last 7 days), so the UI can show how noisy each rule is.
  const freq = new Map<string, { hits: number; lastDay: string | null }>();
  try {
    const f = await q<{ rule_id: string; hits: string; last_day: string | null }>(
      "SELECT rule_id, sum(hits)::text AS hits, max(day)::text AS last_day FROM log_rule_daily WHERE day > current_date - 7 GROUP BY rule_id");
    for (const x of f) freq.set(x.rule_id, { hits: Number(x.hits) || 0, lastDay: x.last_day });
  } catch { /* no frequency data */ }
  return RULES.map((r) => {
    const d = builtinDefaults(r.id)!;
    const o = rows.get(r.id);
    const fr = freq.get(r.id);
    return {
      hits7: fr?.hits ?? 0,
      lastDay: fr?.lastDay ?? null,
      id: r.id,
      title: r.title,
      category: d.category,
      mode: d.mode,
      enabled: o?.enabled ?? true,
      severity: (o?.severity ?? d.severity),
      thresholdCount: o?.thresholdCount ?? d.thresholdCount,
      windowMin: o?.windowMin ?? d.windowMin,
      notify: (o?.notify ?? d.notify),
      overridden: !!o,
      def: { severity: d.severity, thresholdCount: d.thresholdCount, windowMin: d.windowMin, notify: d.notify },
    };
  });
}
