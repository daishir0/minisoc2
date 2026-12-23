-- Per-rule tuning for log detection.
-- Two kinds of rows:
--   built-in override (is_builtin=true): the matcher's regex/test stays in code (rules.ts); only the
--     tunable fields here are applied at evaluation time. A NULL column means "inherit the code default",
--     so an empty table == today's behaviour, bit for bit.
--   custom data rule (is_builtin=false): a self-contained keyword/regex rule (no arbitrary code), evaluated
--     from pattern/source_re/mode. (Evaluation of custom rules is wired up with the rule-config UI.)
CREATE TABLE IF NOT EXISTS rule_config (
  id              text PRIMARY KEY,
  is_builtin      boolean NOT NULL DEFAULT false,
  enabled         boolean NOT NULL DEFAULT true,
  title           text,
  category        text,                 -- log | web | process | netconn
  severity        text,                 -- critical|high|medium|low|info ; NULL = inherit code default
  mode            text,                 -- firstseen | threshold | rate (custom rules)
  source_re       text,                 -- custom: source regex (matched against the log source)
  pattern         text,                 -- custom: message regex (named group "g" = grouping value)
  threshold_count int,                  -- NULL = inherit
  window_min      int,                  -- NULL = inherit
  notify          text,                 -- web | mail | off ; NULL = inherit code default (alert flag)
  updated_at      timestamptz NOT NULL DEFAULT now()
);
