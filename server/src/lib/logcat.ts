// Source → category, shared by the /logs page and the /api/logs endpoint. raw_logs is the only table with
// a `source` column, so these fragments use a bare `source` (no table alias) — the NOT form would break if
// prefixed. No overlap: access / audit / auth are distinct substrings.
export const CAT = {
  web: "source ~* 'access[_.]log'",
  auth: "source ~* 'auth\\.log|secure|sshd|sudo|fail2ban'",
  audit: "source ~* 'audit'",
  sys: "NOT (source ~* 'access[_.]log|auth\\.log|secure|sshd|sudo|fail2ban|audit')",
} as const;
export type Cat = keyof typeof CAT;
export const CAT_LABEL: Record<string, string> = { web: 'Web', auth: '認証', audit: '監査', sys: 'システム' };

// Client-safe mirror of the CAT regexes above, used to filter LIVE-tailed entries in the browser (the
// backlog is filtered server-side with CAT). Kept in lockstep with CAT — same patterns, same precedence.
const CAT_RE: { web: RegExp; auth: RegExp; audit: RegExp } = {
  web: /access[_.]log/i,
  auth: /auth\.log|secure|sshd|sudo|fail2ban/i,
  audit: /audit/i,
};
export function catOf(source: string): Cat {
  if (CAT_RE.web.test(source)) return 'web';
  if (CAT_RE.auth.test(source)) return 'auth';
  if (CAT_RE.audit.test(source)) return 'audit';
  return 'sys';
}
export function matchCat(cat: string | undefined, source: string): boolean {
  return !cat || !(cat in CAT) || catOf(source) === cat;
}
