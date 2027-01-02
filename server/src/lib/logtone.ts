// Colour cue for one raw log line, so the lines that need a look stand out in a long list.
//   web access lines → by HTTP status class (5xx err, 4xx warn, 3xx redir, 2xx ok)
//   anything else    → by wording: authentication failures (warn) and error-level words (err)
// `at`/`len` locate the text that decided it (the status code or the matched words) so the list can set it
// in bold; the row tint alone would carry the meaning by colour only.
export type LogTone = 'err' | 'warn' | 'redir' | 'ok';
export interface LogToneHit { tone: LogTone; at: number; len: number }

// `"GET / HTTP/1.1" 403 199` — the status is the first 3-digit field after the quoted request, followed by
// the byte count (or "-"). Matching on the shape (not the source name) also covers custom access-log paths
// and broken requests such as `"-" 400 0`.
const ACCESS = /" ([1-5]\d\d) (?:\d+|-)(?= |$)/;
const AUTH_FAIL = /Failed password|Failed publickey|authentication failure|Invalid user|FAILED LOGIN|incorrect password|not in the sudoers|maximum authentication attempts|res=failed/i;
// Whole words only: "error_log" and "0 errors" are not errors.
const ERR_WORD = /\b(?:Failed with result|error|fatal|panic|segfault|emerg|crit|critical|out of memory|oom-kill(?:er)?)\b/i;

export function logTone(message: string): LogToneHit | null {
  const a = ACCESS.exec(message);
  if (a) {
    const cls = a[1][0];
    const tone: LogTone | null = cls === '5' ? 'err' : cls === '4' ? 'warn' : cls === '3' ? 'redir' : cls === '2' ? 'ok' : null;
    return tone ? { tone, at: a.index + 2, len: 3 } : null;
  }
  const f = AUTH_FAIL.exec(message);
  if (f) return { tone: 'warn', at: f.index, len: f[0].length };
  const e = ERR_WORD.exec(message);
  if (e) return { tone: 'err', at: e.index, len: e[0].length };
  return null;
}
