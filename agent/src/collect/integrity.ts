// File-integrity scan. Walks the configured paths read-only and reports path/size/mtime for every file,
// plus a sha256 for the security-relevant subset (code/config/executables/keys). The server detects a
// change by SHA when present, else by size+mtime — the same rule as pull-type hosts, so both kinds of
// host behave identically (size+mtime is the cheap, full-coverage signal; SHA hardens the files that
// matter). A local cache avoids re-hashing files whose size+mtime are unchanged, keeping runs cheap.
import { createHash } from 'node:crypto';
import { closeSync, openSync, readdirSync, readFileSync, readSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';
import { DEFAULT_AIDE_PATHS, minisoc2Home, type AgentConfig } from '../config.js';
import type { CollectError, FileHash } from '../types.js';

const MAX_FILES = 60_000;
// A last-resort guard so a pathological tree cannot hang a run; after the first (uncached) scan the
// size+mtime cache makes steady-state runs cheap, so normal system paths complete well under these.
// Hitting the limit leaves the baseline incomplete, which the server surfaces as a coverage alert.
const MAX_TOTAL_BYTES = 24 * 1024 * 1024 * 1024; // ~24 GB of reads in one run
const MAX_FILE_BYTES = 500 * 1024 * 1024; // files larger than this are tracked by size+mtime only
const MAX_MS = 600_000; // 10 min cap (mostly only the first, uncached scan approaches this)

type CacheEntry = { s: number; m: number; h: string };

// Security-relevant files are content-hashed (SHA); everything else is tracked by size+mtime only.
// Matches the pull-type subset (code/config by extension) and adds what a local agent can see: the
// executable bit (system binaries/scripts have no extension) and sensitive config/secret paths & names.
const CODE_EXT = /\.(php|phtml|phar|conf|config|ini|cnf|sh|bash|zsh|py|pl|cgi|rb|sql|so|service|socket|timer|rules|key|pem|crt)$/i;
const SENS_NAME = /(?:^|\/)(?:authorized_keys|known_hosts|sudoers|crontab|shadow|passwd|group|id_[a-z0-9]+|\.htaccess)$/;
const SENS_DIR = /\/(?:bin|sbin|lib|lib64|libexec|etc|boot|sudoers\.d|cron\.d|cron\.daily|cron\.hourly|systemd)\//;
function shouldHash(full: string, mode: number): boolean {
  if (CODE_EXT.test(full) || SENS_NAME.test(full) || SENS_DIR.test(full)) return true;
  return (mode & 0o111) !== 0; // executable bit → binary/script
}

function loadCache(): Record<string, CacheEntry> {
  try {
    return JSON.parse(readFileSync(join(minisoc2Home(), 'integritystate.json'), 'utf8')) as Record<string, CacheEntry>;
  } catch {
    return {};
  }
}

function sha256File(path: string, size: number): string {
  if (size <= MAX_FILE_BYTES) return createHash('sha256').update(readFileSync(path)).digest('hex');
  // stream very large files in chunks so memory stays bounded
  const h = createHash('sha256');
  const fd = openSync(path, 'r');
  try {
    const buf = Buffer.alloc(1024 * 1024);
    let n: number;
    while ((n = readSync(fd, buf, 0, buf.length, null)) > 0) h.update(buf.subarray(0, n));
  } finally {
    closeSync(fd);
  }
  return h.digest('hex');
}

// Expand a single "*" in the last-but-one segment (e.g. /home/*/.ssh -> /home/alice/.ssh).
function expandGlob(pattern: string): string[] {
  const i = pattern.indexOf('*');
  if (i < 0) return [pattern];
  const head = pattern.slice(0, i).replace(/\/[^/]*$/, '');
  const afterStar = pattern.slice(i + 1).replace(/^[^/]*/, ''); // rest from the first "/" after "*"
  try {
    return readdirSync(head, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => join(head, d.name) + afterStar);
  } catch {
    return [];
  }
}

// Translate an exclude glob to an anchored RegExp over absolute paths. `**`(/) spans path segments,
// `*` stays within one segment, `?` is one non-"/" char. A trailing "(/.*)?" lets a matched directory
// prune its whole subtree. A leading "/" anchors to the path start; otherwise the tail may match.
function excludeGlobToRegExp(p: string): RegExp {
  let re = '';
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === '*') {
      if (p[i + 1] === '*') { i++; if (p[i + 1] === '/') { i++; re += '(?:.*/)?'; } else re += '.*'; }
      else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp((p.startsWith('/') ? '^' : '(?:^|.*/)') + re + '(?:/.*)?$');
}

export function fileIntegrity(cfg: AgentConfig, errors: CollectError[]): { files: FileHash[]; truncated: boolean } {
  const started = Date.now();
  const skip = new Set(cfg.skipDirs);
  // Exclude patterns (with ~ expanded, trailing "/" trimmed). Two forms, both pruning the matched path's
  // subtree during the walk:
  //   - plain path: exact match OR directory prefix (e.g. /var/www/app/cache, /etc/app/secret.env)
  //   - glob (contains * or ?): `*`=within one segment, `**`=across segments, `?`=one char
  //     (e.g. **/cache, *.log, /var/log/**/*.gz). A leading "/" anchors; otherwise it matches the tail.
  const rawEx = (cfg.aideExcludes ?? []).map((p) => p.replace(/^~(?=\/|$)/, homedir()).replace(/\/+$/, ''));
  const plainEx = rawEx.filter((e) => e && !/[*?]/.test(e));
  const globEx = rawEx.filter((e) => e && /[*?]/.test(e)).map(excludeGlobToRegExp);
  const excluded = (full: string) =>
    plainEx.some((e) => full === e || full.startsWith(e + '/')) || globEx.some((re) => re.test(full));
  const cache = loadCache();
  const next: Record<string, CacheEntry> = {};
  const out: FileHash[] = [];
  let bytes = 0;
  let truncated = false;
  const seenDir = new Set<string>(); // guard against symlink loops

  const walk = (dir: string) => {
    if (truncated) return;
    let entries: import('node:fs').Dirent[];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return; // unreadable directory: skipped silently (many default paths need root)
    }
    for (const e of entries) {
      if (out.length >= MAX_FILES || bytes >= MAX_TOTAL_BYTES || Date.now() - started > MAX_MS) {
        truncated = true;
        return;
      }
      const full = join(dir, e.name);
      if (excluded(full)) continue; // user-configured exclude (sub-directory or file)
      if (e.isSymbolicLink()) continue; // AIDE records link targets; we skip to avoid escaping the tree
      if (e.isDirectory()) {
        if (skip.has(e.name)) continue;
        let real: string;
        try {
          real = statSync(full).isDirectory() ? full : '';
        } catch {
          continue;
        }
        if (real && !seenDir.has(full)) {
          seenDir.add(full);
          walk(full);
        }
        continue;
      }
      if (!e.isFile()) continue;
      let st: ReturnType<typeof statSync>;
      try {
        st = statSync(full);
      } catch {
        continue;
      }
      const size = st.size;
      const mtime = Math.round(st.mtimeMs);
      let hash = '';
      if (shouldHash(full, st.mode)) {
        const cached = cache[full];
        if (cached && cached.s === size && cached.m === mtime && cached.h) {
          hash = cached.h;
        } else {
          try {
            hash = sha256File(full, size);
            bytes += size;
          } catch {
            continue; // unreadable file (e.g. not root): skipped
          }
        }
      }
      next[full] = { s: size, m: mtime, h: hash };
      out.push({ p: full, h: hash, s: size, m: mtime });
    }
  };

  const roots = [...new Set((cfg.aidePaths ?? DEFAULT_AIDE_PATHS).flatMap(expandGlob))];
  for (const r of roots) {
    try {
      const st = statSync(r);
      if (st.isDirectory()) walk(r);
      else if (st.isFile()) {
        const hash = shouldHash(r, st.mode) ? sha256File(r, st.size) : '';
        next[r] = { s: st.size, m: Math.round(st.mtimeMs), h: hash };
        out.push({ p: r, h: hash, s: st.size, m: Math.round(st.mtimeMs) });
      }
    } catch {
      /* missing root: skip */
    }
  }
  if (truncated) errors.push({ step: 'files', message: `integrity scan hit its budget (${out.length} files); baseline is partial this run` });
  try {
    writeFileSync(join(minisoc2Home(), 'integritystate.json'), JSON.stringify(next), { mode: 0o600 });
  } catch {
    /* cache is best effort */
  }
  return { files: out, truncated };
}
