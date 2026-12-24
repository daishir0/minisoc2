// Pull-type collection over read-only SSH, for hosts that cannot run the agent (shared hosting).
// One SSH call runs a read-only shell script; its delimited output is parsed into the same Report
// shape push agents send, then fed through the normal ingest/match pipeline. Nothing is ever
// written on the remote host and sudo is never used. Credentials are decrypted only in-process.
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { q, q1 } from './db';
import { decrypt } from './secrets';
import { ingestReport, type HostRow } from './ingest';
import { ingestLogs } from './logs';
import { getPolicy } from './settings';
import type { DiskInfo, LogEntry, Pkg, ProcInfo, Report } from './payload';

export interface PullTarget {
  host_id: string;
  ssh_host: string;
  ssh_port: number;
  ssh_user: string;
  auth: 'key' | 'password';
  secret_enc: string;
  passphrase_enc?: string; // optional passphrase for an encrypted PEM key
  scan_paths: string[];
  log_globs: string[];
  log_state: Record<string, number>;
  aide_paths: string[];
  aide_excludes: string[];
}

// Paths come from the admin; keep them to a safe charset so they cannot break out of the script.
// No spaces or shell metacharacters, so the paths are safe to use UNQUOTED in the remote script,
// which is required for "~" and "*" to expand (shared-hosting paths like ~/www, ~/log/*.gz).
export function safePath(p: string): boolean {
  return /^[A-Za-z0-9._/*~-]{1,512}$/.test(p) && !p.includes('..');
}

// Default file-integrity excludes pre-filled on a new pull host (editable in 設定). On top of the built-in
// node_modules/.git/vendor prune, these drop high-churn generated dirs (framework caches, sessions, logs,
// tmp) that otherwise flood the diff with noise. Generic/portable (EC-CUBE var/cache, WordPress cache, …).
export const DEFAULT_AIDE_EXCLUDES = ['**/cache', '**/var/cache', '**/sessions', '**/var/log', '**/tmp', '**/.cache'];

const LOCK_MAX = 400;              // lockfiles
const FILE_MAX = 4 * 1024 * 1024;  // bytes per lockfile
const LOG_CHUNK = 8 * 1024 * 1024; // bytes read per log file per poll
const LOG_AGE_DAYS = 3;            // only read logs modified within this many days (shared hosts keep a year of dailies)
const LOG_BUDGET = 32 * 1024 * 1024; // total decompressed log bytes per poll
const AIDE_FILE_MAX_DEFAULT = 8000; // fallback max files hashed for the integrity scan per poll

function buildScript(t: PullTarget, aideCap: number = AIDE_FILE_MAX_DEFAULT): string {
  const scan = t.scan_paths.filter(safePath);
  const logs = t.log_globs.filter(safePath);
  const findLocks = scan.length
    ? `find ${scan.join(' ')} -maxdepth 6 \\( -name composer.lock -o -name package-lock.json -o -name requirements.txt -o -name 'requirements-*.txt' \\) -type f 2>/dev/null | head -n ${LOCK_MAX}`
    : 'true';
  // Directories holding a project marker become candidate projects even without a lockfile. Prune
  // node_modules/vendor/.git so markers inside dependencies do not explode the candidate list.
  const findProj = scan.length
    ? `find ${scan.join(' ')} \\( -name node_modules -o -name vendor -o -name .git \\) -prune -o -type f \\( -name package.json -o -name composer.json -o -name go.mod -o -name Cargo.toml -o -name Gemfile -o -name pyproject.toml -o -name pom.xml -o -name build.gradle -o -name composer.lock -o -name package-lock.json -o -name 'requirements*.txt' \\) -print 2>/dev/null | sed 's#/[^/]*$##' | sort -u | head -n 500`
    : 'true';
  // Rotated .gz files (daily on shared hosting) are decompressed and ingested once each; plain files
  // are read incrementally from the stored byte offset. Only files modified within LOG_AGE_DAYS are
  // read, and a per-poll byte budget bounds the work (a shared host may keep ~a year of daily logs).
  const logBlocks = logs.map((g) => `for f in ${g}; do [ -f "$f" ] || continue; sz=$(_sz "$f"); age=$(( (NOW - $(_mt "$f")) / 86400 )); [ "$age" -gt ${LOG_AGE_DAYS} ] && continue; prev=$(getoff "$f"); printf '@@LOG %s %s@@\\n' "$f" "$sz"; if [ "$TOT" -lt ${LOG_BUDGET} ]; then case "$f" in *.gz) if [ "$prev" -eq 0 ] && [ "$sz" -gt 0 ]; then zcat "$f" 2>/dev/null | head -c ${LOG_CHUNK} | _b64; TOT=$((TOT+sz)); fi ;; *) if [ "$sz" -lt "$prev" ]; then prev=0; fi; if [ "$sz" -gt "$prev" ]; then tail -c +$((prev+1)) "$f" 2>/dev/null | head -c ${LOG_CHUNK} | _b64; TOT=$((TOT+sz-prev)); fi ;; esac; fi; printf '\\n@@ENDLOG@@\\n'; done`).join('\n');
  const offs = Object.entries(t.log_state).filter(([p]) => safePath(p)).map(([p, n]) => `${p}\t${n}`).join('\n');
  // File integrity under the configured directories (read-only), pruning excludes and dependency dirs.
  // Change detection is by size+mtime (a cheap `stat` over EVERY file — seconds even for tens of thousands
  // of files/GBs, since no content is read), which scales to large web trees where full-content hashing can
  // never finish inside the SSH timeout. Content SHA is computed only for a bounded subset of server-side
  // CODE/config files (php/sh/conf …), so an edit that preserves size+mtime is still caught on those.
  const aidePaths = t.aide_paths.filter(safePath);
  const aideExcl = t.aide_excludes.filter(safePath);
  // safePath forbids quotes/spaces/shell metachars (only [A-Za-z0-9._/*~-]), so single-quoting the
  // argument is injection-safe AND stops the remote shell from glob-expanding it — `find -path` then does
  // the globbing itself (`*`/`?` wildcards, `*` spanning "/"). Match the path exactly and prune its whole
  // subtree; this also supports glob excludes like **/cache or /var/log/**/*.gz.
  const q1 = (s: string) => `'${s}'`;
  const prune = ['-name node_modules', '-name .git', '-name vendor',
    ...aideExcl.flatMap((e) => [`-path ${q1(e)}`, `-path ${q1(e + '/*')}`])].join(' -o ');
  const findBase = `find ${aidePaths.join(' ')} \\( ${prune} \\) -prune -o -type f`;
  // stat every file → "<size> <mtime> <path>" (GNU `-c` vs BSD `-f`, detected once). Full coverage, no cap.
  const statAll = aidePaths.length
    ? `if stat -f '%z' . >/dev/null 2>&1; then ${findBase} -print 2>/dev/null | tr '\\n' '\\0' | xargs -0 stat -f '%z %m %N' 2>/dev/null; else ${findBase} -print 2>/dev/null | tr '\\n' '\\0' | xargs -0 stat -c '%s %Y %n' 2>/dev/null; fi`
    : 'true';
  // SHA only the server-side code/config subset (bounded by aideCap), batched for speed.
  const CODE = ['*.php', '*.phtml', '*.phar', '.htaccess', '*.conf', '*.config', '*.ini', '*.cnf', '*.sh', '*.bash', '*.py', '*.pl', '*.cgi', '*.rb', '*.sql', '*.so', '*.key', '*.pem', '*.crt']
    .map((n) => `-name ${q1(n)}`).join(' -o ');
  const shaSubset = aidePaths.length
    ? `${findBase} \\( ${CODE} \\) -print 2>/dev/null | head -n ${aideCap} | _shabatch`
    : 'true';
  return `#!/bin/sh
set -u
# Portable helpers (GNU coreutils on AL2023/Ubuntu, BSD tools on FreeBSD/Sakura).
_sz() { stat -c %s "$1" 2>/dev/null || stat -f %z "$1" 2>/dev/null || echo 0; }
_mt() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null || echo 0; }
_b64() { if command -v base64 >/dev/null 2>&1; then base64; else openssl base64 -A 2>/dev/null; fi | tr -d '\\n'; }
_shaf() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" 2>/dev/null; else openssl dgst -sha256 "$1" 2>/dev/null; fi | grep -oE '[0-9a-f]{64}' | head -1; }
# Hash many files read from stdin (one path per line) → lines of "<sha256> <path>". Batched sha256sum
# (one process for many files) when available, else a per-file openssl fallback. Far faster than one
# process per file, so large integrity scans complete within the SSH timeout.
_shabatch() {
  if command -v sha256sum >/dev/null 2>&1; then
    tr '\\n' '\\0' | xargs -0 sha256sum 2>/dev/null
  elif command -v shasum >/dev/null 2>&1; then
    tr '\\n' '\\0' | xargs -0 shasum -a 256 2>/dev/null
  elif command -v sha256 >/dev/null 2>&1; then
    tr '\\n' '\\0' | xargs -0 sha256 -r 2>/dev/null
  else
    while IFS= read -r f; do [ -n "$f" ] && printf '%s %s\\n' "$(openssl dgst -sha256 "$f" 2>/dev/null | grep -oE '[0-9a-f]{64}' | head -1)" "$f"; done
  fi
}
_shas() { if command -v sha256sum >/dev/null 2>&1; then sha256sum 2>/dev/null; else openssl dgst -sha256 2>/dev/null; fi | grep -oE '[0-9a-f]{64}' | head -1; }
getoff() { awk -F'\\t' -v k="$1" '$1==k{print $2; f=1} END{if(!f)print 0}' <<EOF2
${offs}
EOF2
}
echo '@@HOME@@'; printf '%s\\n' "$HOME"
echo '@@OSREL@@'; cat /etc/os-release 2>/dev/null; uname -srm 2>/dev/null
echo '@@RUNTIME@@'
for c in php python3 python node nodejs ruby perl composer; do v=$(command -v "$c" 2>/dev/null) && printf '%s\\t%s\\n' "$c" "$("$c" --version 2>&1 | head -n1)"; done
# Server software: web servers / databases (version via -v/-V/--version). The name maps to an endoflife.date product.
for probe in "apache:httpd -v" "apache:apache2 -v" "nginx:nginx -v" "mysql:mysql --version" "mariadb:mariadb --version" "postgresql:psql --version" "redis:redis-server --version"; do
  nm=\${probe%%:*}; set -- \${probe#*:}; command -v "\$1" >/dev/null 2>&1 && { o=$("\$@" 2>&1 | head -n1); [ -n "\$o" ] && printf '%s\\t%s\\n' "\$nm" "\$o"; }
done
# PHP SAPI kind (how PHP runs — the attack surface differs): mod_php (Apache module) / php-fpm / cli.
if command -v php >/dev/null 2>&1; then
  sapi=cli
  { command -v php-fpm >/dev/null 2>&1 || ls /usr/sbin/php-fpm* /usr/local/sbin/php-fpm* >/dev/null 2>&1; } && sapi=php-fpm
  { httpd -M 2>/dev/null; apachectl -M 2>/dev/null; apache2ctl -M 2>/dev/null; } | grep -qi 'php[0-9_]*_module' && sapi=mod_php
  printf 'php-sapi\\t%s\\n' "\$sapi"
fi
echo '@@PKG@@'
if command -v rpm >/dev/null 2>&1; then rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n' 2>/dev/null;
elif command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='\${Package}\\t\${Version}\\n' 2>/dev/null;
elif command -v apk >/dev/null 2>&1; then apk info -v 2>/dev/null; fi
echo '@@PORTS@@'; (ss -tlnH 2>/dev/null || netstat -an 2>/dev/null | grep -i listen) | head -n 200
# Headered form works on both Linux (procps) and FreeBSD 11+ (sakura); the header line is dropped at parse
# time (non-numeric PID). FreeBSD's "-o key=" suppression is unreliable, so keep the header and skip it.
echo '@@DISK@@'; (df -kPT 2>/dev/null || df -k 2>/dev/null) | head -n 100
echo '@@PROC@@'; ps -axww -o pid,ppid,user,pcpu,rss,vsz,stat,etime,args 2>/dev/null | head -n 2000
echo '@@CONNS@@'; (netstat -an 2>/dev/null | grep -i estab || sockstat -4c 2>/dev/null) | head -n 300
echo '@@SSHKEY@@'; for f in /etc/ssh/ssh_host_*_key.pub; do [ -f "$f" ] && ssh-keygen -lf "$f" 2>/dev/null; done
echo '@@HASH@@'
for f in "$HOME/.ssh/authorized_keys" "$HOME/.ssh/known_hosts" "$HOME/.ssh/config"; do [ -f "$f" ] && printf '%s %s\\n' "$(_shaf "$f")" "$f"; done
cr=$(crontab -l 2>/dev/null | _shas); [ -n "$cr" ] && printf '%s crontab\\n' "$cr"
echo '@@AIDESTAT@@'
${statAll}
echo '@@AIDEHASH@@'
${shaSubset}
echo '@@LOCKS@@'
${findLocks} | while read -r f; do sz=$(_sz "$f"); [ "$sz" -gt ${FILE_MAX} ] && continue; printf '@@LOCK %s %s@@\\n' "$f" "$sz"; _b64 < "$f"; printf '\\n@@ENDLOCK@@\\n'; done
_PROJ=$(${findProj})
echo '@@PROJDIRS@@'
printf '%s\\n' "$_PROJ"
echo '@@PROJNODE@@'
printf '%s\\n' "$_PROJ" | while read -r d; do [ -n "$d" ] || continue;
  eng=$(grep -o '"node"[[:space:]]*:[[:space:]]*"[^"]*"' "$d/package.json" 2>/dev/null | head -n1 | sed 's/.*"\\([^"]*\\)"$/\\1/');
  [ -n "$eng" ] && printf 'ENG\\t%s\\t%s\\n' "$d" "$eng";
  [ -f "$d/.nvmrc" ] && printf 'NVMRC\\t%s\\t%s\\n' "$d" "$(head -n1 "$d/.nvmrc" 2>/dev/null)";
  [ -f "$d/.node-version" ] && printf 'NODEV\\t%s\\t%s\\n' "$d" "$(head -n1 "$d/.node-version" 2>/dev/null)";
done
echo '@@APPS@@'
for base in ${scan.join(' ')}; do
  find "$base" -maxdepth 6 -path '*/wp-includes/version.php' -type f 2>/dev/null | head -n 20 | while read -r vf; do
    root=$(dirname "$(dirname "$vf")")
    ver=$(grep -m1 "wp_version =" "$vf" 2>/dev/null | sed "s/.*=[ ]*'\\([^']*\\)'.*/\\1/")
    printf 'WPCORE\\t%s\\t%s\\n' "$root" "$ver"
    for p in "$root"/wp-content/plugins/*/; do [ -d "$p" ] || continue; slug=$(basename "$p"); pv=$(grep -him1 '^[ *]*Version:' "$p"*.php 2>/dev/null | head -n1 | sed 's/.*[Vv]ersion:[ ]*//'); [ -n "$pv" ] && printf 'WPPLUG\\t%s\\t%s\\t%s\\n' "$root" "$slug" "$pv"; done
    for th in "$root"/wp-content/themes/*/; do [ -d "$th" ] || continue; slug=$(basename "$th"); tv=$(grep -im1 '^Version:' "$th/style.css" 2>/dev/null | sed 's/[Vv]ersion:[ ]*//'); [ -n "$tv" ] && printf 'WPTHEME\\t%s\\t%s\\t%s\\n' "$root" "$slug" "$tv"; done
  done
  find "$base" -maxdepth 8 -path '*/src/Eccube/Common/Constant.php' -type f 2>/dev/null | head -n 10 | while read -r cf; do
    root=$(echo "$cf" | sed 's#/src/Eccube/Common/Constant.php##')
    ver=$(grep -m1 'const VERSION' "$cf" 2>/dev/null | sed "s/.*'\\([^']*\\)'.*/\\1/")
    [ -n "$ver" ] && printf 'ECCUBE\\t%s\\t%s\\n' "$root" "$ver"
  done
done
echo '@@LOGS@@'
NOW=$(date +%s); TOT=0
${logBlocks}
echo '@@DONE@@'
`;
}

function runRemote(t: PullTarget, script: string, timeoutMs = 180_000, onStep?: OnPullStep): Promise<{ code: number; stdout: string; stderr: string }> {
  const step: OnPullStep = onStep ?? (() => {});
  return new Promise((resolve) => {
    const dir = mkdtempSync(join(tmpdir(), 'minisoc2-pull-'));
    const known = join(dir, 'known_hosts');
    // BatchMode=yes is only for key auth (it disables the password/keyboard-interactive prompt that
    // sshpass answers, so it must NOT be set for password auth).
    const opts = ['-o', 'StrictHostKeyChecking=accept-new', '-o', `UserKnownHostsFile=${known}`,
      '-o', 'ConnectTimeout=20', '-o', 'ServerAliveInterval=10', '-p', String(t.ssh_port)];
    let cmd = 'ssh';
    let args: string[];
    const env = { ...process.env };
    if (t.auth === 'key') {
      const key = join(dir, 'id');
      writeFileSync(key, decrypt(t.secret_enc).replace(/\s+$/, '') + '\n', { mode: 0o600 });
      // Encrypted PEM: strip the passphrase to an ephemeral unencrypted copy so ssh can use it with
      // BatchMode (no interactive prompt). The temp dir (incl. any .old backup) is deleted after the poll.
      const pass = t.passphrase_enc ? decrypt(t.passphrase_enc) : '';
      if (pass) spawnSync('ssh-keygen', ['-p', '-P', pass, '-N', '', '-f', key], { encoding: 'utf8' });
      args = [...opts, '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-i', key, `${t.ssh_user}@${t.ssh_host}`, 'sh', '-s'];
    } else {
      cmd = 'sshpass';
      env.SSHPASS = decrypt(t.secret_enc);
      args = ['-e', 'ssh', ...opts, '-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password,keyboard-interactive',
        `${t.ssh_user}@${t.ssh_host}`, 'sh', '-s'];
    }
    step({ step: 'connect', status: 'run', detail: `SSH接続中 … ${t.ssh_host}:${t.ssh_port}` });
    const p = spawn(cmd, args, { env });
    let stdout = '', stderr = '', settled = false, remoteStarted = false;
    const killer = setTimeout(() => { try { p.kill('SIGKILL'); } catch { /* */ } }, timeoutMs);
    const finish = (code: number, errExtra = '') => {
      if (settled) return; settled = true;
      clearTimeout(killer);
      rmSync(dir, { recursive: true, force: true });
      resolve({ code, stdout, stderr: (errExtra + stderr).slice(0, 2000) });
    };
    // A spawn failure (e.g. sshpass/ssh not installed → ENOENT) emits 'error', not 'close'. Without this the
    // promise would never resolve and the connection test would hang forever (and throw uncaughtException).
    p.on('error', (e) => { step({ step: 'connect', status: 'error', detail: `${cmd} を起動できません` }); finish(1, `${cmd} を起動できません（${(e as NodeJS.ErrnoException).code === 'ENOENT' ? `${cmd} が未インストールの可能性` : e.message}）。`); });
    p.stdout.on('data', (d) => {
      stdout += d;
      if (!remoteStarted) { remoteStarted = true; step({ step: 'connect', status: 'ok' }); step({ step: 'remote', status: 'run', detail: 'リモートで収集中 … 応答受信中' }); }
    });
    p.stderr.on('data', (d) => (stderr += d));
    p.on('close', (code) => {
      const okRemote = (code ?? 1) === 0 || stdout.includes('@@DONE@@');
      if (remoteStarted) step({ step: 'remote', status: okRemote ? 'ok' : 'error', detail: `応答 ${(stdout.length / 1024).toFixed(1)}KB 受信` });
      else step({ step: 'connect', status: 'error', detail: '接続/応答がありません' });
      finish(code ?? 1);
    });
    try { p.stdin.end(script); } catch { /* stdin may be gone if spawn failed */ }
  });
}

// ---- parsing ----
// Only the top-level section headers terminate a section. The LOCKS/LOGS payloads contain their own
// @@LOCK …@@ / @@ENDLOCK@@ (and @@LOG …@@ / @@ENDLOG@@) markers, which must NOT be treated as the
// next section, or the section would be cut off at its first block.
const SECTION_RE = /@@(?:HOME|OSREL|RUNTIME|PKG|PORTS|PROC|CONNS|SSHKEY|HASH|AIDESTAT|AIDEHASH|LOCKS|PROJDIRS|PROJNODE|LOGS|DONE)@@/;
function section(out: string, name: string): string {
  const start = out.indexOf(`@@${name}@@`);
  if (start < 0) return '';
  const from = start + name.length + 4;
  const rest = out.slice(from);
  const next = rest.search(SECTION_RE);
  return (next < 0 ? rest : rest.slice(0, next)).replace(/^\n/, '');
}

function parsePackages(pkgText: string, runtimeText: string): Pkg[] {
  const out: Pkg[] = [];
  for (const line of pkgText.split('\n')) {
    const [name, version] = line.split('\t');
    if (name && version) out.push({ ecosystem: 'rpm', name: name.trim(), version: version.trim(), source: 'rpm' });
  }
  // Server-software versions (php/python/apache/nginx/db …): the interpreter/middleware itself. Matched by
  // EOL/latest (runtime.ts). For PHP we also capture the SAPI (how it runs) in `source`, since the attack
  // surface differs (mod_php vs php-fpm vs cli).
  let phpSapi = '';
  for (const line of runtimeText.split('\n')) {
    const [name, ver] = line.split('\t');
    if (!name || !ver) continue;
    if (name.trim() === 'php-sapi') { phpSapi = ver.trim(); continue; }
    const m = ver.match(/(\d+\.\d+(?:\.\d+)?)/);
    if (m) out.push({ ecosystem: 'runtime', name: name.trim(), version: m[1], source: 'cli' });
  }
  if (phpSapi) { const php = out.find((p) => p.ecosystem === 'runtime' && p.name === 'php'); if (php) php.source = phpSapi; }
  return out;
}

export function parseComposer(text: string, path: string): Pkg[] {
  try {
    const j = JSON.parse(text) as { packages?: { name: string; version: string }[]; 'packages-dev'?: { name: string; version: string }[] };
    return [...(j.packages ?? []), ...(j['packages-dev'] ?? [])]
      .filter((p) => p.name && p.version)
      .map((p) => ({ ecosystem: 'Packagist', name: p.name, version: String(p.version).replace(/^v/, ''), source: path }));
  } catch { return []; }
}
function parseNpmLock(text: string, path: string): Pkg[] {
  try {
    const j = JSON.parse(text) as { packages?: Record<string, { version?: string }> };
    const out: Pkg[] = [];
    for (const [k, v] of Object.entries(j.packages ?? {})) {
      const name = k.replace(/^.*node_modules\//, '');
      if (name && v.version) out.push({ ecosystem: 'npm', name, version: v.version, source: path });
    }
    return out;
  } catch { return []; }
}
export function parseRequirements(text: string, path: string): Pkg[] {
  const out: Pkg[] = [];
  for (const raw of text.split('\n')) {
    const line = raw.split('#')[0].trim();
    const m = line.match(/^([A-Za-z0-9._-]+)\s*==\s*([A-Za-z0-9._!+-]+)$/);
    if (m) out.push({ ecosystem: 'PyPI', name: m[1], version: m[2], source: path });
  }
  return out;
}

function parseBlocks(logsSection: string, marker: 'LOCK' | 'LOG'): { path: string; size: number; data: Buffer }[] {
  const out: { path: string; size: number; data: Buffer }[] = [];
  const re = new RegExp(`@@${marker} (.+?) (\\d+)@@\\n([\\s\\S]*?)\\n@@END${marker}@@`, 'g');
  let m: RegExpExecArray | null;
  while ((m = re.exec(logsSection))) {
    out.push({ path: m[1], size: Number(m[2]), data: Buffer.from(m[3].replace(/\s/g, ''), 'base64') });
  }
  return out;
}

// Parse the @@PROC@@ ps output (8 single-token fields then the full command). Pull hosts are unprivileged
// over SSH, so exe/deleted are not available (no /proc readlink) — cmd-based detection still applies.
export function parseProc(text: string): ProcInfo[] {
  const out: ProcInfo[] = [];
  for (const line of text.split('\n')) {
    const t = line.trim().split(/\s+/);
    if (t.length < 9) continue;
    const pid = Number(t[0]) || 0;
    if (!pid) continue;
    out.push({
      pid, ppid: Number(t[1]) || 0, user: t[2].slice(0, 32),
      cpu: Number(t[3]) || 0, rss: Number(t[4]) || 0, vsz: Number(t[5]) || 0,
      stat: t[6].slice(0, 8), etime: t[7], cmd: t.slice(8).join(' ').slice(0, 1024),
    });
    if (out.length >= 4000) break;
  }
  return out;
}

// Parse @@CONNS@@ — either `netstat -an | grep ESTAB` or `sockstat -4c`. Remote endpoint only (no pid on
// shared hosts). netstat foreign addr is "ip.port" (FreeBSD/BSD) or "ip:port"; sockstat has it as a column.
export function parseConns(text: string): { raddr: string; rport: number }[] {
  const out: { raddr: string; rport: number }[] = [];
  const seen = new Set<string>();
  const push = (ip: string, port: number) => {
    if (!ip || /^(0\.0\.0\.0|127\.|\*|::1?$)/.test(ip)) return;
    const k = `${ip}:${port}`; if (seen.has(k)) return; seen.add(k);
    out.push({ raddr: ip, rport: port });
  };
  for (const line of text.split('\n')) {
    // The foreign (remote) endpoint is the LAST ip.port / ip:port on the line for both netstat and sockstat.
    const m = [...line.matchAll(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})[.:](\d{1,5})\b/g)];
    if (m.length >= 2) { const last = m[m.length - 1]; push(last[1], Number(last[2])); } // need both local+foreign
    if (out.length >= 300) break;
  }
  return out;
}

// Parse `ssh-keygen -lf` lines: "<bits> SHA256:… <comment> (<ALGO>)". Shared hosting exposes the provider's
// host keys; still worth inventorying. file is unknown from -lf output, so the algo labels the row.
export function parseSshKeys(text: string): { file: string; algo: string; bits: number }[] {
  const out: { file: string; algo: string; bits: number }[] = [];
  for (const line of text.split('\n')) {
    const m = line.match(/^(\d+)\s+\S+\s+.*\((\w+)\)\s*$/);
    if (m) out.push({ file: `ssh_host_${m[2].toLowerCase()}_key`, algo: m[2], bits: Number(m[1]) });
  }
  return out;
}

// Parse @@DISK@@ (df -kPT, or df -k without the Type column). One entry per real filesystem; pseudo/
// virtual mounts are dropped so the storage dashboard only shows storage that can fill up.
const PULL_SKIP_FSTYPE = /^(tmpfs|devtmpfs|devfs|proc|procfs|sysfs|cgroup2?|overlay|squashfs|ramfs|autofs|mqueue|debugfs|tracefs|securityfs|pstore|bpf|configfs|fusectl|nsfs|binfmt_misc|efivarfs)$/i;
const PULL_SKIP_MOUNT = /^\/(proc|sys|dev|run)(\/|$)/;
export function parseDisk(text: string): DiskInfo[] {
  const lines = text.split('\n').map((l) => l.trim()).filter(Boolean);
  if (!lines.length) return [];
  const header = /^(Filesystem|Device)\b/i.test(lines[0]) ? lines.shift()! : '';
  const hasType = /\bType\b/i.test(header); // df -kPT prints a Type column second; df -k does not
  const out: DiskInfo[] = [];
  const seen = new Set<string>();
  for (const line of lines) {
    const t = line.split(/\s+/);
    const need = hasType ? 7 : 6;
    if (t.length < need) continue;
    const mount = t[t.length - 1];
    const fstype = hasType ? t[1] : '';
    const base = hasType ? 2 : 1; // index of 1K-blocks (total)
    const total = Number(t[base]) || 0;
    const used = Number(t[base + 1]) || 0;
    const avail = Number(t[base + 2]) || 0;
    if (!total || !mount.startsWith('/')) continue;
    if (fstype && PULL_SKIP_FSTYPE.test(fstype)) continue;
    if (PULL_SKIP_MOUNT.test(mount)) continue;
    if (seen.has(mount)) continue;
    seen.add(mount);
    out.push({ mount, fstype: fstype.slice(0, 32), totalKb: total, usedKb: used, availKb: avail });
    if (out.length >= 64) break;
  }
  return out.sort((a, b) => b.totalKb - a.totalKb);
}

// Parse @@APPS@@ — application-core fingerprints (WordPress core/plugins/themes, EC-CUBE core) emitted as
// TSV. Returns synthetic packages (same shape as lockfile packages) plus the app roots (so they register as
// systems and the packages map to them). Mirrors agent/src/collect/apps.ts.
export function parseApps(text: string): { packages: Pkg[]; roots: string[] } {
  const packages: Pkg[] = [];
  const roots = new Set<string>();
  const clean = (v: string) => (v || '').trim().replace(/^v/, '').match(/[0-9][0-9A-Za-z.\-+_]*/)?.[0] ?? '';
  for (const line of text.split('\n')) {
    const t = line.split('\t');
    const kind = t[0];
    if (kind === 'WPCORE' && t[1]) { roots.add(t[1]); const v = clean(t[2] ?? ''); if (v) packages.push({ ecosystem: 'WordPress', name: 'wordpress', version: v, source: `${t[1]}/wp-includes/version.php` }); }
    else if (kind === 'WPPLUG' && t[1] && t[2]) { roots.add(t[1]); const v = clean(t[3] ?? ''); if (v) packages.push({ ecosystem: 'WordPress:plugin', name: t[2].slice(0, 128), version: v, source: `${t[1]}/wp-content/plugins/${t[2]}` }); }
    else if (kind === 'WPTHEME' && t[1] && t[2]) { roots.add(t[1]); const v = clean(t[3] ?? ''); if (v) packages.push({ ecosystem: 'WordPress:theme', name: t[2].slice(0, 128), version: v, source: `${t[1]}/wp-content/themes/${t[2]}` }); }
    else if (kind === 'ECCUBE' && t[1]) { roots.add(t[1]); const v = clean(t[2] ?? ''); if (v) packages.push({ ecosystem: 'Packagist', name: 'ec-cube/ec-cube', version: v, source: `${t[1]}/composer.json` }); }
  }
  return { packages, roots: [...roots] };
}

export function parsePorts(text: string): { proto: 'tcp' | 'tcp6'; addr: string; port: number }[] {
  const out: { proto: 'tcp' | 'tcp6'; addr: string; port: number }[] = [];
  for (const line of text.split('\n')) {
    const m = line.match(/(\S+):(\d+)\s+\S*\s*(?:LISTEN|$)/) || line.match(/LISTEN.*?(\S+):(\d+)/);
    const addrPort = line.match(/(?:^|\s)([0-9.]+|\[[0-9a-fA-F:]+\]|\*):(\d+)\s/);
    const use = addrPort || m;
    if (!use) continue;
    const addr = use[1].replace(/^\[|\]$/g, '').replace(/^\*$/, '0.0.0.0');
    const port = Number(use[2]);
    if (port > 0 && port < 65536) out.push({ proto: addr.includes(':') ? 'tcp6' : 'tcp', addr, port });
  }
  return out;
}

// Live-progress callback for the connection test (SSE). Steps: prepare / connect / remote / parse / ingest
// / logs / done. status: run (in progress) | ok | error. Optional — the worker calls pollPull with none.
export type PullStep = { step: string; status: 'run' | 'ok' | 'error'; detail?: string };
export type OnPullStep = (s: PullStep) => void;

// Lightweight, ps-only SSH poll for the /processes live view on pull hosts. Unlike pollPull (a full, ~15s
// inventory), this fetches just the current process list + memory, so it can run every few seconds while a
// viewer is watching. ps is a live reading (not log-lagged), so pull hosts CAN be monitored near-live this
// way. Read-only; nothing is written on the remote.
export interface LiveProcFrame { scannedAt: string; sys: { memUsedKb: number; memTotalKb: number; swapUsedKb: number; swapTotalKb: number; ncpu: number } | null; procs: { pid: number; ppid: number; user: string; cpu: number; rss: number; cmd: string; etime?: string; exe?: string | null; deleted?: boolean }[] }
export async function pullProcsLive(hostId: string): Promise<LiveProcFrame | null> {
  const t = await q1<PullTarget>('SELECT * FROM pull_targets WHERE host_id=$1', [hostId]);
  if (!t) return null;
  const script = "echo @@P@@; ps -axww -o pid,ppid,user,pcpu,rss,vsz,stat,etime,args 2>/dev/null | head -n 2000; echo @@M@@; cat /proc/meminfo 2>/dev/null | grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):'; echo @@C@@; nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null";
  const res = await runRemote(t, script, 12_000);
  if (!res.stdout.includes('@@P@@')) return null;
  const pSec = res.stdout.split('@@M@@')[0].split('@@P@@')[1] ?? '';
  const mSec = (res.stdout.split('@@M@@')[1] ?? '').split('@@C@@')[0] ?? '';
  const cSec = (res.stdout.split('@@C@@')[1] ?? '').trim();
  const procs = parseProc(pSec).map((p) => ({ pid: p.pid, ppid: p.ppid, user: p.user, cpu: p.cpu, rss: p.rss, cmd: p.cmd, etime: p.etime }));
  const mem: Record<string, number> = {};
  for (const line of mSec.split('\n')) { const m = line.match(/^(\w+):\s*(\d+)/); if (m) mem[m[1]] = Number(m[2]); }
  const ncpu = Number(cSec.split('\n')[0]) || 0;
  const sys = mem.MemTotal
    ? { memTotalKb: mem.MemTotal, memUsedKb: mem.MemTotal - (mem.MemAvailable ?? 0), swapTotalKb: mem.SwapTotal ?? 0, swapUsedKb: (mem.SwapTotal ?? 0) - (mem.SwapFree ?? 0), ncpu }
    : null;
  return { scannedAt: new Date().toISOString(), sys, procs };
}

// Background (viewing-independent) process collection for a pull host: SSH-sample ps and PERSIST it to
// host_proc / host_sys so the normal procscan detection evaluates fresh data. This is what keeps pull-host
// threat detection continuous (reverse-shell / webshell / miner / parent-child …) rather than only hourly.
// Lighter than pollPull (ps only), so it can run every few minutes.
// Open a long-lived SSH session (ONE login) running the given remote command, for streaming collection.
// Reuses the same auth setup as runRemote; the caller owns the child's lifecycle and must call cleanup()
// when the session ends (removes the ephemeral key/known_hosts temp dir).
export function spawnSshSession(t: PullTarget, remote: string[]): { child: ChildProcess; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'minisoc2-pull-'));
  const known = join(dir, 'known_hosts');
  const opts = ['-o', 'StrictHostKeyChecking=accept-new', '-o', `UserKnownHostsFile=${known}`,
    '-o', 'ConnectTimeout=20', '-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=3', '-p', String(t.ssh_port)];
  let cmd = 'ssh';
  let args: string[];
  const env = { ...process.env };
  if (t.auth === 'key') {
    const key = join(dir, 'id');
    writeFileSync(key, decrypt(t.secret_enc).replace(/\s+$/, '') + '\n', { mode: 0o600 });
    const pass = t.passphrase_enc ? decrypt(t.passphrase_enc) : '';
    if (pass) spawnSync('ssh-keygen', ['-p', '-P', pass, '-N', '', '-f', key], { encoding: 'utf8' });
    args = [...opts, '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-i', key, `${t.ssh_user}@${t.ssh_host}`, ...remote];
  } else {
    cmd = 'sshpass';
    env.SSHPASS = decrypt(t.secret_enc);
    args = ['-e', 'ssh', ...opts, '-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password,keyboard-interactive', `${t.ssh_user}@${t.ssh_host}`, ...remote];
  }
  const child = spawn(cmd, args, { env });
  return { child, cleanup: () => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* */ } } };
}

// Persist one process frame to host_proc / host_sys (so procscan evaluates fresh pull data).
export async function persistProcFrame(hostId: string, f: LiveProcFrame): Promise<number> {
  if (!f.procs.length) return 0;
  const at = new Date();
  const ps = f.procs.slice(0, 5000);
  await q(
    `INSERT INTO host_proc(host_id, scanned_at, pid, ppid, usr, cpu, rss_kb, vsz_kb, stat, etime, exe, deleted, cmd)
     SELECT $1, $2, * FROM unnest($3::int[], $4::int[], $5::text[], $6::real[], $7::bigint[], $8::bigint[], $9::text[], $10::text[], $11::text[], $12::bool[], $13::text[])
     ON CONFLICT (host_id, scanned_at, pid) DO NOTHING`,
    [hostId, at, ps.map((p) => p.pid), ps.map((p) => p.ppid), ps.map((p) => p.user), ps.map((p) => p.cpu), ps.map((p) => p.rss), ps.map(() => 0), ps.map(() => ''), ps.map((p) => p.etime ?? ''), ps.map((p) => p.exe ?? null), ps.map((p) => p.deleted ?? false), ps.map((p) => p.cmd)],
  );
  if (f.sys) {
    const s = f.sys;
    await q(
      'INSERT INTO host_sys(host_id, scanned_at, mem_total_mb, mem_used_mb, swap_total_mb, swap_used_mb, ncpu) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (host_id, scanned_at) DO NOTHING',
      [hostId, at, Math.round(s.memTotalKb / 1024), Math.round(s.memUsedKb / 1024), Math.round(s.swapTotalKb / 1024), Math.round(s.swapUsedKb / 1024), s.ncpu],
    );
  }
  return ps.length;
}

export async function pollPull(hostId: string, onStep?: OnPullStep): Promise<{ ok: boolean; packages?: number; logs?: number; error?: string }> {
  const step: OnPullStep = onStep ?? (() => {});
  // Pull hosts have no agent to time the scan, so measure the server-side SSH collection ourselves — the
  // synthesized report then carries a real duration instead of a misleading 0.0秒.
  const t0 = Date.now();
  step({ step: 'prepare', status: 'run', detail: '接続情報を読み込み中' });
  const t = await q1<PullTarget>('SELECT * FROM pull_targets WHERE host_id=$1', [hostId]);
  const host = await q1<HostRow>('SELECT id, name, hostname, baseline_done, disabled, state, system_roots, allowed_ips FROM hosts WHERE id=$1', [hostId]);
  if (!t || !host) { step({ step: 'prepare', status: 'error', detail: 'ホストが見つかりません' }); return { ok: false, error: 'not found' }; }
  step({ step: 'prepare', status: 'ok', detail: `${t.ssh_user}@${t.ssh_host}:${t.ssh_port}（${t.auth === 'key' ? 'PEM鍵' : 'パスワード'}認証）` });
  const policy = await getPolicy();
  const aideCap = policy.aideFileMax ?? 8000;
  const res = await runRemote(t, buildScript(t, aideCap), (policy.pullTimeoutSec ?? 180) * 1000, step);
  if (res.code !== 0 && !res.stdout.includes('@@DONE@@')) {
    const err = res.stderr || `ssh exit ${res.code}`;
    await q('UPDATE pull_targets SET last_poll_at=now(), last_error=$2 WHERE host_id=$1', [hostId, err]);
    step({ step: 'done', status: 'error', detail: friendlyError(err) });
    return { ok: false, error: err };
  }
  const out = res.stdout;
  // The report's package source paths are absolute, so scanPaths must be absolute too (with ~
  // expanded to the remote home) or the server cannot group packages into per-directory projects.
  const home = section(out, 'HOME').trim().split('\n')[0] || '';
  const expand = (p: string) => (home ? p.replace(/^~(?=\/|$)/, home) : p);
  const osrel = Object.fromEntries(section(out, 'OSREL').split('\n').map((l) => l.match(/^([A-Z_]+)=(.*)$/)).filter(Boolean).map((m) => [m![1], m![2].replace(/^"|"$/g, '')]));
  const uname = section(out, 'OSREL').split('\n').find((l) => /\d/.test(l) && !l.includes('='))?.trim() ?? '';

  const pkgs = parsePackages(section(out, 'PKG'), section(out, 'RUNTIME'));
  for (const b of parseBlocks(section(out, 'LOCKS'), 'LOCK')) {
    const text = b.data.toString('utf8');
    if (b.path.endsWith('composer.lock')) pkgs.push(...parseComposer(text, b.path));
    else if (b.path.endsWith('package-lock.json')) pkgs.push(...parseNpmLock(text, b.path));
    else if (/requirements.*\.txt$/.test(b.path)) pkgs.push(...parseRequirements(text, b.path));
  }
  // Application-core fingerprints (WordPress / EC-CUBE) → synthetic packages + their roots as systems.
  const apps = parseApps(section(out, 'APPS'));
  pkgs.push(...apps.packages);
  // Declared Node.js target per PROJECT ROOT (engines.node / .nvmrc / .node-version) → ecosystem
  // 'node-engine'. Only top-level roots are kept: a dependency's package.json (every npm package declares
  // engines.node) or a nested sub-project must not leak its node target into the app.
  const depSeg = /^(node_modules|bower_components|\.pnpm|vendor)/;
  const projDirs = section(out, 'PROJDIRS').split('\n').map((s) => s.trim()).filter(Boolean)
    .filter((d) => !d.split(/[\\/]/).some((seg) => depSeg.test(seg))).sort();
  const topLevel = new Set(projDirs.filter((d) => !projDirs.some((o) => o !== d && d.startsWith(o.endsWith('/') ? o : o + '/'))));
  for (const line of section(out, 'PROJNODE').split('\n')) {
    const m = line.match(/^(ENG|NVMRC|NODEV)\t(.+?)\t(.+)$/);
    if (!m) continue;
    const dir = m[2].trim();
    if (!topLevel.has(dir)) continue;
    const ver = m[3].trim().replace(/^v/, '').slice(0, 60);
    if (!ver) continue;
    const src = m[1] === 'ENG' ? `${dir}/package.json` : m[1] === 'NVMRC' ? `${dir}/.nvmrc` : `${dir}/.node-version`;
    pkgs.push({ ecosystem: 'node-engine', name: 'node', version: ver, source: src });
  }

  const fileHashes: Record<string, string> = {};
  for (const line of section(out, 'HASH').split('\n')) {
    const m = line.match(/^([0-9a-f]{64})\s+(.+)$/);
    if (m) fileHashes[m[2].trim()] = m[1];
  }
  // File integrity: size+mtime for EVERY file (full coverage, cheap) + SHA for the code/config subset.
  // Detection is size/mtime-based; SHA (when present) gives stronger assurance on server-side code.
  const aideStat = new Map<string, { s: number; m: number }>();
  for (const line of section(out, 'AIDESTAT').split('\n')) {
    const m = line.match(/^(\d+)\s+(\d+)\s+(.+)$/);
    if (m) aideStat.set(m[3].trim(), { s: Number(m[1]), m: Number(m[2]) });
  }
  const aideHashes: Record<string, string> = {};
  for (const line of section(out, 'AIDEHASH').split('\n')) {
    const m = line.match(/^([0-9a-f]{64})\s+(.+)$/);
    if (m) aideHashes[m[2].trim()] = m[1];
  }
  // The SSH/cron hashes (no size/mtime) plus every stat'd file under the watched dirs (with its SHA when it
  // is in the hashed code subset). A configured directory scan that returned nothing (stat failed / timeout)
  // is treated as truncated so the server keeps — does not delete — the existing baseline.
  const files = [
    ...Object.entries(fileHashes).map(([p, h]) => ({ p, h, s: 0, m: 0 })),
    ...[...aideStat].map(([p, sm]) => ({ p, h: aideHashes[p] ?? '', s: sm.s, m: sm.m })),
  ];
  const aideTruncated = t.aide_paths.filter(safePath).length > 0 && aideStat.size === 0;

  const report: Report = {
    schema: 1,
    agentVersion: 'pull-ssh',
    startedAt: new Date(t0).toISOString(),
    durationMs: Date.now() - t0,
    host: {
      hostname: t.ssh_host, platform: 'linux',
      osName: osrel.NAME ?? (uname.split(' ')[0] || 'Linux'), osVersion: osrel.VERSION_ID ?? '',
      osId: osrel.ID ?? 'linux', kernel: uname, arch: uname.split(' ').pop() ?? '', uptimeSec: 0,
    },
    packages: pkgs,
    projectDirs: [...new Set([...section(out, 'PROJDIRS').split('\n').map((s) => s.trim()).filter(Boolean), ...apps.roots])].slice(0, 500),
    scanPaths: t.scan_paths.map(expand),
    pythonEnvs: [],
    osAdvisories: null, // no package-manager advisories available without root on shared hosting
    osFixed: null,
    services: [],
    state: { ports: parsePorts(section(out, 'PORTS')), users: [], fileHashes },
    processes: parseProc(section(out, 'PROC')),
    disk: parseDisk(section(out, 'DISK')),
    connections: parseConns(section(out, 'CONNS')),
    crypto: { ssh: parseSshKeys(section(out, 'SSHKEY')), tls: [] },
    files,
    filesTruncated: aideTruncated,
    errors: [],
  };
  step({ step: 'parse', status: 'ok', detail: `パッケージ/SBOM ${pkgs.length}・プロセス ${report.processes?.length ?? 0}・待受ポート ${report.state.ports.length}・送信接続 ${report.connections?.length ?? 0}・SSH鍵 ${report.crypto?.ssh.length ?? 0}` });
  step({ step: 'ingest', status: 'run', detail: '取り込み中（SBOM・状態）' });
  await ingestReport(host, report);
  await q('UPDATE hosts SET needs_match=true WHERE id=$1', [hostId]);
  step({ step: 'ingest', status: 'ok' });

  // logs: incremental, update per-file offsets
  const entries: LogEntry[] = [];
  const nextState: Record<string, number> = { ...t.log_state };
  for (const b of parseBlocks(section(out, 'LOGS'), 'LOG')) {
    nextState[b.path] = b.size;
    for (const line of b.data.toString('utf8').split('\n')) if (line) entries.push({ s: `file:${b.path}`, m: line.slice(0, 8192) });
  }
  let logN = 0;
  if (entries.length) {
    step({ step: 'logs', status: 'run', detail: `ログ ${entries.length} 行を取り込み中` });
    const r = await ingestLogs(host, { schema: 1, agentVersion: 'pull-ssh', entries, truncated: 0 });
    logN = r.lines;
  }
  step({ step: 'logs', status: 'ok', detail: logN ? `新規ログ ${logN} 行` : '新規ログなし' });
  await q('UPDATE pull_targets SET last_poll_at=now(), last_error=NULL, log_state=$2 WHERE host_id=$1', [hostId, JSON.stringify(nextState)]);
  step({ step: 'done', status: 'ok', detail: `完了（パッケージ ${pkgs.length}・ログ ${logN} 行・所要 ${((Date.now() - t0) / 1000).toFixed(1)}秒）` });
  return { ok: true, packages: pkgs.length, logs: logN };
}

// Turn an ssh/sshpass failure into a one-line Japanese hint for the UI.
function friendlyError(err: string): string {
  const e = err.toLowerCase();
  if (/sshpass.*enoent|起動できません/.test(e) || /spawn sshpass/.test(e)) return 'サーバーに sshpass がありません（パスワード認証に必要）。導入するか PEM鍵認証に切替えてください。';
  if (/permission denied|auth/.test(e)) return '認証に失敗しました。ユーザー/パスワード、または鍵・パスフレーズを確認してください。';
  if (/timed out|timeout/.test(e)) return '接続/応答がタイムアウトしました。ホスト名・ポート・到達性（ファイアウォール）を確認してください。';
  if (/connection refused/.test(e)) return '接続を拒否されました。ポート番号やSSHの許可設定を確認してください。';
  if (/could not resolve|name or service not known|nodename/.test(e)) return 'ホスト名を解決できません。サーバー名を確認してください。';
  if (/host key|known_hosts/.test(e)) return 'ホスト鍵の検証で問題が発生しました。';
  return err.slice(0, 300);
}
