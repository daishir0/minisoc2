// Payload sent from the agent to the server (POST /api/v1/report).
// Keep this file in sync with server/src/lib/payload.ts.

export interface HostInfo {
  hostname: string;
  platform: NodeJS.Platform;
  osName: string; // e.g. "Amazon Linux", "Ubuntu", "Debian"
  osVersion: string; // e.g. "2023", "22.04"
  osId: string; // /etc/os-release ID (amzn, ubuntu, debian, alpine, rhel ...)
  kernel: string;
  arch: string;
  uptimeSec: number;
}

// One installed package. ecosystem follows OSV naming where possible
// (npm, PyPI, Packagist, Debian:12, Ubuntu:22.04:LTS, Alpine:v3.19) or "rpm".
export interface Pkg {
  ecosystem: string;
  name: string;
  version: string;
  source: string; // where it was found: "rpm", "dpkg", or the lockfile path
}

// A pending security update reported by the OS package manager itself
// (dnf updateinfo on RPM distros). One row per CVE x package.
export interface OsAdvisory {
  id: string; // CVE-xxxx-yyyy (or advisory id when no CVE)
  advisory?: string; // ALAS2023-2026-1611
  severity: string; // critical | high | medium | low | unknown
  pkg: string; // package name
  fixed: string; // version that fixes it
}

export interface ListenPort {
  proto: 'tcp' | 'tcp6' | 'udp' | 'udp6';
  addr: string;
  port: number;
}

export interface HostState {
  ports: ListenPort[];
  users: string[]; // login-capable accounts
  fileHashes: Record<string, string>; // path -> sha256 (authorized_keys, sudoers, crontab ...)
}

export interface ServiceInfo {
  name: string; // nginx.service
  cwd: string;
  exec: string; // ExecStart path
  argv: string;
  user: string;
  bin: string; // interpreter / executable as configured (venv paths stay intact)
  realBin?: string; // symlinks resolved
  condaEnv?: string; // from "activate <env>"
  execPkg?: string; // OS package that owns bin
}

// One file in the integrity (AIDE-style) scan: path, sha256, size and mtime (epoch ms).
export interface FileHash {
  p: string;
  h: string;
  s: number;
  m: number;
}

export interface CollectError {
  step: string;
  message: string;
}

// One running process at snapshot time (point-in-time ps). cpu=%CPU, rss/vsz in KB, etime=elapsed.
export interface ProcInfo {
  pid: number;
  ppid: number;
  user: string;
  cpu: number;
  rss: number;
  vsz?: number;
  stat: string;
  etime: string;
  exe?: string;       // resolved /proc/<pid>/exe (Linux); omitted when unreadable
  deleted?: boolean;  // exe backing file was deleted while still running
  cmd: string;        // full cmdline (truncated)
}

// Crypto posture: SSH host keys and TLS endpoints/certs (collected ~daily, read-only).
export interface SshKeyInfo { file: string; algo: string; bits: number }
export interface TlsInfo {
  vhost: string; certCn: string; san?: string[];
  keyAlgo: string; keyBits: number; sigAlgo: string;
  notBefore?: string; notAfter?: string;
  protocols: string[]; pfs: boolean; cipher: string; hsts: boolean; certFp?: string;
  caCn?: string; caKeyAlgo?: string; caKeyBits?: number; // issuing CA (chain) key — for Chrome 2027 P-256-CA check
}
export interface CryptoInfo { ssh: SshKeyInfo[]; tls: TlsInfo[] }

// One established outbound TCP connection at scan time. Remote endpoint is the value; pid/exe are
// best-effort (root resolves them; unprivileged may not). Used for outbound threat-intel matching (ID8).
export interface ConnInfo {
  raddr: string;   // remote IP
  rport: number;
  laddr?: string;
  lport?: number;
  pid?: number;
  exe?: string;
  cmd?: string;
}

// System-level resource snapshot at scan time: memory/swap (KB) and CPU core count. Lets the dashboard
// draw the real ceilings (physical RAM, cores×100%) and show actual used RAM + swap, not just RSS sums.
export interface SysInfo {
  memTotalKb: number;
  memAvailableKb: number; // kernel's MemAvailable (free + reclaimable); used = total − available
  swapTotalKb: number;
  swapFreeKb: number;
  ncpu: number;
}

// Mounted-filesystem usage, one entry per real filesystem (df). Powers the 資産 ▸ ストレージ dashboard
// (per-mount usage bars + daily trend + fill-up projection). Pseudo/virtual filesystems are excluded.
export interface DiskInfo {
  mount: string;   // mount point, e.g. "/" or "/var"
  fstype: string;  // filesystem type, e.g. "ext4", "xfs" (best-effort; may be "")
  totalKb: number; // 1K-blocks total
  usedKb: number;  // 1K-blocks used
  availKb: number; // 1K-blocks available to a non-root user
}

export interface Report {
  schema: 1;
  agentVersion: string;
  startedAt: string;
  durationMs: number;
  host: HostInfo;
  packages: Pkg[];
  projectDirs?: string[]; // directories holding a project marker (candidate projects, even without a lockfile)
  scanPaths?: string[]; // roots searched for lockfiles (the server derives systems from them)
  pythonEnvs?: string[]; // shared Python environments that were inventoried (each becomes a system)
  osAdvisories: OsAdvisory[] | null; // null = not supported on this OS
  osFixed?: OsAdvisory[] | null; // security advisories already applied (evidence for "not affected")
  services?: ServiceInfo[]; // running services (links applications to runtimes and OS packages)
  state: HostState;
  processes?: ProcInfo[]; // point-in-time process snapshot (ps)
  connections?: ConnInfo[]; // established outbound TCP connections (for outbound threat-intel, ID8)
  sys?: SysInfo; // system memory/swap/CPU-core snapshot (for the dashboard's MAX lines + swap view)
  disk?: DiskInfo[]; // mounted-filesystem usage (df) — one entry per real filesystem
  crypto?: CryptoInfo; // SSH host keys + TLS endpoints/certs (collected ~daily)
  files?: FileHash[] | null; // AIDE-style file-integrity scan (null = not collected this run)
  filesTruncated?: boolean; // the scan hit its budget and is incomplete
  errors: CollectError[];
  update?: { checked: boolean; latest?: string; error?: string };
  // effective agent settings (no secrets), so the console can show what is being monitored
  config?: {
    scanPaths: string[]; skipDirs: string[]; aidePaths: string[]; aideExcludes: string[];
    logFiles: string[]; journal: boolean; useSudo: boolean; autoUpdate: boolean; aide: boolean; pin?: string;
  };
  // how to run this agent on the host (ready-to-paste command prefix) + run context
  agent?: { invoke: string; root: boolean; home: string; intervalHours?: number };
}

// One log line (POST /api/v1/logs). s = source ("journal:sshd.service", "file:/var/log/secure", "app:myapp").
export interface LogEntry {
  s: string;
  t?: string; // ISO time when known
  m: string;
}

export interface LogBatch {
  schema: 1;
  agentVersion: string;
  entries: LogEntry[];
  truncated: number;
}
