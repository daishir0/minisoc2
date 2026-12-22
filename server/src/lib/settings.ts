import { q, q1 } from './db';
import { decrypt, encrypt } from './secrets';

export interface MailSettings {
  enabled: boolean;
  host: string;
  port: number;
  secure: boolean; // true = implicit TLS (465); false = STARTTLS (587)
  user: string;
  passwordEnc: string; // encrypted app password
  from: string;
  to: string; // comma separated
}

export type SevLevel = 'critical' | 'high' | 'medium' | 'low';
export interface PolicySettings {
  // The "対応ライン" — the severity threshold treated as actionable. screenLevel drives what the UI
  // surfaces as 要対応/緊急 (home, findings default, badges, host counts); mailLevel drives what is e-mailed
  // immediately (below it goes to the daily digest). KEV is always treated as top when notifyKev is on.
  screenLevel: SevLevel;
  mailLevel: SevLevel;
  watchAlwaysImmediate: boolean; // watched CVEs e-mail on any event regardless of severity (else: only a
  // published fix is always immediate; a mere detection follows mailLevel)
  notifyKev: boolean;
  staleHours: number; // alert when a host has not reported for this long
  fullRematchHour: number; // local hour for the daily re-match of all inventories
  logRetentionDays: number; // raw logs; aggregates are kept forever
  diskGuardPercent: number; // stop storing raw logs above this disk usage
  diskUsageAlertPercent: number; // 監視対象ホストのストレージ使用率がこの%以上で「逼迫」アラート（赤・メール）
  ignoreIps: string[]; // DEPRECATED (migrated into trustedIps). kept so old policies still parse.
  // Trusted source networks (office / home / monitoring). Excluded from analysis, alert triggers and (by
  // default) from display. CIDR supported; each carries a human label. Ingestion is unaffected. Distinct from
  // allowed_ips/defaultAllowedIps (which gate WHO may send API reports).
  trustedIps: { cidr: string; label: string }[];
  digestHour: number; // daily summary mail (server time); -1 = off
  osvCacheHours: number;
  defaultAllowedIps: string[]; // global default allowed source IPs/CIDRs (empty = no restriction)
  // Daily web-traffic analytics: a metric alerts when yesterday >= its floor AND >= webSpikeMult x the
  // trailing 7-day average. webTransferMB flags one IP pulling that many MB in a day; fail2banBanFloor is
  // the lower spike floor used for the fail2ban-ban rule (its volume is low, so the generic 100 is too high).
  webReqFloor: number;
  web4xxFloor: number;
  web5xxFloor: number;
  webSpikeMult: number;
  webTransferMB: number;
  fail2banBanFloor: number;
  certExpiryDays: number; // TLS 証明書: 失効まで何日以内で警告（高）を出すか。失効済みは常に緊急。
  aideFileMax: number;    // プル型の改ざん検知: 1回の収集でハッシュする最大ファイル数（超過時は通知）
  pullTimeoutSec: number; // プル型(SSH収集)の1回のタイムアウト秒。監視対象が多く収集が長い時に延長（既定180）
  maintenanceWindowMin: number;    // 再起動/パッケージ更新の直後この分数は、相関で「削除済みバイナリ稼働」「ログ量スパイク」を減点（0で無効）
  logSpikeIgnoreSources: string[]; // ログ量スパイク検知から除外するソース（例 journal:minisoc2-agent-wait.service。自分自身のノイズ抑制）
  runtimeDisabled: string[]; // サーバーソフト(runtime)で監視しない製品ID（例 'ruby'）。検知/アラート停止・版は表示。既定[]=全監視
}

export const DEFAULT_MAIL: MailSettings = {
  enabled: false, host: 'smtp.gmail.com', port: 587, secure: false, user: '', passwordEnc: '', from: '', to: '',
};

export const DEFAULT_POLICY: PolicySettings = {
  screenLevel: 'critical', mailLevel: 'critical', watchAlwaysImmediate: false, notifyKev: true, staleHours: 26, fullRematchHour: 6, logRetentionDays: 30, diskGuardPercent: 90, diskUsageAlertPercent: 90, ignoreIps: [], trustedIps: [], digestHour: 8, osvCacheHours: 20, defaultAllowedIps: [],
  maintenanceWindowMin: 60, logSpikeIgnoreSources: ['journal:minisoc2-agent-wait.service', 'journal:minisoc2.service', 'journal:minisoc2-worker.service'],
  webReqFloor: 300, web4xxFloor: 300, web5xxFloor: 30, webSpikeMult: 3, webTransferMB: 300, fail2banBanFloor: 20,
  certExpiryDays: 7,
  aideFileMax: 8000,
  pullTimeoutSec: 180,
  runtimeDisabled: [],
};

export async function getSetting<T>(key: string, fallback: T): Promise<T> {
  const r = await q1<{ value: T }>('SELECT value FROM settings WHERE key=$1', [key]);
  return r ? { ...fallback, ...r.value } : fallback;
}

export async function setSetting(key: string, value: unknown): Promise<void> {
  await q('INSERT INTO settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value', [key, JSON.stringify(value)]);
}

export const getMail = () => getSetting<MailSettings>('mail', DEFAULT_MAIL);

// Third-party API keys (vulnerability feeds / enrichment). Stored encrypted in the settings table so they
// can be set from the UI, with the matching environment variable as a fallback. A UI-set key takes
// precedence over the env var. Never returned to the browser — the settings screen only shows whether each
// is set, and from where.
export type IntegrationKey = 'wordfence' | 'wpscan' | 'nvd' | 'github';
export const INTEGRATION_ENV: Record<IntegrationKey, string> = { wordfence: 'WORDFENCE_API_KEY', wpscan: 'WPSCAN_API_KEY', nvd: 'NVD_API_KEY', github: 'GITHUB_TOKEN' };
export type Integrations = Partial<Record<IntegrationKey, string>>; // encrypted blobs
export const getIntegrations = () => getSetting<Integrations>('integrations', {});

// The effective key value: UI-stored (decrypted) first, else the env var. '' when neither is set.
export async function integrationKey(name: IntegrationKey): Promise<string> {
  const stored = (await getIntegrations())[name];
  if (stored) { try { const v = decrypt(stored); if (v) return v; } catch { /* corrupt — fall back to env */ } }
  return (process.env[INTEGRATION_ENV[name]] ?? '').trim();
}

// Where each key comes from, for the settings UI indicator (never the value itself).
export async function integrationStatus(): Promise<Record<IntegrationKey, 'ui' | 'env' | 'none'>> {
  const stored = await getIntegrations();
  const out = {} as Record<IntegrationKey, 'ui' | 'env' | 'none'>;
  for (const k of Object.keys(INTEGRATION_ENV) as IntegrationKey[]) {
    out[k] = stored[k] ? 'ui' : (process.env[INTEGRATION_ENV[k]] ?? '').trim() ? 'env' : 'none';
  }
  return out;
}
export async function getPolicy(): Promise<PolicySettings> {
  const p = await getSetting<PolicySettings>('policy', DEFAULT_POLICY);
  // Migrate the old flat ignoreIps list into the labelled trustedIps on read (non-destructive).
  if ((!p.trustedIps || p.trustedIps.length === 0) && p.ignoreIps?.length) {
    p.trustedIps = p.ignoreIps.map((cidr) => ({ cidr, label: '' }));
  }
  return p;
}

export function mailPassword(m: MailSettings): string {
  return m.passwordEnc ? decrypt(m.passwordEnc) : '';
}

export function encryptPassword(p: string): string {
  return encrypt(p);
}
