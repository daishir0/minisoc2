// Validate a configured API key against its provider (read-only, cheap) so the settings screen can show
// whether each key actually works. Uses the effective key (UI-stored or env). Never returns the key.
import { integrationKey, getIntegrations, setSetting, type Integrations, type IntegrationKey } from './settings';
import { encrypt } from './secrets';

const KEYS: IntegrationKey[] = ['wordfence', 'wpscan', 'nvd', 'github'];

// Persist UI-entered keys (encrypted). `set` holds non-empty new values; `clear` removes keys (→ env fallback).
export async function persistIntegrations(set: Partial<Record<IntegrationKey, string>>, clear: IntegrationKey[]): Promise<void> {
  const next: Integrations = { ...(await getIntegrations()) };
  for (const k of KEYS) {
    if (clear.includes(k)) { delete next[k]; continue; }
    const v = (set[k] ?? '').trim();
    if (v) next[k] = encrypt(v);
  }
  await setSetting('integrations', next);
}

export interface KeyCheck { ok: boolean; status: 'ok' | 'invalid' | 'limited' | 'none' | 'error' | 'weak'; detail: string; at: string }

async function head(url: string, headers: Record<string, string>): Promise<number> {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), 20_000);
  try { const r = await fetch(url, { method: 'HEAD', headers: { 'user-agent': 'minisoc2', ...headers }, signal: ac.signal }); return r.status; } finally { clearTimeout(t); }
}
async function get(url: string, headers: Record<string, string>): Promise<Response> {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), 20_000);
  try { return await fetch(url, { headers: { 'user-agent': 'minisoc2', ...headers }, signal: ac.signal }); } finally { clearTimeout(t); }
}
const byStatus = (s: number): KeyCheck => {
  const at = new Date().toISOString();
  if (s === 200 || s === 206) return { ok: true, status: 'ok', detail: '有効（疎通OK）', at };
  if (s === 401 || s === 403) return { ok: false, status: 'invalid', detail: `キーが無効です（HTTP ${s}）`, at };
  if (s === 429) return { ok: true, status: 'limited', detail: 'キーは有効（現在レート制限中 429）', at };
  return { ok: false, status: 'error', detail: `応答 HTTP ${s}`, at };
};

// Validate a key. `rawKey` (optional) lets the settings screen test a just-typed value before saving;
// without it the effective stored/env key is used.
export async function validateIntegration(name: IntegrationKey, rawKey?: string): Promise<KeyCheck> {
  const at = new Date().toISOString();
  const key = (rawKey ?? '').trim() || await integrationKey(name);
  if (!key) return { ok: false, status: 'none', detail: 'キーが未設定です（入力して検証、または保存してください）', at };
  try {
    if (name === 'wordfence') return byStatus(await head('https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production', { Authorization: `Bearer ${key}` }));
    if (name === 'wpscan') return byStatus((await get('https://wpscan.com/api/v3/plugins/akismet', { Authorization: `Token token=${key}` })).status);
    if (name === 'nvd') {
      const r = await get('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228', { apiKey: key });
      // NVD serves even without a key; a valid key just lifts the rate limit. 200 ⇒ accepted. A bad key is
      // rejected with 404/403.
      if (r.ok) return { ok: true, status: 'ok', detail: '有効（NVD 応答OK・レート制限緩和）', at };
      if (r.status === 404 || r.status === 403) return { ok: false, status: 'invalid', detail: `キーが無効か拒否されました（HTTP ${r.status}）`, at };
      return byStatus(r.status);
    }
    if (name === 'github') {
      const r = await get('https://api.github.com/rate_limit', { Authorization: `Bearer ${key}` });
      if (r.status === 401) return { ok: false, status: 'invalid', detail: 'トークンが無効です（HTTP 401）', at };
      if (!r.ok) return byStatus(r.status);
      const j = (await r.json()) as { resources?: { core?: { limit?: number } } };
      const lim = j.resources?.core?.limit ?? 0;
      return lim > 100
        ? { ok: true, status: 'ok', detail: `認証OK（上限 ${lim}/時）`, at }
        : { ok: false, status: 'weak', detail: `認証されていません（上限 ${lim}/時）。トークンを確認してください。`, at };
    }
    return { ok: false, status: 'error', detail: '未知のキー種別', at };
  } catch (e) {
    return { ok: false, status: 'error', detail: `接続エラー：${(e as Error)?.message || String(e)}`.slice(0, 160), at };
  }
}
