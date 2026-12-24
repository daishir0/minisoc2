// Crypto grading + weak-key / expiry detection over host_crypto. gradeTls/gradeSsh are shared with ingest
// (stored per row for the UI); scanCrypto raises kind:'crypto' alerts daily. Cert-level findings (weak key,
// DSA, SHA-1, expiry) are deduped per certificate (a wildcard shared by N vhosts = one alert, not N); the
// old-protocol finding is per vhost (a config issue). RSA-2048 / missing HSTS are shown in the UI (🟡) only.
import { q } from './db';
import { raiseAlert } from './alerts';
import { getPolicy } from './settings';
import type { TlsInfo } from './payload';

// EC/Ed25519 key sizes are NOT comparable to RSA: ECDSA P-256 (256-bit) ≈ RSA-3072 and is strong. Only
// RSA/DSA below 2048 is weak; "weak" here means genuinely dangerous (≤1024). DSA is matched exactly so it
// never catches "ECDSA".
const isRsaWeak = (algo: string, bits: number) => /^rsa$/i.test(algo) && bits > 0 && bits <= 1024;
const isDsa = (algo: string) => algo.trim().toUpperCase() === 'DSA';
const hasOldProto = (p: string[]) => p.some((x) => /^TLS1\.[01]$|TLSv1\.?[01]|SSLv/i.test(x));
const isSha1 = (s: string) => /sha1|md5/i.test(s);

export function gradeSsh(algo: string, bits: number): string {
  return (isDsa(algo) || isRsaWeak(algo, bits)) ? 'F' : 'A';
}
export function gradeTls(t: TlsInfo): string {
  const expired = t.notAfter ? Date.parse(t.notAfter) < Date.now() : false;
  if (isRsaWeak(t.keyAlgo, t.keyBits) || isDsa(t.keyAlgo) || expired) return 'F';
  if (hasOldProto(t.protocols) || isSha1(t.sigAlgo)) return 'C';
  return 'A';
}

interface Row { host_id: string; name: string; kind: string; vhost: string; cert_cn: string; key_algo: string; key_bits: number; sig_algo: string; not_after: Date | null; protocols: string[]; cert_fp: string; ca_cn: string; ca_key_algo: string; ca_key_bits: number }
const isEcP256 = (algo: string, bits: number) => /ec(dsa)?/i.test(algo) && bits === 256;

export async function scanCrypto(): Promise<number> {
  const warnDays = Math.max(1, (await getPolicy()).certExpiryDays || 7); // 失効まで何日以内で警告（設定可能）
  const rows = await q<Row>(
    `SELECT hc.host_id, h.name, hc.kind, hc.vhost, hc.cert_cn, hc.key_algo, hc.key_bits, hc.sig_algo, hc.not_after, hc.protocols, hc.cert_fp, hc.ca_cn, hc.ca_key_algo, hc.ca_key_bits
     FROM host_crypto hc JOIN hosts h ON h.id=hc.host_id WHERE NOT h.disabled`);
  let n = 0;
  // Accepted findings ("今後は通知しない"): skip any finding whose dedupe stem is listed, so a known/accepted
  // issue (e.g. a legacy DSA host key) does not re-alert and re-mail every day.
  const accepted = new Set((await q<{ suppress_key: string }>('SELECT suppress_key FROM crypto_ack')).map((r) => r.suppress_key));
  // dedupe_key is STABLE per issue (NO scan date) so a persistent problem is one alert, not a new one each
  // day. Every current issue's key is collected; afterwards, open crypto alerts for scanned hosts whose key
  // is no longer current are auto-resolved (cert renewed, cipher upgraded, protocol disabled …).
  const currentKeys = new Set<string>();
  const fire = async (r: Row, key: string, rule: string, sev: 'critical' | 'high' | 'medium' | 'low', title: string, detail: string) => {
    const dk = `crypto:${r.host_id}:${key}:${rule}`;
    currentKeys.add(dk);
    if (accepted.has(`crypto:${r.host_id}:${key}:${rule}`)) return;
    await raiseAlert({ kind: 'crypto', severity: sev, hostId: r.host_id, title: `[${r.name}] ${title}`, detail, dedupeKey: dk });
    n++;
  };
  // --- SSH host keys (per key) ---
  for (const r of rows.filter((x) => x.kind === 'ssh')) {
    if (isDsa(r.key_algo)) await fire(r, `ssh:${r.vhost}`, 'dsa', 'critical', `非推奨アルゴリズム（DSA）：${r.vhost}`, `SSHホスト鍵 ${r.vhost}：DSA は非推奨。Ed25519/ECDSA へ。`);
    else if (isRsaWeak(r.key_algo, r.key_bits)) await fire(r, `ssh:${r.vhost}`, 'weak-key', 'critical', `弱いSSH鍵（${r.key_algo} ${r.key_bits}bit）：${r.vhost}`, `SSHホスト鍵 ${r.vhost}：${r.key_algo} ${r.key_bits}bit は危険。鍵を再生成してください。`);
  }
  // --- TLS cert-level (dedupe by certificate; a wildcard shared by many vhosts = one alert) ---
  const tls = rows.filter((x) => x.kind === 'tls');
  const seenCert = new Set<string>();
  for (const r of tls) {
    const ckey = `cert:${r.cert_cn || r.cert_fp || r.vhost}:${r.not_after ? new Date(String(r.not_after)).toISOString().slice(0, 10) : ''}`;
    if (!seenCert.has(ckey)) {
      seenCert.add(ckey);
      const label = `証明書 ${r.cert_cn || r.vhost}`;
      if (isRsaWeak(r.key_algo, r.key_bits)) await fire(r, ckey, 'weak-key', 'critical', `弱い証明書鍵（${r.key_algo} ${r.key_bits}bit）：${r.cert_cn || r.vhost}`, `${label}：${r.key_algo} ${r.key_bits}bit は危険。再発行（ECDSA/RSA-3072+）を。`);
      else if (isDsa(r.key_algo)) await fire(r, ckey, 'dsa', 'critical', `非推奨アルゴリズム（DSA）：${r.cert_cn || r.vhost}`, `${label}：DSA は非推奨。`);
      if (isSha1(r.sig_algo)) await fire(r, ckey, 'sha1', 'high', `SHA-1署名証明書：${r.cert_cn || r.vhost}`, `${label}：署名 ${r.sig_algo}。再発行してください。`);
      // Chrome stops trusting certs chaining to an ECDSA P-256 CA from 2027-03-15 → full-page interstitial.
      if (isEcP256(r.ca_key_algo, r.ca_key_bits)) await fire(r, ckey, 'p256ca', 'high', `P-256 CA に連鎖（Chrome 2027-03）：${r.cert_cn || r.vhost}`, `${label}：発行CA「${r.ca_cn || '不明'}」の鍵が ECDSA P-256。Chrome は 2027-03-15 以降このチェーンを信頼停止（全画面警告）。2027-03 までに P-256 以外のCAの証明書へ再発行してください。`);
      if (r.not_after) {
        const days = Math.floor((Date.parse(String(r.not_after)) - Date.now()) / 86400_000);
        // Expired is always critical; within the configurable window (default 7 days) warn (high). No alert
        // before the window — the threshold is 証明書期限警告（日）in 設定.
        if (days < 0) await fire(r, ckey, 'expired', 'critical', `証明書 期限切れ：${r.cert_cn || r.vhost}`, `${label}：${-days}日前に失効。至急更新を。`);
        else if (days <= warnDays) await fire(r, ckey, 'expiry', 'high', `証明書 期限${days}日：${r.cert_cn || r.vhost}`, `${label}：有効期限まで ${days}日（警告しきい値 ${warnDays}日）。更新（LE自動更新の稼働）を確認してください。`);
      }
    }
    // --- per-vhost config: old TLS protocol enabled ---
    if (hasOldProto(r.protocols)) await fire(r, `vhost:${r.vhost}`, 'old-proto', 'high', `旧TLS有効：${r.vhost}`, `${r.vhost}：TLS1.0/1.1 が有効（POODLE/BEAST 余地）。SSLProtocol を TLS1.2+ に限定してください。`);
  }
  // Reconcile: a scanned host's open crypto alerts that are no longer a current issue (renewed cert, fixed
  // cipher/protocol) are resolved. Guarded by having scanned at least one host's crypto data, so a transient
  // empty scan never mass-resolves.
  const hostIds = [...new Set(rows.map((r) => r.host_id))];
  if (hostIds.length) {
    await q("UPDATE alerts SET status='resolved' WHERE kind='crypto' AND status='open' AND host_id = ANY($1) AND dedupe_key <> ALL($2)", [hostIds, [...currentKeys]]);
  }
  return n;
}
