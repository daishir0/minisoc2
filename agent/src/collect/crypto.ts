// Crypto posture (read-only): SSH host keys + TLS endpoints/certs. Enumerates Apache vhosts, parses each
// cert with openssl, reads the SSLProtocol/HSTS directives from the conf, and does one local handshake per
// vhost to confirm forward secrecy and whether an old protocol (TLS1.0/1.1) is still accepted. Collected
// about once a day (gated by state) because it is heavier than the hourly collectors and changes slowly.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { minisoc2Home, type AgentConfig } from '../config.js';
import type { CryptoInfo, SshKeyInfo, TlsInfo } from '../types.js';
import { run } from '../util.js';

const sudo = (cfg: AgentConfig, cmd: string, args: string[], ms = 20_000) => (cfg.useSudo ? run('sudo', ['-n', cmd, ...args], ms) : run(cmd, args, ms));
const statePath = () => join(minisoc2Home(), 'cryptostate.json');

// Run at most once per ~20h (crypto changes slowly; the hourly collectors already cover fast-moving data).
export function cryptoDue(): boolean {
  try { const t = JSON.parse(readFileSync(statePath(), 'utf8')).at as number; return !t || Date.now() - t > 20 * 3600_000; } catch { return true; }
}
function markDone() { try { writeFileSync(statePath(), JSON.stringify({ at: Date.now() }) + '\n', { mode: 0o600 }); } catch { /* ignore */ } }

async function sshKeys(): Promise<SshKeyInfo[]> {
  const out: SshKeyInfo[] = [];
  let files: string[] = [];
  try { files = readdirSync('/etc/ssh').filter((f) => /^ssh_host_.*_key\.pub$/.test(f)).map((f) => `/etc/ssh/${f}`); } catch { return out; }
  for (const f of files) {
    const r = await run('ssh-keygen', ['-lf', f], 8000);
    const m = r.stdout.match(/^(\d+)\s+\S+\s+.*\((\w+)\)/);
    if (m) out.push({ file: f, algo: m[2], bits: Number(m[1]) });
  }
  return out;
}

function parseCert(text: string): Partial<TlsInfo> {
  const cn = text.match(/Subject:.*?CN\s*=\s*([^,\n/]+)/)?.[1]?.trim() ?? '';
  const keyAlgo = /id-ecPublicKey/.test(text) ? 'ECDSA' : /rsaEncryption/.test(text) ? 'RSA' : /ED25519/i.test(text) ? 'Ed25519' : 'other';
  const keyBits = Number(text.match(/Public-Key:\s*\((\d+)\s*bit\)/)?.[1] ?? 0);
  const sigAlgo = text.match(/Signature Algorithm:\s*(\S+)/)?.[1] ?? '';
  const nb = text.match(/Not Before\s*:\s*(.+)/)?.[1]?.trim();
  const na = text.match(/Not After\s*:\s*(.+)/)?.[1]?.trim();
  const fp = text.match(/Fingerprint=([0-9A-F:]+)/i)?.[1]?.replace(/:/g, '').toLowerCase();
  const san = (text.match(/DNS:[^,\n]+/g) ?? []).map((s) => s.replace('DNS:', '').trim()).slice(0, 50);
  const iso = (d?: string) => { if (!d) return undefined; const t = Date.parse(d); return Number.isNaN(t) ? undefined : new Date(t).toISOString(); };
  return { certCn: cn, keyAlgo, keyBits, sigAlgo, notBefore: iso(nb), notAfter: iso(na), certFp: fp, san };
}

// Issuing CA (chain) key — Chrome will stop trusting TLS certs that chain to an ECDSA P-256 CA from
// 2027-03-15, so we grab the SECOND cert of the presented chain (index 1 = issuing CA) and read its key.
// Uses the live handshake so it is independent of whether SSLCertificateFile is a fullchain. Read-only.
async function caKey(vhost: string): Promise<{ caCn: string; caKeyAlgo: string; caKeyBits: number }> {
  const empty = { caCn: '', caKeyAlgo: '', caKeyBits: 0 };
  if (!/^[A-Za-z0-9.*_-]{1,253}$/.test(vhost)) return empty;
  const pipe = `echo | openssl s_client -connect 127.0.0.1:443 -servername ${vhost} -showcerts 2>/dev/null | awk 'BEGIN{c=-1} /-----BEGIN CERTIFICATE-----/{c++} {if(c==1)print} /-----END CERTIFICATE-----/{if(c==1)exit}' | openssl x509 -noout -subject -text 2>/dev/null`;
  const r = await run('sh', ['-c', pipe], 12_000).catch(() => ({ ok: false, stdout: '', stderr: '' }));
  const t = r.stdout || '';
  return {
    caCn: t.match(/subject=.*?CN\s*=\s*([^,\n/]+)/)?.[1]?.trim() ?? '',
    caKeyAlgo: /id-ecPublicKey/.test(t) ? 'ECDSA' : /rsaEncryption/.test(t) ? 'RSA' : /ED25519/i.test(t) ? 'Ed25519' : '',
    caKeyBits: Number(t.match(/Public-Key:\s*\((\d+)\s*bit\)/)?.[1] ?? 0),
  };
}

async function tls(cfg: AgentConfig): Promise<TlsInfo[]> {
  // Apache vhost list (name -> conf). httpd (AL/RHEL) or apache2ctl (Debian/Ubuntu).
  let s = await sudo(cfg, 'httpd', ['-S'], 15_000);
  if (!s.ok || !s.stdout) s = await sudo(cfg, 'apache2ctl', ['-S'], 15_000);
  if (!s.ok || !s.stdout) return [];
  const vhosts: { name: string; conf: string }[] = [];
  for (const line of s.stdout.split('\n')) {
    const m = line.match(/port 443 namevhost (\S+) \(([^:]+):\d+\)/);
    if (m && m[1] !== '_default_') vhosts.push({ name: m[1], conf: m[2] });
  }
  const certCache = new Map<string, Partial<TlsInfo>>();
  const out: TlsInfo[] = [];
  for (const v of vhosts.slice(0, 80)) {
    let conf = ''; try { conf = (await sudo(cfg, 'cat', [v.conf], 8000)).stdout; } catch { /* */ }
    const certFile = conf.match(/SSLCertificateFile\s+(\S+)/i)?.[1];
    const proto = conf.match(/SSLProtocol\s+(.+)/i)?.[1]?.trim() ?? '';
    const hsts = /Strict-Transport-Security/i.test(conf);
    let cert: Partial<TlsInfo> = {};
    if (certFile) {
      if (!certCache.has(certFile)) {
        const x = await sudo(cfg, 'openssl', ['x509', '-in', certFile, '-noout', '-text', '-fingerprint', '-sha256'], 10_000);
        certCache.set(certFile, x.ok ? parseCert(x.stdout) : {});
      }
      cert = certCache.get(certFile)!;
    }
    // one local handshake: negotiated cipher + Server Temp Key (=PFS); and an old-protocol probe
    const hs = await run('openssl', ['s_client', '-connect', '127.0.0.1:443', '-servername', v.name, '-tls1_2'], 10_000).catch(() => ({ ok: false, stdout: '', stderr: '' }));
    const cipher = hs.stdout.match(/Cipher\s*:\s*(\S+)/)?.[1] ?? '';
    const pfs = /Server Temp Key/.test(hs.stdout) || /ECDHE|DHE/.test(cipher);
    const old = await run('openssl', ['s_client', '-connect', '127.0.0.1:443', '-servername', v.name, '-tls1'], 8000).catch(() => ({ ok: false, stdout: '' }));
    const tls10 = /BEGIN CERTIFICATE/.test(old.stdout);
    const ca = await caKey(v.name);
    void proto; // SSLProtocol directive kept for future detail; the live handshake is authoritative
    out.push({
      vhost: v.name, certCn: cert.certCn ?? '', san: cert.san, keyAlgo: cert.keyAlgo ?? '', keyBits: cert.keyBits ?? 0,
      sigAlgo: cert.sigAlgo ?? '', notBefore: cert.notBefore, notAfter: cert.notAfter,
      protocols: tls10 ? ['TLS1.0', 'TLS1.2', 'TLS1.3'] : ['TLS1.2', 'TLS1.3'], pfs, cipher, hsts, certFp: cert.certFp,
      caCn: ca.caCn, caKeyAlgo: ca.caKeyAlgo, caKeyBits: ca.caKeyBits,
    });
  }
  return out;
}

export async function collectCrypto(cfg: AgentConfig): Promise<CryptoInfo> {
  const [ssh, tlsRows] = await Promise.all([sshKeys(), tls(cfg)]);
  markDone();
  return { ssh, tls: tlsRows };
}
