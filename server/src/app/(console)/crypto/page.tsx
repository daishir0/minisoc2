import { AssetTabs } from '@/components/AssetTabs';
import { HostSubTabs } from '@/components/HostSubTabs';
import { Card } from '@/components/ui';
import { Masked } from '@/components/Mask';
import { AlertFocus } from '@/components/AlertFocus';
import { CryptoTable, type TlsCertRow, type SshKeyRow } from '@/components/CryptoTable';
import { q } from '@/lib/db';
import { suppressCryptoAlert, unsuppressCrypto } from '../actions';

// 資産 ▸ 暗号/鍵: fleet-wide TLS certificate & SSH host-key inventory from host_crypto (collected ~daily by
// the agent from the webserver config, pull hosts contribute SSH keys over SSH). TLS rows are grouped per
// certificate so a wildcard shared by many vhosts is one row. Weak keys / expiry / old protocols are graded
// and raised as kind='crypto' alerts (資産 ▸ 暗号/鍵 badge + 脅威). Read-only audit prompt per host.
export const dynamic = 'force-dynamic';

interface Raw {
  host_id: string; host: string; address: string;
  kind: string; vhost: string; cert_cn: string; san: string[];
  key_algo: string; key_bits: number; sig_algo: string;
  not_before: Date | null; not_after: Date | null;
  protocols: string[]; pfs: boolean; cipher: string; hsts: boolean;
  cert_fp: string; grade: string; scanned_at: Date;
  ca_cn: string; ca_key_algo: string; ca_key_bits: number;
}

export default async function CryptoPage({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const sp = await searchParams;
  const hostOk = sp.host && /^[0-9a-f-]{36}$/.test(sp.host) ? sp.host : undefined;
  const hostsAll = await q<{ id: string; name: string; kind: string }>('SELECT id, name, kind FROM hosts WHERE NOT disabled ORDER BY name');
  const rows = await q<Raw>(
    `SELECT hc.host_id, h.name AS host,
       COALESCE(CASE WHEN h.kind='pull' THEN pt.ssh_host ELSE h.hostname END, '') AS address,
       hc.kind, hc.vhost, hc.cert_cn, hc.san, hc.key_algo, hc.key_bits, hc.sig_algo,
       hc.not_before, hc.not_after, hc.protocols, hc.pfs, hc.cipher, hc.hsts, hc.cert_fp, hc.grade, hc.scanned_at,
       hc.ca_cn, hc.ca_key_algo, hc.ca_key_bits
     FROM host_crypto hc JOIN hosts h ON h.id=hc.host_id
     LEFT JOIN pull_targets pt ON pt.host_id=h.id
     WHERE NOT h.disabled ${hostOk ? 'AND hc.host_id=$1' : ''}
     ORDER BY h.name, hc.vhost`, hostOk ? [hostOk] : []);

  const now = Date.now();
  const days = (d: Date | null) => (d ? Math.floor((new Date(d).getTime() - now) / 86400_000) : null);

  // Group TLS rows per certificate (within a host). A wildcard served by N vhosts → one row; members holds
  // the per-vhost protocol/cipher/HSTS detail, domains is the union of vhost + SAN.
  const tlsMap = new Map<string, TlsCertRow>();
  for (const r of rows.filter((x) => x.kind === 'tls')) {
    const certKey = `${r.host_id}:${r.cert_fp || r.cert_cn || r.vhost}:${r.not_after ? new Date(r.not_after).toISOString().slice(0, 10) : ''}`;
    let g = tlsMap.get(certKey);
    if (!g) {
      g = {
        id: `${r.host_id}:${r.cert_fp || r.cert_cn || r.vhost}`,
        hostId: r.host_id, host: r.host, address: r.address,
        cn: r.cert_cn, domains: [], keyAlgo: r.key_algo, keyBits: r.key_bits, sigAlgo: r.sig_algo,
        notAfter: r.not_after ? new Date(r.not_after).toISOString() : null, expiryDays: days(r.not_after),
        protocols: r.protocols, pfs: r.pfs, hsts: r.hsts, cipher: r.cipher,
        grade: r.grade, scannedAt: new Date(r.scanned_at).toISOString(), members: [],
        caCn: r.ca_cn, caKeyAlgo: r.ca_key_algo, caKeyBits: r.ca_key_bits,
      };
      tlsMap.set(certKey, g);
    }
    for (const d of [r.vhost, ...(r.san ?? [])]) if (d && !g.domains.includes(d)) g.domains.push(d);
    g.members.push({ vhost: r.vhost, protocols: r.protocols, cipher: r.cipher, hsts: r.hsts });
    // Worst posture across member vhosts bubbles up to the summary row.
    if (!g.hsts && r.hsts) g.hsts = true; // cert "has HSTS" if any vhost does; missing-on-some shown in detail
  }
  const tls = [...tlsMap.values()];

  const ssh: SshKeyRow[] = rows.filter((x) => x.kind === 'ssh').map((r) => ({
    id: `${r.host_id}:ssh:${r.vhost}`, hostId: r.host_id, host: r.host, address: r.address,
    file: r.vhost, algo: r.key_algo, bits: r.key_bits, grade: r.grade, scannedAt: new Date(r.scanned_at).toISOString(),
  }));

  // Accepted findings ("今後は通知しない"): listed so they are not invisible-forever, with a one-click 解除.
  const accepted = await q<{ suppress_key: string; label: string | null; host: string | null; created_at: Date }>(
    `SELECT a.suppress_key, a.label, h.name AS host, a.created_at
       FROM crypto_ack a LEFT JOIN hosts h ON h.id=a.host_id
      ${hostOk ? 'WHERE a.host_id=$1' : ''} ORDER BY a.created_at DESC`, hostOk ? [hostOk] : []);

  return (
    <>
      <AssetTabs />
      <div className="my-3"><HostSubTabs hosts={hostsAll} /></div>
      <AlertFocus hostId={hostOk} kinds={['crypto']} focus={sp.focus} onSuppress={suppressCryptoAlert} />
      <Card title="暗号/鍵（TLS証明書・SSHホスト鍵）">
        {tls.length === 0 && ssh.length === 0
          ? <p className="text-sm text-muted">暗号/鍵の棚卸しはまだありません（エージェントの次回収集で表示されます。約1日ごとに更新）。</p>
          : (<>
              <p className="mb-3 text-xs text-muted">各ホストのWebサーバ設定とSSHホスト鍵を約1日ごとに収集し、鍵強度・署名・プロトコル・有効期限を評価します。弱鍵・SHA-1署名・旧TLS・期限切れ（迫る）は「脅威」にも上がります。チェックした対象の点検（READ-ONLY）プロンプトを生成できます。列名にマウスを乗せると説明が出ます。</p>
              <CryptoTable tls={tls} ssh={ssh} />
            </>)}
      </Card>

      {accepted.length > 0 && (
        <Card title={`承知済み（今後は通知しない）・${accepted.length}件`}>
          <p className="mb-3 text-xs text-muted">「今後は通知しない」で受容した暗号事象です。毎日の再通知は止めています（状況が変われば自動で再浮上）。解除すると再び通知対象に戻ります。</p>
          <ul className="divide-y divide-line">
            {accepted.map((a) => (
              <li key={a.suppress_key} className="flex flex-wrap items-center gap-2 py-2 text-sm">
                <span className="min-w-0 flex-1 break-words">{a.host && <><Masked kind="host">{a.host}</Masked> · </>}{a.label ?? a.suppress_key}</span>
                <form action={unsuppressCrypto}>
                  <input type="hidden" name="key" value={a.suppress_key} />
                  <button className="btn-ghost text-xs" title="再び通知対象に戻す">解除</button>
                </form>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}
