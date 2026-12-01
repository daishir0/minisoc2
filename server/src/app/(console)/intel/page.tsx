import { ExploreTabs } from '@/components/ExploreTabs';
import { Card } from '@/components/ui';
import { PromptPicker, type PickRow } from '@/components/PromptPicker';
import { q } from '@/lib/db';
import { iocCount } from '@/lib/ioc';

// 脅威 ▸ 脅威インテリ (ID1): inbound source IPs that matched a threat-intel feed. Read-only investigation
// prompt per host. Rows come from the open kind='intel' alerts (host-type agnostic — covers pull hosts).
export const dynamic = 'force-dynamic';

export default async function IntelPage() {
  const alerts = await q<{ id: string; host_id: string; host: string; address: string; title: string; detail: string; dedupe_key: string; severity: string }>(
    `SELECT a.id, a.host_id, h.name AS host,
       COALESCE(CASE WHEN h.kind='pull' THEN pt.ssh_host ELSE h.hostname END, '') AS address,
       a.title, a.detail, a.dedupe_key, a.severity
     FROM alerts a JOIN hosts h ON h.id=a.host_id LEFT JOIN pull_targets pt ON pt.host_id=h.id
     WHERE a.kind='intel' AND a.status='open' ORDER BY a.created_at DESC LIMIT 500`);
  const ioc = await iocCount();

  const rows: PickRow[] = alerts.map((a) => {
    const ip = a.dedupe_key.split(':')[2] ?? '';
    const cat = a.title.match(/（([^）]+)）\s*$/)?.[1] ?? '';
    const source = a.detail.match(/照合：([^。]+)/)?.[1] ?? '';
    return { id: a.id, hostId: a.host_id, host: a.host, address: a.address, label: `${ip}　${cat}`, sub: source, ip, category: cat, source };
  });

  return (
    <>
      <ExploreTabs />
      <Card title="脅威インテリ（既知悪性の通信元）">
        <p className="mb-3 text-xs text-muted">受信ログの送信元IPを、公開の脅威インテリジェンスフィード（C2・攻撃基盤・Tor出口）と照合したヒットです（サーバ側照合＝pull型ホストも対象）。対象をチェックして、READ-ONLYの調査プロンプトを生成できます。遮断は自動では行いません。登録インジケータ数：{ioc.toLocaleString()}。</p>
        {rows.length === 0
          ? <p className="text-sm text-muted">現在ヒットはありません（フィード取得後、受信ログに既知悪性IPが現れると表示されます）。</p>
          : <PromptPicker kind="intel" rows={rows} />}
      </Card>
    </>
  );
}
