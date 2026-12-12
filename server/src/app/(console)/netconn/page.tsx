import { ExploreTabs } from '@/components/ExploreTabs';
import { Card } from '@/components/ui';
import { AlertFocus } from '@/components/AlertFocus';
import { PromptPicker, type PickRow } from '@/components/PromptPicker';
import { q } from '@/lib/db';
import { HostSubTabs } from '@/components/HostSubTabs';

// 脅威 ▸ 不審な通信先 (ID8): established outbound connections whose remote endpoint matched a threat-intel
// feed. Structured straight from host_netconn ⋈ ioc_indicators, so category/source/process are exact.
export const dynamic = 'force-dynamic';

export default async function NetconnPage({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const sp = await searchParams;
  const hostOk = sp.host && /^[0-9a-f-]{36}$/.test(sp.host) ? sp.host : undefined;
  const rows = await q<{ host_id: string; host: string; address: string; raddr: string; rport: number; exe: string | null; cmd: string; sources: string; cats: string }>(
    `SELECT n.host_id, h.name AS host,
       COALESCE(CASE WHEN h.kind='pull' THEN pt.ssh_host ELSE h.hostname END, '') AS address,
       n.raddr, max(n.rport) AS rport, max(n.exe) AS exe, max(n.cmd) AS cmd,
       string_agg(DISTINCT i.source, ', ') AS sources, string_agg(DISTINCT i.category, ',') AS cats
     FROM host_netconn n JOIN hosts h ON h.id=n.host_id LEFT JOIN pull_targets pt ON pt.host_id=h.id
       JOIN ioc_indicators i ON i.itype='ip' AND i.value=n.raddr
     WHERE NOT h.disabled ${hostOk ? 'AND n.host_id=$1' : ''}
     GROUP BY n.host_id, h.name, address, n.raddr ORDER BY h.name, n.raddr LIMIT 500`, hostOk ? [hostOk] : []);

  const pick: PickRow[] = rows.map((r) => {
    const cat = (r.cats || '').split(',').includes('c2') ? 'c2' : (r.cats || '').split(',')[0] ?? '';
    const proc = r.cmd || r.exe || '';
    return {
      id: `${r.host_id}:${r.raddr}`, hostId: r.host_id, host: r.host, address: r.address,
      label: `${r.raddr}:${r.rport}${proc ? `　(${proc})` : ''}`, sub: r.sources,
      raddr: r.raddr, rport: r.rport, category: cat, source: r.sources, proc,
    };
  });

  const hostsAll = await q<{ id: string; name: string; kind: string }>('SELECT id, name, kind FROM hosts WHERE NOT disabled ORDER BY name');
  return (
    <>
      <ExploreTabs />
      <div className="my-3"><HostSubTabs hosts={hostsAll} /></div>
      <AlertFocus hostId={hostOk} kinds={['netconn']} focus={sp.focus} />
      <Card title="不審な通信先（送信レピュテーション）">
        <p className="mb-3 text-xs text-muted">各ホストの確立済み外部通信の宛先を、脅威インテリジェンスフィードと照合したヒットです。サーバが既知C2へ繋ぐ＝感染後の疑いが高い事象。push型はプロセスまで、pull型は宛先IPのみ（ベストエフォート）。READ-ONLYの調査プロンプトを生成できます。</p>
        {pick.length === 0
          ? <p className="text-sm text-muted">現在ヒットはありません。</p>
          : <PromptPicker kind="netconn" rows={pick} />}
      </Card>
    </>
  );
}
