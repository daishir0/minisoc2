import { AssetTabs } from '@/components/AssetTabs';
import { HostSubTabs } from '@/components/HostSubTabs';
import { Card } from '@/components/ui';
import { AlertFocus } from '@/components/AlertFocus';
import { ProcessDashboard } from '@/components/ProcessDashboard';
import { PromptPicker, type PickRow } from '@/components/PromptPicker';
import { q } from '@/lib/db';

// 資産 ▸ プロセス: per-host process dashboard (ps inventory + memory/CPU time series + per-PID trend),
// with suspicious processes surfaced. Data from the host_proc snapshots the agent / pull collection stores.
export const dynamic = 'force-dynamic';

export default async function ProcessesPage({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const sp = await searchParams;
  const hostOk = sp.host && /^[0-9a-f-]{36}$/.test(sp.host) ? sp.host : undefined;
  const hosts = await q<{ id: string; name: string; kind: string }>(
    `SELECT h.id, h.name, h.kind FROM hosts h
     WHERE NOT h.disabled AND EXISTS(SELECT 1 FROM host_proc hp WHERE hp.host_id=h.id)
     ORDER BY h.name`);
  const hostsAll = await q<{ id: string; name: string; kind: string }>('SELECT id, name, kind FROM hosts WHERE NOT disabled ORDER BY name');
  const driftAlerts = await q<{ id: string; host_id: string; host: string; address: string; dedupe_key: string; detail: string }>(
    `SELECT a.id, a.host_id, h.name AS host,
       COALESCE(CASE WHEN h.kind='pull' THEN pt.ssh_host ELSE h.hostname END, '') AS address, a.dedupe_key, a.detail
     FROM alerts a JOIN hosts h ON h.id=a.host_id LEFT JOIN pull_targets pt ON pt.host_id=h.id
     WHERE a.kind='proc' AND a.status='open' AND a.dedupe_key LIKE 'drift:%' ${hostOk ? 'AND a.host_id=$1' : ''} ORDER BY a.created_at DESC LIMIT 300`, hostOk ? [hostOk] : []);
  const drift: PickRow[] = driftAlerts.map((a) => {
    const exe = a.dedupe_key.replace(/^drift:[0-9a-f-]+:/, '');
    return { id: a.id, hostId: a.host_id, host: a.host, address: a.address, label: exe, exe };
  });

  return (
    <>
      <AssetTabs />
      <div className="my-3"><HostSubTabs hosts={hostsAll} /></div>
      <AlertFocus hostId={hostOk} kinds={['proc']} focus={sp.focus} />
      {drift.length > 0 && (
        <Card title="初見バイナリ（実行ドリフト）">
          <p className="mb-3 text-xs text-muted">このホストで過去に実行されたことのない実行ファイルです（ベースライン比較）。ドロッパ・マイナー・改ざんの可能性。対象をチェックしてREAD-ONLY調査プロンプトを生成できます。</p>
          <PromptPicker kind="drift" rows={drift} />
        </Card>
      )}
      <Card title="プロセス監視">
        {hosts.length === 0
          ? <p className="text-sm text-muted">プロセスのスナップショットはまだありません（エージェントの次回収集で表示されます）。</p>
          : (<>
              <p className="mb-3 text-xs text-muted">各ホストの ps を定期取得し、メモリ・CPUの推移を同一PID単位で追跡。怪しいプロセス（一時ディレクトリ実行・削除済みexe・リバースシェル・マイナー・CPU張り付き・メモリリーク）は「脅威」にも上がります。</p>
              <ProcessDashboard hosts={hosts} host={hostOk ?? hosts[0]?.id ?? ''} />
            </>)}
      </Card>
    </>
  );
}
