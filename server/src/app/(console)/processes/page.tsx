import { AssetTabs } from '@/components/AssetTabs';
import { Card } from '@/components/ui';
import { ProcessDashboard } from '@/components/ProcessDashboard';
import { q } from '@/lib/db';

// 資産 ▸ プロセス: per-host process dashboard (ps inventory + memory/CPU time series + per-PID trend),
// with suspicious processes surfaced. Data from the host_proc snapshots the agent / pull collection stores.
export const dynamic = 'force-dynamic';

export default async function ProcessesPage() {
  const hosts = await q<{ id: string; name: string; kind: string }>(
    `SELECT h.id, h.name, h.kind FROM hosts h
     WHERE NOT h.disabled AND EXISTS(SELECT 1 FROM host_proc hp WHERE hp.host_id=h.id)
     ORDER BY h.name`);
  return (
    <>
      <AssetTabs />
      <Card title="プロセス監視">
        {hosts.length === 0
          ? <p className="text-sm text-muted">プロセスのスナップショットはまだありません（エージェントの次回収集で表示されます）。</p>
          : (<>
              <p className="mb-3 text-xs text-muted">各ホストの ps を定期取得し、メモリ・CPUの推移を同一PID単位で追跡。怪しいプロセス（一時ディレクトリ実行・削除済みexe・リバースシェル・マイナー・CPU張り付き・メモリリーク）は「脅威」にも上がります。</p>
              <ProcessDashboard hosts={hosts} />
            </>)}
      </Card>
    </>
  );
}
