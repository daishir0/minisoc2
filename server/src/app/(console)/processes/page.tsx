import Link from 'next/link';
import { AssetTabs } from '@/components/AssetTabs';
import { HostSubTabs } from '@/components/HostSubTabs';
import { Card, ago } from '@/components/ui';
import { Masked, MaskFree } from '@/components/Mask';
import { AlertFocus } from '@/components/AlertFocus';
import { ProcessDashboard } from '@/components/ProcessDashboard';
import { PromptPicker, type PickRow } from '@/components/PromptPicker';
import { q } from '@/lib/db';
import { suppressProcAlert, unsuppressProc } from '../actions';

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
  // Accepted process findings ("今後は通知しない") so they are not invisible-forever, with a one-click 解除.
  const accepted = await q<{ suppress_key: string; label: string | null; host: string | null; created_at: Date }>(
    `SELECT a.suppress_key, a.label, h.name AS host, a.created_at
       FROM proc_ack a LEFT JOIN hosts h ON h.id=a.host_id
      ${hostOk ? 'WHERE a.host_id=$1' : ''} ORDER BY a.created_at DESC`, hostOk ? [hostOk] : []);
  // Fleet roll-up for the "全ホスト" view: one row per host with its latest process snapshot (count /
  // peak CPU / peak RSS / last scan) and its open process-alert count. Each links to the per-host detail.
  const fleet = hostOk ? [] : await q<{ id: string; name: string; kind: string; last_scan: Date; procs: string; max_cpu: number; max_rss_kb: string; alerts: string }>(
    `WITH latest AS (SELECT host_id, max(scanned_at) AS last_scan FROM host_proc GROUP BY host_id)
     SELECT h.id, h.name, h.kind, l.last_scan,
       (SELECT count(*) FROM host_proc p WHERE p.host_id=h.id AND p.scanned_at=l.last_scan) AS procs,
       (SELECT max(p.cpu) FROM host_proc p WHERE p.host_id=h.id AND p.scanned_at=l.last_scan) AS max_cpu,
       (SELECT max(p.rss_kb) FROM host_proc p WHERE p.host_id=h.id AND p.scanned_at=l.last_scan) AS max_rss_kb,
       (SELECT count(*) FROM alerts a WHERE a.host_id=h.id AND a.kind='proc' AND a.status='open') AS alerts
     FROM hosts h JOIN latest l ON l.host_id=h.id
     WHERE NOT h.disabled
     ORDER BY (SELECT count(*) FROM alerts a WHERE a.host_id=h.id AND a.kind='proc' AND a.status='open') DESC, h.name`);
  const fmtRss = (kb: number) => { const mb = Math.round(kb / 1024); return mb >= 1024 ? (mb / 1024).toFixed(1) + 'GB' : mb + 'MB'; };
  const fmtDur = (ms: number) => { const s = Math.max(0, Math.round(ms / 1000)); if (s < 90) return `${s}秒`; const m = Math.round(s / 60); if (m < 90) return `${m}分`; const h = Math.round(m / 60); return h < 48 ? `${h}時間` : `${Math.round(h / 24)}日`; };
  // Process lifecycle history for the selected host (started/ended records derived from the snapshots).
  const lifecycle = hostOk ? await q<{ pid: number; usr: string; cmd: string; started_at: Date; ended_at: Date | null }>(
    'SELECT pid, usr, cmd, started_at, ended_at FROM host_proc_event WHERE host_id=$1 ORDER BY GREATEST(started_at, COALESCE(ended_at, started_at)) DESC LIMIT 80', [hostOk]) : [];

  return (
    <>
      <AssetTabs />
      <div className="my-3"><HostSubTabs hosts={hostsAll} /></div>
      <AlertFocus hostId={hostOk} kinds={['proc']} focus={sp.focus} onSuppress={suppressProcAlert} />
      {drift.length > 0 && (
        <Card title="初見バイナリ（実行ドリフト）">
          <p className="mb-3 text-xs text-muted">このホストで過去に実行されたことのない実行ファイルです（ベースライン比較）。ドロッパ・マイナー・改ざんの可能性。対象をチェックしてREAD-ONLY調査プロンプトを生成できます。</p>
          <PromptPicker kind="drift" rows={drift} />
        </Card>
      )}
      <Card title="プロセス監視">
        {hosts.length === 0
          ? <p className="text-sm text-muted">プロセスのスナップショットはまだありません（エージェントの次回収集で表示されます）。</p>
          : hostOk
          ? (<>
              <p className="mb-3 text-xs text-muted">各ホストの ps を定期取得し、メモリ・CPUの推移を同一PID単位で追跡。怪しいプロセス（一時ディレクトリ実行・削除済みexe・リバースシェル・マイナー・CPU張り付き・メモリリーク）は「脅威」にも上がります。</p>
              <ProcessDashboard hosts={hosts} host={hostOk} />
            </>)
          : (<>
              <p className="mb-3 text-xs text-muted">全ホストの最新プロセススナップショットの俯瞰です。ホストを選ぶと、そのホストの ps 一覧・メモリ/CPU推移・PID別トレンドなど詳細を表示します。不審プロセスは「脅威」にも上がります。</p>
              <div className="overflow-x-auto">
                <table className="tbl text-sm">
                  <thead><tr className="text-left"><th>ホスト</th><th className="text-right">プロセス数</th><th className="text-right">最大CPU</th><th className="text-right">最大RSS</th><th className="text-right">不審</th><th>最終スキャン</th><th></th></tr></thead>
                  <tbody>
                    {fleet.map((f) => (
                      <tr key={f.id} className={Number(f.alerts) > 0 ? 'bg-red-50 dark:bg-red-950/30' : ''}>
                        <td><Link href={`/processes?host=${f.id}`} className="font-medium text-accent"><Masked kind="host">{f.name}</Masked></Link> <span className="text-xs text-muted">{f.kind}</span></td>
                        <td className="text-right tabular-nums">{Number(f.procs).toLocaleString()}</td>
                        <td className="text-right tabular-nums">{Math.round(f.max_cpu)}%</td>
                        <td className="text-right tabular-nums">{fmtRss(Number(f.max_rss_kb))}</td>
                        <td className={`text-right tabular-nums ${Number(f.alerts) > 0 ? 'font-bold text-red-600' : 'text-muted'}`}>{f.alerts}</td>
                        <td className="whitespace-nowrap text-xs text-muted">{f.last_scan ? ago(f.last_scan) : '—'}</td>
                        <td className="whitespace-nowrap text-right"><Link href={`/processes?host=${f.id}`} className="text-xs text-accent">開く →</Link></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>)}
      </Card>

      {hostOk && lifecycle.length > 0 && (
        <Card title="プロセス・ライフサイクル（起動/終了の記録）">
          <p className="mb-3 text-xs text-muted">連続サンプリングから導出した、このホストでのプロセスの起動・終了の記録です（起動時刻は etime から逆算するため、監視開始前から動いているものも正確）。いつ何が起動/終了したかを後から追えます。</p>
          <div className="overflow-x-auto">
            <table className="tbl text-xs">
              <thead><tr className="text-left"><th>状態</th><th>プロセス（pid）</th><th>ユーザー</th><th>起動</th><th>終了 / 経過</th></tr></thead>
              <tbody>
                {lifecycle.map((e, i) => {
                  const running = !e.ended_at;
                  const dur = fmtDur((running ? Date.now() : new Date(e.ended_at!).getTime()) - new Date(e.started_at).getTime());
                  return (
                    <tr key={i} className={running ? '' : 'text-muted'}>
                      <td className="whitespace-nowrap">{running ? <span className="font-semibold text-green-600">稼働中</span> : '終了'}</td>
                      <td className="max-w-[360px] truncate font-mono" title={e.cmd}><MaskFree>{e.cmd}</MaskFree> <span className="text-muted">{e.pid}</span></td>
                      <td className="whitespace-nowrap">{e.usr}</td>
                      <td className="whitespace-nowrap">{new Date(e.started_at).toLocaleString('ja-JP')}</td>
                      <td className="whitespace-nowrap">{running ? `稼働 ${dur}` : `${new Date(e.ended_at!).toLocaleString('ja-JP')}（${dur}）`}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {accepted.length > 0 && (
        <Card title={`承知済み（今後は通知しない）・${accepted.length}件`}>
          <p className="mb-3 text-xs text-muted">「今後は通知しない」で受容したプロセス事象です（例：更新後に残った削除済みバイナリ）。毎日の再通知は止めています。解除すると再び通知対象に戻ります。</p>
          <ul className="divide-y divide-line">
            {accepted.map((a) => (
              <li key={a.suppress_key} className="flex flex-wrap items-center gap-2 py-2 text-sm">
                <span className="min-w-0 flex-1 break-words">{a.host && <><Masked kind="host">{a.host}</Masked> · </>}{a.label ?? a.suppress_key}</span>
                <form action={unsuppressProc}>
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
