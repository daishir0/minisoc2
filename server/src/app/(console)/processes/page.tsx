import Link from 'next/link';
import { AssetTabs } from '@/components/AssetTabs';
import { HostSubTabs } from '@/components/HostSubTabs';
import { Card, ago } from '@/components/ui';
import { Masked, MaskFree } from '@/components/Mask';
import { AlertFocus } from '@/components/AlertFocus';
import { ProcessDashboard } from '@/components/ProcessDashboard';
import { ProcPeaks } from '@/components/ProcPeaks';
import { NoticeTabs } from '@/components/NoticeTabs';
import { PromptPicker, type PickRow } from '@/components/PromptPicker';
import { ProcJudgeCard } from '@/components/ProcJudgeCard';
import { procUnknownKey } from '@/lib/procmon';
import { q, q1 } from '@/lib/db';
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
  // Process lifecycle for the selected host. The raw table is dominated by ephemeral noise (kernel threads,
  // per-connection DB backends, short-lived pollers), so we show only NOTABLE processes: not a kernel thread
  // / known ephemeral, and that lived ≥ 2 minutes. Split into "currently running" (longest uptime first) and
  // "recently ended" (most recent first) so the record is actually readable. Generic/portable.
  const NOTABLE_EVT = `cmd NOT LIKE '[%'
      AND cmd NOT LIKE 'systemd-userwork%'
      AND cmd NOT LIKE 'postgres: % idle%' AND cmd NOT LIKE 'postgres: % authentication%' AND cmd NOT LIKE 'postgres: % startup%'
      AND COALESCE(ended_at, now()) - started_at >= interval '2 minutes'`;
  type LifeRow = { pid: number; usr: string; cmd: string; started_at: Date; ended_at: Date | null };
  const lifeRunning = hostOk ? await q<LifeRow>(
    `SELECT pid, usr, cmd, started_at, ended_at FROM host_proc_event WHERE host_id=$1 AND ended_at IS NULL AND ${NOTABLE_EVT} ORDER BY started_at ASC LIMIT 20`, [hostOk]) : [];
  const lifeEnded = hostOk ? await q<LifeRow>(
    `SELECT pid, usr, cmd, started_at, ended_at FROM host_proc_event WHERE host_id=$1 AND ended_at IS NOT NULL AND ${NOTABLE_EVT} ORDER BY ended_at DESC LIMIT 20`, [hostOk]) : [];
  const lifeTotal = hostOk ? Number((await q<{ n: string }>('SELECT count(*) n FROM host_proc_event WHERE host_id=$1', [hostOk]))[0]?.n ?? 0) : 0;
  // 要確認（open process alerts, excluding the drift rows which have their own tab) for the 注意 card.
  const review = hostOk ? await q<{ id: string; severity: string; title: string }>(
    `SELECT id::text, severity, title FROM alerts WHERE host_id=$1 AND kind='proc' AND status='open' AND dedupe_key NOT LIKE 'drift:%' ORDER BY created_at DESC LIMIT 50`, [hostOk]) : [];

  // The "is this process fine?" card: opened from a "not in the normal list" alert (mail link, any status —
  // the process has usually ended by the time the mail is read) or from the normal list (?pk=[ident, usr]).
  let judge: { ident: string; usr: string; fromAlert: boolean } | null = null;
  if (hostOk && sp.focus && /^\d{1,19}$/.test(sp.focus)) {
    const a = await q1<{ dedupe_key: string }>("SELECT dedupe_key FROM alerts WHERE id=$1 AND host_id=$2 AND kind='proc'", [sp.focus, hostOk]);
    const k = a ? procUnknownKey(a.dedupe_key) : null;
    if (k) judge = { ...k, fromAlert: true };
  }
  if (hostOk && !judge && sp.pk) {
    try {
      const v: unknown = JSON.parse(sp.pk);
      if (Array.isArray(v) && typeof v[0] === 'string' && typeof v[1] === 'string') judge = { ident: v[0], usr: v[1], fromAlert: false };
    } catch { /* not a valid key: no card */ }
  }

  return (
    <>
      <AssetTabs />
      <div className="my-3"><HostSubTabs hosts={hostsAll} /></div>
      {judge && hostOk && <div className="mb-3"><ProcJudgeCard hostId={hostOk} ident={judge.ident} usr={judge.usr} fromAlert={judge.fromAlert} /></div>}
      <AlertFocus hostId={hostOk} kinds={['proc']} focus={judge ? undefined : sp.focus} onSuppress={suppressProcAlert} />
      {!hostOk && drift.length > 0 && (
        <Card title="初見バイナリ（実行ドリフト）">
          <p className="mb-3 text-xs text-muted">過去に実行されたことのない実行ファイルです（ベースライン比較）。ドロッパ・マイナー・改ざんの可能性。対象をチェックしてREAD-ONLY調査プロンプトを生成できます。</p>
          <PromptPicker kind="drift" rows={drift} />
        </Card>
      )}
      <Card title={hostOk ? '状態・プロセス一覧' : 'プロセス監視'}>
        {hosts.length === 0
          ? <p className="text-sm text-muted">プロセスのスナップショットはまだありません（エージェントの次回収集で表示されます）。</p>
          : hostOk
          ? (<>
              <p className="mb-3 text-xs text-muted">直近スキャンの状態と全プロセス一覧です。<b>行をクリック</b>するとそのプロセスの直近トレンドを開けます。ライブ監視で数秒ごとの変化も追えます。長期の推移や重い時間の原因は下の「負荷のふりかえり」で確認できます。</p>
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

      {hostOk && (
        <Card title="負荷のふりかえり（重い時間の原因）">
          <p className="mb-3 text-xs text-muted">過去にCPU/メモリが重かった時間帯を長期にさかのぼって確認できます。グラフの<b>重い所をクリック</b>すると、その瞬間のプロセス内訳・起動/終了・アラートをまとめて表示します。</p>
          <ProcPeaks host={hostOk} />
        </Card>
      )}

      {hostOk && (
        <Card title="注意が必要なプロセス">
          <NoticeTabs drift={drift} review={review} accepted={accepted} unsuppressProc={unsuppressProc} />
        </Card>
      )}

      {hostOk && (lifeRunning.length > 0 || lifeEnded.length > 0) && (
        <details className="rounded-lg border border-line bg-panel">
          <summary className="cursor-pointer px-4 py-3 text-sm font-semibold [&::-webkit-details-marker]:hidden">起動/終了の記録 <span className="font-normal text-muted">（主なプロセスのみ・短命/カーネルは除外）</span></summary>
          <div className="space-y-4 border-t border-line p-4">
            <p className="text-xs text-muted">2分以上動いた主なプロセスの起動・終了です（カーネルスレッドや短命の接続処理など {lifeTotal.toLocaleString()} 件の雑多な記録は除外）。起動時刻は etime から逆算するため監視開始前から動いているものも正確です。</p>
            <div>
              <div className="mb-1 text-xs font-semibold">稼働中（稼働が長い順）</div>
              {lifeRunning.length === 0 ? <p className="text-xs text-muted">なし</p> : (
                <ul className="divide-y divide-line">
                  {lifeRunning.map((e, i) => {
                    const dur = fmtDur(Date.now() - new Date(e.started_at).getTime());
                    return (
                      <li key={i} className="flex flex-wrap items-center gap-x-2 gap-y-0.5 py-1.5 text-xs">
                        <span className="shrink-0 rounded bg-green-100 px-1.5 py-0.5 text-[10px] font-semibold text-green-700 dark:bg-green-950 dark:text-green-200">稼働中</span>
                        <span className="min-w-0 flex-1 basis-40 truncate font-mono" title={e.cmd}><MaskFree>{e.cmd}</MaskFree></span>
                        <span className="shrink-0 text-muted">{e.usr}</span>
                        <span className="shrink-0 whitespace-nowrap tabular-nums text-muted">稼働 {dur}</span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
            <div>
              <div className="mb-1 text-xs font-semibold">最近終了（長く動いたもの）</div>
              {lifeEnded.length === 0 ? <p className="text-xs text-muted">なし</p> : (
                <ul className="divide-y divide-line">
                  {lifeEnded.map((e, i) => {
                    const dur = fmtDur(new Date(e.ended_at!).getTime() - new Date(e.started_at).getTime());
                    return (
                      <li key={i} className="flex flex-wrap items-center gap-x-2 gap-y-0.5 py-1.5 text-xs text-muted">
                        <span className="shrink-0 rounded bg-bg px-1.5 py-0.5 text-[10px] font-semibold">終了</span>
                        <span className="min-w-0 flex-1 basis-40 truncate font-mono" title={e.cmd}><MaskFree>{e.cmd}</MaskFree></span>
                        <span className="shrink-0">{e.usr}</span>
                        <span className="shrink-0 whitespace-nowrap tabular-nums">{new Date(e.ended_at!).toLocaleString('ja-JP', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })}（{dur}）</span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>
        </details>
      )}

      {!hostOk && accepted.length > 0 && (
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
