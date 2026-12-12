import { ExploreTabs } from '@/components/ExploreTabs';
import { Card, Sev, ago } from '@/components/ui';
import { AlertFocus } from '@/components/AlertFocus';
import { Masked } from '@/components/Mask';
import { CopyBlock } from '@/components/CopyBlock';
import { q } from '@/lib/db';
import { HostSubTabs } from '@/components/HostSubTabs';
import { incidentPrompt } from '@/lib/incidentprompt';
import { alertFormAction } from '../actions';

// 脅威 ▸ 相関 (ID7): correlated incidents (several signals that co-occurred on one host). Each gets a single
// READ-ONLY kill-chain investigation prompt, computed server-side from the component signals in its detail.
export const dynamic = 'force-dynamic';

export default async function IncidentsPage({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const sp = await searchParams;
  const hostOk = sp.host && /^[0-9a-f-]{36}$/.test(sp.host) ? sp.host : undefined;
  const rows = await q<{ id: string; host_id: string; host: string; address: string; title: string; detail: string; severity: string; created_at: Date }>(
    `SELECT a.id, a.host_id, h.name AS host,
       COALESCE(CASE WHEN h.kind='pull' THEN pt.ssh_host ELSE h.hostname END, '') AS address,
       a.title, a.detail, a.severity, a.created_at
     FROM alerts a JOIN hosts h ON h.id=a.host_id LEFT JOIN pull_targets pt ON pt.host_id=h.id
     WHERE a.kind='incident' AND a.status='open' ${hostOk ? 'AND a.host_id=$1' : ''} ORDER BY a.created_at DESC LIMIT 100`, hostOk ? [hostOk] : []);

  const hostsAll = await q<{ id: string; name: string; kind: string }>('SELECT id, name, kind FROM hosts WHERE NOT disabled ORDER BY name');
  return (
    <>
      <ExploreTabs />
      <div className="my-3"><HostSubTabs hosts={hostsAll} /></div>
      <AlertFocus hostId={hostOk} kinds={['incident']} focus={sp.focus} />
      <Card title="相関インシデント（キルチェーン）">
        <p className="mb-3 text-xs text-muted">短時間に複数の兆候（ログ脅威・初見バイナリ・不審な通信先・ファイル改ざん等）が連鎖したものを1件にまとめ、危険な組み合わせをスコアで昇格します。日次SOC分析（人の深掘り）とは別に、常時・自動で一次検知します。各インシデントに一括のREAD-ONLY調査プロンプトを用意しています。</p>
        {rows.length === 0 ? <p className="text-sm text-muted">現在、相関インシデントはありません。</p> : (
          <ul className="space-y-4">
            {rows.map((a) => {
              // detail lines like "【不審な通信先】title / title" → signals for the prompt.
              const signals = a.detail.split('\n').flatMap((l) => {
                const m = l.match(/^【(.+?)】(.+)$/);
                if (!m) return [];
                return m[2].split(' / ').map((t) => ({ kind: m[1], title: t.trim() })).filter((s) => s.title);
              });
              const prompt = incidentPrompt({ host: a.host, address: a.address, hostId: a.host_id }, signals);
              return (
                <li key={a.id} className="rounded-lg border border-line p-3">
                  <div className="flex flex-wrap items-center gap-2 text-sm">
                    <Sev s={a.severity} /><span className="font-semibold"><Masked kind="host">{a.host}</Masked></span>
                    <span className="text-muted">{a.title.replace(/^\[[^\]]+\]\s*/, '')}</span>
                    <span className="ml-auto text-xs text-muted">{ago(a.created_at)}</span>
                    <form action={alertFormAction} className="flex gap-1">
                      <input type="hidden" name="id" value={a.id} />
                      <button name="status" value="ack" className="btn-ghost" title="このインシデントを確認済みにして一覧から外す（調査して問題なしと判断したとき）">確認済み</button>
                    </form>
                  </div>
                  <pre className="mt-2 whitespace-pre-wrap break-words text-xs text-muted">{a.detail}</pre>
                  <details className="mt-2">
                    <summary className="cursor-pointer text-xs text-accent">📋 一括の調査プロンプト（READ-ONLY）</summary>
                    <div className="mt-2"><CopyBlock text={prompt} mask={[{ from: a.host, kind: 'host' }, { from: a.address, kind: 'addr' }]} /></div>
                  </details>
                </li>
              );
            })}
          </ul>
        )}
      </Card>
    </>
  );
}
