import { ExploreTabs } from '@/components/ExploreTabs';
import { Card, ago } from '@/components/ui';
import { RawLogs } from '@/components/RawLogs';
import { LogExplorer } from '@/components/LogExplorer';
import { LogThreatPicker } from '@/components/LogThreatPicker';
import { q } from '@/lib/db';
import { HostSubTabs } from '@/components/HostSubTabs';
import { AlertFocus } from '@/components/AlertFocus';
import { rawIngestPaused } from '@/lib/logs';
import { RULES } from '@/lib/rules';
import { getPolicy } from '@/lib/settings';
import { alertFormAction } from '../actions';

const IP_RE = /(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}:[0-9a-f:]{2,38})(?!.*\d{1,3}(?:\.\d{1,3}){3})/i;

export default async function LogsPage({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const sp = await searchParams;
  const policy = await getPolicy();
  const paused = await rawIngestPaused();
  const hostRows = await q<{ id: string; name: string; kind: string }>('SELECT id, name, kind FROM hosts ORDER BY name');
  const hosts = hostRows.map((h) => ({ id: h.id, name: h.name }));
  const pullHosts = hostRows.filter((h) => h.kind === 'pull').map((h) => h.id);
  // Log lag per pull host = now − newest timestamped (web) log line, so the UI can show さくら-type delay
  // and explain why pull hosts are not live-tailed.
  const pullLag: Record<string, number | null> = {};
  if (pullHosts.length) {
    const lagRows = await q<{ host_id: string; lag: number | null }>(
      "SELECT host_id, EXTRACT(EPOCH FROM (now() - max(ts)))::int AS lag FROM raw_logs WHERE ts IS NOT NULL AND received_at > now() - interval '7 days' AND host_id = ANY($1) GROUP BY host_id", [pullHosts]);
    for (const r of lagRows) pullLag[r.host_id] = r.lag;
  }
  const hostOk = sp.host && /^[0-9a-f-]{36}$/.test(sp.host) ? sp.host : undefined;

  const threats = await q<{ id: string; host: string | null; host_id: string | null; title: string; detail: string | null; address: string; created_at: Date; dedupe_key: string }>(
    `SELECT a.id, h.name AS host, a.host_id, a.title, a.detail, a.dedupe_key,
       COALESCE(CASE WHEN h.kind='pull' THEN pt.ssh_host ELSE h.hostname END, '') AS address, a.created_at
     FROM alerts a LEFT JOIN hosts h ON h.id=a.host_id LEFT JOIN pull_targets pt ON pt.host_id=h.id
     WHERE a.kind='log' AND a.status='open' AND a.created_at > now() - interval '24 hours' ${hostOk ? 'AND a.host_id=$1' : ''} ORDER BY a.created_at DESC`, hostOk ? [hostOk] : []);
  // Topic = the alert's dedupe stem without the trailing date; a benign review on it downgrades future
  // recurrences. Only recon / app-errors (and journal recon) are offered the benign action.
  const topicOf = (k: string) => k.replace(/:\d{4}-\d{2}-\d{2}$/, '');

  const sigmaTitles = Object.fromEntries((await q<{ id: string; title: string }>('SELECT id, title FROM sigma_rules')).map((r) => [r.id, `Sigma: ${r.title}`]));
  const hostMap = Object.fromEntries(hosts.map((h) => [h.id, h.name]));
  const ruleTitleMap = Object.fromEntries([...RULES.map((r) => [r.id, r.title]), ...Object.entries(sigmaTitles)]);
  const vhostList = (await q<{ vhost: string }>("SELECT DISTINCT vhost FROM web_daily WHERE day > current_date - 35 ORDER BY vhost")).map((r) => r.vhost);

  return (
    <>
      <ExploreTabs />
      <div className="my-3"><HostSubTabs hosts={hosts} /></div>
      {/* Deep-link from a notification/mail: pin the clicked log alert at the top (any age, ringed), the way
          every other detection page does. Only when &focus= is present, so normal browsing stays uncluttered. */}
      {sp.focus && <div className="mb-3"><AlertFocus hostId={hostOk} kinds={['log']} focus={sp.focus} label="この通知の事象（ログ脅威）" /></div>}
      {paused && (
        <div className="rounded-md border border-orange-400 bg-orange-50 px-4 py-3 text-sm text-orange-900 dark:bg-orange-950 dark:text-orange-100">
          ディスク使用率が上限（{policy.diskGuardPercent}%）を超えたため、生ログの保存を停止しています。ルール判定と集計は続けています。
        </div>
      )}

      <Card title={`ログ脅威（直近24時間・未対応 ${threats.length}件）`}>
        {threats.length === 0 ? <p className="text-sm text-green-600">✅ 直近24時間に未対応のログ脅威はありません。</p> : (
          <LogThreatPicker
            threats={threats.map((t) => {
              const topic = topicOf(t.dedupe_key);
              return {
                id: t.id, host: t.host, hostId: t.host_id, address: t.address,
                title: t.title, detail: t.detail, agoText: ago(t.created_at),
                ip: t.title.match(IP_RE)?.[1] ?? null,
                // offer "benign (downgrade future)" only for the downgradeable classes, and not if already downgraded
                topic, benignReviewable: /:(recon|app-errors)$/.test(topic) && !t.dedupe_key.startsWith('logack:'),
              };
            })}
            ackAction={alertFormAction}
          />
        )}
      </Card>

      {/* One BI panel: measure × dimension × chart, drill-down to the raw logs below */}
      <Card title="ログエクスプローラ">
        <LogExplorer hosts={hostMap} ruleTitles={ruleTitleMap} initialHost={hostOk} initialCat={sp.cat} />
      </Card>

      {/* raw logs (client, in-place) */}
      <div id="raw" className="scroll-mt-20">
        <Card title={`生ログ（条件連動・最大300行／保存 ${policy.logRetentionDays}日）`}>
          <RawLogs hosts={hostMap} ruleTitles={ruleTitleMap} vhosts={vhostList} retentionDays={policy.logRetentionDays} initialHost={hostOk} trustedIps={policy.trustedIps ?? []} pullHosts={pullHosts} pullLag={pullLag} />
        </Card>
      </div>
    </>
  );
}
