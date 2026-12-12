import Link from 'next/link';
import { ExploreTabs } from '@/components/ExploreTabs';
import { HostSubTabs } from '@/components/HostSubTabs';
import { MaskFree } from '@/components/Mask';
import { Card, Sev, ago } from '@/components/ui';
import { Masked } from '@/components/Mask';
import { q } from '@/lib/db';
import { IMPORTANT_ALERT } from '@/lib/navcounts';
import { AlertPromptPicker } from '@/components/AlertPromptPicker';
import { alertFormAction, trustIp } from '../actions';

// Pull a trailing IP out of a log-alert title so "自分です（このIPを信頼）" can be offered inline.
const IP_RE = /(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}:[0-9a-f:]{2,38})(?!.*\d{1,3}(?:\.\d{1,3}){3})/i;

const ALERT_STATUS: Record<string, string> = { open: '重要', other: 'その他', ack: '確認済み', resolved: '解決済み' };
const MAIL_NOTE: Record<string, string> = { 'below threshold': '通知の基準未満', 'mail disabled': 'メール通知オフ' };
const KIND: Record<string, string> = { vuln: '脆弱性', kev: 'KEV', watch: 'CVE監視', stale: '報告停止', feed: 'フィード', baseline: '基準線', agent: 'エージェント', state: 'ホスト状態', log: 'ログ', disk: 'ディスク' };

export default async function AlertsPage({ searchParams }: { searchParams: Promise<{ status?: string; host?: string }> }) {
  const sp = await searchParams;
  const tab = ['open', 'other', 'ack', 'resolved'].includes(sp.status ?? '') ? sp.status! : 'open';
  const status = tab === 'other' ? 'open' : tab;
  const hostOk = sp.host && /^[0-9a-f-]{36}$/.test(sp.host) ? sp.host : undefined;
  const hostsAll = await q<{ id: string; name: string; kind: string }>('SELECT id, name, kind FROM hosts WHERE NOT disabled ORDER BY name');
  // "important" = open monitoring / detection signals (vulnerabilities live in the 脆弱性 tab, so vuln/kev
  // alert rows are excluded — see IMPORTANT_ALERT).
  const IMPORTANT = `(${IMPORTANT_ALERT})`;
  const scope = tab === 'open' ? `AND ${IMPORTANT}` : tab === 'other' ? `AND NOT ${IMPORTANT}` : '';
  const rows = await q<{ id: string; kind: string; severity: string; title: string; detail: string; created_at: Date; notified_at: Date | null; notify_error: string | null; host_id: string | null }>(
    `SELECT id, kind, severity, title, detail, created_at, notified_at, notify_error, host_id FROM alerts WHERE status=$1 ${scope} ${hostOk ? 'AND host_id=$2' : ''} ORDER BY created_at DESC LIMIT 300`,
    hostOk ? [status, hostOk] : [status],
  );
  const otherN = Number((await q<{ n: string }>(`SELECT count(*) AS n FROM alerts WHERE status='open' AND NOT ${IMPORTANT}`))[0].n);
  // Resolve host name + address for the rows that have a host, so each can get a host-guarded investigation
  // prompt. Done as a separate lookup (not a JOIN) because `hosts` also has a `kind` column, which would make
  // the bare `kind`/`severity` in IMPORTANT_ALERT ambiguous.
  const hostIds = [...new Set(rows.map((r) => r.host_id).filter((x): x is string => !!x))];
  const hmap = new Map<string, { host: string; address: string }>();
  if (hostIds.length) {
    const hs = await q<{ id: string; host: string; address: string }>(
      `SELECT h.id, h.name AS host, COALESCE(CASE WHEN h.kind='pull' THEN pt.ssh_host ELSE h.hostname END, '') AS address
       FROM hosts h LEFT JOIN pull_targets pt ON pt.host_id=h.id WHERE h.id = ANY($1)`,
      [hostIds],
    );
    for (const r of hs) hmap.set(r.id, { host: r.host, address: r.address });
  }
  const pickRows = rows
    .filter((a) => a.host_id)
    .map((a) => ({
      id: a.id, hostId: a.host_id, host: a.host_id ? (hmap.get(a.host_id)?.host ?? null) : null,
      address: a.host_id ? (hmap.get(a.host_id)?.address ?? '') : '',
      kind: a.kind, severity: a.severity, title: a.title, detail: a.detail, agoText: ago(a.created_at),
    }));
  return (
    <>
      <ExploreTabs />
      <div className="my-3"><HostSubTabs hosts={hostsAll} /></div>
    <Card
      title="検知の記録"
      right={
        <div className="flex gap-2 text-sm">
          {['open', 'other', 'ack', 'resolved'].map((x) => (
            <Link key={x} href={`/alerts?status=${x}${hostOk ? `&host=${hostOk}` : ''}`} className={x === tab ? 'font-semibold' : 'text-muted'}>{ALERT_STATUS[x]}{x === 'other' ? `（${otherN}）` : ''}</Link>
          ))}
        </div>
      }
    >
      {tab === 'open' && <p className="mb-3 text-xs text-muted">KEV・緊急・侵入の兆候・監視の停止など、すぐ通知する対象の未対応アラートです。高以下は「その他」にあります。</p>}
      {tab === 'other' && <p className="mb-3 text-xs text-muted">通知の対象外（高以下・情報）の未対応アラートです。日次まとめと詳細画面でのみ扱います。</p>}
      {pickRows.length > 0 && <AlertPromptPicker alerts={pickRows} />}
      {rows.length === 0 ? <p className="text-sm text-muted">該当するアラートはありません。</p> : (
        <ul className="divide-y divide-line">
          {rows.map((a) => (
            <li key={a.id} className="flex flex-col gap-2 py-3 sm:flex-row sm:items-start sm:gap-3">
              <div className="flex min-w-0 flex-1 gap-3">
              <Sev s={a.severity} />
              <div className="min-w-0 flex-1 break-words">
                <div className="text-sm"><MaskFree>{a.title}</MaskFree></div>
                {a.detail && <pre className="mt-1 whitespace-pre-wrap text-xs text-muted"><MaskFree>{a.detail}</MaskFree></pre>}
                <div className="mt-1 text-xs text-muted">
                  {KIND[a.kind] ?? a.kind} · {ago(a.created_at)} · {a.notified_at ? (a.notify_error ? `メール送信なし（${MAIL_NOTE[a.notify_error] ?? a.notify_error}）` : 'メール送信済み') : a.notify_error ? `メール送信失敗：${a.notify_error}` : 'メール送信待ち'}
                  {a.host_id && <> · <Link className="text-accent" href={`/hosts/${a.host_id}`}>ホスト</Link></>}
                </div>
              </div>
              </div>
              <div className="flex flex-wrap gap-1 pl-10 sm:pl-0">
                {a.kind === 'log' && a.title.match(IP_RE)?.[1] && status !== 'ack' && (
                  <form action={trustIp}>
                    <input type="hidden" name="id" value={a.id} /><input type="hidden" name="ip" value={a.title.match(IP_RE)![1]} />
                    <button className="btn-ghost" title="このIPを既知として登録し、今後は通知しません">自分です（<Masked kind="addr">{a.title.match(IP_RE)![1]}</Masked>）</button>
                  </form>
                )}
                {a.kind === 'log' && a.host_id && <Link href={`/logs?host=${a.host_id}`} className="btn-ghost">調べる</Link>}
                <form action={alertFormAction} className="flex gap-1">
                  <input type="hidden" name="id" value={a.id} />
                  {status !== 'ack' && <button name="status" value="ack" className="btn-ghost">確認済み</button>}
                  {status !== 'open' && <button name="status" value="open" className="btn-ghost">未対応に戻す</button>}
                </form>
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
    </>
  );
}
