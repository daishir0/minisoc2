import { mutedByCollect } from './procmonmath';
import { q, q1 } from './db';
import { sendMail } from './mail';
import { getMail, getPolicy, type PolicySettings } from './settings';
import { atLeast, sevInSql } from './severity';
import { CVE_SELECT, CVE_JOIN, cveScore, cveSort, groupByCve, type CveRow } from './mailfmt';
import { getRuleOverrides } from './ruleconfig';

const nul = (x: string) => x.replace(/\u0000/g, '|'); // Postgres text rejects NUL

export interface NewAlert {
  kind: 'vuln' | 'kev' | 'watch' | 'stale' | 'feed' | 'baseline' | 'agent' | 'state' | 'log' | 'disk' | 'proc' | 'crypto' | 'netconn' | 'incident' | 'scan';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  hostId?: string | null;
  title: string;
  detail?: string;
  dedupeKey: string;
  // One-time "point" notices (e.g. baseline/enrollment) should still be mailed once (notified_at is independent
  // of status) but must not linger as an open alert forever. Pass 'resolved' for those.
  status?: 'open' | 'resolved';
}

// Alerts worth a live toast in the console. Excludes plain `vuln` (bulk CVE matching can create hundreds at
// once — those belong on the dashboard, not as popups); KEV and the detect-side kinds do pop.
const TOAST_KINDS = new Set(['kev', 'watch', 'stale', 'feed', 'disk', 'proc', 'crypto', 'netconn', 'incident', 'scan', 'log', 'baseline', 'agent']);
const toastWorthy = (kind: string, sev: string) => kind !== 'vuln' && (sev === 'critical' || sev === 'high' || TOAST_KINDS.has(kind));

// Idempotent: the same dedupe key never creates a second alert.
export async function raiseAlert(a: NewAlert): Promise<boolean> {
  const r = await q1<{ id: string }>(
    `INSERT INTO alerts(kind, severity, host_id, title, detail, dedupe_key, status) VALUES ($1,$2,$3,$4,$5,$6,$7)
     ON CONFLICT (dedupe_key) DO NOTHING RETURNING id`,
    [a.kind, a.severity, a.hostId ?? null, nul(a.title).slice(0, 500), nul(a.detail ?? '').slice(0, 10000), nul(a.dedupeKey).slice(0, 1000), a.status ?? 'open'],
  );
  // Only a genuinely new alert (not a dedupe hit) notifies the live toast feed; the worker relays it to
  // connected consoles over SSE. Fire-and-forget — the notify never blocks or fails the alert.
  if (r && toastWorthy(a.kind, a.severity)) {
    const ev = JSON.stringify({ id: r.id, kind: a.kind, severity: a.severity, hostId: a.hostId ?? null, title: nul(a.title).slice(0, 200), at: Date.now() });
    try { await q("SELECT pg_notify('alert_new', $1)", [ev]); } catch { /* best effort */ }
  }
  return !!r;
}

// What gets emailed immediately = the "Act now" bucket, to stop the flood of ordinary critical vulns.
// - KEV, watched CVEs, host/feed/disk health, baselines, info: always immediate (curated / low volume).
// - Non-vuln critical (intrusion-ish state/log/agent): immediate.
// - Plain `vuln` findings: immediate ONLY when exploit probability is high (EPSS >= ACT_EPSS). Everything
//   else goes to the daily digest. This is what cuts the hundreds of low-EPSS critical-CVE mails.
// 'incident' (kill chain) and 'netconn' (own server → known C2) are always urgent regardless of the computed
// severity: a correlated multi-signal event or an outbound C2 call must reach the inbox immediately.
const IMMEDIATE_KINDS = new Set(['kev', 'stale', 'feed', 'disk', 'baseline', 'incident', 'netconn']);
const ACT_EPSS = 0.5;

// Resolve the EPSS score of a `vuln` alert from the CVE embedded in its dedupe key
// (`vuln:<hostId>:<vulnId>|<ecosystem>|<pkg>:<ts>`). Returns null when unknown.
async function vulnEpss(dedupeKey: string): Promise<number | null> {
  const m = /^vuln:[0-9a-f-]+:([^|]+)\|/.exec(dedupeKey);
  if (!m) return null;
  const vid = m[1];
  const cve = vid.replace(/^(UBUNTU|DEBIAN)-/, '');
  const r = await q1<{ s: number | null }>(
    'SELECT max(e.score) AS s FROM epss e WHERE e.cve=$1 OR e.cve = ANY(SELECT unnest(aliases) FROM vulns v WHERE v.id=$2)', [cve, vid]);
  return r?.s ?? null;
}

async function immediate(a: { kind: string; severity: string; dedupe_key: string }, policy: PolicySettings): Promise<boolean> {
  // Traffic blackout (web-gap) and benign-confirmed recurring web spikes (web-ack) are quiet, low-urgency
  // signals: they stay open alerts (counted in the daily digest and on the host page) but never fire an
  // immediate "threat detected" mail — they belong in the daily summary, not the inbox.
  if (a.dedupe_key.startsWith('web-gap:') || a.dedupe_key.startsWith('logack:')) return false;
  // Process-monitoring criteria the operator set themselves (CPU threshold, process outside the normal list)
  // are an explicit request to be told, so they mail regardless of the mail line.
  if (a.dedupe_key.startsWith('procmon:')) return true;
  // Log rules are governed solely by their per-rule notify setting so real-time detection does not flood the
  // inbox: 'mail' emails immediately, 'web' (the default) shows on screen + daily digest only. ('off' never
  // creates the alert.) An operator opts a rule into immediate mail in 設定 ▸ 検知ルール.
  if (a.kind === 'log') {
    const ov = (await getRuleOverrides()).get(a.dedupe_key.split(':')[1] ?? '');
    return ov?.notify === 'mail';
  }
  if (a.kind === 'vuln') { const e = await vulnEpss(a.dedupe_key); return (e != null && e >= ACT_EPSS) || atLeast(a.severity, policy.mailLevel); }
  if (a.kind === 'watch') {
    if (policy.watchAlwaysImmediate) return true;
    if (/^watch-(fixable|upstream-fix)/.test(a.dedupe_key)) return true; // a published fix → always tell now
    return atLeast(a.severity, policy.mailLevel); // a mere detection follows the mail line
  }
  return IMMEDIATE_KINDS.has(a.kind) || a.severity === 'critical' || a.severity === 'info';
}

// --- immediate-notification wording ------------------------------------------------------------------
// Every immediate mail has a self-explanatory subject "即時通知：<なぜ今届いたか>", a one-sentence plain
// description of the situation, and a link to the page where the reader can act right now. Intrusion /
// monitoring events ("今すぐ人が見るべき") go one-per-event so they are never buried; vulnerability and
// watched-CVE detections ("情報・対応は順次") are each batched into a single mail.
interface PendingAlert { id: string; kind: string; severity: string; title: string; detail: string; created_at: Date; host_id: string | null; host_name: string | null; dedupe_key: string }
type Mail = { subject: string; body: string };

const URGENT_KINDS = new Set(['state', 'log', 'stale', 'feed', 'disk', 'agent', 'baseline', 'proc', 'crypto', 'netconn', 'incident']);
const stripHost = (t: string) => t.replace(/^\[[^\]]+\]\s*/, '').replace(/\s+/g, ' ').trim();
const cveOf = (t: string) => (t.match(/CVE-\d{4}-\d+/) ?? ['CVE不明'])[0];

// Subject tail (the reason) and the opening sentence, per urgent kind. `rep` (the representative alert) lets
// a kind whose alert can mean two opposite things — disk 逼迫 vs 復旧 — word itself from that alert's state.
function urgentWording(host: string, kind: string, rep?: { dedupe_key: string; title: string; detail?: string | null }): { reason: string; sentence: string; actsOnHost: boolean; label?: string; extra?: string[] } {
  switch (kind) {
    case 'state': return { reason: `${host} で侵入の兆候を検出`, sentence: `${host} でホスト状態の重大な変化（侵入の兆候）を検出しました。`, actsOnHost: true };
    case 'log': return { reason: `${host} でログ異常を検出`, sentence: `${host} でログ上に通常と異なる変化を検出しました（内容は下記のとおり。偵察・アプリ起因・実攻撃かは内訳をご確認ください）。`, actsOnHost: true };
    case 'stale': return { reason: `${host} からの報告が停止`, sentence: `${host} からの定期報告が途絶えています。`, actsOnHost: true };
    // The disk alert fires on BOTH crossing: paused (逼迫) and resumed (復旧). dedupe_key is `disk:<paused>:…`,
    // so `disk:false` (or a 再開/下回 title) is the recovery — word it as recovery, not as a shortage.
    case 'disk': {
      // Per-host storage-pressure alert (資産▸ストレージ): a monitored host's filesystem crossed the usage
      // threshold. Distinct from the minisoc2 server's own raw-log guard (disk:true/false below).
      if (rep && /^diskusage:/.test(rep.dedupe_key)) {
        return { reason: `${host} でストレージ逼迫`, sentence: `${host} のストレージ使用率がしきい値を超えました（詳細は下記）。空き容量の確保をご検討ください。`, actsOnHost: true, label: 'ストレージ逼迫' };
      }
      const recovered = !!rep && (/^disk:false/.test(rep.dedupe_key) || /再開|下がった|下回/.test(rep.title));
      return recovered
        ? { reason: `${host} でディスク逼迫が解消`, sentence: `${host} のディスク使用率が上限を下回り、生ログの保存を再開しました（逼迫は解消）。`, actsOnHost: true, label: 'ディスク復旧' }
        : { reason: `${host} でディスク逼迫`, sentence: `${host} のディスク使用率が上限を超え、生ログの保存を一時停止しました（ルール判定と集計は継続）。`, actsOnHost: true, label: 'ディスク逼迫' };
    }
    case 'agent': return { reason: `${host} でエージェントの異常`, sentence: `${host} のエージェントに異常が発生しました。`, actsOnHost: true };
    case 'baseline': return { reason: `${host} の監視基準線を確立`, sentence: `${host} の監視基準線（ベースライン）を確立しました。`, actsOnHost: true };
    case 'proc':
      if (rep?.dedupe_key.startsWith('procmon:')) {
        return /:cpu:/.test(rep.dedupe_key)
          ? { reason: `${host} のCPU使用率が基準を超過`, sentence: `${host} のCPU使用率が、設定した基準を超えた状態が続いています。`, actsOnHost: true }
          : { reason: `${host} で平時にないプロセス`, sentence: `${host} で、平時のプロセスリストにないプロセスが動いています。`, actsOnHost: true,
              // Judging aids from the alert detail (identities only, never a full command line).
              extra: [...(rep.detail ?? '').split('\n').filter((l) => /^(?:起動元|似た登録済み|注意点)：/.test(l)).map((l) => l.slice(0, 300)),
                'リンク先で起動元と過去の出現を確認し、問題なければ「平時として登録」できます（以後は通知しません）。'] };
      }
      return { reason: `${host} で不審なプロセス`, sentence: `${host} で不審なプロセスを検出しました（リバースシェル/マイナー/一時ディレクトリ実行など）。`, actsOnHost: true };
    case 'crypto': return { reason: `${host} で暗号/証明書の問題`, sentence: `${host} で暗号・TLS証明書の問題を検出しました（弱い鍵/旧TLS/期限など）。`, actsOnHost: true };
    case 'feed': return { reason: `脅威フィードの異常`, sentence: `脅威情報フィードの取得に問題が発生しました（検知の鮮度に影響する可能性）。`, actsOnHost: false };
    case 'netconn': return { reason: `${host} で不審な外部通信`, sentence: `${host} から既知悪性の宛先への外部通信を検出しました（C2/データ送出の疑い）。`, actsOnHost: true };
    case 'incident': return { reason: `${host} で相関インシデント`, sentence: `${host} で複数の兆候が連鎖する相関インシデントを検出しました（キルチェーンの疑い）。`, actsOnHost: true };
    default: return { reason: `${host} で要確認の事象`, sentence: `${host} で要確認の事象が発生しました。`, actsOnHost: false };
  }
}
// Deep-link each urgent kind to the screen where the event is actually visible and actionable, filtered
// to the affected host (every page supports ?host=). The old links went to /hosts/{id} (host overview)
// or / (home), where the specific event did not show — so the reader had to hunt for it. Host-level health
// (stale/disk/agent) legitimately belongs on the host page; feed is host-independent (settings).
// Relative in-app path (starts with '/') for an alert, filtered to the affected host and — on pages with an
// AlertFocus banner — with &focus=<alertId> to ring the exact row. Shared by the e-mail deep-links
// (urgentLink, which just prefixes the site URL) and the notification-centre bell (via /api/notifications)
// so both land on the SAME screen. Needs the dedupe_key + title to route log(web)/state(file)/disk precisely.
export function alertPath(kind: string, hostId: string | null, rep?: { id: string; dedupe_key: string; title: string }): string {
  const q = hostId ? `?host=${hostId}${rep ? `&focus=${rep.id}` : ''}` : '';
  switch (kind) {
    // The explorer opens on this host's per-source trend (last 7 days, set client-side) so the spike is
    // visible instead of being dwarfed by an older unrelated journal surge. A web-log alert also carries
    // &cat=web so only the web access/error logs show — the journal noise is filtered out entirely.
    case 'log': {
      // Only a volume/threat alert about an actual web access/error log gets &cat=web. An auditd file-watch
      // event (e.g. key "soc_httpd") must NOT — its title contains "httpd" but it is not a web log, and the
      // web filter would hide it entirely. Gate on the dedupe stem so auditd_watch is excluded.
      const web = !!rep && /web|access[_.]?log|error[_.]?log|_ssl_access|httpd|nginx|apache/i.test(rep.title)
        && !/auditd/i.test(rep.dedupe_key);
      return `/logs${q}${web ? (q ? '&cat=web' : '?cat=web') : ''}`;
    }
    case 'proc': return `/processes${q}`;
    case 'netconn': return `/netconn${q}`;
    case 'incident': return `/incidents${q}`;
    case 'crypto': return `/crypto${q}`;
    // kind 'state' is both host-state changes (ports/users → /changes) and file-integrity changes
    // (file:* dedupe → /integrity). Route by the dedupe stem so each lands on the screen that shows it.
    case 'state': return rep && /^file/.test(rep.dedupe_key)
      ? `/integrity${q}`
      : `/changes${hostId ? `${q}&imp=1` : ''}`;
    case 'baseline': case 'scan': return `/integrity${q}`;
    case 'feed': return `/settings`;
    // Per-host storage-pressure alert → the ストレージ page focused on this host; the server's raw-log guard
    // (disk:true/false, host-less) falls through to the default.
    case 'disk': if (rep && /^diskusage:/.test(rep.dedupe_key) && hostId) return `/storage${q}`; break;
    default: break;
  }
  return hostId ? `/hosts/${hostId}` : `/`; // stale/disk(guard)/agent: host overview is correct
}
function urgentLink(kind: string, hostId: string | null, url: string, rep?: { id: string; dedupe_key: string; title: string }): string {
  return `${url}${alertPath(kind, hostId, rep)}`;
}
const KIND_LABEL: Record<string, string> = { state: 'ホスト状態の変化', log: 'ログ脅威', stale: '報告停止', disk: 'ディスク逼迫', agent: 'エージェント異常', baseline: '基準線', feed: '脅威フィード', proc: '不審なプロセス', crypto: '暗号/証明書', netconn: '不審な通信先', incident: '相関インシデント', scan: '収集カバレッジ' };

export type VulnRow = CveRow & { host_id: string; host: string };

// Build the immediate-notification mails from the alerts that passed the immediacy filter. Pure (no I/O):
// the vulnerability findings are fetched by the caller and passed in, so this is unit-testable.
export function buildImmediateMails(toSend: PendingAlert[], vulnRows: VulnRow[], publicUrl: string): Mail[] {
  const url = publicUrl.replace(/\/+$/, '');
  const mails: Mail[] = [];
  // A host-less alert is never a host whose name we failed to resolve — those kinds (disk / feed) are
  // instance-wide events on the minisoc2 server itself, so name them that way instead of "(ホスト不明)".
  const hostOf = (a: PendingAlert) => a.host_name ?? 'minisoc2サーバ（本体）';

  // 1) urgent events: group by host × kind → one mail per group (capped; overflow folds into one summary)
  const urgent = toSend.filter((a) => URGENT_KINDS.has(a.kind));
  const groups = new Map<string, { host: string; host_id: string | null; kind: string; items: PendingAlert[] }>();
  for (const a of urgent) {
    const key = `${hostOf(a)}|${a.kind}`;
    const g = groups.get(key) ?? { host: hostOf(a), host_id: a.host_id, kind: a.kind, items: [] };
    g.items.push(a); groups.set(key, g);
  }
  const groupList = [...groups.values()];
  if (groupList.length > 6) {
    // too many at once (e.g. a network blip stales many hosts): one consolidated urgent mail
    const lines = ['至急の確認が必要な事象が発生しました。', ''];
    for (const g of groupList) {
      const w = urgentWording(g.host, g.kind, g.items[g.items.length - 1]);
      const t = stripHost(g.items[g.items.length - 1].title);
      lines.push(`・${g.host}　${w.label ?? KIND_LABEL[g.kind] ?? g.kind}${g.items.length > 1 ? ` ×${g.items.length}` : ''}${t ? `：${t.length > 72 ? t.slice(0, 72) + '…' : t}` : ''}`);
      lines.push(`   ▶ ${urgentLink(g.kind, g.host_id, url, g.items[g.items.length - 1])}`);
    }
    mails.push({ subject: `即時通知：要確認の事象 ${groupList.length}件`, body: lines.join('\n') });
  } else {
    for (const g of groupList) {
      const w = urgentWording(g.host, g.kind, g.items[g.items.length - 1]);
      const t = stripHost(g.items[g.items.length - 1].title);
      const n = g.items.length;
      const link = urgentLink(g.kind, g.host_id, url, g.items[g.items.length - 1]);
      const act = g.host_id || g.kind === 'feed' ? `▶ 今すぐ確認して対応 ${link}` : `▶ 詳細 ${link}`;
      const body = [
        w.sentence,
        `内容：${w.label ?? KIND_LABEL[g.kind] ?? g.kind}${n > 1 ? ` ×${n}` : ''}${t ? `（${t.length > 100 ? t.slice(0, 100) + '…' : t}）` : ''}`,
        ...(n === 1 ? w.extra ?? [] : (w.extra ?? []).slice(-1)), // several at once: keep only the how-to line
        '',
        act,
      ].join('\n');
      mails.push({ subject: `即時通知：${w.reason}`, body });
    }
  }

  // 2a) watched CVEs with activity ON A HOST (detected / fix available / confirmed by distro advisory /
  //     resolved). One mail, grouped per host × CVE, each with the correct state and a link to that CVE.
  const watchState = (dk: string) =>
    dk.startsWith('watch-fixed') ? '解消' : dk.startsWith('watch-fixable') ? '対処可能（修正版あり）' : dk.startsWith('watch-distro') ? '影響あり（配布元勧告で確認）' : '検出';
  const onHost = toSend.filter((a) => a.kind === 'watch' && a.host_id);
  if (onHost.length) {
    const seen = new Set<string>();
    const byHost = new Map<string, { host_id: string; lines: string[]; hasFind: boolean }>();
    for (const a of onHost) {
      const host = hostOf(a); const cve = cveOf(a.title); const st = watchState(a.dedupe_key);
      const key = `${host}|${cve}|${st}`; if (seen.has(key)) continue; seen.add(key);
      const g = byHost.get(host) ?? { host_id: a.host_id as string, lines: [], hasFind: false };
      g.lines.push(`  ・${cve} ${st}　▶ ${url}/findings/list?host=${a.host_id}&q=${cve}&all=1`);
      if (st === '検出' || st.startsWith('影響あり')) g.hasFind = true;
      byHost.set(host, g);
    }
    const hosts = [...byHost.keys()];
    const anyFind = [...byHost.values()].some((g) => g.hasFind);
    const lines = [anyFind ? 'ウォッチ登録したCVEをホストで検出しました。' : 'ウォッチ登録したCVEに動きがありました（修正版の公開・解消など）。', ''];
    for (const [host, g] of byHost) { lines.push(`■ ${host}`); lines.push(...g.lines); }
    const subject = hosts.length === 1
      ? `即時通知：${hosts[0]} でウォッチ中CVE${anyFind ? 'を検出' : 'に動き'}`
      : `即時通知：ウォッチ中CVE${anyFind ? 'を検出' : 'に動き'}（${hosts[0]} ほか）`;
    mails.push({ subject, body: lines.join('\n') });
  }

  // 2b) watched CVEs with an UPSTREAM FIX published while affecting NO host (host_id is null). This is
  //     informational — not a detection — so it must not say "検出" or link to a (non-existent) host.
  const upstream = toSend.filter((a) => a.kind === 'watch' && !a.host_id);
  if (upstream.length) {
    const seen = new Set<string>();
    const lines = ['監視中のCVEに上流で修正版が公開されました（現在どのホストにも影響は検出されていません。対応は任意です）。', ''];
    for (const a of upstream) {
      const cve = cveOf(a.title); if (seen.has(cve)) continue; seen.add(cve);
      const fix = (a.title.match(/（([^（）]+)）/) ?? [])[1];
      lines.push(`・${cve}${fix ? `　修正版：${fix}` : ''}`);
      lines.push(`   ▶ 詳細 ${url}/cve/${cve}`);
    }
    const cves = [...seen];
    const subject = cves.length === 1
      ? `即時通知：ウォッチ中CVE ${cves[0]} に上流修正が公開`
      : `即時通知：ウォッチ中CVEに上流修正が公開（${cves[0]} ほか）`;
    mails.push({ subject, body: lines.join('\n') });
  }

  // 3) vulnerability "act now": one mail covering the KEV/緊急 findings on the hosts that just raised a
  //    vuln/kev alert. One line per CVE (collapsed across packages), each linking to that CVE on the host.
  if (vulnRows.length) {
    const byHost = new Map<string, { host_id: string; rows: VulnRow[] }>();
    for (const r of vulnRows) {
      const g = byHost.get(r.host) ?? { host_id: r.host_id, rows: [] };
      g.rows.push(r); byHost.set(r.host, g);
    }
    const hostGroups = [...byHost.entries()]
      .map(([host, g]) => ({ host, host_id: g.host_id, groups: groupByCve(g.rows).sort(cveSort) }))
      .sort((a, b) => Math.max(0, ...b.groups.map(cveScore)) - Math.max(0, ...a.groups.map(cveScore)));
    const actTotal = hostGroups.reduce((a, h) => a + h.groups.length, 0);
    const kevTotal = hostGroups.reduce((a, h) => a + h.groups.filter((g) => g.kev).length, 0);
    if (actTotal) {
      const PER_HOST = 8;
      const lines = [`対応すべき脆弱性を検出しました（${actTotal}件）。`, ''];
      for (const { host, host_id, groups } of hostGroups) {
        const kev = groups.filter((g) => g.kev).length, crit = groups.length - kev;
        lines.push(`■ ${host}　KEV ${kev}・緊急 ${crit}`);
        for (const g of groups.slice(0, PER_HOST)) {
          const pkgs = g.pkgs && g.pkgs.length ? (g.pkgs.length <= 1 ? g.pkgs[0] : `${g.pkgs[0]} ほか${g.pkgs.length - 1}`) : g.pkg;
          // The identifier to show + to link by. A CVE/GHSA id is shown as-is and searched by that id;
          // a synthetic runtime finding (no CVE) shows its reason and is searched by the package name —
          // never "CVE不明".
          const isRt = g.vuln_id.startsWith('RUNTIME-');
          const label = isRt ? (g.vuln_id.startsWith('RUNTIME-EOL-') ? 'サポート終了（EOL）' : '最新リリース未満') : g.vuln_id;
          const qv = isRt ? (g.pkgs?.[0] ?? g.pkg) : g.vuln_id;
          const epss = g.epss != null ? ` EPSS ${Math.round(g.epss * 100)}%` : '';
          lines.push(`  ・${g.kev ? 'KEV' : '緊急'} ${label}（${pkgs}）${epss}`);
          lines.push(`     ▶ ${url}/findings/list?host=${host_id}&q=${encodeURIComponent(qv)}&all=1`);
        }
        if (groups.length > PER_HOST) lines.push(`  …ほか ${groups.length - PER_HOST}件`);
      }
      const hostsList = hostGroups.map((h) => h.host);
      const subject = hostsList.length === 1
        ? `即時通知：${hostsList[0]} で${kevTotal ? 'KEV' : '緊急'}脆弱性を検出（${actTotal}件）`
        : `即時通知：脆弱性 ${actTotal}件を検出（${hostsList[0]} ほか）`;
      mails.push({ subject, body: lines.join('\n') });
    }
  }
  return mails;
}

// Send immediate notifications for newly-raised alerts. Urgent (intrusion/monitoring) events are one mail
// each; vulnerability "act now" findings and watched-CVE detections are one mail each. Non-immediate alerts
// are left for the daily digest.
export async function notifyPending(publicUrl: string): Promise<{ sent: number; skipped: number; error?: string }> {
  const pending = await q<PendingAlert>(
    "SELECT a.id, a.kind, a.severity, a.title, a.detail, a.created_at, a.host_id, (SELECT name FROM hosts WHERE id=a.host_id) AS host_name, a.dedupe_key FROM alerts a WHERE a.notified_at IS NULL ORDER BY a.created_at LIMIT 500",
  );
  if (!pending.length) return { sent: 0, skipped: 0 };
  const mail = await getMail();
  const policy = await getPolicy();
  const flags = await Promise.all(pending.map((a) => immediate(a, policy)));
  // Collect mode (per host): process alerts are recorded and shown, but never mailed.
  const collectHosts = new Set((await q<{ host_id: string }>("SELECT host_id FROM host_procmon WHERE mode='collect'")).map((r) => r.host_id));
  const muted = pending.filter((a, i) => flags[i] && mutedByCollect(a, collectHosts));
  if (muted.length) {
    await q("UPDATE alerts SET notified_at=now(), notify_error='収集モード（メール抑止）' WHERE id = ANY($1::bigint[])", [muted.map((a) => a.id)]);
    const ids = new Set(muted.map((a) => a.id));
    pending.forEach((a, i) => { if (ids.has(a.id)) flags[i] = false; });
  }
  const toSend = pending.filter((_, i) => flags[i]);
  const skip = pending.filter((a, i) => !flags[i] && !muted.includes(a));
  if (skip.length) await q("UPDATE alerts SET notified_at=now(), notify_error='digest only' WHERE id = ANY($1::bigint[])", [skip.map((a) => a.id)]);
  if (!toSend.length) return { sent: 0, skipped: skip.length };
  if (!mail.enabled) {
    await q("UPDATE alerts SET notified_at=now(), notify_error='mail disabled' WHERE id = ANY($1::bigint[])", [toSend.map((a) => a.id)]);
    return { sent: 0, skipped: pending.length };
  }

  // Fetch the "act now" vulnerability findings for the hosts that just raised a vuln/kev alert, then build.
  const vulnHosts = [...new Set(toSend.filter((a) => (a.kind === 'kev' || a.kind === 'vuln') && a.host_id).map((a) => a.host_id as string))];
  let vulnRows: VulnRow[] = [];
  if (vulnHosts.length) {
    const since = new Date(Date.now() - 24 * 3600_000);
    vulnRows = await q<VulnRow>(
      `SELECT f.host_id, h.name AS host, ${CVE_SELECT('$2')}
       FROM findings f JOIN hosts h ON h.id=f.host_id ${CVE_JOIN}
       WHERE f.status='open' AND f.host_id = ANY($1::uuid[]) AND (f.kev OR f.severity IN (${sevInSql(policy.mailLevel)}))`,
      [vulnHosts, since],
    );
  }
  const mails = buildImmediateMails(toSend, vulnRows, publicUrl);

  // Immediate-triggering alerts whose content is all below the mail line (e.g. a vuln alert whose findings
  // are all 高 or lower): nothing to send — just mark them handled.
  if (!mails.length) {
    await q("UPDATE alerts SET notified_at=now(), notify_error='緊急・KEVなし（メール対象外）' WHERE id = ANY($1::bigint[])", [toSend.map((a) => a.id)]);
    return { sent: 0, skipped: pending.length };
  }

  try {
    for (const m of mails) await sendMail(m.subject.slice(0, 200), m.body);
    await q('UPDATE alerts SET notified_at=now(), notify_error=NULL WHERE id = ANY($1::bigint[])', [toSend.map((a) => a.id)]);
    return { sent: toSend.length, skipped: skip.length };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    await q('UPDATE alerts SET notify_error=$2 WHERE id = ANY($1::bigint[])', [toSend.map((a) => a.id), msg.slice(0, 500)]);
    return { sent: 0, skipped: skip.length, error: msg };
  }
}
