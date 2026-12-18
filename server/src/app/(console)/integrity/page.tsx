import Link from 'next/link';
import { ExploreTabs } from '@/components/ExploreTabs';
import { HostSubTabs } from '@/components/HostSubTabs';
import { AlertFocus } from '@/components/AlertFocus';
import { Masked, MaskFree } from '@/components/Mask';
import { Card, ago } from '@/components/ui';
import { FileHeatmap, type HeatCell } from '@/components/FileHeatmap';
import { PromptPicker, type PickRow } from '@/components/PromptPicker';
import { q } from '@/lib/db';
import { pathArea, pathCategory, pathSeverity, CATEGORY_LABEL } from '@/lib/fileintegrity';
import { ackFileChange } from '../actions';

// File-integrity: host-first. Pick a host (3rd-level HostSubTabs, ?host=) → an area×day heatmap of that
// host's changes → tap a cell to triage that day's changes in that area the way a FIM analyst does
// (package attribution, maintenance correlation, persistence surface, timing) with a READ-ONLY investigation
// prompt. The cross-host "要確認 重大" triage stays at the top so a critical change anywhere is never missed.
const KIND_LABEL: Record<string, string> = { added: '追加', changed: '変更', removed: '削除' };
const SEV_LABEL: Record<string, string> = { critical: '重大', high: '高', medium: '中', low: '低' };
const SEV_CLS: Record<string, string> = {
  critical: 'bg-red-600 text-white', high: 'bg-orange-100 text-orange-700 dark:bg-orange-950 dark:text-orange-200',
  medium: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-950 dark:text-yellow-200', low: 'bg-bg text-muted',
};
const KIND_CLS: Record<string, string> = {
  added: 'bg-blue-100 text-blue-700 dark:bg-blue-950 dark:text-blue-200',
  changed: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-200',
  removed: 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-300',
};
const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const AREA_ORDER = ['etc/ssh', 'etc/sudoers', 'cron', 'systemd', 'ssh-keys', 'bin', 'sbin', 'lib', 'boot', 'etc', 'root', 'home', 'opt', 'var', 'tmp'];
const sh = (x?: string | null) => (x ? x.slice(0, 8) : '');
const iso = (d: Date) => new Date(d).toISOString().slice(0, 10);
function changeText(kind: string, oldSha?: string | null, newSha?: string | null): string {
  // Code/config/executables carry a SHA; data files are tracked by size+mtime only (no content hash).
  if (kind === 'added') return newSha ? `新規（${sh(newSha)}）` : '新規';
  if (kind === 'removed') return '削除された';
  return (oldSha || newSha) ? `内容が変化 ${sh(oldSha) || '—'} → ${sh(newSha) || '—'}` : 'サイズ/更新時刻が変化';
}

export default async function IntegrityPage({ searchParams }: { searchParams: Promise<{ day?: string; host?: string; area?: string; range?: string; focus?: string }> }) {
  const sp = await searchParams;
  const hostOk = sp.host && /^[0-9a-f-]{36}$/.test(sp.host) ? sp.host : undefined;
  const range = [30, 60, 90].includes(Number(sp.range)) ? Number(sp.range) : 30;
  const hostsAll = await q<{ id: string; name: string; kind: string }>('SELECT id, name, kind FROM hosts WHERE NOT disabled ORDER BY name');

  const FILE_WINDOW = 30;
  // Cross-host triage (always on top): every un-acked CRITICAL change in the window.
  const impRows = await q<{ host: string; host_id: string; day: string; path: string; kind: string; sev: string; old_sha: string | null; new_sha: string | null }>(
    `SELECT h.name AS host, d.host_id, to_char(d.day, 'YYYY-MM-DD') AS day, d.path, d.kind, d.sev, d.old_sha, d.new_sha
     FROM host_file_day d JOIN hosts h ON h.id=d.host_id
     WHERE d.day > current_date - ${FILE_WINDOW} AND d.sev='critical' AND d.acked_at IS NULL
     ORDER BY d.day DESC, h.name, d.path`);
  const impAckedN = Number((await q<{ n: string }>(
    `SELECT count(*) AS n FROM host_file_day WHERE day > current_date - ${FILE_WINDOW} AND sev='critical' AND acked_at IS NOT NULL`))[0].n);

  return (
    <>
      <ExploreTabs />
      <div className="my-3"><HostSubTabs hosts={hostsAll} /></div>
      <AlertFocus hostId={hostOk} kinds={['state', 'scan', 'baseline']} focus={sp.focus} label="この通知の事象（ファイル改ざん・収集カバレッジ）" />

      {hostOk ? await HostView(hostOk, range, sp.day, sp.area) : await FleetView(hostsAll)}

      {/* Cross-host safety net: unacked CRITICAL file changes anywhere. Hidden entirely at 0 (no empty frame);
          when a host is selected it sits below that host's heatmap, which is the primary view. */}
      {impRows.length > 0 && (
        <Card
          title={`要確認の重大なファイル変化・未確認 ${impRows.length}件`}
          right={<form action={ackFileChange}><input type="hidden" name="all" value="1" /><button className="text-xs text-accent">すべて確認済み</button></form>}
        >
          <ul className="divide-y divide-line text-sm">
            {impRows.map((d, i) => (
              <li key={i} className="py-1.5">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span className={`rounded px-1.5 py-0.5 text-[10px] ${SEV_CLS[d.sev]}`}>{SEV_LABEL[d.sev]}</span>
                  <span className={`rounded px-1.5 py-0.5 text-[10px] ${KIND_CLS[d.kind] ?? 'bg-bg text-muted'}`}>{KIND_LABEL[d.kind] ?? d.kind}</span>
                  <span className="whitespace-nowrap text-[11px] text-muted">{d.day}</span>
                  <Link href={`/integrity?host=${d.host_id}&range=${range}&day=${d.day}&area=${encodeURIComponent(pathArea(d.path))}`} scroll={false} className="text-xs text-accent"><Masked kind="host">{d.host}</Masked></Link>
                  <span className="hidden font-mono text-[11px] text-muted sm:inline">{changeText(d.kind, d.old_sha, d.new_sha)}</span>
                  <form action={ackFileChange} className="ml-auto shrink-0">
                    <input type="hidden" name="day" value={d.day} /><input type="hidden" name="host_id" value={d.host_id} /><input type="hidden" name="path" value={d.path} />
                    <button className="btn-ghost text-xs">確認済み</button>
                  </form>
                </div>
                <div className="mt-0.5 line-clamp-2 break-all font-mono text-xs"><MaskFree>{d.path}</MaskFree></div>
              </li>
            ))}
          </ul>
          {impAckedN > 0 && (
            <p className="mt-2 flex items-center gap-2 text-xs text-muted">確認済み {impAckedN}件（直近{FILE_WINDOW}日）
              <form action={ackFileChange}><input type="hidden" name="all" value="1" /><input type="hidden" name="undo" value="1" /><button className="text-accent">すべて戻す</button></form>
            </p>
          )}
        </Card>
      )}
    </>
  );
}

async function FleetView(hosts: { id: string; name: string; kind: string }[]) {
  const stat = await q<{ id: string; files: string; last_check: Date | null; unacked: string; last_change: Date | null; important: boolean | null }>(
    `SELECT h.id, (SELECT count(*) FROM host_file_baseline b WHERE b.host_id=h.id) AS files,
       (SELECT max(received_at) FROM reports r WHERE r.host_id=h.id) AS last_check,
       (SELECT count(*) FROM host_file_day d WHERE d.host_id=h.id AND d.sev='critical' AND d.acked_at IS NULL AND d.day > current_date - 30) AS unacked,
       ce.last_change, ce.important
     FROM hosts h
     LEFT JOIN LATERAL (SELECT ts AS last_change, important FROM change_events e WHERE e.host_id=h.id AND e.kind='host_state' AND e.title LIKE '%監視ファイル%' ORDER BY ts DESC LIMIT 1) ce ON true
     WHERE NOT h.disabled ORDER BY h.name`);
  const byId = new Map(stat.map((s) => [s.id, s]));
  const fresh = (d: Date | null) => d != null && Date.now() - new Date(d).getTime() < 26 * 3600_000; // within a daily cadence
  return (
    <Card title="ホストを選んでください（ファイル改ざんの日次トリアージ）">
      <p className="mb-2 text-sm text-muted">上の「ホスト」からホストを選ぶと、そのホストの<b>領域×日ヒートマップ</b>が開き、日ごと・パス領域ごとの変化をたどって調査（READ-ONLYプロンプト）できます。</p>
      <p className="mb-3 text-xs text-muted">※「最終チェック」が新しければ検知は正常です。<b>「最後の変化」が数日前でも、最終チェックが新しければ＝その間に変化が無かった（正常）</b>という意味で、検知が止まっているわけではありません。</p>
      <table className="tbl"><thead><tr><th>ホスト</th><th>種別</th><th>監視ファイル</th><th>最終チェック</th><th>最後の変化</th><th>未確認重大</th></tr></thead><tbody>
        {hosts.map((h) => { const s = byId.get(h.id); return (
          <tr key={h.id}>
            <td><Link href={`/integrity?host=${h.id}`} className="text-accent"><Masked kind="host">{h.name}</Masked></Link></td>
            <td className="text-xs text-muted">{h.kind === 'pull' ? 'プル型' : 'エージェント'}</td>
            <td>{Number(s?.files) ? Number(s?.files).toLocaleString() : <span className="text-muted">未確定</span>}</td>
            <td className="whitespace-nowrap text-xs" title="最後に収集して差分照合した時刻。新しければ検知は正常に動いています。">{s?.last_check ? <span className={fresh(s.last_check) ? 'text-green-600' : 'text-orange-500'}>{ago(s.last_check)}{fresh(s.last_check) ? '' : '（遅延）'}</span> : <span className="text-muted">なし</span>}</td>
            <td className="whitespace-nowrap text-xs">{s?.last_change ? <span className={s.important ? 'text-red-600' : 'text-muted'}>{ago(s.last_change)}{s.important ? '（重要）' : ''}</span> : <span className="text-muted">変化なし</span>}</td>
            <td>{Number(s?.unacked) ? <span className="rounded bg-red-600 px-1.5 py-0.5 text-[11px] text-white">{s?.unacked}</span> : <span className="text-muted">0</span>}</td>
          </tr>
        ); })}
      </tbody></table>
    </Card>
  );
}

async function HostView(hostId: string, range: number, selDay?: string, selArea?: string) {
  const hrow = (await q<{ name: string; kind: string; address: string; baseline_at: Date | null; files: string; unacked: string; boot: Date | null; pkg: Date | null; last_collect: Date | null }>(
    `SELECT h.name, h.kind, COALESCE(CASE WHEN h.kind='pull' THEN pt.ssh_host ELSE h.hostname END,'') AS address,
       h.file_baseline_at AS baseline_at, (SELECT count(*) FROM host_file_baseline b WHERE b.host_id=h.id) AS files,
       (SELECT count(*) FROM host_file_day d WHERE d.host_id=h.id AND d.sev='critical' AND d.acked_at IS NULL AND d.day > current_date - 30) AS unacked,
       h.boot_at AS boot, h.os_pkg_changed_at AS pkg,
       (SELECT max(received_at) FROM reports r WHERE r.host_id=h.id) AS last_collect
     FROM hosts h LEFT JOIN pull_targets pt ON pt.host_id=h.id WHERE h.id=$1`, [hostId]))[0];
  if (!hrow) return <Card title="ファイル改ざん">ホストが見つかりません。</Card>;
  const name = hrow.name, address = hrow.address;

  // Heatmap source: all of this host's day/path changes in the window.
  const rows = await q<{ day: string; path: string; kind: string; sev: string; old_sha: string | null; new_sha: string | null }>(
    `SELECT to_char(day,'YYYY-MM-DD') AS day, path, kind, sev, old_sha, new_sha
     FROM host_file_day WHERE host_id=$1 AND day > current_date - ${range} ORDER BY day`, [hostId]);

  // Build area×day cells + the ordered area/day axes.
  const cells: Record<string, Record<string, HeatCell>> = {};
  const areaSet = new Set<string>();
  const dayTotals: Record<string, { total: number; exelib: number }> = {};
  for (const r of rows) {
    const area = pathArea(r.path);
    areaSet.add(area);
    const c = (cells[area] ??= {});
    const cur = c[r.day] ?? { n: 0, sev: 'low' };
    cur.n++;
    if (SEV_RANK[r.sev] < SEV_RANK[cur.sev]) cur.sev = r.sev;
    c[r.day] = cur;
    const dt = (dayTotals[r.day] ??= { total: 0, exelib: 0 });
    dt.total++; if (area === 'bin' || area === 'sbin' || area === 'lib') dt.exelib++;
  }
  const areas = [...AREA_ORDER.filter((a) => areaSet.has(a)), ...[...areaSet].filter((a) => !AREA_ORDER.includes(a)).sort()];
  // Day axis: the last `range` calendar days (so an empty grid still reads as a timeline).
  const days: string[] = [];
  for (let i = range - 1; i >= 0; i--) days.push(new Date(Date.now() - i * 86400_000).toISOString().slice(0, 10));
  const maintDays = new Set<string>();
  if (hrow.boot) maintDays.add(iso(hrow.boot));
  if (hrow.pkg) maintDays.add(iso(hrow.pkg));

  // Maintenance correlation label for a given day: confirmed (reboot/pkg timestamp on that day), else a
  // heuristic candidate when the day's changes are dominated by executables/libraries (looks like an update).
  const maintLabel = (day: string): string => {
    if (maintDays.has(day)) return '更新/再起動あり（確定）';
    const dt = dayTotals[day];
    if (dt && dt.total >= 10 && dt.exelib / dt.total >= 0.7) return '更新で説明可能（候補・実行/ライブラリが多数）';
    return '未説明（要確認）';
  };

  // Which day's detail to show: ONLY the explicit ?day= (a tapped cell / column, or a deep link). On a bare
  // host view we deliberately do NOT auto-open the newest day — the per-day file list is heavy, so we show
  // just the heatmap and let the user tap a day/cell to load that day's diff.
  const curDay = selDay;
  // Detail for the selected day — all areas by default, narrowed when an area cell was tapped.
  const detail = curDay
    ? rows.filter((r) => r.day === curDay && (!selArea || pathArea(r.path) === selArea))
        .sort((a, b) => SEV_RANK[a.sev] - SEV_RANK[b.sev] || a.path.localeCompare(b.path))
    : [];
  const pick: PickRow[] = detail.map((d, i) => ({
    id: `${d.day}:${d.path}:${i}`, hostId, host: name, address, label: d.path,
    sub: `${SEV_LABEL[d.sev]}・${KIND_LABEL[d.kind] ?? d.kind}・${CATEGORY_LABEL[pathCategory(d.path)]}`,
    path: d.path, changeKind: d.kind, sev: d.sev, oldSha: d.old_sha, newSha: d.new_sha, day: d.day,
    category: CATEGORY_LABEL[pathCategory(d.path)], maint: maintLabel(d.day),
  }));

  // Live (intra-day, since the daily basepoint) diff for THIS host — today's changes before the snapshot.
  const live = await q<{ path: string; old_sha: string | null; new_sha: string | null; kind: string }>(
    `SELECT COALESCE(b.path, s.path) AS path, s.sha AS old_sha, b.sha AS new_sha,
            CASE WHEN b.path IS NULL THEN 'removed' WHEN s.path IS NULL THEN 'added' ELSE 'changed' END AS kind
     FROM host_file_baseline b FULL OUTER JOIN host_file_snap s ON s.host_id=b.host_id AND s.path=b.path
     WHERE COALESCE(b.host_id, s.host_id)=$1 AND b.sha IS DISTINCT FROM s.sha LIMIT 500`, [hostId]);

  const stale = hrow.last_collect && new Date(hrow.last_collect).getTime() < Date.now() - range * 86400_000;
  return (
    <>
      <Card
        title={`領域×日ヒートマップ（直近${range}日）`}
        right={
          <div className="flex items-center gap-2 text-xs">
            <div className="flex items-center gap-1.5">
              {[30, 60, 90].map((r) => <Link key={r} href={`/integrity?host=${hostId}&range=${r}${selDay ? `&day=${selDay}` : ''}${selArea ? `&area=${encodeURIComponent(selArea)}` : ''}`} scroll={false} className={`rounded-full border px-2 py-0.5 ${range === r ? 'border-transparent bg-accent text-white dark:text-black' : 'border-line text-muted'}`}>{r}日</Link>)}
            </div>
            <Link href={`/hosts/${hostId}/settings#aide`} className="btn-ghost text-xs">⚙️ 設定</Link>
          </div>
        }
      >
        <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
          <span className="font-medium text-fg"><Masked kind="host">{name}</Masked></span>
          <span>{hrow.kind === 'pull' ? 'プル型' : 'エージェント'}</span>
          <span>監視 {Number(hrow.files).toLocaleString()} ファイル</span>
          <span title="改ざん監視を開始した日。ベースラインは収集ごとに自動更新されるため、これは監視の開始時点です。">監視開始 {hrow.baseline_at ? iso(hrow.baseline_at) : '-'}</span>
          <span>最終収集 {hrow.last_collect ? `${iso(hrow.last_collect)}（${ago(hrow.last_collect)}）` : '-'}</span>
          {Number(hrow.unacked) > 0 && <span className="rounded bg-red-600 px-1.5 py-0.5 text-[11px] text-white">未確認重大 {hrow.unacked}</span>}
          {live.length > 0 && <span className="text-amber-600 dark:text-amber-400">本日の未確定差分 {live.length}件（基点以降）</span>}
        </div>
        {rows.length === 0
          ? <p className="text-sm text-green-600">✅ 直近{range}日、このホストで記録された日次のファイル変化はありません。{stale ? `（最終収集 ${iso(hrow.last_collect!)}・以降は未収集）` : ''}</p>
          : (<>
              <p className="mb-2 text-xs text-muted">行＝パス領域（認証情報・永続化などの機微な領域は分離）、列＝日。<b>日（列見出し）をタップするとその日の全差分</b>、セルをタップするとその日・その領域の差分を下に表示します。</p>
              <FileHeatmap host={hostId} range={range} areas={areas} days={days} cells={cells} maintDays={maintDays} sel={{ day: curDay, area: selArea }} />
            </>)}
      </Card>

      {curDay && (
        <Card title={`${curDay}${selArea ? ` ・ ${selArea}` : ' ・ 全領域'} の変化（${detail.length}件）`}>
          {detail.length === 0 ? <p className="text-sm text-muted">この日{selArea ? '・領域' : ''}の変化はありません。</p> : (<>
            <p className="mb-2 text-xs">
              <span className="text-muted">この日の更新相関：</span>
              <span className={/確定|候補/.test(maintLabel(curDay)) ? 'font-medium text-emerald-600 dark:text-emerald-400' : 'font-medium text-amber-600 dark:text-amber-400'}>{maintLabel(curDay)}</span>
              <span className="text-muted">（最終判断はホスト側 rpm -V / dnf history 等で。下のプロンプトが手順化します）</span>
              {selArea && <Link href={`/integrity?host=${hostId}&range=${range}&day=${curDay}`} scroll={false} className="ml-2 text-accent">全領域を表示</Link>}
            </p>
            <ul className="mb-3 divide-y divide-line text-sm">
              {detail.map((d, i) => (
                <li key={i} className="py-1.5">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className={`rounded px-1.5 py-0.5 text-[10px] ${SEV_CLS[d.sev]}`}>{SEV_LABEL[d.sev]}</span>
                    <span className={`rounded px-1.5 py-0.5 text-[10px] ${KIND_CLS[d.kind] ?? 'bg-bg text-muted'}`}>{KIND_LABEL[d.kind] ?? d.kind}</span>
                    <span className="hidden rounded bg-bg px-1.5 py-0.5 text-[10px] text-muted sm:inline-block">{CATEGORY_LABEL[pathCategory(d.path)]}</span>
                    <span className="hidden font-mono text-[11px] text-muted sm:inline">{changeText(d.kind, d.old_sha, d.new_sha)}</span>
                    <form action={ackFileChange} className="ml-auto shrink-0">
                      <input type="hidden" name="day" value={d.day} /><input type="hidden" name="host_id" value={hostId} /><input type="hidden" name="path" value={d.path} />
                      <button className="btn-ghost text-xs">確認済み</button>
                    </form>
                  </div>
                  <div className="mt-0.5 line-clamp-2 break-all font-mono text-xs"><MaskFree>{d.path}</MaskFree></div>
                </li>
              ))}
            </ul>
            <PromptPicker kind="file" rows={pick} />
          </>)}
        </Card>
      )}
    </>
  );
}
