import Link from 'next/link';
import { ExploreTabs } from '@/components/ExploreTabs';
import { HostSubTabs } from '@/components/HostSubTabs';
import { AlertFocus } from '@/components/AlertFocus';
import { Masked, MaskFree } from '@/components/Mask';
import { Card, ago } from '@/components/ui';
import { FileHeatmap, type HeatCell } from '@/components/FileHeatmap';
import { PromptPicker, type PickRow } from '@/components/PromptPicker';
import { q } from '@/lib/db';
import { pathArea, pathCategory, CATEGORY_LABEL } from '@/lib/fileintegrity';
import { b64urlEncode, b64urlDecode } from '@/lib/b64url';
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

      {hostOk ? await HostView(hostOk, range, sp.day, sp.area ? b64urlDecode(sp.area) : undefined) : await FleetView(hostsAll)}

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
                  <Link href={`/integrity?host=${d.host_id}&range=${range}&day=${d.day}`} scroll={false} className="text-xs text-accent"><Masked kind="host">{d.host}</Masked></Link>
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

  // Rows follow the user's CONFIGURED watch directories (agent: agent_config.aidePaths; pull:
  // pull_targets.aide_paths). Every configured dir is shown (even with 0 changes), a change is assigned to
  // its longest-matching dir, and anything outside them (e.g. the always-on SSH/cron default set) goes to an
  // "others" row. If no absolute dirs are configured (e.g. shared hosting with ~-relative paths), fall back
  // to the legacy semantic-area rows so the view still works.
  const cfgRow = (await q<{ dirs: string[] | null }>(
    `SELECT CASE WHEN h.kind='pull' THEN pt.aide_paths
            ELSE (SELECT array_agg(x) FROM jsonb_array_elements_text(h.agent_config->'aidePaths') x) END AS dirs
     FROM hosts h LEFT JOIN pull_targets pt ON pt.host_id=h.id WHERE h.id=$1`, [hostId]))[0];
  const watchDirs = [...new Set((cfgRow?.dirs ?? []).map((d) => (d ?? '').replace(/\/+$/, '')).filter(Boolean))];
  // Pull/shared-hosting configs are ~-relative (e.g. "~/www"). Expand ~ to the host's home — derived from the
  // most common /home/<user> (or /usr/home/<user>) prefix in the actual change paths — so these also become
  // absolute watch-directory rows (not the legacy area fallback). The row keeps its original label (~/www).
  const homeCounts: Record<string, number> = {};
  for (const r of rows) { const m = r.path.match(/^(\/(?:usr\/)?home\/[^/]+)/); if (m) homeCounts[m[1]] = (homeCounts[m[1]] ?? 0) + 1; }
  const home = Object.entries(homeCounts).sort((a, b) => b[1] - a[1])[0]?.[0] ?? '';
  const expand = (d: string) => (d === '~' ? home : d.startsWith('~/') ? home + d.slice(1) : d);
  const dirDefs = watchDirs.map((d) => ({ key: expand(d), label: d })).filter((x) => x.key.startsWith('/'));
  const dirMode = dirDefs.length > 0;
  const OTHER = '__other__';
  const byLen = [...dirDefs].sort((a, b) => b.key.length - a.key.length); // longest-first match
  const assign = (p: string) => byLen.find((d) => p === d.key || p.startsWith(d.key + '/'))?.key ?? OTHER;
  const subOf = (p: string, dir: string) => {
    if (dir === OTHER) { const seg = p.replace(/^\/+/, '').split('/'); return seg.length ? '/' + seg[0] : p; }
    const rel = p.slice(dir.length).replace(/^\/+/, '');
    return rel ? rel.split('/')[0] : '(直下)';
  };
  const topCells: Record<string, Record<string, HeatCell>> = {};
  const subCells: Record<string, Record<string, Record<string, HeatCell>>> = {};
  const subSeen: Record<string, Set<string>> = {};
  const dayTotals: Record<string, { total: number; exelib: number }> = {};
  const bump = (store: Record<string, HeatCell>, day: string, sev: string, sens: boolean) => {
    const cur = store[day] ?? { n: 0, sev: 'low', sens: false };
    cur.n++; if (SEV_RANK[sev] < SEV_RANK[cur.sev]) cur.sev = sev; if (sens) cur.sens = true; store[day] = cur;
  };
  for (const r of rows) {
    const cat = pathCategory(r.path);
    const sens = cat === 'identity' || cat === 'persistence';
    if (dirMode) {
      const dir = assign(r.path);
      bump((topCells[dir] ??= {}), r.day, r.sev, sens);
      const sk = subOf(r.path, dir);
      bump(((subCells[dir] ??= {})[sk] ??= {}), r.day, r.sev, sens);
      (subSeen[dir] ??= new Set()).add(sk);
    } else {
      bump((topCells[pathArea(r.path)] ??= {}), r.day, r.sev, sens);
    }
    const a = pathArea(r.path);
    const dt = (dayTotals[r.day] ??= { total: 0, exelib: 0 });
    dt.total++; if (a === 'bin' || a === 'sbin' || a === 'lib') dt.exelib++;
  }
  // Row order + labels + expandable sub-rows. In dir mode the row KEY is the absolute path (used for cells +
  // matching); the LABEL keeps the user's original config (e.g. "~/www").
  const rowKeys: string[] = dirMode
    ? [...new Set(dirDefs.map((d) => d.key)), ...(topCells[OTHER] ? [OTHER] : [])]
    : (() => { const s = new Set(Object.keys(topCells)); return [...AREA_ORDER.filter((a) => s.has(a)), ...[...s].filter((a) => !AREA_ORDER.includes(a)).sort()]; })();
  const labelByKey = new Map(dirDefs.map((d) => [d.key, d.label]));
  const rowLabels: Record<string, string> = {};
  for (const k of rowKeys) rowLabels[k] = k === OTHER ? '（監視対象外：SSH鍵/cron 等の既定領域）' : (labelByKey.get(k) ?? k);
  const subKeys: Record<string, string[]> = {};
  for (const k of Object.keys(subSeen)) subKeys[k] = [...subSeen[k]].sort();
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
  // Detail for the selected day — all rows by default, narrowed when a directory cell (area=<dir>), a
  // sub-directory cell (area=<dir>|<subkey>), or a legacy area cell was tapped.
  const matchArea = (p: string): boolean => {
    if (!selArea) return true;
    if (!dirMode) return pathArea(p) === selArea;
    if (selArea.includes('|')) { const [dir, sk] = selArea.split('|'); return assign(p) === dir && subOf(p, dir) === sk; }
    return assign(p) === selArea;
  };
  const selLabel = !selArea ? ''
    : selArea === OTHER ? '監視対象外'
    : selArea.includes('|') ? `${labelByKey.get(selArea.split('|')[0]) ?? selArea.split('|')[0]} ／ ${selArea.split('|')[1]}`
    : (labelByKey.get(selArea) ?? selArea);
  const detail = curDay
    ? rows.filter((r) => r.day === curDay && matchArea(r.path))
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
        title={`${dirMode ? '監視ディレクトリ' : '領域'}×日ヒートマップ（直近${range}日）`}
        right={
          <div className="flex items-center gap-2 text-xs">
            <div className="flex items-center gap-1.5">
              {[30, 60, 90].map((r) => <Link key={r} href={`/integrity?host=${hostId}&range=${r}${selDay ? `&day=${selDay}` : ''}${selArea ? `&area=${b64urlEncode(selArea)}` : ''}`} scroll={false} className={`rounded-full border px-2 py-0.5 ${range === r ? 'border-transparent bg-accent text-white dark:text-black' : 'border-line text-muted'}`}>{r}日</Link>)}
            </div>
            <Link href={`/settings/host?host=${hostId}&tab=aide`} className="btn-ghost text-xs">⚙️ 設定</Link>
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
        {rows.length === 0 && !dirMode
          ? <p className="text-sm text-green-600">✅ 直近{range}日、このホストで記録された日次のファイル変化はありません。{stale ? `（最終収集 ${iso(hrow.last_collect!)}・以降は未収集）` : ''}</p>
          : (<>
              <p className="mb-2 text-xs text-muted">{dirMode
                ? <>行＝<b>設定した監視ディレクトリ</b>（変化ゼロも表示・<b>▸で配下の内訳を展開</b>）、列＝日。<b>日かセルをタップ</b>でその日の差分を下に表示。セル右上の<span className="text-red-600">赤点</span>＝認証/永続化の変化。</>
                : <>行＝パス領域（認証情報・永続化などの機微な領域は分離）、列＝日。<b>日（列見出し）をタップするとその日の全差分</b>、セルをタップするとその日・その領域の差分を下に表示します。</>}</p>
              {rows.length === 0 && <p className="mb-2 text-sm text-green-600">✅ 直近{range}日、記録された変化はありません（下は設定中の監視ディレクトリ）。</p>}
              <FileHeatmap host={hostId} range={range} days={days} rows={rowKeys} labels={rowLabels} topCells={topCells} subKeys={subKeys} subCells={subCells} maintDays={maintDays} sel={{ day: curDay, area: selArea }} />
            </>)}
      </Card>

      {curDay && (
        <Card title={`${curDay}${selLabel ? ` ・ ${selLabel}` : ' ・ 全体'} の変化（${detail.length}件）`}>
          {detail.length === 0 ? <p className="text-sm text-muted">この日{selArea ? '・この範囲' : ''}の変化はありません。</p> : (<>
            <p className="mb-2 text-xs">
              <span className="text-muted">この日の更新相関：</span>
              <span className={/確定|候補/.test(maintLabel(curDay)) ? 'font-medium text-emerald-600 dark:text-emerald-400' : 'font-medium text-amber-600 dark:text-amber-400'}>{maintLabel(curDay)}</span>
              <span className="text-muted">（最終判断はホスト側 rpm -V / dnf history 等で。下のプロンプトが手順化します）</span>
              {selArea && <Link href={`/integrity?host=${hostId}&range=${range}&day=${curDay}`} scroll={false} className="ml-2 text-accent">この日の全体を表示</Link>}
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
