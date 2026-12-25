// Registry of per-host collected data (what each agent / pull target reports). One definition per dataset
// drives both the per-host "収集データ" hub (/hosts/[id]/data) and, for datasets without a dedicated screen,
// an inline searchable page (/hosts/[id]/data/[cat]). Mirrors feedcatalog.ts but host-scoped.
// All table/column/order identifiers come from this static registry (never user input) → safe to interpolate;
// the host id and the search value are always parameterised.
import { q, q1 } from './db';

export type ColKind = 'text' | 'mono' | 'num' | 'date' | 'datetime' | 'arr' | 'sev' | 'bool';
export interface DataCol { field: string; label: string; kind?: ColKind; expr?: string } // expr: SQL aliased to field
export type AppliesTo = 'both' | 'agent' | 'pull';

export interface HostDataset {
  key: string;          // URL slug (also used by the hub)
  label: string;
  desc: string;         // what the data is
  collector: string;    // how it is collected (push agent / pull SSH + method)
  table: string;
  hostCol: string;      // host filter column (always a uuid host id column here)
  timeCol?: string;     // per-row collection time (last-collected + ordering); snapshot tables have none
  appliesTo: AppliesTo; // pull targets don't collect everything
  linkHref?: (id: string) => string;              // existing screen filtered to this host
  inline?: { cols: DataCol[]; search: string[]; order: string }; // or render here
}

export const DATASETS: HostDataset[] = [
  {
    key: 'packages', label: 'SBOM（インストール済みパッケージ）', desc: 'OS・言語パッケージの棚卸し（脆弱性照合の元データ）。',
    collector: 'エージェント／プル収集（dpkg・rpm・npm・pip・composer 等を読み取り）', table: 'host_packages', hostCol: 'host_id', appliesTo: 'both',
    linkHref: (id) => `/sbom?host=${id}`,
  },
  {
    key: 'os-advisories', label: 'OS 未適用の更新（アドバイザリ）', desc: 'ディストリのセキュリティ更新のうち、このホストで未適用のもの。',
    collector: 'エージェント（dnf/apt のアドバイザリ照合）。プル型は rpm/dpkg のある Linux のみ', table: 'host_os_advisories', hostCol: 'host_id', appliesTo: 'both',
    inline: {
      cols: [{ field: 'vuln_id', label: 'CVE/ID', kind: 'mono' }, { field: 'severity', label: '深刻度', kind: 'sev' }, { field: 'pkg', label: 'パッケージ', kind: 'mono' }, { field: 'fixed', label: '修正版', kind: 'mono' }, { field: 'advisory', label: 'アドバイザリ', kind: 'mono' }],
      search: ['vuln_id', 'pkg', 'advisory'], order: 'vuln_id DESC',
    },
  },
  {
    key: 'services', label: '稼働サービス', desc: '常駐サービス（systemd など）と実行ユーザー・実体バイナリ。',
    collector: 'エージェント／プル収集（サービスマネージャの列挙）', table: 'host_services', hostCol: 'host_id', appliesTo: 'both',
    inline: {
      cols: [{ field: 'name', label: 'サービス' }, { field: 'run_user', label: '実行ユーザー', kind: 'mono' }, { field: 'bin', label: 'バイナリ', kind: 'mono' }, { field: 'cwd', label: '作業ディレクトリ', kind: 'mono' }, { field: 'os_pkg', label: '提供パッケージ', kind: 'mono' }],
      search: ['name', 'bin', 'run_user', 'os_pkg'], order: 'name ASC',
    },
  },
  {
    key: 'proc', label: 'プロセス', desc: '収集時点の稼働プロセスの一覧（削除済み実体の検知にも使用）。',
    collector: 'エージェント／プル収集（ps 相当のスナップショット）', table: 'host_proc', hostCol: 'host_id', timeCol: 'scanned_at', appliesTo: 'both',
    linkHref: (id) => `/processes?host=${id}`,
  },
  {
    key: 'sys', label: 'メモリ / CPU', desc: 'メモリ・スワップの使用量と CPU 数の時系列サンプル。',
    collector: 'エージェント／プル収集（収集ごとに1サンプル）', table: 'host_sys', hostCol: 'host_id', timeCol: 'scanned_at', appliesTo: 'both',
    inline: {
      cols: [{ field: 'scanned_at', label: '取得', kind: 'datetime' }, { field: 'mem_used_mb', label: 'メモリ使用(MB)', kind: 'num' }, { field: 'mem_total_mb', label: 'メモリ総量(MB)', kind: 'num' }, { field: 'swap_used_mb', label: 'スワップ使用(MB)', kind: 'num' }, { field: 'swap_total_mb', label: 'スワップ総量(MB)', kind: 'num' }, { field: 'ncpu', label: 'CPU数', kind: 'num' }],
      search: [], order: 'scanned_at DESC',
    },
  },
  {
    key: 'disk', label: 'ストレージ', desc: 'マウントごとの容量・使用量（使用率の推移・逼迫アラートに使用）。',
    collector: 'エージェント／プル収集（df 相当）', table: 'host_disk', hostCol: 'host_id', timeCol: 'scanned_at', appliesTo: 'both',
    linkHref: (id) => `/storage?host=${id}`,
  },
  {
    key: 'netconn', label: '外部との通信', desc: '収集時点の外向き接続（不審な通信先の判定に使用）。',
    collector: 'エージェント／プル収集（ss/netstat 相当のスナップショット）', table: 'host_netconn', hostCol: 'host_id', timeCol: 'scanned_at', appliesTo: 'both',
    linkHref: (id) => `/netconn?host=${id}`,
  },
  {
    key: 'crypto', label: 'TLS / SSH 鍵・証明書', desc: '公開している TLS 証明書・鍵・暗号設定の棚卸し。',
    collector: 'エージェント／プル収集（証明書・鍵・ハンドシェイクの検査）', table: 'host_crypto', hostCol: 'host_id', timeCol: 'scanned_at', appliesTo: 'both',
    linkHref: (id) => `/crypto?host=${id}`,
  },
  {
    key: 'file-baseline', label: 'ファイル改ざん基準（AIDE相当）', desc: '監視対象ファイルのハッシュ基準（日次の差分検知の元）。',
    collector: 'エージェント／プル収集（監視ディレクトリをハッシュ）', table: 'host_file_baseline', hostCol: 'host_id', appliesTo: 'both',
    linkHref: (id) => `/integrity?host=${id}`,
  },
  {
    key: 'seen-ips', label: '接続元IP（観測）', desc: 'エージェントがAPI報告してきた接続元アドレスの観測。',
    collector: 'エージェント報告の受信元IP（プル型はサーバーから接続するため対象外）', table: 'host_seen_ips', hostCol: 'host_id', timeCol: 'last_seen', appliesTo: 'agent',
    inline: {
      cols: [{ field: 'ip', label: 'IP', kind: 'mono', expr: 'host(ip)' }, { field: 'count', label: '回数', kind: 'num' }, { field: 'first_seen', label: '初観測', kind: 'datetime' }, { field: 'last_seen', label: '最終', kind: 'datetime' }],
      search: ['host(ip)'], order: 'last_seen DESC',
    },
  },
  {
    key: 'logs', label: '生ログ', desc: '収集した生ログ行（調査・ログ脅威検知の元データ）。',
    collector: 'エージェント／プル収集（対象ログファイルの追尾）', table: 'raw_logs', hostCol: 'host_id', timeCol: 'ts', appliesTo: 'both',
    linkHref: (id) => `/logs?host=${id}`,
  },
  {
    key: 'changes', label: '変化の履歴', desc: 'パッケージ・ファイル・設定などの変化イベントのタイムライン。',
    collector: '収集結果の差分からサーバーが生成', table: 'change_events', hostCol: 'host_id', timeCol: 'ts', appliesTo: 'both',
    linkHref: (id) => `/changes?host=${id}`,
  },
  {
    key: 'reports', label: '収集レポート（受信履歴）', desc: '各収集の受信記録（エージェント版・所要時間・件数・エラー）。',
    collector: 'エージェント報告／プル収集ごとに1件', table: 'reports', hostCol: 'host_id', timeCol: 'received_at', appliesTo: 'both',
    inline: {
      cols: [{ field: 'received_at', label: '受信', kind: 'datetime' }, { field: 'agent_version', label: 'エージェント', kind: 'mono' }, { field: 'package_count', label: 'パッケージ', kind: 'num' }, { field: 'advisory_count', label: 'OS修正', kind: 'num' }, { field: 'duration_ms', label: '所要(ms)', kind: 'num' }],
      search: ['agent_version'], order: 'received_at DESC',
    },
  },
  {
    key: 'findings', label: '脆弱性（照合結果）', desc: 'SBOM をフィードと照合して判定した、このホストの脆弱性。',
    collector: 'サーバーが SBOM × 脆弱性フィードで照合', table: 'findings', hostCol: 'host_id', timeCol: 'last_seen', appliesTo: 'both',
    linkHref: (id) => `/findings/list?host=${id}`,
  },
];

export const findHostDataset = (key: string) => DATASETS.find((d) => d.key === key);

export interface HostDataRow extends HostDataset { count: number; last: Date | null }
// Count + last-collected per dataset for one host. For snapshot tables with no per-row time, fall back to the
// host's last collection time (agent last_seen / pull last_poll) passed in by the caller.
export async function hostDataOverview(hostId: string, hostFallback: Date | null): Promise<HostDataRow[]> {
  const out: HostDataRow[] = [];
  for (const d of DATASETS) {
    const count = Number((await q1<{ n: string }>(`SELECT count(*) n FROM ${d.table} WHERE ${d.hostCol}=$1`, [hostId]))?.n ?? 0);
    let last: Date | null = null;
    if (d.timeCol) last = (await q1<{ t: Date | null }>(`SELECT max(${d.timeCol}) t FROM ${d.table} WHERE ${d.hostCol}=$1`, [hostId]))?.t ?? null;
    if (!last && count > 0) last = hostFallback;
    out.push({ ...d, count, last });
  }
  return out;
}

export async function listHostDataset(d: HostDataset, hostId: string, search: string, page: number, per = 50): Promise<{ rows: Record<string, unknown>[]; total: number }> {
  if (!d.inline) return { rows: [], total: 0 };
  const fields = d.inline.cols.map((c) => (c.expr ? `${c.expr} AS ${c.field}` : c.field)).join(', ');
  const s = search.trim();
  const useSearch = !!s && d.inline.search.length > 0;
  const where = useSearch ? `AND (${d.inline.search.map((e) => `${e} ILIKE $2`).join(' OR ')})` : '';
  const params = useSearch ? [hostId, `%${s}%`] : [hostId];
  const total = Number((await q1<{ n: string }>(`SELECT count(*) n FROM ${d.table} WHERE ${d.hostCol}=$1 ${where}`, params))?.n ?? 0);
  const rows = await q<Record<string, unknown>>(`SELECT ${fields} FROM ${d.table} WHERE ${d.hostCol}=$1 ${where} ORDER BY ${d.inline.order} LIMIT ${per} OFFSET ${Math.max(0, page) * per}`, params);
  return { rows, total };
}
