// Registry of ingested "master" datasets (vulnerability feeds etc.). One definition per dataset drives both
// the overview index and the per-dataset searchable page, so adding a feed later means adding one entry here.
// All table/column identifiers come from this static registry (never user input) → safe to interpolate; the
// search value is always parameterised.
import { q, q1 } from './db';

export type ColKind = 'text' | 'mono' | 'num' | 'date' | 'datetime' | 'arr' | 'sev';
// `expr` is an optional SQL expression selected AS `field` (static registry, never user input → safe).
export interface FeedCol { field: string; label: string; kind?: ColKind; expr?: string }
export interface FeedDataset {
  key: string;            // URL slug
  label: string;
  desc: string;
  source: string;         // provenance + cadence (shown on the index)
  table: string;
  cols: FeedCol[];        // columns to SELECT + display
  search: string[];       // SQL expressions compared with ILIKE $1 (static, safe)
  order: string;          // ORDER BY clause (static, safe)
  feedStatus?: string;    // feed_status.name for dataset-level last-ingest
  feedStatusLike?: string;// or: max(last_success) over feed_status WHERE name LIKE this
  timeCol?: string;       // row-level ingest time column (fallback for last-ingest + shown per row)
}

export const DATASETS: FeedDataset[] = [
  {
    key: 'kev', label: 'CISA KEV（既知悪用脆弱性）', desc: '実際に悪用が確認された脆弱性カタログ。', source: 'CISA（cisa.gov の Known Exploited Vulnerabilities カタログ）・日次取得', table: 'kev', feedStatus: 'kev',
    cols: [{ field: 'cve', label: 'CVE', kind: 'mono' }, { field: 'vendor', label: 'ベンダ' }, { field: 'product', label: '製品' }, { field: 'name', label: '概要' }, { field: 'date_added', label: '追加日', kind: 'date' }, { field: 'due_date', label: '期限', kind: 'date' }],
    search: ['cve', 'vendor', 'product', 'name'], order: 'date_added DESC NULLS LAST',
  },
  {
    key: 'nvd', label: 'NVD CVSSスコア', desc: 'CVE ごとの CVSS スコア（深刻度の正規化に使用）。', source: 'NVD（nvd.nist.gov・米国の脆弱性DB）・日次バックフィル', table: 'cve_scores', feedStatus: 'nvd', timeCol: 'fetched_at',
    cols: [{ field: 'cve', label: 'CVE', kind: 'mono' }, { field: 'score', label: 'CVSS', kind: 'num' }, { field: 'version', label: 'ベクタ/版', kind: 'mono' }, { field: 'fetched_at', label: '取得', kind: 'datetime' }],
    search: ['cve'], order: 'fetched_at DESC NULLS LAST',
  },
  {
    key: 'osv', label: 'OSV 脆弱性', desc: '言語/distro パッケージの脆弱性アドバイザリ（照合に使用）。検索欄に影響ソフト名（例：ec-cube、symfony、next）を入れると、そのソフトの脆弱性だけに絞り込めます。', source: 'OSV.dev（Google 主導のOSS脆弱性DB・api.osv.dev）・パッケージ照合時に随時', table: 'vulns', feedStatus: 'osv', timeCol: 'fetched_at',
    cols: [{ field: 'id', label: 'ID', kind: 'mono' },
      { field: 'pkgs', label: '影響ソフト', kind: 'arr', expr: "ARRAY(SELECT substring(k from position('/' in k)+1) FROM jsonb_object_keys(fixed) k)" },
      { field: 'aliases', label: '別名', kind: 'arr' }, { field: 'severity', label: '深刻度', kind: 'sev' }, { field: 'cvss', label: 'CVSS', kind: 'num' }, { field: 'summary', label: '概要' }, { field: 'published', label: '公開', kind: 'date' }],
    // The affected package names live in the `fixed` jsonb keys (e.g. "Packagist/ec-cube/ec-cube"), so a
    // software-name search matches there too — not just id/aliases/summary.
    search: ['id', "array_to_string(aliases,' ')", 'summary', "(SELECT string_agg(k,' ') FROM jsonb_object_keys(fixed) k)"], order: 'fetched_at DESC NULLS LAST',
  },
  {
    key: 'sigma', label: 'Sigma ルール（ログ検知）', desc: 'ログ脅威検知に使う Sigma 由来ルール。', source: 'SigmaHQ（GitHub の汎用ログ検知ルール集）・週次', table: 'sigma_rules', feedStatus: 'sigma', timeCol: 'updated_at',
    cols: [{ field: 'title', label: 'タイトル' }, { field: 'level', label: 'レベル' }, { field: 'id', label: 'ID', kind: 'mono' }, { field: 'enabled', label: '有効' }, { field: 'updated_at', label: '更新', kind: 'datetime' }],
    search: ['title', 'id', 'level'], order: 'title ASC',
  },
  {
    key: 'epss', label: 'EPSS（悪用確率）', desc: 'CVE が今後30日で悪用される確率スコア。', source: 'FIRST EPSS（first.org/epss・悪用確率モデル）・日次', table: 'epss', timeCol: 'updated_at',
    cols: [{ field: 'cve', label: 'CVE', kind: 'mono' }, { field: 'score', label: '確率', kind: 'num' }, { field: 'pct', label: 'パーセンタイル', kind: 'num' }, { field: 'updated_at', label: '取得', kind: 'datetime' }],
    search: ['cve'], order: 'score DESC NULLS LAST',
  },
  {
    key: 'ioc', label: 'IOC（悪性IP/指標）', desc: '既知悪性の IP など（不審な通信先の判定に使用）。', source: 'Tor Project（出口ノード）/ abuse.ch Feodo（C2）/ blocklist.de（攻撃元IP）・日次', table: 'ioc_indicators', feedStatusLike: 'ioc:%', timeCol: 'last_seen',
    cols: [{ field: 'value', label: '指標', kind: 'mono' }, { field: 'itype', label: '種別' }, { field: 'source', label: 'ソース' }, { field: 'category', label: '分類' }, { field: 'last_seen', label: '最終', kind: 'datetime' }],
    search: ['value', 'source', 'category'], order: 'last_seen DESC NULLS LAST',
  },
  {
    key: 'wordpress', label: 'WordPress 脆弱性（Wordfence/WPScan）', desc: 'WordPress コア/プラグイン/テーマの脆弱性（slug＋版で照合）。', source: 'Wordfence Intelligence（wordfence.com・WordPress脆弱性DB／要無料キー）＋WPScan（任意）・日次', table: 'wp_vulns', feedStatus: 'wordfence',
    cols: [{ field: 'software_type', label: '種別' }, { field: 'slug', label: 'slug', kind: 'mono' }, { field: 'from_version', label: '影響(from)', kind: 'mono' }, { field: 'to_version', label: '影響(to)', kind: 'mono' }, { field: 'fixed', label: '修正版', kind: 'mono' }, { field: 'cve', label: 'CVE', kind: 'mono' }, { field: 'cvss', label: 'CVSS', kind: 'num' }, { field: 'source', label: '出所' }, { field: 'title', label: '概要' }],
    search: ['slug', 'cve', 'title'], order: 'cvss DESC NULLS LAST',
  },
  {
    key: 'runtime', label: 'サーバーソフトのリリース/EOL（PHP ほか）', desc: 'php/python/node/apache/nginx/mysql 等の系列ごとの最新リリースとサポート期限。「最新未満」「EOL」の判定に使用。', source: 'endoflife.date（EOL日）＋ php.net 公式リリース（PHPの最新版は即時反映）・日次/6時間', table: 'runtime_releases', timeCol: 'fetched_at',
    cols: [{ field: 'product', label: '製品', kind: 'mono' }, { field: 'cycle', label: '系列', kind: 'mono' }, { field: 'latest', label: '最新版', kind: 'mono' }, { field: 'eol', label: 'EOL(サポート終了)', kind: 'text' }, { field: 'support', label: 'サポート期限', kind: 'text' }, { field: 'fetched_at', label: '取得', kind: 'datetime' }],
    search: ['product', 'cycle', 'latest'], order: 'product ASC, fetched_at DESC NULLS LAST',
  },
  {
    key: 'cve-lookups', label: 'CVE照会キャッシュ', desc: '🔎 で外部照会（NVD/GHSA/Ubuntu）した結果のキャッシュ。', source: 'NVD / GitHub Advisory / Ubuntu Security を 🔎 照会した結果のキャッシュ・照会時', table: 'cve_lookups', timeCol: 'fetched_at',
    cols: [{ field: 'cve', label: 'CVE', kind: 'mono' }, { field: 'fetched_at', label: '照会', kind: 'datetime' }],
    search: ['cve'], order: 'fetched_at DESC NULLS LAST',
  },
];

export const findDataset = (key: string) => DATASETS.find((d) => d.key === key);

export interface FeedOverview extends FeedDataset { count: number; lastIngest: Date | null }
export async function feedOverview(): Promise<FeedOverview[]> {
  const fs = new Map((await q<{ name: string; last_success: Date | null }>('SELECT name, last_success FROM feed_status')).map((r) => [r.name, r.last_success]));
  const out: FeedOverview[] = [];
  for (const d of DATASETS) {
    const count = Number((await q1<{ n: string }>(`SELECT count(*) n FROM ${d.table}`))?.n ?? 0);
    let lastIngest: Date | null = d.feedStatus ? fs.get(d.feedStatus) ?? null : null;
    if (!lastIngest && d.feedStatusLike) {
      let m: Date | null = null;
      for (const [n, t] of fs) if (t && n.startsWith(d.feedStatusLike.replace('%', '')) && (!m || t > m)) m = t;
      lastIngest = m;
    }
    if (!lastIngest && d.timeCol) lastIngest = (await q1<{ t: Date | null }>(`SELECT max(${d.timeCol}) t FROM ${d.table}`))?.t ?? null;
    out.push({ ...d, count, lastIngest });
  }
  return out;
}

export async function listDataset(d: FeedDataset, search: string, page: number, per = 50): Promise<{ rows: Record<string, unknown>[]; total: number }> {
  const seen = new Set<string>();
  const fields = d.cols.filter((c) => !seen.has(c.field) && seen.add(c.field)).map((c) => (c.expr ? `${c.expr} AS ${c.field}` : c.field)).join(', ');
  const where = search.trim() ? `WHERE (${d.search.map((s) => `${s} ILIKE $1`).join(' OR ')})` : '';
  const params = search.trim() ? [`%${search.trim()}%`] : [];
  const total = Number((await q1<{ n: string }>(`SELECT count(*) n FROM ${d.table} ${where}`, params))?.n ?? 0);
  const rows = await q<Record<string, unknown>>(`SELECT ${fields} FROM ${d.table} ${where} ORDER BY ${d.order} LIMIT ${per} OFFSET ${Math.max(0, page) * per}`, params);
  return { rows, total };
}
