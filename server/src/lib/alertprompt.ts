// Pure, client-safe builder (no server imports) for a copy-paste Claude Code prompt that investigates
// one or more OPEN alerts on ONE host, read-only, and judges each. Shared by the alerts page (server) and
// AlertPromptPicker (client). Advisory only — the human reviews it and runs Claude Code themselves;
// minisoc2 never executes anything on a host. Mirrors the other prompts (host guard + READ-ONLY +
// per-item観点 + 🔴/🟡/🟢 verdict) but is generic over the alert's kind (log / state / baseline / proc /
// agent / scan / disk / crypto / netconn / watch / …), so it fits the mixed rows on the alerts screen.
export interface AlertItem {
  kind: string;            // alert kind, e.g. "log" / "proc" / "state" / "baseline"
  severity?: string | null;
  title: string;           // human-readable alert title
  detail?: string | null;  // short raw sample / context the detector captured, if any
}

// Japanese label per kind (kept in sync with the alerts page KIND map). Used only for display inside the
// generated prompt; unknown kinds fall through to the raw kind string.
const KIND_JA: Record<string, string> = {
  vuln: '脆弱性', kev: 'KEV', watch: 'CVE監視', stale: '報告停止', feed: 'フィード',
  baseline: '基準線', agent: 'エージェント', state: 'ホスト状態', log: 'ログ', disk: 'ディスク',
  proc: '実行ドリフト', crypto: '暗号通貨採掘', netconn: '不審な通信先', scan: 'スキャン', incident: '相関インシデント',
};

// Per-kind emphasis for the "正体" step. The rest of the checklist stays kind-agnostic so any alert is covered.
function aspectFor(kind: string): string {
  switch (kind) {
    case 'log':
      return 'ログの中身を分解（送信元IP上位・ステータス内訳・パス上位・UA、または journal の反復メッセージ上位＝UUID/数値は正規化）。該当ソースの対象期間の全量を自分で数え直す。';
    case 'proc':
      return '初見/想定外の実行ファイルの正体（パス・所有者・署名/パッケージ帰属・ハッシュ・親プロセス・起動元）。正規の更新で入れ替わっただけか、未知バイナリか。';
    case 'crypto':
      return 'CPU占有プロセスの実体（exe・接続先プール・親子関係・cron/systemd の永続化）。正規処理の高負荷か、マイナーか。';
    case 'netconn':
      return '接続先IP/ポート/プロセスの正体（宛先の素性・常時接続かバースト・正規のAPI/更新先か未知のC2か）。';
    case 'state':
    case 'agent':
    case 'stale':
      return 'エージェント/ホストの稼働状態（サービス稼働・最終報告時刻・NRestarts・時刻ズレ・ネットワーク到達性）。実際に停止/異常か、収集遅延か。';
    case 'baseline':
      return '基準線からの逸脱の中身（何が増減したか・いつから・該当プロセス/ファイル/ポートの差分）。正規の構成変更か、想定外か。';
    case 'disk':
      return '使用量の内訳（どのパス/ログ/一時ファイルが増えたか・増加ペース・ローテーション設定）。';
    case 'scan':
      return 'スキャンの送信元IP・対象ポート/パス・分散度・探索対象（既知スキャナか、的を絞った偵察か）。';
    case 'vuln':
    case 'kev':
    case 'watch':
      return '該当パッケージの実体の版（rpm -q / dpkg -l、カーネルは uname -r）が脆弱範囲か・当該機能がこのホストで実際に配置/実行/到達するか・外部露出の有無。';
    default:
      return '事象の内訳を実データで分解し、正規の活動か異常かを上位の対象・メッセージ・時刻で切り分ける。';
  }
}

export function alertPrompt(
  host: { host: string; address: string; hostId: string },
  alerts: AlertItem[],
): string {
  const n = alerts.length;
  const kinds = [...new Set(alerts.map((a) => KIND_JA[a.kind] ?? a.kind))];
  const items = alerts.flatMap((a, i) => [
    `${i + 1}. [${KIND_JA[a.kind] ?? a.kind}${a.severity ? `/${a.severity}` : ''}] ${a.title}`,
    ...(a.detail
      ? ['   記録サンプル（minisoc2の事前分析）:', '   ```', ...a.detail.slice(0, 900).split('\n').map((l) => '   ' + l), '   ```']
      : []),
  ]);
  const lines = [
    `あなたはホスト「${host.host}」上で動作している Claude Code です。以下の未対応アラート${n}件を、変更を一切加えずに（READ-ONLY）調査し、それぞれ本当に脅威かどうかを判定してください。`,
    ``,
    `# 実行対象ホスト（取り違え防止・必ず確認）`,
    `- ホスト名 : ${host.host}`,
    `- 接続先   : ${host.address || '不明'}`,
    `- ホストID : ${host.hostId}（minisoc2 の識別子）`,
    `- 対象     : アラート${n}件（種別：${kinds.join('・')}）`,
    `作業前に \`hostname\` を実行し、このプロンプトが想定するホスト（上記）と一致することを確認してください。別のホストでは実行しないこと（一致しなければ中止）。`,
    ``,
    `# これは調査専用プロンプトです（READ-ONLY・絶対に変更しない）`,
    `禁止：設定変更 / サービス再起動 / ファイル編集 / 遮断ルール追加 / パッケージ操作 / kill / 隔離。`,
    `許可：ログ・journal・ss・ps・lsof・ls・stat・rpm/dpkg 等の読み取りコマンドのみ。遮断や恒久対処は「推奨」として提示するだけで実行しない。`,
    ``,
    `# 対象のアラート（minisoc2 の検出・${n}件）`,
    ...items,
    ``,
    `# 進め方`,
    `アラートを1件ずつ上から順に調査する。ただし同一原因の関連事象（例：同じ更新作業が複数のwatchを発火）はまとめて調査してよい。各アラートについて下記の観点を必ず実データで確認する。`,
    ``,
    `# 調べる観点（各アラートについて、必ず実データで）`,
    `1. 実在性：アラートの示す事象が実データに本当に存在するか（件数・対象・時刻を自分で裏取り）。ローテーション／.gz／収集遅延／タイムゾーン境界の取りこぼしも疑う。一致しなければ「誤検知」を明記。`,
    `2. 正体：${alerts.length === 1 ? aspectFor(alerts[0].kind) : '各アラートの種別に応じて中身を分解する（ログ＝IP/ステータス/パス/反復メッセージ、実行ドリフト＝バイナリの素性、ホスト状態＝稼働/報告、基準線＝差分、スキャン＝送信元/対象）。'}`,
    `3. 悪性度：攻撃（探索・ブルートフォース・不正実行・永続化・外部通信）か、正規の運用（認可された更新・管理作業・想定内の増減）か、アプリの入力不備か。`,
    `4. 影響の裏取り：機微データ/権限への到達、認証突破、5xx連鎖、クラッシュ/再起動、新規プロセスや外部通信の有無。`,
    `5. 露出：外部からの到達経路（公開ポート・vhost・認証・ネットワーク境界）。ss -tlnp 等は読み取りのみ。`,
    `6. 既知性：既知の攻撃キャンペーン・スキャナ・CVEの実悪用(KEV相当)か（必要ならネット調査）。`,
    ``,
    `# 出力（アラートごとに結論を先頭に）`,
    `各アラートについて次のいずれかで判定する：`,
    `- 🔴 実脅威：到達・悪用または実害あり。根拠とともに推奨対処を提示（実行はしない）。`,
    `- 🟡 要確認：判断材料が不足。追加で見るべきログ・コマンドを具体的に。`,
    `- 🟢 問題なし：理由を明記し、区分を併記 → false_positive（誤検知）／ benign_traffic（正規）／ blocked_no_impact（遮断済・実害なし）／ requires_configuration／ requires_environment／ expected_spike（想定内増加）。`,
    ``,
    `# 最後に要約表`,
    `アラート番号｜判定（🔴/🟡/🟢）｜区分｜1行結論（対処する／確認中／問題なし＝確認済みにしてよい）を一覧化する。`,
  ];
  return lines.join('\n');
}
