// Pure, client-safe builder (no server imports) for a copy-paste Claude Code prompt that investigates
// one or more log threats on ONE host, read-only, and judges each. Shared by the logs page (server)
// and LogThreatPicker (client). Advisory only — the human reviews it and runs Claude Code themselves;
// minisoc2 never executes anything on a host. Mirrors the CVE remediation prompt (host guard +
// READ-ONLY + per-item観点 + 🔴/🟡/🟢 verdict) but for log anomalies instead of CVEs.
export interface LogThreatItem {
  title: string;        // human-readable detection summary, e.g. "[host] Web 4xx が平常の23.2倍：access_log"
  detail?: string | null; // a short raw-log sample, if the detector captured one
}

export function logThreatPrompt(
  host: { host: string; address: string; hostId: string },
  threats: LogThreatItem[],
): string {
  const n = threats.length;
  const items = threats.flatMap((t, i) => [
    `${i + 1}. ${t.title}`,
    ...(t.detail ? ['   記録サンプル（minisoc2の事前分析＝上位IP・ステータス内訳・探索検出）:', '   ```', ...t.detail.slice(0, 900).split('\n').map((l) => '   ' + l), '   ```'] : []),
  ]);
  const lines = [
    `あなたはホスト「${host.host}」上で動作している Claude Code です。以下のログ脅威${n}件を、変更を一切加えずに（READ-ONLY）調査し、それぞれ脅威かどうかを判定してください。`,
    ``,
    `# 実行対象ホスト（取り違え防止・必ず確認）`,
    `- ホスト名 : ${host.host}`,
    `- 接続先   : ${host.address || '不明'}`,
    `- ホストID : ${host.hostId}（minisoc2 の識別子）`,
    `- 対象     : ログ脅威（anomaly）${n}件`,
    `作業前に \`hostname\` を実行し、このプロンプトが想定するホスト（上記）と一致することを確認してください。別のホストでは実行しないこと（一致しなければ中止）。`,
    ``,
    `# これは調査専用プロンプトです（READ-ONLY・絶対に変更しない）`,
    `禁止：設定変更 / サービス再起動 / ファイル編集 / 遮断ルール追加 / パッケージ操作。`,
    `許可：ログ・journal・ss・ps 等の読み取りコマンドのみ。遮断や恒久対処は「推奨」として提示するだけで実行しない。`,
    ``,
    `# 対象の脅威（minisoc2 の検出・${n}件）`,
    ...items,
    ``,
    `# 進め方`,
    `脅威を1件ずつ上から順に調査する。ただし同一ソースの関連事象（例：同じ access_log のリクエスト増と4xx増）はまとめて調査してよい。各脅威について下記の観点を必ず実データで確認する。`,
    ``,
    `# 調べる観点（各脅威について、必ず実データで）`,
    `1. 実在性：警告の数値が実ログと一致するか。対象ソースの対象日のレコードを自分で数え直す（ローテーション／.gz／当日分の未収集・タイムゾーン境界の取りこぼしを疑う）。一致しなければ「誤検知」を明記。`,
    `2. 正体：増減の中身を分解する。アクセスログなら送信元IP上位・ステータス内訳・リクエストパス上位・UA（単一IP集中か分散か）。journal なら反復メッセージ上位（UUID/数値は正規化）・エラーか正常ログか・NRestarts と稼働状態。`,
    `3. 悪性度：スキャン／探索（.env/.git/phpinfo/設定ファイル等）か、正規トラフィックか、アプリの入力不備か。`,
    `4. 影響の裏取り：機微パスに 200 を返していないか（情報漏洩の有無）。認証突破・5xx連鎖・クラッシュ/再起動の有無。`,
    `5. 露出：外部からの到達経路（公開ポート・vhost・認証）。ss -tlnp 等は読み取りのみ。`,
    `6. 既知性：既知の攻撃キャンペーン・スキャナか（必要ならネット調査）。KEV相当の実悪用があるか。`,
    ``,
    `# 出力（脅威ごとに結論を先頭に）`,
    `各脅威について次のいずれかで判定する：`,
    `- 🔴 実脅威：到達・悪用または実害あり。根拠（IP/パス/ステータス/漏洩有無）とともに推奨対処（遮断・fail2ban・修正）を提示（実行はしない）。`,
    `- 🟡 要確認：判断材料が不足。追加で見るべきログ・コマンドを具体的に。`,
    `- 🟢 問題なし：理由を明記し、区分を併記 → false_positive（誤検知）／ benign_traffic（正規）／ blocked_no_impact（遮断済・実害なし）／ app_input_error（アプリ入力不備）／ expected_spike（想定内増加）。`,
    ``,
    `# 最後に要約表`,
    `脅威番号｜判定（🔴/🟡/🟢）｜区分｜1行結論（対処する／確認中／問題なし＝確認済みにしてよい）を一覧化する。`,
  ];
  return lines.join('\n');
}

// Context for an ad-hoc investigation of the log slice the user is CURRENTLY looking at (after drilling the
// graph / 調べる), rather than a formal alert. Built from the explorer's active filter + the on-screen sample.
export interface LogViewCtx {
  host: string; hostId: string; address?: string;
  source?: string; cat?: string; vhost?: string; day?: string; status?: string; q?: string;
  sample: string[]; // raw log messages currently shown on the page (evidence)
}

// Same READ-ONLY, host-guarded, 🔴/🟡/🟢 structure as logThreatPrompt, but the TARGET is described by the
// active filter so it fits any pattern (web recon, journal surge, auth brute force, sudo, …), not just web.
export function logViewPrompt(c: LogViewCtx): string {
  const src = c.source ?? '';
  const kind = /access[_.]log/i.test(src) || c.cat === 'web' ? 'web'
    : /auth\.log|secure|sshd|sudo|fail2ban/i.test(src) || c.cat === 'auth' ? 'auth'
    : /journal:|audit/i.test(src) || c.cat === 'audit' || c.cat === 'sys' ? 'journal'
    : 'generic';
  const CAT_JA: Record<string, string> = { web: 'Webアクセス', auth: '認証', audit: '監査(audit)', sys: 'システム(journal)' };
  const target = [
    c.source ? `- ソース   : ${c.source.replace(/^file:/, '')}` : '',
    !c.source && c.cat ? `- カテゴリ : ${CAT_JA[c.cat] ?? c.cat}` : '',
    c.vhost ? `- サイト   : ${c.vhost}` : '',
    c.day ? `- 日付     : ${c.day}` : '- 期間     : 直近の表示範囲',
    c.status ? `- ステータス絞り込み : ${c.status}` : '',
    c.q ? `- 本文検索 : ${c.q}` : '',
  ].filter(Boolean);
  // Per-kind emphasis for 観点 #2 (the "正体" step); the rest of the checklist is pattern-agnostic.
  const aspect2 = kind === 'web'
    ? `送信元IP上位・ステータス内訳・リクエストパス上位・UA（単一IP集中か分散か／スキャナ探索か正規トラフィックか）。`
    : kind === 'auth'
    ? `失敗の集中元IP・初見IPのログイン成功・sudo/su の異常・鍵/パスワード試行の分散度・横展開の痕跡。`
    : kind === 'journal'
    ? `反復メッセージ上位（UUID/数値は正規化）・エラーか正常ログか・該当サービスの NRestarts と稼働状態・クラッシュ/再起動の有無。`
    : `内訳を分解し、正規の活動か異常かを実データで切り分ける（上位の送信元・対象・メッセージ）。`;
  const sample = c.sample.slice(0, 40);
  // The full window the investigator MUST pull and examine — the whole viewed day (past ~1 day), not the
  // handful of lines on screen. Without a day filter, fall back to the last 24 hours.
  const periodLabel = c.day ? `対象日 ${c.day} の全量（${c.day} 00:00〜23:59）` : '直近24時間の全量';
  const srcPath = c.source ? c.source.replace(/^file:/, '') : '';
  const fetchHint = kind === 'journal'
    ? `journalctl で ${periodLabel} を抽出して全件を確認する（例：\`journalctl --since "${c.day ?? 'YYYY-MM-DD'} 00:00" --until "${c.day ?? 'YYYY-MM-DD'} 23:59"\`、対象ユニットがあれば \`-u <unit>\`。読み取りのみ）。`
    : `ホスト上の対象ログファイル（${srcPath || '該当ソースのログファイル'}）を、ローテーション済み・\`.gz\` も含めて ${periodLabel} ぶん読み取り、全行を対象に数える（例：\`zcat -f <ログ>*\` を対象日の日付表記で抽出。アクセスログの日付表記（例 10/Dec/2026）に合わせること）。${c.vhost ? `サイト「${c.vhost}」に対応するログに限定する。` : ''}`;
  const lines = [
    `あなたはホスト「${c.host}」上で動作している Claude Code です。以下の「minisoc2 で現在表示中のログ範囲」を、変更を一切加えずに（READ-ONLY）調査し、脅威か否かを判定してください。`,
    ``,
    `# 実行対象ホスト（取り違え防止・必ず確認）`,
    `- ホスト名 : ${c.host}`,
    `- 接続先   : ${c.address || '不明'}`,
    `- ホストID : ${c.hostId}（minisoc2 の識別子）`,
    `作業前に \`hostname\` を実行し、このプロンプトが想定するホスト（上記）と一致することを確認してください。一致しなければ中止。`,
    ``,
    `# これは調査専用プロンプトです（READ-ONLY・絶対に変更しない）`,
    `禁止：設定変更 / サービス再起動 / ファイル編集 / 遮断ルール追加 / パッケージ操作。`,
    `許可：ログ・journal・ss・ps 等の読み取りコマンドのみ。遮断や恒久対処は「推奨」として提示するだけで実行しない。`,
    ``,
    `# 調査対象（minisoc2 で現在表示中の条件）`,
    ...target,
    `ユーザーはグラフで量の推移を確認し、違和感があったためこの範囲を精査したい、という状況です。`,
    ``,
    `# 【必須】まず過去1日分の全量を自分で取得して確認する`,
    `下の「画面表示」は ${sample.length || 0} 行だけの抜粋サンプルにすぎません。**この抜粋だけで判断しないこと。** 必ず次を行ってから結論を出す：`,
    `- 取得範囲：${periodLabel}。この範囲の、上記条件（ソース/カテゴリ${c.vhost ? '／サイト' : ''}）に該当する**全ログ行**を自分で取得する。`,
    `- 取得方法：${fetchHint}`,
    `- 件数・内訳・上位（IP／パス／ステータス／メッセージ等）は、抜粋ではなく**取得した全量から数える**。抜粋は代表例として参照するだけ。`,
    `- 取りこぼし注意：ローテーション／\`.gz\`／当日未収集／タイムゾーン境界で件数がズレることがある。全量を見て実際の値を確定する。`,
    ...(sample.length ? [
      ``,
      `# 画面表示（抜粋サンプル・${sample.length}行）※これは一部です。必ず上記の全量取得で裏取りすること`,
      '```',
      ...sample.map((l) => l.slice(0, 400)),
      '```',
    ] : []),
    ``,
    `# 調べる観点（必ず上で取得した全量データで）`,
    `1. 実在性：${periodLabel}のレコードを自分で数え直す（抜粋ではなく全量で）。グラフの急増が実ログと一致するか。一致しなければ「誤検知」を明記。`,
    `2. 正体：${aspect2}`,
    `3. 悪性度：スキャン／探索（.env/.git/phpinfo/設定ファイル等）・ブルートフォース・不正実行か、正規トラフィック／アプリ入力不備／想定内の増加か。`,
    `4. 影響の裏取り：機微パスに 200 を返していないか（情報漏洩）。認証突破・5xx連鎖・クラッシュ/再起動・新規プロセスや外部通信の有無。`,
    `5. 露出：外部からの到達経路（公開ポート・vhost・認証）。ss -tlnp 等は読み取りのみ。`,
    `6. 既知性：既知の攻撃キャンペーン・スキャナか（必要ならネット調査）。実悪用(KEV相当)があるか。`,
    ``,
    `# 出力（結論を先頭に）`,
    `- 🔴 実脅威：到達・悪用または実害あり。根拠とともに推奨対処を提示（実行はしない）。`,
    `- 🟡 要確認：判断材料が不足。追加で見るべきログ・コマンドを具体的に。`,
    `- 🟢 問題なし：理由を明記し区分を併記 → false_positive／benign_traffic／blocked_no_impact／app_input_error／expected_spike。`,
    ``,
    `最後に「判定（🔴/🟡/🟢）｜区分｜1行結論」を1行で示す。`,
  ];
  return lines.join('\n');
}
