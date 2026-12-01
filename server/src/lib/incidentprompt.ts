// Pure, client-safe builder for a READ-ONLY Claude Code prompt that investigates one correlated incident
// (several signals that co-occurred on ONE host) as a whole. Mirrors the other prompts but orchestrates the
// per-signal angles into a single kill-chain investigation.
export interface IncidentSignal { kind: string; title: string }

export function incidentPrompt(host: { host: string; address: string; hostId: string }, signals: IncidentSignal[]): string {
  const list = signals.map((s, i) => `${i + 1}. [${s.kind}] ${s.title}`);
  return [
    `あなたはホスト「${host.host}」上で動作している Claude Code です。以下は minisoc2 が相関させた1つのインシデント（短時間に連鎖した複数の兆候）です。変更を一切加えずに（READ-ONLY）、これらが一連の攻撃（キルチェーン）かどうかを総合的に調査・判定してください。`,
    ``,
    `# 実行対象ホスト（取り違え防止・必ず確認）`,
    `- ホスト名 : ${host.host}`,
    `- 接続先   : ${host.address || '不明'}`,
    `- ホストID : ${host.hostId}`,
    `作業前に \`hostname\` を実行し一致を確認（不一致なら中止）。`,
    ``,
    `# これは調査専用プロンプトです（READ-ONLY・絶対に変更しない）`,
    `禁止：遮断・kill・隔離・設定変更・再起動・パッケージ操作。許可：ログ/ss/lsof/ps/ls/stat/journal 等の読み取りのみ。対処は推奨提示まで。`,
    ``,
    `# 構成する兆候（minisoc2 の相関・${signals.length}件）`,
    ...list,
    ``,
    `# 調べる観点（全体を1つの事象として）`,
    `1. 各兆候の実在性：それぞれを実データで裏取りする（該当ログ・プロセス・接続・ファイルを自分で確認）。`,
    `2. 関連性：同一の IP / PID / ユーザー / 時刻で繋がるか。偶然の同時発生か、因果の連鎖か。`,
    `3. キルチェーン：侵入(探索/認証突破) → 実行(新規バイナリ) → 外部通信(C2) → 永続化(cron/systemd/ファイル改ざん) の順に筋が通るか。`,
    `4. 影響範囲：どのデータ・権限に及んだか。横展開（他ホスト・他アカウント）の痕跡。`,
    `5. 現在の状態：進行中か、鎮静済みか。`,
    ``,
    `# 出力`,
    `- まず全体判定：🔴 侵害の疑い（進行中/痕跡あり） / 🟡 要確認 / 🟢 偶然の同時発生（無関係）。`,
    `- 時系列（time → 兆候 → 裏取り結果）。`,
    `- 推奨対応（隔離・保全・調査の優先順位。実行はしない）。`,
    `- 兆候ごとの 🔴/🟡/🟢 要約表。`,
  ].join('\n');
}
