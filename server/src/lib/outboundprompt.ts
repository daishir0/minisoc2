// Pure, client-safe builder for a READ-ONLY Claude Code prompt that investigates suspicious OUTBOUND
// destinations (threat-intel hits on established connections) on ONE host. Mirrors the other prompts.
export interface OutboundItem {
  raddr: string;
  rport: number;
  category: string;
  source: string;
  proc?: string | null; // process name/exe if known
}

export function outboundPrompt(host: { host: string; address: string; hostId: string }, items: OutboundItem[]): string {
  const n = items.length;
  const list = items.map((t, i) => `${i + 1}. ${t.raddr}:${t.rport}（${t.category || '不明'} / ${t.source}）${t.proc ? ` — プロセス: ${t.proc}` : ''}`);
  return [
    `あなたはホスト「${host.host}」上で動作している Claude Code です。以下の外部通信先 ${n}件（送信接続の脅威インテリ照合ヒット）を、変更を一切加えずに（READ-ONLY）調査し、実際の脅威かを判定してください。サーバが既知C2へ繋いでいる場合、感染の可能性が高い事象です。`,
    ``,
    `# 実行対象ホスト（取り違え防止・必ず確認）`,
    `- ホスト名 : ${host.host}`,
    `- 接続先   : ${host.address || '不明'}`,
    `- ホストID : ${host.hostId}`,
    `作業前に \`hostname\` を実行し一致を確認（不一致なら中止）。`,
    ``,
    `# これは調査専用プロンプトです（READ-ONLY・絶対に変更しない）`,
    `禁止：接続遮断 / iptables・nft 変更 / プロセスkill / 設定変更 / 再起動 / パッケージ操作。`,
    `許可：ss・lsof・ps・ls・journal 等の読み取りのみ。対処は「推奨」として提示するだけで実行しない。`,
    ``,
    `# 対象の外部通信先（${n}件）`,
    ...list,
    ``,
    `# 調べる観点（各宛先について、必ず実データで）`,
    `1. 正体 ：どのプロセスが接続しているか（\`ss -tnp\` / \`lsof -i @${items[0]?.raddr ?? '<IP>'}\` は読み取りのみ）。その実行ファイル・親プロセス・起動時刻・cwd。`,
    `2. 妥当性：その宛先は業務上正当か（既知のミラー/API/CDNか、未知・低評価か）。ポート/プロトコルの整合。`,
    `3. データ送出：送信方向・バイト量（大量アップロード＝持ち出しの疑い）。`,
    `4. 永続化：cron / systemd / rc / 起動スクリプト / 書き換えられたバイナリに紐づくか（読み取り確認のみ）。`,
    `5. 既知性：宛先IPが既知C2/キャンペーンか（フィード: ${[...new Set(items.map((t) => t.source))].join(' / ')}、必要ならネット調査）。`,
    ``,
    `# 出力（宛先ごとに結論を先頭に）`,
    `- 🔴 実脅威：感染/C2/持ち出しの証拠あり。根拠（プロセス/バイナリ/永続化）と推奨対処（プロセス隔離・遮断・再調査）を提示（実行はしない）。`,
    `- 🟡 要確認：判断材料が不足。追加で見るべき点を具体的に。`,
    `- 🟢 問題なし：理由を明記（正規サービス/誤検知/陳腐化フィード）。`,
    ``,
    `# 最後に要約表`,
    `宛先｜プロセス｜判定(🔴/🟡/🟢)｜1行結論 を一覧化する。`,
  ].join('\n');
}
