// Pure, client-safe builder for a READ-ONLY Claude Code prompt that investigates suspicious INBOUND source
// IPs (threat-intel hits) on ONE host and judges each. Shared by the server page and the client picker.
// Mirrors logprompt/tlsprompt (host guard + READ-ONLY + per-item観点 + 🔴/🟡/🟢 + summary). Advisory only.
export interface IntelItem {
  ip: string;
  category: string;   // c2 / scanner / tor / …
  source: string;     // feed name
  note?: string | null; // short observation (e.g. "access_log 312req/日")
}

export function intelPrompt(host: { host: string; address: string; hostId: string }, items: IntelItem[]): string {
  const n = items.length;
  const list = items.map((t, i) => `${i + 1}. ${t.ip}（${t.category || '不明'} / ${t.source}）${t.note ? ` — ${t.note}` : ''}`);
  return [
    `あなたはホスト「${host.host}」上で動作している Claude Code です。以下の受信元IP ${n}件（脅威インテリジェンスの照合ヒット）を、変更を一切加えずに（READ-ONLY）調査し、それぞれ実際の脅威かを判定してください。`,
    ``,
    `# 実行対象ホスト（取り違え防止・必ず確認）`,
    `- ホスト名 : ${host.host}`,
    `- 接続先   : ${host.address || '不明'}`,
    `- ホストID : ${host.hostId}（minisoc2 の識別子）`,
    `作業前に \`hostname\` を実行し、このプロンプトが想定するホスト（上記）と一致することを確認してください。一致しなければ中止。`,
    ``,
    `# これは調査専用プロンプトです（READ-ONLY・絶対に変更しない）`,
    `禁止：遮断ルール追加 / fail2ban操作 / 設定変更 / サービス再起動 / ファイル編集 / パッケージ操作。`,
    `許可：ログ・journal・ss・ps 等の読み取りのみ。遮断や恒久対処は「推奨」として提示するだけで実行しない。`,
    ``,
    `# 対象の受信元IP（minisoc2 の照合ヒット・${n}件）`,
    ...list,
    ``,
    `# 調べる観点（各IPについて、必ず実データで）`,
    `1. 実在性：access_log / auth.log 等で当該IPのリクエスト数・時間帯を自分で数え直す（誤検知・フィード陳腐化を疑う）。`,
    `2. 正体 ：ステータス内訳・探索パス（/.env /.git /wp- phpinfo 等）・User-Agent。単一IP集中か、より広い分散の一部か。`,
    `3. 影響 ：機微パスに 200 を返していないか（情報漏洩の有無）。認証突破・5xx連鎖の有無。`,
    `4. 遮断 ：既に弾かれているか（fail2ban 状況・iptables/nft は読み取りのみ）。`,
    `5. 既知性：フィード（${[...new Set(items.map((t) => t.source))].join(' / ')}）の鮮度と、既知の攻撃キャンペーン/スキャナか（必要ならネット調査）。`,
    ``,
    `# 出力（IPごとに結論を先頭に）`,
    `- 🔴 実脅威：到達・悪用または実害あり。根拠（req数/パス/ステータス/漏洩有無）と推奨対処（遮断・fail2ban）を提示（実行はしない）。`,
    `- 🟡 要確認：判断材料が不足。追加で見るべきログ・コマンドを具体的に。`,
    `- 🟢 問題なし：理由を明記し区分を併記 → false_positive（誤検知）／ benign（正規・自社回線）／ blocked_no_impact（遮断済・実害なし）。`,
    ``,
    `# 最後に要約表`,
    `IP｜判定(🔴/🟡/🟢)｜区分｜1行結論（対処する／確認中／問題なし）を一覧化する。`,
  ].join('\n');
}
