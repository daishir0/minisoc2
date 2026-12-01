// Pure, client-safe builder for a READ-ONLY Claude Code prompt that investigates first-seen (drifted)
// executables on ONE host. Mirrors the other prompts.
export interface DriftItem { exe: string; note?: string | null }

export function driftPrompt(host: { host: string; address: string; hostId: string }, items: DriftItem[]): string {
  const n = items.length;
  const list = items.map((t, i) => `${i + 1}. ${t.exe}${t.note ? ` — ${t.note}` : ''}`);
  return [
    `あなたはホスト「${host.host}」上で動作している Claude Code です。以下の初見の実行ファイル ${n}件（このホストで過去に実行されたことのないバイナリ）を、変更を一切加えずに（READ-ONLY）調査し、正当か脅威かを判定してください。`,
    ``,
    `# 実行対象ホスト（取り違え防止・必ず確認）`,
    `- ホスト名 : ${host.host}`,
    `- 接続先   : ${host.address || '不明'}`,
    `- ホストID : ${host.hostId}`,
    `作業前に \`hostname\` を実行し一致を確認（不一致なら中止）。`,
    ``,
    `# これは調査専用プロンプトです（READ-ONLY・絶対に変更しない）`,
    `禁止：プロセスkill / ファイル削除・移動・chmod / 設定変更 / 再起動 / パッケージ操作。`,
    `許可：ls・stat・file・sha256sum・rpm/dpkg 問い合わせ・lsof・ss・ps・journal の読み取りのみ。対処は「推奨」として提示するだけで実行しない。`,
    ``,
    `# 対象の実行ファイル（${n}件）`,
    ...list,
    ``,
    `# 調べる観点（各バイナリについて、必ず実データで）`,
    `1. 正体 ：\`file\` と \`sha256sum\`。パッケージ由来か（\`rpm -qf <path>\` / \`dpkg -S <path>\`）。所有者・パーミッション・mtime（\`stat\`）。`,
    `2. 出所 ：パッケージ更新で入ったのか（更新履歴と時刻の整合）、手動配置か、\`/tmp\`・\`/dev/shm\`・削除済み（memfd）からの実行か。`,
    `3. 挙動 ：現在実行中か（\`ps\`）。外部通信・リッスン（\`ss -tnp\` / \`lsof -p\` は読み取りのみ）。`,
    `4. 永続化：cron / systemd / rc / 自動起動に登録されていないか（読み取り確認のみ）。`,
    `5. 既知性：既知のマイナー/攻撃ツール/Webshell名か（必要ならハッシュをネット照合）。`,
    ``,
    `# 出力（バイナリごとに結論を先頭に）`,
    `- 🔴 実脅威：不正/改ざん/マイナー等。根拠（ハッシュ/出所/永続化/通信）と推奨対処を提示（実行はしない）。`,
    `- 🟡 要確認：判断材料が不足。追加で見るべき点を具体的に。`,
    `- 🟢 問題なし：理由を明記（正規パッケージ由来/運用で導入/ビルド成果物 等）。`,
    ``,
    `# 最後に要約表`,
    `バイナリ｜由来｜判定(🔴/🟡/🟢)｜1行結論 を一覧化する。`,
  ].join('\n');
}
