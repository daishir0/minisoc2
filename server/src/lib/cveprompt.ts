// Pure, client-safe builder for a READ-ONLY Claude Code prompt that investigates ONE CVE across MULTIPLE
// projects (systems) on ONE host, and judges each project independently (is the vulnerable dependency
// actually a risk here, or not affected?). Shared by the CVE page (server) and CveProjectPicker (client).
// The per-project verdict maps onto minisoc2's VEX justifications so the user can then mark the 🟢 projects
// "影響なし". Advisory only — nothing is changed on the host.
export interface CveProject { root: string; name: string; exposure: string }

export function cveProjectPrompt(
  cve: string,
  pkg: string,
  ecosystem: string,
  version: string,
  fixed: string,
  host: { host: string; address: string; hostId: string },
  projects: CveProject[],
): string {
  const list = projects.map((p, i) => `${i + 1}. ${p.name}　（パス: ${p.root}／公開区分: ${p.exposure || '不明'}）`);
  const lockHint = ecosystem === 'npm' ? 'package-lock.json / package.json'
    : ecosystem === 'PyPI' ? 'requirements*.txt / poetry.lock / Pipfile.lock / インストール済みの site-packages'
    : 'ロックファイル / マニフェスト';
  return [
    `あなたはホスト「${host.host}」上で動作している Claude Code です。脆弱性 ${cve}（${ecosystem} パッケージ ${pkg} ${version}、修正版 ${fixed || '不明'}）について、以下の ${projects.length} 個のプロジェクトを**1つずつ個別に**、変更を一切加えずに（READ-ONLY）調査し、**プロジェクトごとに実際の影響があるか**を判定してください。`,
    ``,
    `# 実行対象ホスト（取り違え防止・必ず確認）`,
    `- ホスト名 : ${host.host}`,
    `- 接続先   : ${host.address || '不明'}`,
    `- ホストID : ${host.hostId}`,
    `作業前に \`hostname\` を実行し一致を確認（不一致なら中止）。すべて同一ホスト上のプロジェクトです。`,
    ``,
    `# これは調査専用プロンプトです（READ-ONLY・絶対に変更しない）`,
    `禁止：パッケージの更新/インストール/削除・lockfile編集・ビルド・設定変更・プロセス操作。`,
    `許可：${lockHint} の閲覧、ソースの grep（import/require/使用箇所の確認）、\`npm ls ${pkg}\`/\`pip show\` 等の読み取り、該当CVEの内容確認。`,
    ``,
    `# 対象プロジェクト（${projects.length}件・同一CVE）`,
    ...list,
    ``,
    `# 各プロジェクトについて、必ず実データで確認する観点`,
    `1. 実在性：${lockHint} に ${pkg} ${version}（脆弱版）が本当にあるか。版が修正版以上なら「解消済み」。`,
    `2. 依存の種類：直接依存か、devDependencies（開発/ビルドのみ）か、未使用の transitive（間接）か。`,
    `3. 到達性/使用：そのパッケージが実行時コードから実際に使われるか（import/require/呼び出しを grep で確認）。ビルド時のみ・テストのみなら本番到達なし。`,
    `4. 悪用経路：${cve} の悪用条件（この脆弱性が成立する使い方）が、このプロジェクトの使い方で満たされるか。`,
    `5. 露出：そのプロジェクトは外部公開か（公開区分）。到達経路の有無。`,
    ``,
    `# 出力（プロジェクトごとに結論を先頭に）`,
    `- 🔴 影響あり：脆弱版が実行時に到達・悪用条件を満たす。→ 修正版へのアップグレードを推奨（実行はしない）。`,
    `- 🟡 要確認：判断材料が不足。追加で見るべき点を具体的に。`,
    `- 🟢 影響なし：理由を明記し、minisoc2 のVEX区分を1つ推奨する：`,
    `    - code_not_present（該当コードが無い／未使用の間接依存）`,
    `    - code_not_reachable（到達不能・dev/ビルド/テスト専用で本番未使用）`,
    `    - requires_configuration（特定設定でのみ発現し、本環境では未設定）`,
    `    - requires_environment（特定環境でのみ発現し、本環境では該当せず）`,
    ``,
    `# 最後に要約表（この表をそのまま minisoc2 の「影響なし」登録に使えます）`,
    `プロジェクト名｜判定(🔴/🟡/🟢)｜VEX区分(🟢のみ)｜1行理由 を一覧化する。`,
  ].join('\n');
}
