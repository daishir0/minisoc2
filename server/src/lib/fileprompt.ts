// Pure, client-safe builder for a READ-ONLY Claude Code prompt that triages file-integrity changes on ONE
// host the way a FIM/SOC analyst does: attribution (is the file package-owned? does rpm -V / dpkg --verify
// agree?), maintenance correlation (did an OS update / reboot explain it?), persistence-surface check, timing
// & clustering, then a 🔴/🟡/🟢 verdict. Mirrors logThreatPrompt / driftPrompt (host guard + READ-ONLY +
// per-item観点 + verdict table). Advisory only — minisoc2 never executes anything on a host.
export interface FileChangeItem {
  path: string;
  kind: string;       // added | changed | removed
  sev: string;        // critical | high | medium | low
  category: string;   // 認証情報 / 永続化 / 実行ファイル / ...（表示用ラベル）
  oldSha?: string | null;
  newSha?: string | null;
  day?: string;       // YYYY-MM-DD the change was recorded
  maint?: string;     // minisoc2's maintenance correlation hint (確定/候補/未説明)
}

const sh = (x?: string | null) => (x ? x.slice(0, 12) : '—');
const KIND_JA: Record<string, string> = { added: '追加', changed: '変更', removed: '削除' };

export function fileIntegrityPrompt(
  host: { host: string; address: string; hostId: string },
  items: FileChangeItem[],
): string {
  const n = items.length;
  const list = items.flatMap((f, i) => [
    `${i + 1}. [${f.sev}/${KIND_JA[f.kind] ?? f.kind}/${f.category}] ${f.path}`,
    `   ${(f.oldSha || f.newSha) ? `内容ハッシュ: ${sh(f.oldSha) || '—'} → ${sh(f.newSha) || '—'}` : '検知根拠: サイズ/更新時刻の変化（このファイルは内容ハッシュ非取得＝データ扱い。中身の確認は sha256sum / diff で各自）'}${f.day ? `｜記録日 ${f.day}` : ''}${f.maint ? `｜minisoc2の更新相関: ${f.maint}` : ''}`,
  ]);
  return [
    `あなたはホスト「${host.host}」上で動作している Claude Code です。以下のファイル整合性（AIDE相当）の変化${n}件を、変更を一切加えずに（READ-ONLY）調査し、改ざんか正当な変更かを1件ずつ判定してください。`,
    ``,
    `# 実行対象ホスト（取り違え防止・必ず確認）`,
    `- ホスト名 : ${host.host}`,
    `- 接続先   : ${host.address || '不明'}`,
    `- ホストID : ${host.hostId}（minisoc2 の識別子）`,
    `作業前に \`hostname\` を実行し、このプロンプトが想定するホスト（上記）と一致することを確認してください。一致しなければ中止。`,
    ``,
    `# これは調査専用プロンプトです（READ-ONLY・絶対に変更しない）`,
    `禁止：ファイル編集 / 設定変更 / サービス再起動 / パッケージ操作 / 権限変更。`,
    `許可：読み取りのみ（rpm -qf/-V, dpkg -S/--verify, stat, ls -l, sha256sum, cat で設定差分の確認, dnf history, journalctl, ausearch など）。恒久対処は「推奨」として提示するだけで実行しない。`,
    ``,
    `# 対象の変化（minisoc2 の検出・${n}件）`,
    ...list,
    ``,
    `# 調べる観点（各変化について、必ず実データで。プロのFIMトリアージ）`,
    `1. 帰属（最重要）：そのパスはパッケージ所有か。rpm系 \`rpm -qf <path>\`→所有なら \`rpm -V <pkg>\`（'5' や 'S'=ハッシュ/サイズ差）。deb系 \`dpkg -S <path>\`→\`dpkg --verify <pkg>\`。所有かつ検証で差分=パッケージ更新の可能性、非所有の実体がシステム領域（bin/sbin/lib/etc）=要注意。追加されたファイルがどのパッケージにも属さない孤児なら特に疑う。`,
    `2. 更新相関：同時刻前後にOS更新/再起動があったか。rpm系 \`dnf history\`・\`/var/log/dnf.log\`、deb系 \`/var/log/apt/history.log\`・\`/var/log/dpkg.log\`、再起動は \`last reboot\`/\`uptime\`。minisoc2 の「更新相関」ヒント（確定/候補/未説明）と突き合わせ、更新で説明できるなら良性寄り。`,
    `3. 内容と種別：changed の設定ファイルは \`cat\`/\`diff\` で**何がどう変わったか**を読む（RO）。binary は所有=更新/非所有=要注意。\`ls -l\` で SUID/SGID・実行可否・所有者・サイズ、\`stat\` で mtime。追加/削除は意図の有無を確認。`,
    `4. 永続化面：cron / systemd ユニット / authorized_keys / ld.so.preload / rc.local / profile 系なら、**何を起動・実行するか**を読む。バックドア/自動実行の仕込みを最優先で確認。`,
    `5. タイミングと集中：mtime が深夜/不自然でないか。多数が同時刻に変わった＝更新らしい、システム領域に単発＝埋め込みの疑い。`,
    `6. 評価：既知の正当変更（パッケージ更新・意図した設定変更）か、改ざんか。孤児バイナリはハッシュ/レピュテーションも確認（必要ならネット調査）。`,
    ``,
    `# 出力（変化ごとに結論を先頭に）`,
    `- 🔴 改ざんの疑い：根拠（帰属なし/検証失敗/永続化/タイミング）とともに推奨対処を提示（実行はしない）。`,
    `- 🟡 要確認：判断材料が不足。追加で見るべきコマンド・ファイルを具体的に。`,
    `- 🟢 問題なし：理由と区分を明記 → package_update（パッケージ更新）／ config_change（意図した設定変更）／ known_good（既知の正当ファイル）／ expected（想定内）。`,
    ``,
    `# 最後に要約表`,
    `「番号｜パス｜判定（🔴/🟡/🟢）｜区分｜1行結論（対処する／確認中／問題なし＝確認済みにしてよい）」を一覧化する。`,
  ].join('\n');
}
