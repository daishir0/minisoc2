// Pure, client-safe builder for a Claude Code remediation prompt that upgrades ONE piece of server software
// (an interpreter such as php/python/node, or a web/DB server such as apache/nginx/mysql) on ONE host.
// Advisory only — it asks for a backup-first upgrade PLAN and nothing is executed by minisoc2. Server-software
// specific (the SAPI/service restart, the EOL-vs-behind-latest distinction) — not a per-CVE project prompt.

export interface RuntimeTarget {
  name: string;        // raw interpreter/server name as inventoried (php/python/node/apache/nginx/mysql/…)
  label: string;       // display label (PHP, Python, Node.js, Apache, …)
  version: string;     // installed version
  kind: string;        // PHP SAPI (mod_php/php-fpm/cli) or '' — how it is served
  status: 'eol' | 'outdated';
  latest: string;      // cycle's latest release (upgrade target for behind-latest)
  eol: string;         // EOL date / flag
  cycle: string;       // version cycle (e.g. 8.4)
  osManaged: boolean;  // self-managed OS packages present (dnf/apt/…) vs shared hosting
}

// Service-restart hint by software: upgrading the binary alone does not take effect until the process that
// embeds/serves it is restarted. PHP is special — the SAPI decides what to restart.
function restartHint(name: string, kind: string): string {
  if (name === 'php') {
    if (kind === 'mod_php') return 'Apache 組み込み（mod_php）：`sudo systemctl restart httpd`（または apache2）。Apache を再起動しないと旧 PHP のまま動きます。';
    if (kind === 'php-fpm') return 'php-fpm：`sudo systemctl restart php-fpm`（または php8.x-fpm）。FPM を再起動しないと旧 PHP のまま動きます。CLI だけ新版になっても Web には反映されません。';
    return 'CLI 実行：常駐サービスが無ければ再起動は不要。ただし Web で使う場合は mod_php/php-fpm 側の再起動が要ります。';
  }
  const svc: Record<string, string> = {
    apache: '`sudo systemctl restart httpd`（または apache2）', nginx: '`sudo systemctl restart nginx`',
    mysql: '`sudo systemctl restart mysqld`（または mysql）', mariadb: '`sudo systemctl restart mariadb`',
    postgresql: '`sudo systemctl restart postgresql`', redis: '`sudo systemctl restart redis`',
    node: 'このランタイムで動く常駐サービス（systemd/pm2 等）を再起動', nodejs: 'このランタイムで動く常駐サービス（systemd/pm2 等）を再起動',
  };
  return svc[name] ? `${svc[name]}（更新後、サービスを再起動しないと旧版のまま動きます）。` : '更新後、この製品を使う常駐サービスを再起動してください（旧版のまま動くのを防ぐ）。';
}

export function runtimeUpgradePrompt(host: { host: string; address: string; hostId: string }, t: RuntimeTarget): string {
  const idHeader = [
    `# 実行対象ホスト（取り違え防止・必ず確認）`,
    `- ホスト名 : ${host.host}`,
    `- 接続先   : ${host.address || '不明'}`,
    `- ホストID : ${host.hostId}`,
    `作業前に \`hostname\` を実行し一致を確認（不一致なら中止）。`,
    ``,
  ];
  const isEol = t.status === 'eol';
  const verCmd = t.name === 'php' ? 'php -v' : t.name === 'node' || t.name === 'nodejs' ? 'node -v'
    : t.name === 'python' ? 'python3 -V' : t.name === 'nginx' ? 'nginx -v' : t.name === 'apache' ? 'httpd -v || apache2 -v'
    : t.name === 'mysql' || t.name === 'mariadb' ? 'mysql --version' : t.name === 'postgresql' ? 'psql --version' : `${t.name} --version`;
  return [
    ...idHeader,
    `あなたはホスト「${host.host}」上で動作している Claude Code です。サーバーソフト **${t.label} ${t.version}**${t.kind ? `（${t.kind}）` : ''} を、${isEol
      ? `**サポート終了（EOL）**の状態から、サポート対象の系列へ移行するための**計画**を立ててください。`
      : `現在の系列（${t.cycle}）の**最新 ${t.latest}**（セキュリティ修正を含む）へ更新するための**計画**を立ててください。`}`,
    `いきなり変更せず、まず現状を実データで確認し、**バックアップ前提**の安全な手順と検証方法まで提示してください（このプロンプトは助言用で、minisoc2 が自動実行することはありません）。`,
    ``,
    `# いまの状態（minisoc2 の検出）`,
    `- 製品 : ${t.label}（内部名 ${t.name}）／ 稼働版 : ${t.version}${t.kind ? ` ／ 提供形態 : ${t.kind}` : ''}`,
    isEol
      ? `- 状態 : **EOL（サポート終了${t.eol && t.eol !== 'true' ? `：${t.eol}` : ''}）**。この系列にはもうセキュリティ修正が来ません。パッチ当てでは解消せず、**サポート中の系列への移行**が必要です。`
      : `- 状態 : **最新 ${t.latest} 未満**（系列 ${t.cycle}）。${t.latest} に上げれば解消します。`,
    ``,
    `# 1. 現状確認（まず読み取り）`,
    t.name === 'php'
      ? `- 稼働版と提供形態：\`${verCmd}\`。Web で使う PHP は CLI と別系統のことがあるので、mod_php/php-fpm いずれで動いているかも確認（\`httpd -M | grep php\` / \`systemctl status php-fpm\`）。`
      : `- 稼働版：\`${verCmd}\`。この製品を使っている常駐サービス（systemd 等）の構成も確認。`,
    `- 導入経路：OSパッケージか、サードパーティリポジトリ（例 remi/EPEL/ppa）か、ソース/独自ビルドか。\`rpm -qf $(which ${t.name}) 2>/dev/null\` / \`dpkg -S $(which ${t.name}) 2>/dev/null\` と、有効リポジトリ/モジュールを確認（${t.name === 'php' ? '`dnf module list php` 等' : 'dnf/apt のパッケージ名'}）。`,
    `- 依存アプリの互換性：この${t.label}で動くアプリ（Webアプリ/フレームワーク）が${isEol ? '新系列' : `${t.latest}`}で動くか（${isEol ? '非互換APIの廃止・拡張の対応状況' : 'パッチ更新なので通常は互換'}）。`,
    ``,
    isEol
      ? `# 2. 移行計画（EOL → サポート系列）`
      : `# 2. 更新計画（${t.cycle} 系列の ${t.latest} へ）`,
    `1. **バックアップ/スナップショット**を取得（クラウドは AMI/スナップショット、DBは論理バックアップ）。設定ファイル（${t.name === 'php' ? 'php.ini・conf.d・pool 定義' : '設定一式'}）も退避。`,
    isEol
      ? `2. **サポート中の系列を選定**し、まず**ステージング**で入れてアプリを通す（非互換の洗い出し）。本番の入替は影響時間帯を合意のうえで。旧系列と新系列の並行稼働が可能なら切替で安全に。`
      : `2. 導入経路に合った方法で**${t.cycle} の ${t.latest} 以上**へ更新（OSパッケージなら \`sudo dnf update <パッケージ>\` / \`sudo apt upgrade <パッケージ>\`、モジュール形式ならモジュール内で、サードパーティ由来ならそのリポジトリで）。グロブや無関係パッケージの巻き込みは避け、対象を明示。`,
    `3. **サービス再起動**：${restartHint(t.name, t.kind)}`,
    ``,
    `# 3. 解消の確認（誤完了を防ぐ）`,
    isEol
      ? `- \`${verCmd}\` が**サポート中の系列**になったか。Web 経由でも新系列が使われているか（${t.name === 'php' ? '`<?php phpinfo(); ?>` 相当やレスポンスヘッダ、php-fpm/httpd の稼働版' : '実際の応答で確認'}）。`
      : `- \`${verCmd}\` が **${t.latest} 以上**になったか。Web 経由でも反映されているか（CLI だけ上がって Web が旧版、が最頻の誤完了）。`,
    `- 主要サイト/機能の疎通（トップ・ログイン・決済等の要所）が正常か。エラーログに新版由来の警告が出ていないか。`,
    `- 最後に minisoc2 で「今すぐ収集」→ 再照合で ${t.label} の表示が ${isEol ? 'サポート中（EOLでない）' : '「最新」'} になることを確認。`,
    ``,
    `# 出力`,
    `- まず結論：(a) 更新/移行する（手順と所要・ロールバック）／(b) いまは対処しない（理由：共有ホスティングで本体更新不可／次リリースで対応予定／互換未確認 等）／(c) 要確認（不足情報）。`,
    `- (a) の場合は上の 1〜3 を、このホストの実際の導入経路・SAPI に合わせた具体コマンドに落として提示（実行はしない）。`,
    `- (b) の場合は minisoc2 の「対処不要として登録」に使える 1 行理由を添える。`,
  ].join('\n');
}
