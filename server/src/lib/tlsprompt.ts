// Pure, client-safe builder (no server imports) for a copy-paste Claude Code prompt that audits the
// TLS certificates / endpoints and SSH host keys of ONE host, read-only, and judges each. Shared by the
// crypto page (server) and CryptoTable (client). Advisory only — the human reviews it and runs Claude
// Code themselves; minisoc2 never executes anything on a host. Mirrors logprompt (host guard + READ-ONLY
// + per-item観点 + 🔴/🟡/🟢 verdict) but for crypto posture instead of log anomalies.
export interface CryptoPromptTls {
  cn: string;            // certificate common name
  domains: string[];     // vhosts / SANs served by this certificate
  keyAlgo: string;
  keyBits: number;
  sigAlgo: string;
  notAfter: string | null;
  protocols: string[];
  pfs: boolean;
  hsts: boolean;
}
export interface CryptoPromptSsh {
  file: string;          // key file, e.g. ssh_host_ed25519_key.pub
  algo: string;
  bits: number;
}

export function tlsPrompt(
  host: { host: string; address: string; hostId: string },
  tls: CryptoPromptTls[],
  ssh: CryptoPromptSsh[],
): string {
  const nt = tls.length;
  const ns = ssh.length;
  const total = nt + ns;
  const tlsItems = tls.flatMap((t, i) => {
    const exp = t.notAfter ? new Date(t.notAfter).toISOString().slice(0, 10) : '不明';
    return [
      `${i + 1}. 【TLS証明書】${t.cn || '(CN不明)'}`,
      `   - 鍵 : ${t.keyAlgo || '不明'} ${t.keyBits || '?'}bit ／ 署名 : ${t.sigAlgo || '不明'}`,
      `   - 有効期限 : ${exp} ／ プロトコル : ${t.protocols.join(', ') || '不明'} ／ PFS : ${t.pfs ? 'あり' : 'なし/不明'} ／ HSTS : ${t.hsts ? 'あり' : 'なし'}`,
      `   - 対象ドメイン : ${t.domains.join(', ') || '(なし)'}`,
    ];
  });
  const sshItems = ssh.map((k, i) => `${nt + i + 1}. 【SSHホスト鍵】${k.file}（${k.algo || '不明'} ${k.bits || '?'}bit）`);

  const lines = [
    `あなたはホスト「${host.host}」上で動作している Claude Code です。以下の暗号・鍵まわり${total}件（TLS証明書${nt}件／SSHホスト鍵${ns}件）を、変更を一切加えずに（READ-ONLY）点検し、それぞれ問題があるかを判定してください。`,
    ``,
    `# 実行対象ホスト（取り違え防止・必ず確認）`,
    `- ホスト名 : ${host.host}`,
    `- 接続先   : ${host.address || '不明'}`,
    `- ホストID : ${host.hostId}（minisoc2 の識別子）`,
    `- 対象     : TLS証明書 ${nt}件 ／ SSHホスト鍵 ${ns}件`,
    `作業前に \`hostname\` を実行し、このプロンプトが想定するホスト（上記）と一致することを確認してください。別のホストでは実行しないこと（一致しなければ中止）。`,
    ``,
    `# これは点検専用プロンプトです（READ-ONLY・絶対に変更しない）`,
    `禁止：証明書の再発行・入れ替え / 設定（SSLProtocol・Cipher・HSTS 等）変更 / サービス再起動 / 鍵の再生成 / ファイル編集 / パッケージ操作。`,
    `許可：読み取りのみ（\`openssl s_client\` / \`openssl x509 -noout -text\` / \`ssh-keygen -lf\` / webサーバ設定ファイルの閲覧 / \`ss -tlnp\`）。恒久対処は「推奨」として提示するだけで実行しない。`,
    ``,
    `# 対象（minisoc2 の棚卸し・${total}件）`,
    ...tlsItems,
    ...sshItems,
    ``,
    `# 調べる観点（各項目について、必ず実データで）`,
    `1. 実在性：minisoc2 の棚卸し値（鍵・署名・プロトコル・期限）が実際のエンドポイント／鍵ファイルと一致するか自分で確認する（TLSは \`echo | openssl s_client -connect <host>:443 -servername <domain>\` 等、SSHは \`ssh-keygen -lf <公開鍵>\`）。一致しなければ「棚卸しのズレ」を明記。`,
    `2. 鍵強度：RSAは2048bit以上か（1024bit以下は危険）。ECDSA/Ed25519は強い（P-256=256bitは十分）。DSA・RSA-1024以下・debイースターエッグ等の弱鍵がないか。`,
    `3. 署名アルゴリズム：SHA-1/MD5 署名の証明書が残っていないか（SHA-256以上か）。`,
    `4. 有効期限：期限切れ・30日以内の失効が迫っていないか。Let's Encrypt等の自動更新（certbot timer / cron）が実際に動いているか（\`systemctl list-timers | grep -i cert\` 等、読み取りのみ）。`,
    `5. プロトコル／暗号：TLS1.0/1.1・SSLv3 が有効になっていないか（POODLE/BEAST）。前方秘匿（PFS＝ECDHE）か。弱い暗号スイート（RC4/3DES/EXPORT/NULL）が選択されうるか。`,
    `6. 露出とヘッダ：対象ドメインが外部から到達可能か（公開443か内部のみか）。HSTS の有無（HTTPSサイトで未設定なら 🟡）。証明書チェーンが完全か（中間証明書欠落がないか）。`,
    `7. SSHホスト鍵：弱いアルゴリズム（DSA）や短いRSAがないか。鍵ファイルのパーミッションが適切か（読み取り確認のみ）。`,
    ``,
    `# 出力（項目ごとに結論を先頭に）`,
    `各項目について次のいずれかで判定する：`,
    `- 🔴 要対処：弱鍵・SHA-1署名・期限切れ(迫る)・旧プロトコル有効など実リスクあり。根拠とともに推奨対処（再発行・SSLProtocol限定・HSTS追加・鍵再生成）を提示（実行はしない）。`,
    `- 🟡 要確認：判断材料が不足、または軽微（例：HSTS未設定、RSA-2048で当面可だが将来3072+推奨）。追加で見るべき点を具体的に。`,
    `- 🟢 問題なし：理由を明記（強い鍵・SHA-256以上・期限十分・TLS1.2+のみ・PFSあり 等）。`,
    ``,
    `# 最後に要約表`,
    `項番｜種別(TLS/SSH)｜対象(CN/鍵ファイル)｜判定(🔴/🟡/🟢)｜1行結論 を一覧化する。`,
  ];
  return lines.join('\n');
}
