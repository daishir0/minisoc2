import Link from 'next/link';
import { CopyBlock } from '@/components/CopyBlock';

// Concise per-type registration steps shown under the host-type comparison on /enroll. Push-type shows the
// install one-liner (with a <ENROLL_TOKEN> placeholder; the real token-filled command appears above after a
// token is created); pull-type shows the optional read-only key setup and points to the registration form.
export function EnrollSteps({ publicUrl }: { publicUrl: string }) {
  const url = publicUrl || '<このサーバーのURL>';
  const push = `npx -y ${url}/agent/minisoc2-agent.tgz install \\\n  --server ${url} --token <ENROLL_TOKEN> \\\n  --scan /srv,/var/www,/home --every 1`;
  const keygen = `ssh-keygen -t ed25519 -f minisoc2_ro       # パスフレーズは任意\n# 生成された minisoc2_ro.pub を対象ホストの ~/.ssh/authorized_keys に追記`;
  const nodeAl = `# Amazon Linux 2023（Node 18+ 同梱）\nsudo dnf install -y nodejs\nnode -v   # v18 以上を確認`;
  const nodeUbuntu = `# Ubuntu / Debian（distroのnodejsが古い場合は NodeSource で 20系を）\ncurl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -\nsudo apt-get install -y nodejs\nnode -v   # v18 以上を確認`;
  return (
    <div className="mt-4 space-y-5 border-t border-line pt-4 text-sm">
      <h3 className="font-semibold">登録手順（コピペ可）</h3>

      <div>
        <div className="mb-1 font-medium">A. 通常（エージェント／push型）</div>
        <ol className="list-decimal space-y-1 pl-5 text-muted">
          <li>上の「登録トークンを作成」を押す（作成後、<b>トークン入りの完成コマンド</b>が表示されます）。</li>
          <li>対象ホスト（<b>Node.js 18以上</b>）で次を実行。OS更新・待受ポート等まで見るには <b>root / sudo</b> で：</li>
        </ol>
        <div className="mt-2"><CopyBlock text={push} /></div>
        <p className="mt-1 text-xs text-muted">これだけで cron 登録（定期収集＋チェックイン）と、起動ごとの署名付き自己更新まで自動設定されます。npmに繋げない場合は <a className="text-accent" href={`${url}/agent/minisoc2-agent.mjs`}>minisoc2-agent.mjs</a> を落として <code>node minisoc2-agent.mjs install …</code>。数分で一覧に出現。解除は <code>minisoc2-agent uninstall</code>。</p>
        <details className="mt-2">
          <summary className="cursor-pointer text-xs text-accent">Node.js（18以上）が入っていない場合の導入</summary>
          <div className="mt-2 space-y-2">
            <CopyBlock text={nodeAl} />
            <CopyBlock text={nodeUbuntu} />
          </div>
        </details>
        <p className="mt-2 text-xs text-muted"><b>自動更新について</b>：一度インストールすれば、各ホストは毎時の定期実行のたびにサーバーの最新版を確認し、新しければ<b>署名を検証したうえで自動的に自己更新</b>します（常駐の制御チャンネル経由なら数分で反映）。手動の入れ替えは不要で、取得できないときは手元の版で動き続けます。</p>
      </div>

      <div>
        <div className="mb-1 font-medium">B. プル型（SSH・読み取り専用）※ホスト側インストール不要</div>
        <ol className="list-decimal space-y-1 pl-5 text-muted">
          <li>接続手段を用意：<b>パスワード</b> か <b>PEM秘密鍵（パスフレーズ有無どちらも可）</b>。鍵を使う場合の例：</li>
        </ol>
        <div className="mt-2"><CopyBlock text={keygen} /></div>
        <ol start={2} className="mt-2 list-decimal space-y-1 pl-5 text-muted">
          <li><Link href="/hosts/pull/new" className="text-accent">プル型で登録</Link> フォームに、サーバー名・アカウント・（パスワード or <b>.pem をドラッグ＆ドロップ＋必要ならパスフレーズ</b>）・SBOMパス（例 <code>~/www</code>）・ログパス（例 <code>~/log/access_log</code>）を入力 →「登録して接続テスト」。</li>
          <li>以降サーバーが定期SSH接続で収集（<b>書き込み・sudoなし</b>）。「今すぐ収集」も可。</li>
        </ol>
      </div>

      <details className="rounded-md border border-line bg-panel2 p-3">
        <summary className="cursor-pointer font-medium">ホストへの影響（読み取り専用）と使用リソース</summary>
        <div className="mt-3 space-y-3 text-xs text-muted">
          <div>
            <div className="mb-1 font-semibold text-fg">読み取り専用について</div>
            <ul className="list-disc space-y-1 pl-5">
              <li><b>収集は push/pull とも完全に読み取り専用</b>。パッケージ・サービス・設定・ファイアウォール・監視対象ファイルを一切変更しません（install/update/restart/kill などは実行しない。照会系コマンドのみ）。</li>
              <li><b>プル型：ホストへの書き込みゼロ</b>。非特権ユーザーで読み取りコマンドを流すだけ（<b>sudoなし</b>）。収集位置の記録は minisoc2 サーバー側に保存します。唯一の痕跡はホスト自身のsshdが残す通常のログイン記録です。</li>
              <li><b>通常（push）型：監視対象システムは無改変</b>。書き込みは「自分の cron 行」と「<code>~/.minisoc2</code> 配下（設定・署名付き更新・状態・ログ）」だけに閉じています。<code>--no-schedule</code> を付ければ cron への書き込みも行いません。</li>
            </ul>
          </div>
          <div>
            <div className="mb-1 font-semibold text-fg">使用リソース（通常型・実測めやす）</div>
            <ul className="list-disc space-y-1 pl-5">
              <li><b>ディスク：約1〜2MB</b>（<code>~/.minisoc2</code>：本体数百KB＋直近数版＋状態ファイル）。ファイル改ざん監視を有効にすると、監視ファイル数に比例した小さなハッシュDB（数百KB〜）が加わります。</li>
              <li><b>メモリ：常駐の軽量制御プロセス約10〜30MB</b>（「今すぐ収集」等の受け口）。定期収集の実行中だけ一時的に約100〜200MB／10〜15秒。</li>
              <li><b>CPU：普段ほぼゼロ</b>。1時間ごとに数秒〜十数秒の短いバースト（証明書の棚卸しは1日1回でやや長め）。</li>
              <li><b>ネットワーク：1時間ごとの報告（数MB程度）</b>＋ログ増分、更新がある時だけ本体ダウンロード（約200KB）。</li>
              <li><b>プル型の負荷は minisoc2 サーバー側</b>。ホスト側は毎回の読み取りコマンドのみで、ログ取得は増分＋上限付きで軽量です。</li>
            </ul>
          </div>
          <div>
            <div className="mb-1 font-semibold text-fg">自律更新</div>
            <ul className="list-disc space-y-1 pl-5">
              <li>新版はサーバー配信の manifest を各ホストが取得し、<b>sha256＋ed25519 署名を検証してから</b>適用します（改ざんビルドは入りません。既定ON＝<code>autoUpdate</code>）。特定版に固定したい場合は <code>pin</code>、自動更新を止めたい場合は <code>autoUpdate=false</code>。</li>
              <li>更新物は <code>~/.minisoc2</code> 配下に閉じ、<b>監視対象システムは無改変</b>のまま。取得できなければ手元の版で継続します。</li>
              <li>プル型はサーバー側で動くため「エージェント更新」の概念はありません（minisoc2サーバーを更新すれば、次回ポーリングから新ロジックで収集）。</li>
            </ul>
          </div>
        </div>
      </details>
    </div>
  );
}
