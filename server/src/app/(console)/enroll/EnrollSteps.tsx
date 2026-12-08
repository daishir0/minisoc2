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
    </div>
  );
}
