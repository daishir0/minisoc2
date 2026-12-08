import { Card } from '@/components/ui';
import { PullHostForm } from './PullHostForm';

export default function NewPullHostPage() {
  return (
    <Card title="プル型ホストを登録（読み取り専用SSH）">
      <p className="mb-4 text-sm text-muted">
        エージェントを置けないホスト（さくらのレンタルサーバー等の共用ホスティング）向けです。サーバーが<b>読み取り専用SSH</b>で定期接続し、SBOM（composer.lock など）・ランタイム版（php -v 等）・待受ポート・ログを収集します。root権限が無い環境ではOSパッケージ更新は対象外で、収集もユーザー権限の範囲に限られます。<b>書き込みやsudoは一切行いません。</b>
        認証は<b>パスワード</b>でも<b>PEM秘密鍵（パスフレーズ有無どちらも可）</b>でも登録できます。
      </p>
      <PullHostForm />
    </Card>
  );
}
