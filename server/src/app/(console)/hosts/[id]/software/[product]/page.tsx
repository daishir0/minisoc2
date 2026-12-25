import Link from 'next/link';
import { notFound } from 'next/navigation';
import { Masked } from '@/components/Mask';
import { Card } from '@/components/ui';
import { q, q1 } from '@/lib/db';
import { hostRuntimes, hostOsManaged, RUNTIME_PRODUCT_LIST } from '@/lib/runtime';
import { runtimeUpgradePrompt } from '@/lib/runtimeprompt';
import { CopyBlock } from '@/components/CopyBlock';
import { RuntimeVex } from '@/components/RuntimeVex';
import { unsuppressVex } from '@/app/(console)/actions';
import { PendingButton } from '@/components/PendingButton';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';

const VEX_REASON_LABEL: Record<string, string> = {
  requires_environment: '共有ホスティング等で本体を更新できない',
  protected_by_mitigating_control: '別の対策で守っている（WAF・アクセス制限 等）',
  requires_configuration: 'この構成では問題の機能を使っていない',
  code_not_reachable: '外部から到達しない（内部専用・隔離 等）',
};

export const dynamic = 'force-dynamic';

export default async function SoftwarePage({ params }: { params: Promise<{ id: string; product: string }> }) {
  const { id, product } = await params;
  const host = await q1<{ id: string; name: string; kind: string; hostname: string; ssh_host: string | null }>(
    'SELECT h.id, h.name, h.kind, h.hostname, pt.ssh_host FROM hosts h LEFT JOIN pull_targets pt ON pt.host_id=h.id WHERE h.id=$1', [id]);
  if (!host) notFound();
  const runtimes = await hostRuntimes(host.id);
  const r = runtimes.find((x) => x.product === product);
  if (!r) notFound();
  const label = RUNTIME_PRODUCT_LIST.find((p) => p.product === product)?.label ?? r.name;
  const osManaged = await hostOsManaged(host.id);
  const address = host.kind === 'pull' ? (host.ssh_host ?? '') : (host.hostname ?? '');
  const back = `/hosts/${host.id}/software/${product}`;

  // Open EOL / behind-latest findings for this product (synthetic RUNTIME-* ids, host-wide __os__ system).
  const findings = await q<{ id: string; vuln_id: string; severity: string }>(
    "SELECT id::text, vuln_id, severity FROM findings WHERE host_id=$1 AND status='open' AND vuln_id LIKE $2 ORDER BY vuln_id", [host.id, `RUNTIME-%-${product}-%`]);
  const vexItems = findings.map((f) => ({
    id: f.id,
    label: f.vuln_id.startsWith('RUNTIME-EOL-') ? `サポート終了（EOL）：${label} ${r.cycle}` : `最新 ${r.latest} 未満：${label} ${r.cycle}`,
  }));

  // 対処不要（finding_vex）登録済みなら、ステータスは出すが「登録済」のミュート表示にし、対処の催促はしない。
  const acked = !!r.acked;
  const actionable = (r.status === 'eol' || r.status === 'outdated') && !acked;
  // 対処不要として登録済みの VEX 行（host全体 __os__、このランタイム）。解除（再評価）用に id を取得。
  const acks = acked
    ? await q<{ id: string; reason: string; note: string | null; created_by: string; at: string }>(
        "SELECT id::text, reason, note, created_by, to_char(created_at,'YYYY-MM-DD') AS at FROM finding_vex WHERE host_id=$1 AND ecosystem='runtime' AND lower(pkg)=lower($2) ORDER BY created_at DESC", [host.id, r.name])
    : [];
  const prompt = actionable
    ? runtimeUpgradePrompt({ host: host.name, address, hostId: host.id }, {
        name: r.name, label, version: r.version, kind: r.kind, status: r.status as 'eol' | 'outdated',
        latest: r.latest, eol: r.eol, cycle: r.cycle, osManaged,
      })
    : '';

  return (
    <>
      <Breadcrumbs items={[CRUMB.home, CRUMB.assets, { label: host.name, href: `/hosts/${host.id}`, mask: 'host' }, { label: `サーバーソフト：${label}` }]} />
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-xl font-semibold">サーバーソフト：{label} {r.version}</h1>
        {r.kind && <span className="rounded bg-bg px-2 py-0.5 text-xs text-muted">{r.kind}</span>}
        {acked && (r.status === 'eol' || r.status === 'outdated') && (
          <span className="rounded bg-bg px-2 py-0.5 text-xs text-muted" title="対処不要として登録済み。ステータス（上流のEOL/最新未満）は事実として表示を続けますが、脆弱性の件数・アラートからは除外されています。">
            {r.status === 'eol' ? `EOL（対処不要・登録済${r.eol && r.eol !== 'true' ? `／${r.eol}` : ''}）` : `最新 ${r.latest} 未満（対処不要・登録済）`}
          </span>
        )}
        {!acked && r.status === 'eol' && <span className="rounded bg-red-600 px-2 py-0.5 text-xs text-white">EOL（サポート終了{r.eol && r.eol !== 'true' ? `：${r.eol}` : ''}）</span>}
        {!acked && r.status === 'outdated' && (r.severity === 'critical'
          ? <span className="rounded bg-red-600 px-2 py-0.5 text-xs text-white">最新 {r.latest} 未満（セキュリティ更新）</span>
          : <span className="rounded bg-orange-100 px-2 py-0.5 text-xs text-orange-800 dark:bg-orange-950 dark:text-orange-200">最新 {r.latest} 未満</span>)}
        {r.status === 'ok' && <span className="text-sm text-green-600">最新</span>}
        {r.status === 'unknown' && <span className="text-sm text-muted">最新/EOL情報の取得待ち</span>}
        <span className="ml-auto text-sm text-muted"><Masked kind="host">{host.name}</Masked> · 系列 {r.cycle || '不明'}</span>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-[1.4fr_1fr]">
        <div className="space-y-4">
          {acked ? (
            <Card title="対処不要として登録済み（監視のみ）">
              <p className="text-sm">
                {label} {r.version} は{r.status === 'eol' ? '上流（本家）のサポートが終了' : `上流の最新 ${r.latest} より古い状態`}ですが、<b>運用判断で「対処不要」として登録済み</b>です。
                この製品は<b>脆弱性の件数・アラートから除外</b>されています（上のステータス表示は事実として継続）。監視は続きます。
              </p>
              {acks.length > 0 && (
                <ul className="mt-3 space-y-2 text-sm">
                  {acks.map((a) => (
                    <li key={a.id} className="flex flex-col gap-1 rounded border border-line p-2 sm:flex-row sm:items-center">
                      <div className="min-w-0 flex-1">
                        <div>理由：{VEX_REASON_LABEL[a.reason] ?? a.reason}</div>
                        {a.note && <div className="text-xs text-muted">補足：{a.note}</div>}
                        <div className="text-xs text-muted"><Masked kind="email">{a.created_by}</Masked> ・ {a.at}</div>
                      </div>
                      <form action={unsuppressVex}>
                        <input type="hidden" name="id" value={a.id} />
                        <input type="hidden" name="back" value={back} />
                        <PendingButton className="btn-ghost text-red-600" pendingText="解除中…">登録を解除（再評価）</PendingButton>
                      </form>
                    </li>
                  ))}
                </ul>
              )}
              <p className="mt-2 text-xs text-muted">解除すると次回の照合で通常の評価（EOL/最新未満）に戻ります。</p>
            </Card>
          ) : !actionable ? (
            <Card title="対処は不要です">
              <p className="text-sm text-muted">{r.status === 'ok'
                ? `${label} ${r.version} は系列 ${r.cycle} の最新です。現時点で更新は不要です（新しいリリースが出れば自動で検知します）。`
                : `${label} ${r.version} のサポート期限/最新リリース情報をまだ取得できていません（フィード反映待ち）。危険という意味ではありません。`}</p>
            </Card>
          ) : osManaged ? (
            <Card title="Claude Code で対処（プロンプトを対象ホストに貼り付け）">
              <p className="mb-3 text-xs text-muted">
                下のプロンプトを<b>対象ホスト上の Claude Code</b> に貼り付けると、{r.status === 'eol' ? 'サポート系列への移行' : `最新 ${r.latest} への更新`}を、<b>バックアップ前提</b>で安全に進める手順と検証方法を提案します。内容を確認のうえ実行してください（minisoc2 は実行しません）。
              </p>
              <CopyBlock text={prompt} mask={[{ from: host.name, kind: 'host' }, { from: address, kind: 'host' }, { from: host.id, kind: 'host' }]} />
            </Card>
          ) : (
            <Card title="共有ホスティングのため、コントロールパネルで更新">
              <p className="text-sm">このホストは共有ホスティング（OSのパッケージ管理が見えない）と判定されています。{label} 本体は CLI では更新できないため、<b>ホスティングのコントロールパネル</b>で切り替えてください。</p>
              <ul className="mt-2 list-disc pl-5 text-sm text-muted">
                <li>管理画面の「{label}バージョン」設定で{r.status === 'eol' ? 'サポート中の系列' : `最新（${r.latest} 以上）`}を選択。</li>
                <li>切替後、主要ページ・管理機能の疎通を確認。問題あれば元の系列に戻す。</li>
                <li>更新できない事情（他アプリ互換等）があれば、右の「対処不要として登録」で監視のみに。</li>
              </ul>
            </Card>
          )}

          <Card title={r.status === 'eol' ? 'EOL（サポート終了）とは' : '「最新未満」とは'}>
            <p className="text-sm text-muted">{r.status === 'eol'
              ? `その系列（${r.cycle}）がサポート終了に達し、以後セキュリティ修正が提供されません。既知の脆弱性が出ても塞がれないため、サポート中の系列への移行が必要です。パッチ適用では解消しません。`
              : `その系列（${r.cycle}）の最新リリース ${r.latest} が出ており、稼働中の ${r.version} はそれより古い状態です。${r.security
                  ? `${r.latest} は公式に「セキュリティリリース」とされており、未適用のセキュリティ修正があるため緊急扱いです。至急 ${r.latest} へ更新してください。`
                  : `これは「新しい版が出ている」という衛生情報で、それ自体はCVE確証ではありません（深刻度は高）。${r.latest} へ更新すると解消します。なお、この製品をOSパッケージとして導入している場合、実際のCVEはOSアドバイザリ経由で別途検知されます。`}`}</p>
          </Card>
        </div>

        {!acked && (
          <div className="space-y-4">
            <Card title="対処不要として登録（監視のみ）">
              <RuntimeVex findings={vexItems} systemRoot="__os__" back={back} />
            </Card>
          </div>
        )}
      </div>
    </>
  );
}
