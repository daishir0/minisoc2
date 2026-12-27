import Link from 'next/link';
import { notFound } from 'next/navigation';
import { Masked } from '@/components/Mask';
import { Card, ago } from '@/components/ui';
import { q, q1 } from '@/lib/db';
import { STACK_KEYS, detectStack } from '@/lib/systemmeta';
import { projectNodes, nodeLabel } from '@/lib/projectnode';
import { addExclude, removeExclude, unregisterSystem, toggleSystemSplit } from '../../../actions';
import { SystemForm } from '../../SystemForm';
import { PendingButton } from '@/components/PendingButton';
import { CopyBlock } from '@/components/CopyBlock';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';

export const dynamic = 'force-dynamic';

export default async function SystemSettingsPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const s = await q1<{
    id: number; host_id: string; host: string; root: string; name: string; ignored: boolean; origin: string; exposure: string; environment: string; criticality: string; split: boolean;
    url: string; owner: string; stack: string; stack_version: string; note: string; first_seen: Date; last_seen: Date;
  }>('SELECT s.*, h.name AS host FROM systems s JOIN hosts h ON h.id=s.host_id WHERE s.id=$1', [Number(id) || 0]);
  if (!s) notFound();
  const eco = await q<{ ecosystem: string; n: string }>(
    "SELECT ecosystem, count(*) AS n FROM host_packages WHERE host_id=$1 AND $2 = ANY(systems) AND ecosystem <> 'node-engine' GROUP BY ecosystem ORDER BY 2 DESC", [s.host_id, s.root]);
  const markers = await q<{ k: string }>(
    "SELECT DISTINCT ecosystem || ':' || name AS k FROM host_packages WHERE host_id=$1 AND $2 = ANY(systems) AND ecosystem || ':' || name = ANY($3::text[])", [s.host_id, s.root, STACK_KEYS]);
  const detected = detectStack(markers.map((m) => m.k), eco.map((e) => e.ecosystem));
  const node = await projectNodes(s.host_id);
  const nodeInfo = node.byRoot.get(s.root);
  const nodeLab = nodeLabel(nodeInfo, node.hostDefault);
  const total = await q1<{ n: string }>("SELECT count(*) AS n FROM findings WHERE host_id=$1 AND status='open' AND $2 = ANY(systems)", [s.host_id, s.root]);
  const excludes = await q<{ id: number; pattern: string; reason: string; created_by: string; created_at: Date; review: string | null; n: string }>(
    `SELECT e.id, e.pattern, e.reason, e.created_by, e.created_at, to_char(e.review_date, 'YYYY-MM-DD') AS review,
       (SELECT count(*) FROM host_packages_excluded x WHERE x.host_id=$2 AND x.system_root=$3 AND x.pattern=e.pattern) AS n
     FROM system_excludes e WHERE e.system_id=$1 ORDER BY e.pattern`,
    [s.id, s.host_id, s.root]);
  const hinfo = await q1<{ kind: string; agent_meta: { invoke?: string; root?: boolean } | null; agent_config: { aide?: boolean; aidePaths?: string[] } | null }>(
    'SELECT h.kind, h.agent_meta, h.agent_config FROM hosts h WHERE h.id=$1', [s.host_id]);
  const aideEnabled = hinfo?.kind !== 'pull' && hinfo?.agent_config?.aide !== false;
  const aidePaths = hinfo?.agent_config?.aidePaths ?? [];
  const aideCovered = s.root !== '__os__' && aidePaths.some((p) => { const b = p.replace(/\/+$/, ''); return s.root === b || s.root.startsWith(b + '/'); });
  const aideP = `${hinfo?.agent_meta?.root ? 'sudo ' : ''}${hinfo?.agent_meta?.invoke ?? 'minisoc2-agent'}`;
  const aideAddCmd = `${aideP} config --aide-paths ${[...new Set([...aidePaths, s.root])].join(',')} && ${aideP} run`;

  return (
    <>
      <Breadcrumbs items={[CRUMB.home, CRUMB.assets, { label: s.host, href: `/hosts/${s.host_id}`, mask: 'host' }, { label: s.name, href: `/systems/${s.id}`, mask: 'system' }, { label: '設定' }]} />
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-xl font-semibold">⚙️ 設定：<Masked kind="system">{s.name}</Masked></h1>
        <Link href={`/systems/${s.id}`} className="btn-ghost text-xs">← システムに戻る</Link>
      </div>

      <div className="mt-4 space-y-6">
        <div className="grid gap-6 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <Card title="登録内容"><SystemForm v={{ ...s, hostId: s.host_id, detectedStack: detected }} /></Card>
          </div>
          <div className="space-y-6">
            <Card title="概要">
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
                <dt className="text-muted">技術スタック</dt><dd>{s.stack || detected || '-'}</dd>
                {nodeLab && <>
                  <dt className="text-muted">Node.js</dt>
                  <dd>
                    {nodeInfo?.actual && !nodeInfo.usesHostDefault ? <>サービス実行 <span className="font-mono">{nodeInfo.actual}</span></>
                      : nodeInfo?.declared.length ? <>宣言（{nodeInfo.declaredSource || 'engines/.nvmrc'}）<span className="font-mono">{nodeInfo.declared.join(' / ')}</span></>
                      : <>ホスト既定 <span className="font-mono">{node.hostDefault}</span><span className="text-muted">（プロジェクト固有の指定なし）</span></>}
                  </dd>
                </>}
                <dt className="text-muted">パッケージ</dt><dd>{eco.map((e) => `${e.ecosystem} ${e.n}`).join(' / ') || '0'}</dd>
                <dt className="text-muted">未対応の脆弱性</dt><dd><Link className="text-accent" href={`/findings/list?host=${s.host_id}&system=${encodeURIComponent(s.root)}`}>{total?.n ?? 0}件</Link></dd>
                <dt className="text-muted">検出</dt><dd>{s.origin === 'manual' ? '手動登録' : '自動検出'}・初回 {ago(s.first_seen)}</dd>
                <dt className="text-muted">最終確認</dt><dd>{ago(s.last_seen)}</dd>
              </dl>
            </Card>
            {s.origin === 'manual' && s.root !== '__os__' && (
              <Card title="サブプロジェクトに分割">
                <p className="mb-2 text-xs text-muted">ON にすると、このプロジェクト配下の<b>各トップレベルのプロジェクト</b>（1つの親にまとめた複数プロジェクトや monorepo の各アプリ）を<b>個別の候補</b>として「未登録の候補」に出し、別々に登録・評価できます。OFF は従来どおり配下全体を1つのシステムとして評価します。登録済みサブプロジェクトの脆弱性は自動的にそちらへ割り当て直されます（二重計上なし）。</p>
                <form action={toggleSystemSplit}>
                  <input type="hidden" name="id" value={s.id} />
                  <input type="hidden" name="split" value={s.split ? '0' : '1'} />
                  <PendingButton className="btn-ghost" pendingText="適用中…">{s.split ? '分割を無効化（配下をまとめて評価）' : '分割を有効化（配下を個別に評価）'}</PendingButton>
                </form>
                {s.split && <p className="mt-2 text-xs text-emerald-600">✅ 分割 ON：次回の収集で配下の各プロジェクトが「未登録の候補」に出ます。</p>}
              </Card>
            )}
            {s.origin === 'manual' && s.root !== '__os__' && (
              <Card title="監視対象から外す">
                <p className="mb-2 text-xs text-muted">登録を解除すると<b>評価の対象外</b>になり、未対応の脆弱性は次回の照合で解消扱いになります。設定（除外パスなど）は保持され、<b>未登録の候補</b>に戻ります（再登録で元に戻せます）。</p>
                <form action={unregisterSystem}><input type="hidden" name="id" value={s.id} /><PendingButton className="btn-ghost text-red-600" pendingText="解除中…">監視対象から外す（登録解除）</PendingButton></form>
              </Card>
            )}
          </div>
        </div>

        {s.root !== '__os__' && (
          <Card title={`除外するパス${excludes.length ? `（${excludes.length}）` : ''}`}>
            <p className="mb-3 text-sm text-muted">
              このシステムが検証用などの目的で<b>あえて中に持っている</b>脆弱なアプリやサンプルを、場所（パス）で除外します。除外したパッケージは数えず通知もしませんが、件数は記録に残ります。反映はホストの次回の報告からです。
            </p>
            {excludes.length > 0 && (
              <ul className="mb-4 divide-y divide-line text-sm">
                {excludes.map((e) => (
                  <li key={e.id} className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center">
                    <div className="min-w-0 flex-1">
                      <span className="font-mono">{e.pattern}</span>
                      <span className="ml-2 text-xs text-muted">除外中のパッケージ {e.n}件</span>
                      <div className="text-xs text-muted">理由：{e.reason} ・ <Masked kind="email">{e.created_by}</Masked> ・ {new Date(e.created_at).toLocaleDateString('ja-JP')}{e.review ? ` ・ 見直し期限 ${e.review}` : ''}</div>
                    </div>
                    <form action={removeExclude}><input type="hidden" name="id" value={e.id} /><button className="btn-ghost">解除</button></form>
                  </li>
                ))}
              </ul>
            )}
            <form action={addExclude} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto_auto]">
              <input type="hidden" name="systemId" value={s.id} />
              <input name="pattern" className="input font-mono" placeholder="ルート相対（例 research/** や data/環境/**）" required />
              <input name="reason" className="input" placeholder="理由（例：検証用の脆弱なアプリ）" required />
              <input name="review" type="date" className="input" title="見直し期限（任意）" />
              <button className="btn">除外を追加</button>
            </form>
            <p className="mt-2 text-xs text-muted">書き方：<code>data/**</code>（data 配下すべて）、<code>research/**/corpus*/**</code>、<code>test-fixtures</code>。場所はこのシステムのルートからの相対パスです。</p>
          </Card>
        )}

        {s.root !== '__os__' && hinfo?.kind !== 'pull' && (
          <Card title="ファイル改ざん監視（このプロジェクト）">
            {!aideEnabled ? (
              <p className="text-sm text-muted">このホストではファイル改ざん検知が無効です（ホスト側 <code>minisoc2-agent config --aide on</code> で有効化できます）。</p>
            ) : aideCovered ? (
              <p className="text-sm text-green-600">✅ このプロジェクトのディレクトリは改ざん監視に含まれています。配下のファイルが変更・追加・削除されると検知します。</p>
            ) : (
              <>
                <p className="mb-2 text-sm text-muted">
                  このプロジェクトのディレクトリは<b>まだ改ざん監視に含まれていません</b>。含めると配下のファイル改ざん（Web改ざん・Webshell 設置など）を検知できます。
                  監視範囲の拡大は<b>内容をハッシュ化するため、サーバーからは配布せず</b>、ホスト上で次を実行して適用します（本システムのセキュリティ方針）。
                </p>
                <CopyBlock text={aideAddCmd} />
                <p className="mt-2 text-xs text-muted">※ 大きなデータ/ログを含むディレクトリは「除外するパス」で絞ると、スキャンの打ち切りを防げます。</p>
              </>
            )}
          </Card>
        )}
      </div>
    </>
  );
}
