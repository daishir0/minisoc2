import Link from 'next/link';
import { Masked } from '@/components/Mask';
import { RISK_LABEL, loadProcJudge } from '@/lib/procmon';
import type { ProcRisk } from '@/lib/procmonmath';
import { decideProcKnown } from '@/app/(console)/actions';

// 資産 ▸ プロセス: the "is this process fine?" card for one entry outside the normal list. Opened from the
// alert mail (also after the process has ended) or from the normal list in the settings. It lays out what
// is needed to decide — what ran, who started it, when it has appeared, look-alikes already normal, and
// warning signs — and offers the one action: treat it as normal from now on (or take that back).
const RISK_WHY: Record<ProcRisk, string> = {
  tmp: '誰でも書き込める場所から動いています。正規のソフトがここから動くことはまれで、不正なプログラムの典型的な置き場所です。',
  deleted: '動いているのに、元のファイルが消されています。更新直後にも起きますが、痕跡を消す手口でもあります。',
  root: '管理者権限で動いています。問題があった場合の影響が大きいので、起動元をよく確認してください。',
  opaque: 'この名前は実行内容を区別できません。登録すると、同じ呼び方で動くものは中身が何であっても通知されなくなります。',
};

const Row = ({ label, children }: { label: string; children: React.ReactNode }) => (
  <div className="grid gap-1 border-t border-line py-2.5 first:border-t-0 sm:grid-cols-[9rem_1fr] sm:gap-3">
    <dt className="text-xs font-semibold text-muted">{label}</dt>
    <dd className="min-w-0 text-sm">{children}</dd>
  </div>
);
const Mono = ({ children }: { children: string }) => <span className="break-all font-mono text-xs"><Masked kind="path">{children}</Masked></span>;

export async function ProcJudgeCard({ hostId, ident, usr, fromAlert }: { hostId: string; ident: string; usr: string; fromAlert?: boolean }) {
  const j = await loadProcJudge(hostId, ident, usr);
  if (!j) {
    return (
      <div className="rounded-lg border border-line bg-panel px-4 py-3 text-sm text-muted">
        このプロセスの記録は見つかりませんでした（学習リストから消えたか、名前の扱いが変わりました）。
      </div>
    );
  }
  const risky = j.risks.length > 0;
  const who = <><Mono>{j.ident}</Mono>（ユーザー <Masked kind="generic">{j.usr || '不明'}</Masked>）</>;
  const settings = `/settings/host?host=${hostId}&tab=procmon`;
  return (
    <section aria-labelledby="pj-title" className={`rounded-lg border-2 bg-panel ${j.normal ? 'border-emerald-400 dark:border-emerald-700' : risky ? 'border-red-400 dark:border-red-700' : 'border-amber-400 dark:border-amber-700'}`}>
      <header className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3">
        <h2 id="pj-title" className="text-sm font-semibold">{j.normal ? '平時として登録済みのプロセス' : '平時のリストにないプロセス'}</h2>
        {fromAlert && <span className="rounded bg-accent px-1.5 py-0.5 text-[11px] font-semibold text-white">今回の通知</span>}
        <span className={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${j.running ? 'bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-100' : 'bg-bg text-muted'}`}>{j.running ? '稼働中' : '今は動いていません'}</span>
        <span className="ml-auto break-all font-mono text-xs"><Masked kind="path">{j.ident}</Masked></span>
      </header>

      <dl className="px-4 py-1">
        <Row label="動いたもの">
          {j.latest ? (
            <>
              <div className="break-all rounded bg-bg px-2 py-1.5 font-mono text-xs"><Masked kind="generic">{j.latest.cmd}</Masked></div>
              <div className="mt-1 text-xs text-muted">実行ファイル <Mono>{j.latest.exe || '不明'}</Mono>・ユーザー <Masked kind="generic">{j.usr || '不明'}</Masked>・最終確認 {j.latest.at}{j.latest.etime ? `（起動から ${j.latest.etime}）` : ''}</div>
            </>
          ) : <span className="text-muted">直近7日のスナップショットに残っていません。ユーザー <Masked kind="generic">{j.usr || '不明'}</Masked>・初回 {j.firstSeen}・最終 {j.lastSeen}</span>}
        </Row>
        <Row label="起動元">
          {j.chain.length === 0 ? <span className="text-muted">{j.latest ? '親プロセスの記録がありません。' : '—'}</span> : (
            <ol className="space-y-1">
              {j.chain.map((c, i) => (
                <li key={i} className="flex flex-wrap items-baseline gap-x-2" style={{ paddingLeft: `${Math.min(i, 5) * 0.75}rem` }}>
                  <span className="text-muted">{i === 0 ? '' : '└ '}</span><Mono>{c.ident}</Mono><span className="text-xs text-muted"><Masked kind="generic">{c.usr}</Masked></span>
                </li>
              ))}
              <li className="flex flex-wrap items-baseline gap-x-2 font-semibold" style={{ paddingLeft: `${Math.min(j.chain.length, 5) * 0.75}rem` }}>
                <span className="text-muted">└ </span><Mono>{j.ident}</Mono><span className="rounded bg-bg px-1.5 text-[11px] font-normal text-muted">このプロセス</span>
              </li>
            </ol>
          )}
        </Row>
        <Row label="ここから起動したもの">
          {j.children.length === 0 ? <span className="text-muted">なし</span>
            : <ul className="space-y-0.5">{j.children.map((c, i) => <li key={i}><Mono>{c.ident}</Mono></li>)}</ul>}
        </Row>
        <Row label="過去7日の出現">
          {j.days.length === 0 ? <span className="text-muted">記録なし</span> : (
            <>
              <ul className="flex flex-wrap gap-1.5">
                {j.days.map((d) => (
                  <li key={d.day} className="rounded border border-line bg-bg px-2 py-1 text-xs tabular-nums">
                    <b>{d.day}</b>　{d.from === d.to ? d.from : `${d.from}〜${d.to}`}{d.runs > 1 ? `（${d.runs}回起動）` : ''}
                  </li>
                ))}
              </ul>
              <p className="mt-1 text-xs text-muted">
                {j.days.length === 1 ? 'この名前で動いたのは、この7日でこの日だけです。' : `${j.days.length}日に出現しています。毎日同じ時刻なら定期実行の可能性が高いです。`}
                　初回確認 {j.firstSeen}・CPU 最大 {Math.round(j.cpuMax)}%・メモリ最大 {j.rssMb.toLocaleString()} MB
              </p>
            </>
          )}
        </Row>
        <Row label="似た登録済み">
          {j.similar.length === 0 ? <span className="text-muted">なし（同じスクリプト名・実行ファイル名の登録はありません）</span> : (
            <ul className="space-y-1">
              {j.similar.map((x) => (
                <li key={`${x.ident}|${x.usr}`} className="flex flex-wrap items-baseline gap-x-2">
                  <Mono>{x.ident}</Mono>
                  <span className="text-xs text-muted"><Masked kind="generic">{x.usr}</Masked>・最終 {x.lastSeen}</span>
                  <span className={`rounded px-1.5 text-[11px] font-semibold ${x.normal ? 'bg-emerald-100 text-emerald-900 dark:bg-emerald-950 dark:text-emerald-100' : 'bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-100'}`}>{x.normal ? '平時' : '通知対象'}</span>
                </li>
              ))}
            </ul>
          )}
        </Row>
        <Row label="注意点">
          {!risky && j.otherOpen === 0 ? <span>機械的に分かる注意点はありません（一時領域からの実行・削除済みの実行ファイル・root 実行のいずれでもない）。</span> : (
            <ul className="space-y-1.5">
              {j.risks.map((r) => (
                <li key={r} className="rounded border border-red-300 bg-red-50 px-2.5 py-1.5 text-red-900 dark:border-red-800 dark:bg-red-950/50 dark:text-red-100">
                  <b>{RISK_LABEL[r]}</b><span className="block text-xs">{RISK_WHY[r]}</span>
                </li>
              ))}
              {j.otherOpen > 0 && (
                <li className="rounded border border-amber-300 bg-amber-50 px-2.5 py-1.5 text-amber-900 dark:border-amber-700 dark:bg-amber-950/40 dark:text-amber-100">
                  このホストには、未対応の不審プロセスの検知が {j.otherOpen}件あります。<Link href={`/alerts?host=${hostId}`} className="underline">一覧で確認</Link>してから判断してください。
                </li>
              )}
            </ul>
          )}
          <p className="mt-1 text-xs text-muted">スクリプトの置き場所（作業ディレクトリ）と通信先は収集していないため、ここでは確認できません。</p>
        </Row>
      </dl>

      <div className="border-t border-line bg-bg px-4 py-3">
        {j.normal ? (
          <form action={decideProcKnown} className="flex flex-wrap items-center gap-3 text-sm">
            <input type="hidden" name="host" value={hostId} /><input type="hidden" name="ident" value={j.ident} /><input type="hidden" name="usr" value={j.usr} /><input type="hidden" name="normal" value="0" />
            <span>✅ 平時として登録されています。動いても通知しません。{j.decidedAt && <span className="text-muted">（{j.decidedAt} <Masked kind="generic">{j.decidedBy ?? ''}</Masked>{j.note ? `・${j.note}` : ''}）</span>}</span>
            <button className="btn-ghost ml-auto text-xs">登録を取り消す（通知対象に戻す）</button>
          </form>
        ) : (
          <form action={decideProcKnown} className="space-y-2.5 text-sm">
            <input type="hidden" name="host" value={hostId} /><input type="hidden" name="ident" value={j.ident} /><input type="hidden" name="usr" value={j.usr} /><input type="hidden" name="normal" value="1" />
            {risky && <input type="hidden" name="risky" value="1" />}
            <p><b>登録すると：</b>このホストで {who} が動いても、今後は通知しません。リバースシェルやマイナーなどの固定の検知と、CPU の基準による通知は変わりません。登録は<Link href={settings} className="underline">設定 ▸ プロセス監視</Link>からいつでも取り消せます。</p>
            {j.decidedAt && <p className="text-xs text-muted">前回の判断：{j.decidedAt} <Masked kind="generic">{j.decidedBy ?? ''}</Masked> が通知対象にしました{j.note ? `（${j.note}）` : ''}。</p>}
            {risky && (
              <label className="flex items-start gap-2 rounded border border-red-300 bg-red-50 px-2.5 py-2 text-red-900 dark:border-red-800 dark:bg-red-950/50 dark:text-red-100">
                <input type="checkbox" name="confirm" required className="mt-0.5 h-4 w-4" />
                <span>上の注意点（{j.risks.map((r) => RISK_LABEL[r]).join('、')}）を確認し、それでも問題ないと判断しました。</span>
              </label>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <label className="sr-only" htmlFor="pj-note">判断の理由（任意）</label>
              <input id="pj-note" name="note" maxLength={300} placeholder="判断の理由（任意）例：毎朝4時の定期スキャン" className="min-w-0 flex-1 rounded border border-line bg-panel px-2.5 py-1.5 text-sm" />
              <button className="rounded bg-accent px-3 py-1.5 text-sm font-semibold text-white">平時として登録（今後は通知しない）</button>
            </div>
            <p className="text-xs text-muted">判断がつかない場合は登録せず、そのままにしてください。動くたびに1日1回通知されます。</p>
          </form>
        )}
      </div>
    </section>
  );
}
