'use client';
// 設定 ▸ プロセス監視 (one host). Four blocks, top to bottom: the collect/alert mode, the learned "normal"
// figures, the alert criteria (with a live back-test against the learned data), and the normal process list.
// The mode switch and the list checkboxes save at once; the criteria save with their button.
import Link from 'next/link';
import { useMemo, useState, useTransition } from 'react';
import { useRouter } from 'next/navigation';
import { Card } from '@/components/ui';
import { Masked } from '@/components/Mask';
import { countEpisodes } from '@/lib/procmonmath';
import type { ProcmonView } from '@/lib/procmon';
import { saveProcmonCriteria, setProcKnownNormal, setProcmonMode } from '@/app/(console)/actions';

const pct = (v: number) => `${v < 10 ? Math.round(v * 10) / 10 : Math.round(v)}%`;

function Switch({ on, onChange, label }: { on: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <button type="button" role="switch" aria-checked={on} aria-label={label} onClick={() => onChange(!on)}
      className={`relative h-[26px] w-11 shrink-0 rounded-full ${on ? 'bg-accent' : 'bg-slate-400'}`}>
      <span className={`absolute top-[3px] h-5 w-5 rounded-full bg-white transition-[left] ${on ? 'left-[21px]' : 'left-[3px]'}`} />
    </button>
  );
}

export function ProcMonitor({ hostId, view, learnDays }: { hostId: string; view: ProcmonView; learnDays: number }) {
  const router = useRouter();
  const [pending, start] = useTransition();
  const [err, setErr] = useState('');
  const c = view.config;
  const [mode, setMode] = useState(c.mode);
  const [cpuOn, setCpuOn] = useState(c.cpuOn);
  const [thr, setThr] = useState(c.cpuThreshold);
  const [dur, setDur] = useState(c.cpuMinutes);
  const [unk, setUnk] = useState(c.notifyUnknown);
  const [saved, setSaved] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const [normal, setNormal] = useState<Record<string, boolean>>({});

  const dirty = cpuOn !== c.cpuOn || thr !== c.cpuThreshold || dur !== c.cpuMinutes || unk !== c.notifyUnknown;
  const hits = useMemo(() => countEpisodes(view.series, thr, dur), [view.series, thr, dur]);
  const learned = view.samples > 0;
  const run = (fn: () => Promise<{ ok: boolean; error?: string }>, undo?: () => void) => start(async () => {
    setErr('');
    const r = await fn();
    if (!r.ok) { setErr(r.error ?? '保存できませんでした'); undo?.(); } else router.refresh();
  });
  const changeMode = (m: 'collect' | 'alert') => { if (m === mode) return; const prev = mode; setMode(m); run(() => setProcmonMode(hostId, m), () => setMode(prev)); };
  const save = () => run(async () => { const r = await saveProcmonCriteria(hostId, { cpuOn, cpuThreshold: thr, cpuMinutes: dur, notifyUnknown: unk }); if (r.ok) setSaved(true); return r; });
  const key = (k: { ident: string; usr: string }) => `${k.ident}\u0000${k.usr}`;
  const isNormal = (k: { ident: string; usr: string; normal: boolean }) => normal[key(k)] ?? k.normal;
  const toggle = (k: { ident: string; usr: string; normal: boolean }) => {
    const next = !isNormal(k);
    setNormal((s) => ({ ...s, [key(k)]: next }));
    run(() => setProcKnownNormal(hostId, k.ident, k.usr, next), () => setNormal((s) => ({ ...s, [key(k)]: !next })));
  };

  const seg = (on: boolean) => `min-h-10 rounded-md px-4 py-2 text-sm font-semibold ${on ? 'bg-panel text-fg shadow-sm' : 'text-muted hover:text-fg'}`;
  const tone = !learned ? 'bg-bg text-muted' : hits === 0 ? 'bg-emerald-50 text-emerald-900 dark:bg-emerald-950 dark:text-emerald-100'
    : hits <= 2 ? 'bg-amber-50 text-amber-900 dark:bg-amber-950 dark:text-amber-100' : 'bg-red-50 text-red-900 dark:bg-red-950 dark:text-red-100';
  const rows = showAll ? view.known : view.known.slice(0, 8);

  return (
    <div className="flex flex-col gap-4">
      {err && <p role="alert" className="rounded-md border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-100">{err}</p>}

      <section className="flex flex-wrap items-center gap-4 rounded-lg border border-line bg-panel p-4">
        <div role="group" aria-label="モード" className="flex gap-1 rounded-lg bg-bg p-1">
          <button type="button" aria-pressed={mode === 'collect'} disabled={pending} onClick={() => changeMode('collect')} className={seg(mode === 'collect')}>収集モード</button>
          <button type="button" aria-pressed={mode === 'alert'} disabled={pending} onClick={() => changeMode('alert')} className={seg(mode === 'alert')}>警戒モード</button>
        </div>
        <div className="min-w-0 flex-1 basis-80">
          <div className="text-sm font-semibold">{mode === 'collect' ? '収集中：このホストのプロセス検知はメール通知しません' : '警戒中：基準を超えたらメールで通知します'}</div>
          <div className="mt-0.5 text-sm text-muted">{mode === 'collect'
            ? 'プロセスと CPU の動きを記録し、平時の値を学習しています。検知は画面には記録されます。'
            : '平時の値の学習は続けます。通知は下の基準に従います。'}</div>
        </div>
      </section>

      <Card title="学習した平時の値" right={<span className="text-xs text-muted">{learned ? `過去${Math.min(view.days, learnDays)}日・${view.samples.toLocaleString()} 回観測` : 'まだ観測がありません'}</span>}>
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          {[['CPU ふだん（中央値）', pct(view.p50)], ['CPU 高めの時（上位5%）', pct(view.p95)], ['CPU 最大', pct(view.max)], ['平時のプロセス', `${view.normalCount}種類`]].map(([l, v]) => (
            <div key={l} className="rounded-md border border-line px-3 py-2.5">
              <div className="text-xs text-muted">{l}</div>
              <div className="mt-0.5 text-xl font-semibold tabular-nums">{learned || l === '平時のプロセス' ? v : '—'}</div>
            </div>
          ))}
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
          <span>時間帯ごとの CPU 使用率</span>
          <span className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm bg-accent" />ふだん</span>
          <span className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm bg-accent/30" />高めの時</span>
          {cpuOn && <span className="inline-flex items-center gap-1.5"><span className="w-3.5 border-t-2 border-dashed border-red-600" />通知基準 {thr}%</span>}
        </div>
        <div className="relative mt-2 h-36 border-b border-slate-400" role="img" aria-label={`時間帯ごとのCPU使用率。ふだん ${pct(view.p50)}、高めの時 ${pct(view.p95)}、最大 ${pct(view.max)}`}>
          <div className="absolute inset-0 flex items-end gap-1">
            {view.hours.map((h) => (
              <div key={h.h} className="relative h-full min-w-0 flex-1" title={`${h.h}時　ふだん ${pct(h.p50)}・高めの時 ${pct(h.p95)}`}>
                <div className="absolute inset-x-0 bottom-0 rounded-t-sm bg-accent/30" style={{ height: `${Math.min(100, h.p95)}%` }} />
                <div className="absolute inset-x-0 bottom-0 bg-accent" style={{ height: `${Math.min(100, h.p50)}%` }} />
              </div>
            ))}
          </div>
          {cpuOn && <div className="absolute inset-x-0 border-t-2 border-dashed border-red-600" style={{ bottom: `${thr}%` }} />}
        </div>
        <div className="mt-1 flex justify-between text-[11px] text-muted"><span>0時</span><span>6時</span><span>12時</span><span>18時</span><span>23時</span></div>
        <p className="mt-3 text-xs text-muted">CPU 使用率は、各プロセスの %CPU（起動からの平均）の合計をコア数で割った値です。起動したばかりの重い処理には鋭く反応し、長時間動いているプロセスの一時的な山は小さく出ます。</p>
      </Card>

      <Card title="通知の基準">
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center gap-3">
            <Switch on={cpuOn} onChange={(v) => { setCpuOn(v); setSaved(false); }} label="CPU使用率が高い状態が続いたら通知" />
            <div className="min-w-0 flex-1 basis-72 text-sm font-semibold">CPU 使用率が高い状態が続いたら通知</div>
          </div>
          <div className={`flex flex-wrap items-start gap-x-8 gap-y-4 ${cpuOn ? '' : 'opacity-50'}`}>
            <div className="min-w-0 flex-1 basis-72">
              <label htmlFor="pm-thr" className="flex justify-between text-sm"><span>CPU 使用率がこの値以上</span><span className="font-semibold tabular-nums">{thr}%</span></label>
              <input id="pm-thr" type="range" min={20} max={100} step={1} value={thr} disabled={!cpuOn} onChange={(e) => { setThr(Number(e.target.value)); setSaved(false); }} className="h-7 w-full accent-[var(--accent)]" />
              {learned && (
                <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                  <span>学習値からの目安：{view.suggested}%（高めの時の2倍）</span>
                  <button type="button" disabled={!cpuOn} onClick={() => { setThr(view.suggested); setSaved(false); }} className="rounded border border-line bg-panel px-2 py-0.5 text-fg">目安を使う</button>
                </div>
              )}
            </div>
            <div className="min-w-0 flex-1 basis-72">
              <label htmlFor="pm-dur" className="flex justify-between text-sm"><span>その状態が続いた時間</span><span className="font-semibold tabular-nums">{dur}分</span></label>
              <input id="pm-dur" type="range" min={1} max={60} step={1} value={dur} disabled={!cpuOn} onChange={(e) => { setDur(Number(e.target.value)); setSaved(false); }} className="h-7 w-full accent-[var(--accent)]" />
              <div className="text-xs text-muted">短い山は無視します</div>
            </div>
          </div>
          <div className={`rounded-md px-3 py-2.5 text-sm ${tone}`}>
            {learned
              ? <>この基準だと、過去{Math.min(view.days, learnDays)}日で <b>{hits}回</b> 通知されていました。{hits === 0 ? '平時の動きでは通知されません。' : hits <= 2 ? '定時の処理などの山が含まれている可能性があります。' : '平時の動きでも頻繁に通知されます。値を上げるか時間を延ばしてください。'}</>
              : '観測がたまると、この基準で過去に何回通知されていたかをここに表示します。'}
          </div>

          <div className="flex flex-wrap items-center gap-3 border-t border-line pt-4">
            <Switch on={unk} onChange={(v) => { setUnk(v); setSaved(false); }} label="平時のリストにないプロセスが動いたら通知" />
            <div className="min-w-0 flex-1 basis-72">
              <div className="text-sm font-semibold">平時のリストにないプロセスが動いたら通知</div>
              <div className="text-xs text-muted">直近7日で新しく現れたプロセスは {view.newIn7d}件でした。オンの間は、新しいプロセスを自動では平時に加えません。</div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 border-t border-line pt-4">
            <div className="min-w-0 flex-1 basis-72 text-xs text-muted">リバースシェルやマイナーなど、明らかに不審なプロセスはこの設定に関係なく検知します。</div>
            {saved && !dirty && <span className="text-sm text-emerald-700 dark:text-emerald-300">保存しました</span>}
            <button type="button" disabled={!dirty || pending} onClick={save} className="rounded-md bg-accent px-4 py-2 text-sm font-semibold text-white disabled:opacity-50 dark:text-black">基準を保存</button>
          </div>
        </div>
      </Card>

      <Card title="平時のプロセスリスト" right={<span className="text-xs text-muted">{view.known.length}種類{view.known.length > 8 && !showAll ? '中、通知対象と CPU の多い順に 8件' : ''}</span>}>
        {view.known.length === 0 ? <p className="text-sm text-muted">まだ学習したプロセスがありません。数分後にもう一度開いてください。</p> : (
          <>
            <table className="w-full min-w-[720px] text-sm">
              <thead><tr className="text-left text-xs text-muted">
                <th scope="col" className="w-[38%] px-2 py-1.5 font-semibold">プロセス</th><th scope="col" className="px-2 py-1.5 font-semibold">ユーザー</th>
                <th scope="col" className="px-2 py-1.5 text-right font-semibold">動いていた時間</th><th scope="col" className="px-2 py-1.5 text-right font-semibold">CPU 平均</th>
                <th scope="col" className="px-2 py-1.5 text-right font-semibold">CPU 最大</th><th scope="col" className="px-2 py-1.5 text-right font-semibold">メモリ最大</th>
                <th scope="col" className="px-2 py-1.5 font-semibold">平時として扱う</th>
              </tr></thead>
              <tbody>
                {rows.map((k) => {
                  const n = isNormal(k);
                  return (
                    <tr key={key(k)} className={`border-t border-line ${n ? '' : 'bg-amber-50 dark:bg-amber-950/40'}`}>
                      <th scope="row" className="break-all px-2 py-2 text-left font-mono text-xs font-medium"><Masked kind="path">{k.ident}</Masked>{k.running && <span className="ml-2 rounded bg-bg px-1.5 font-sans text-[11px] text-muted">稼働中</span>}</th>
                      <td className="px-2 py-2"><Masked kind="generic">{k.usr}</Masked></td>
                      <td className="px-2 py-2 text-right tabular-nums">{k.share}%</td>
                      <td className="px-2 py-2 text-right tabular-nums">{pct(k.avg)}</td>
                      <td className="px-2 py-2 text-right tabular-nums">{pct(k.max)}</td>
                      <td className="px-2 py-2 text-right tabular-nums">{k.rssMb.toLocaleString()} MB</td>
                      <td className="px-2 py-2"><label className="inline-flex min-h-7 items-center gap-1.5"><input type="checkbox" checked={n} disabled={pending} onChange={() => toggle(k)} className="h-4 w-4 accent-[var(--accent)]" /><span>{n ? '平時' : '通知する'}</span></label>
                        <Link href={`/processes?host=${hostId}&pk=${encodeURIComponent(JSON.stringify([k.ident, k.usr]))}`} className="ml-3 whitespace-nowrap text-xs underline">判断材料</Link></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-muted">
              <span className="min-w-0 flex-1 basis-72">チェックを外したプロセスは、警戒モードで「平時のリストにないプロセスが動いたら通知」がオンの時に通知されます。プロセスごとの CPU は1コアを 100% とした値です。</span>
              {view.known.length > 8 && <button type="button" onClick={() => setShowAll(!showAll)} className="rounded border border-line bg-panel px-2.5 py-1 text-sm text-fg">{showAll ? '上位だけ表示' : `すべて見る（${view.known.length}）`}</button>}
            </div>
          </>
        )}
      </Card>
    </div>
  );
}
