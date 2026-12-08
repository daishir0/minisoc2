'use client';

import { useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';

// Live connection-test panel for a pull host: opens the SSE endpoint and shows each phase with a running /
// done / error marker, so you can see what it is doing and where it stops. On success it can redirect to the
// host page; otherwise it shows the error and a retry button. Reused by the registration form and the host page.
interface Step { step: string; status: 'run' | 'ok' | 'error'; detail?: string }
const LABEL: Record<string, string> = {
  prepare: '接続準備', connect: 'SSH接続', remote: 'リモート収集', parse: '解析', ingest: '取り込み', logs: 'ログ', done: '完了',
};
const ORDER = ['prepare', 'connect', 'remote', 'parse', 'ingest', 'logs', 'done'];

export function PullTestLive({ hostId, redirectOnDone }: { hostId: string; redirectOnDone?: boolean }) {
  const router = useRouter();
  const [steps, setSteps] = useState<Record<string, Step>>({});
  const [state, setState] = useState<'running' | 'ok' | 'error'>('running');
  const [error, setError] = useState('');
  const [runId, setRunId] = useState(0); // bump to retry
  const esRef = useRef<EventSource | null>(null);

  useEffect(() => {
    setSteps({}); setState('running'); setError('');
    const es = new EventSource(`/api/pull/${hostId}/test`);
    esRef.current = es;
    es.onmessage = (ev) => {
      let s: Step; try { s = JSON.parse(ev.data); } catch { return; }
      if (s.step === '__result__') {
        setState(s.status === 'ok' ? 'ok' : 'error');
        if (s.status !== 'ok' && s.detail) setError(s.detail);
        es.close();
        if (s.status === 'ok' && redirectOnDone) setTimeout(() => router.push(`/hosts/${hostId}`), 900);
        else router.refresh();
        return;
      }
      if (s.step === 'start') return;
      setSteps((prev) => ({ ...prev, [s.step]: s }));
      if (s.step === 'done' && s.status === 'error' && s.detail) setError(s.detail);
    };
    es.onerror = () => { es.close(); setState((cur) => (cur === 'running' ? 'error' : cur)); setError((e) => e || '接続テストのストリームが切断されました。'); };
    return () => es.close();
  }, [hostId, runId, redirectOnDone, router]);

  const shown = ORDER.filter((k) => steps[k]);

  return (
    <div className="rounded-lg border border-line bg-panel2 p-3 text-sm">
      <div className="mb-2 flex items-center gap-2">
        <span className="font-semibold">接続テスト</span>
        {state === 'running' && <span className="text-xs text-muted">実行中…</span>}
        {state === 'ok' && <span className="text-xs text-green-600">✅ 成功</span>}
        {state === 'error' && <span className="text-xs text-red-600">🔴 失敗</span>}
      </div>
      <ul className="space-y-1">
        {shown.map((k) => {
          const s = steps[k];
          const icon = s.status === 'ok' ? '✅' : s.status === 'error' ? '🔴' : '⏳';
          return (
            <li key={k} className="flex items-start gap-2">
              <span>{icon}</span>
              <span className="min-w-0">
                <b>{LABEL[k] ?? k}</b>
                {s.detail && <span className="text-muted"> — {s.detail}</span>}
              </span>
            </li>
          );
        })}
        {!shown.length && state === 'running' && <li className="text-muted">開始しています…</li>}
      </ul>
      {state === 'error' && (
        <div className="mt-3">
          {error && <p className="mb-2 break-words text-red-600">{error}</p>}
          <button type="button" onClick={() => setRunId((n) => n + 1)} className="btn text-xs">再テスト</button>
        </div>
      )}
      {state === 'ok' && redirectOnDone && <p className="mt-2 text-xs text-muted">ホスト画面へ移動します…</p>}
    </div>
  );
}
