import { currentUser } from '@/lib/auth';
import { sha256hex } from '@/lib/secrets';

// Browser-facing live stream. Authenticates the console session, then proxies the worker's localhost-only
// SSE feed (worker/live-hub.ts) straight through to the browser. When the browser disconnects, req.signal
// aborts the upstream fetch, the worker sees the connection close, and — if it was the last viewer of a
// per-host channel — tells the agent to stop streaming (live:off). So streaming cost tracks real viewers.
//
//   GET /api/live/logs?host=<uuid>    live-tailed log lines for a host
//   GET /api/live/procs?host=<uuid>   ephemeral process snapshots for a host
//   GET /api/live/exec?host=<uuid>    exec events for a host (EDR)
//   GET /api/live/alerts              global new-important-alert feed (toasts / live badges)
export const dynamic = 'force-dynamic';

const LIVE_PORT = Number(process.env.AGENT_LIVE_PORT ?? 3044);
const TOKEN = sha256hex((process.env.MINISOC2_SECRET ?? '') + ':live');
const CHANNELS = new Set(['logs', 'procs', 'exec', 'alerts']);
const SSE_HEADERS = {
  'content-type': 'text/event-stream; charset=utf-8',
  'cache-control': 'no-cache, no-transform',
  connection: 'keep-alive',
  'x-accel-buffering': 'no',
};

export async function GET(req: Request, { params }: { params: Promise<{ ch: string }> }) {
  if (!(await currentUser())) return new Response('unauthorized', { status: 401 });
  const { ch } = await params;
  if (!CHANNELS.has(ch)) return new Response('bad channel', { status: 400 });
  const host = new URL(req.url).searchParams.get('host') ?? '';
  if (ch !== 'alerts' && !/^[0-9a-f-]{36}$/.test(host)) return new Response('bad host', { status: 400 });

  const ac = new AbortController();
  req.signal.addEventListener('abort', () => ac.abort());
  let upstream: Response;
  try {
    upstream = await fetch(`http://127.0.0.1:${LIVE_PORT}/sub?ch=${ch}&host=${encodeURIComponent(host)}`, {
      headers: { 'x-live-token': TOKEN },
      signal: ac.signal,
    });
  } catch {
    return new Response('live channel unavailable', { status: 503 });
  }
  if (!upstream.ok || !upstream.body) return new Response('live channel unavailable', { status: 503 });
  return new Response(upstream.body, { headers: SSE_HEADERS });
}
