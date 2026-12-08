import { currentUser } from '@/lib/auth';
import { pollPull } from '@/lib/pullssh';

// Live connection test for a pull host: runs the SSH collection and streams each phase (prepare / connect /
// remote / parse / ingest / logs / done) as Server-Sent Events, so the UI can show progress and where it
// stops. Read-only on the host (same as any pull poll).
export const dynamic = 'force-dynamic';

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  if (!(await currentUser())) return new Response('unauthorized', { status: 401 });
  const { id } = await params;
  if (!/^[0-9a-f-]{36}$/.test(id)) return new Response('bad id', { status: 400 });

  const enc = new TextEncoder();
  const stream = new ReadableStream({
    async start(controller) {
      const send = (obj: unknown) => { try { controller.enqueue(enc.encode(`data: ${JSON.stringify(obj)}\n\n`)); } catch { /* closed */ } };
      send({ step: 'start', status: 'ok' }); // flush headers early (helps proxies begin streaming)
      try {
        const r = await pollPull(id, (s) => send(s));
        send({ step: '__result__', status: r.ok ? 'ok' : 'error', detail: r.error ?? '' });
      } catch (e) {
        send({ step: 'done', status: 'error', detail: String(e).slice(0, 300) });
        send({ step: '__result__', status: 'error', detail: String(e).slice(0, 300) });
      }
      try { controller.close(); } catch { /* already closed */ }
    },
  });

  return new Response(stream, {
    headers: {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    },
  });
}
