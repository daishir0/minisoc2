// Browser-facing live fan-out, colocated with the agent WS hub in the worker process (so agent frames
// reach viewers with no cross-process bridge and no extra Postgres load). It exposes a localhost-only SSE
// server; the Next app authenticates the console session and proxies that stream to the browser. Nothing
// here is reachable from the internet directly — Apache/WAF config is untouched.
//
// Overhead control: a per-host streaming channel (logs/procs/exec) only asks the agent to stream while at
// least one viewer is connected. The first viewer flips it on (live:on verb), the last one flips it off
// (live:off). When nobody is watching, the host stays in its normal hourly batch mode at zero added cost.
import http from 'node:http';
import { sha256hex } from '../src/lib/secrets';
import { q } from '../src/lib/db';
import { pullProcsLive } from '../src/lib/pullssh';

const PULL_PROC_MS = 8000; // how often to SSH-sample ps for a pull host while someone watches (near-live)

export type LiveCh = 'logs' | 'procs' | 'exec' | 'alerts';
const CHANNELS = new Set<LiveCh>(['logs', 'procs', 'exec', 'alerts']);
// Channels that require the agent to actively stream (so they carry a viewer lease). 'alerts' is global and
// fed by normal alert flow, so it needs no per-host lease.
const STREAMING = new Set<LiveCh>(['logs', 'procs', 'exec']);

const LIVE_PORT = Number(process.env.AGENT_LIVE_PORT ?? 3044);
const TOKEN = sha256hex((process.env.MINISOC2_SECRET ?? '') + ':live');
const RING_MAX: Record<LiveCh, number> = { logs: 300, procs: 60, exec: 200, alerts: 30 };
const log = (...a: unknown[]) => console.log(new Date().toISOString(), '[live]', ...a);

interface Sub { write: (s: string) => void }
const subs = new Map<string, Set<Sub>>();   // key -> subscribers
const ring = new Map<string, string[]>();    // key -> recent serialized SSE frames (replayed on connect)

// Injected by the WS hub so this module can tell an agent to start/stop streaming without importing the hub
// (avoids a circular import).
let sendVerb: (hostId: string, type: string, payload?: Record<string, unknown>) => void = () => {};

const keyOf = (ch: LiveCh, host: string) => `${ch}|${host}`;

// Push a frame to every viewer of (ch, host) and keep it in the small replay ring.
export function publish(ch: LiveCh, host: string, data: unknown): void {
  const k = keyOf(ch, host);
  const line = `data: ${JSON.stringify(data)}\n\n`;
  const buf = ring.get(k) ?? [];
  buf.push(line);
  while (buf.length > RING_MAX[ch]) buf.shift();
  ring.set(k, buf);
  const set = subs.get(k);
  if (set) for (const s of set) s.write(line);
}

// A streaming channel's first viewer starts the source, the last one stops it. Push hosts stream from the
// resident agent (live:on/off over WS). Pull hosts have no agent, so the worker SSH-samples ps itself while
// watched — only 'procs' (ps is a live reading; their logs lag, so logs/exec stay batch-only, no wasted SSH).
const pullTimers = new Map<string, ReturnType<typeof setInterval>>(); // `${host}:${ch}` → timer
const pullBusy = new Set<string>();

async function leaseStart(ch: LiveCh, host: string): Promise<void> {
  if (!STREAMING.has(ch) || !host) return;
  let kind = 'push';
  try { const r = await q<{ kind: string }>('SELECT kind FROM hosts WHERE id=$1', [host]); kind = r[0]?.kind ?? 'push'; } catch { /* assume push */ }
  if (!subs.get(keyOf(ch, host))?.size) return; // viewer already left during the async lookup
  if (kind === 'pull') {
    if (ch !== 'procs') return;
    const key = `${host}:${ch}`;
    if (pullTimers.has(key)) return;
    const tick = async () => {
      if (pullBusy.has(host)) return; // never overlap SSH polls
      pullBusy.add(host);
      try { const f = await pullProcsLive(host); if (f) publish('procs', host, f); } catch { /* keep trying next tick */ } finally { pullBusy.delete(host); }
    };
    pullTimers.set(key, setInterval(() => void tick(), PULL_PROC_MS));
    void tick();
  } else {
    sendVerb(host, 'live:on', { ch });
  }
}
function leaseStop(ch: LiveCh, host: string): void {
  if (!STREAMING.has(ch) || !host) return;
  const key = `${host}:${ch}`;
  const timer = pullTimers.get(key);
  if (timer) { clearInterval(timer); pullTimers.delete(key); return; }
  sendVerb(host, 'live:off', { ch });
}

function addSub(ch: LiveCh, host: string, s: Sub): () => void {
  const k = keyOf(ch, host);
  let set = subs.get(k);
  if (!set) { set = new Set(); subs.set(k, set); }
  const wasEmpty = set.size === 0;
  set.add(s);
  for (const line of ring.get(k) ?? []) s.write(line); // give the new viewer recent context immediately
  if (wasEmpty && STREAMING.has(ch) && host) void leaseStart(ch, host);
  return () => {
    set!.delete(s);
    if (set!.size === 0) {
      subs.delete(k);
      if (STREAMING.has(ch) && host) leaseStop(ch, host);
    }
  };
}

// Re-arm streaming after an agent reconnects: if viewers are still watching a per-host channel, tell the
// freshly-connected agent to resume (the first-viewer live:on fired while it was offline). Called by the
// WS hub right after a host's socket is (re)registered.
export function rearm(host: string): void {
  for (const ch of STREAMING) {
    const set = subs.get(keyOf(ch, host));
    if (set && set.size > 0) sendVerb(host, 'live:on', { ch });
  }
}

export function startLiveServer(send: typeof sendVerb): http.Server {
  sendVerb = send;
  const srv = http.createServer((req, res) => {
    if ((req.headers['x-live-token'] ?? '') !== TOKEN) { res.writeHead(401); res.end(); return; }
    const u = new URL(req.url ?? '', 'http://127.0.0.1');
    const ch = (u.searchParams.get('ch') ?? '') as LiveCh;
    const host = u.searchParams.get('host') ?? '';
    if (!CHANNELS.has(ch)) { res.writeHead(400); res.end(); return; }
    if (ch !== 'alerts' && !/^[0-9a-f-]{36}$/.test(host)) { res.writeHead(400); res.end(); return; }
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    });
    res.write(': ok\n\n');
    const sub: Sub = { write: (s) => { try { res.write(s); } catch { /* closed */ } } };
    const off = addSub(ch, ch === 'alerts' ? '' : host, sub);
    const ka = setInterval(() => { try { res.write(': ka\n\n'); } catch { /* closed */ } }, 25_000);
    const cleanup = () => { clearInterval(ka); off(); };
    req.on('close', cleanup);
    req.on('error', cleanup);
  });
  srv.on('error', (e) => log('live server error', e instanceof Error ? e.message : e));
  srv.listen(LIVE_PORT, '127.0.0.1', () => log(`live SSE on 127.0.0.1:${LIVE_PORT}`));
  return srv;
}
