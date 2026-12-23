// Real-time control channel (server -> agent). Agents dial out and hold one outbound WebSocket
// (NAT-friendly, like the afk runner). The server pushes a small, FIXED set of verbs — collect /
// rematch / update — and nothing else: the agent stays READ-ONLY, so even a compromised server
// cannot run arbitrary commands on a host. Delivery is best-effort; the hourly cron + the
// collect_requested flag remain the reliable fallback when the socket is down.
import { WebSocketServer, WebSocket } from 'ws';
import { Client } from 'pg';
import { q, q1 } from '../src/lib/db';
import { safeEqual, sha256hex } from '../src/lib/secrets';
import { ingestLogs } from '../src/lib/logs';
import type { HostRow } from '../src/lib/ingest';
import type { LogBatch, LogEntry } from '../src/lib/payload';
import { persistProcFrame, type LiveProcFrame } from '../src/lib/pullssh';
import { publish as livePublish, startLiveServer, rearm as liveRearm } from './live-hub';
import { invalidateRuleCache } from '../src/lib/ruleconfig';

type Verb = 'collect' | 'rematch' | 'update' | 'config';
const VERBS = new Set<Verb>(['collect', 'rematch', 'update', 'config']);
const PORT = Number(process.env.AGENT_WS_PORT ?? 3043);
const log = (...a: unknown[]) => console.log(new Date().toISOString(), '[ws]', ...a);

// one live socket per host (a reconnect replaces the old one)
const conns = new Map<string, WebSocket>();

function sendEnv(ws: WebSocket, type: string, payload: Record<string, unknown> = {}): void {
  if (ws.readyState !== WebSocket.OPEN) return;
  try { ws.send(JSON.stringify({ v: 1, type, payload }) + '\n'); } catch { /* ignore */ }
}

// Deliver a verb to a host if it is connected right now. Returns false if no live socket. The
// `config` verb carries the host's desired config as its payload (read from the DB here).
export async function pushToHost(hostId: string, verb: Verb): Promise<boolean> {
  const ws = conns.get(hostId);
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  if (verb === 'config') return sendConfig(ws, hostId);
  sendEnv(ws, verb);
  return true;
}

// Send the host's desired config (the allowed fields only) over the channel.
async function sendConfig(ws: WebSocket, hostId: string): Promise<boolean> {
  const row = await q<{ desired_config: Record<string, unknown> | null }>('SELECT desired_config FROM hosts WHERE id=$1', [hostId]);
  const cfg = row[0]?.desired_config;
  if (!cfg) return false;
  sendEnv(ws, 'config', cfg);
  return true;
}

export function isOnline(hostId: string): boolean {
  const ws = conns.get(hostId);
  return !!ws && ws.readyState === WebSocket.OPEN;
}

// Send an arbitrary envelope to a connected host (used by the live hub for live:on / live:off). Bypasses
// the agent_cmd verb whitelist on purpose — these are internal, never driven by an untrusted NOTIFY.
function sendToAgent(hostId: string, type: string, payload: Record<string, unknown> = {}): boolean {
  const ws = conns.get(hostId);
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  sendEnv(ws, type, payload);
  return true;
}

async function authenticate(token: string): Promise<string | null> {
  const id = token.split('.')[0];
  if (!/^[0-9a-f-]{36}$/.test(id)) return null;
  const rows = await q<{ token_hash: string; disabled: boolean }>('SELECT token_hash, disabled FROM hosts WHERE id=$1', [id]);
  const h = rows[0];
  if (!h || h.disabled || !safeEqual(h.token_hash, sha256hex(token))) return null;
  return id;
}

async function markSeen(hostId: string): Promise<void> {
  // ws_seen_at marks "connected right now" (stamped on connect + every pong); last_checkin_at is kept
  // in sync too so the existing check-in display stays fresh while the channel is up.
  try { await q('UPDATE hosts SET ws_seen_at=now(), last_checkin_at=now() WHERE id=$1', [hostId]); } catch { /* best effort */ }
}

// Postgres LISTEN/NOTIFY bridges the console (which runs in the Next process) to this worker: a
// requestCollect there does NOTIFY agent_cmd, '<hostId>:collect' and we push it to the live socket.
async function startListener(): Promise<void> {
  const connect = async () => {
    const c = new Client({ connectionString: process.env.DATABASE_URL });
    c.on('notification', (msg) => {
      if (msg.channel === 'alert_new') {
        // A newly-created important alert (raiseAlert NOTIFYs it): fan out to the global live toast feed.
        try { livePublish('alerts', '', JSON.parse(String(msg.payload ?? '{}'))); } catch { /* ignore */ }
        return;
      }
      if (msg.channel === 'rules_changed') {
        // An operator saved rule tuning in the console: drop this process's rule cache so the next log
        // batch (pull-host or live ingest handled here) applies it immediately.
        invalidateRuleCache();
        return;
      }
      const [hostId, verb] = String(msg.payload ?? '').split(':');
      if (!hostId || !VERBS.has(verb as Verb)) return;
      void pushToHost(hostId, verb as Verb).then((ok) => log(`notify ${verb} ${hostId.slice(0, 8)} -> ${ok ? 'delivered' : 'offline'}`));
    });
    c.on('error', (e) => { log('listen client error', e instanceof Error ? e.message : e); try { c.end(); } catch { /* */ } setTimeout(() => void connect(), 5000); });
    await c.connect();
    await c.query('LISTEN agent_cmd');
    await c.query('LISTEN alert_new');
    await c.query('LISTEN rules_changed');
    log('listening on agent_cmd, alert_new, rules_changed');
  };
  await connect();
}

export async function startWsHub(): Promise<void> {
  const wss = new WebSocketServer({ host: '127.0.0.1', port: PORT });

  wss.on('connection', (ws: WebSocket & { isAlive?: boolean; hostId?: string; hostRow?: HostRow }) => {
    ws.isAlive = true;
    let buffer = '';
    const authTimer = setTimeout(() => { if (!ws.hostId) { try { ws.close(); } catch { /* */ } } }, 10_000);

    ws.on('pong', () => { ws.isAlive = true; if (ws.hostId) void markSeen(ws.hostId); });

    ws.on('message', (data: Buffer) => {
      buffer += data.toString();
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        if (!line.trim()) continue;
        let env: { type?: string; payload?: Record<string, unknown> };
        try { env = JSON.parse(line); } catch { continue; }
        if (env.type === 'hello' && !ws.hostId) {
          void (async () => {
            const token = String(env.payload?.token ?? '');
            const hostId = await authenticate(token);
            if (!hostId) { sendEnv(ws, 'denied'); try { ws.close(); } catch { /* */ } return; }
            clearTimeout(authTimer);
            ws.hostId = hostId;
            // Cache the full host row for live log ingestion (live frames reuse ingestLogs, §live-hub).
            try {
              ws.hostRow = (await q1<HostRow>('SELECT id, name, hostname, baseline_done, disabled, state, system_roots, allowed_ips FROM hosts WHERE id=$1', [hostId])) ?? undefined;
            } catch { /* non-fatal; live log ingest just skips until next connect */ }
            const prev = conns.get(hostId);
            if (prev && prev !== ws) { try { prev.close(); } catch { /* */ } }
            conns.set(hostId, ws);
            await markSeen(hostId);
            liveRearm(hostId); // resume any live streams whose viewers are still watching
            sendEnv(ws, 'welcome');
            // deliver a queued config push that missed the host while it was offline
            try {
              const p = await q<{ config_pending: boolean }>('SELECT config_pending FROM hosts WHERE id=$1', [hostId]);
              if (p[0]?.config_pending && await sendConfig(ws, hostId)) log(`sent pending config to ${hostId.slice(0, 8)}`);
            } catch { /* best effort */ }
            log(`online ${hostId.slice(0, 8)} (${conns.size} connected)`);
          })();
        } else if (ws.hostId && env.type === 'logs' && ws.hostRow) {
          // Live-tailed log lines. Route through the SAME ingestLogs path so detection, raw storage and
          // the ingest_dedup hash gate all apply — a line delivered live is never double-counted against
          // the hourly batch, and never bypasses the rules. Then echo a bounded copy to live viewers.
          const payload = env.payload as { entries?: LogEntry[] } | undefined;
          const entries = Array.isArray(payload?.entries) ? payload.entries.slice(0, 5000) : [];
          if (entries.length) {
            const batch: LogBatch = { schema: 1, agentVersion: 'live', entries, truncated: 0 };
            void ingestLogs(ws.hostRow, batch).catch(() => { /* best effort; hourly batch is the source of truth */ });
            livePublish('logs', ws.hostId, { entries: entries.slice(0, 500) });
          }
        } else if (ws.hostId && env.type === 'procs') {
          // Continuous 60s process snapshot from the agent: persist it (detection + lifecycle on fresh data,
          // viewing-independent, at the same cadence as pull) AND publish to live viewers.
          const frame = env.payload as LiveProcFrame | undefined;
          if (frame && Array.isArray(frame.procs)) { void persistProcFrame(ws.hostId, frame).catch(() => {}); livePublish('procs', ws.hostId, frame); }
        } else if (ws.hostId && env.type === 'exec') {
          livePublish('exec', ws.hostId, env.payload ?? {});
        }
        // anything else is ignored (full reports still travel over HTTPS as before)
      }
    });

    ws.on('close', () => {
      clearTimeout(authTimer);
      if (ws.hostId && conns.get(ws.hostId) === ws) { conns.delete(ws.hostId); log(`offline ${ws.hostId.slice(0, 8)} (${conns.size} connected)`); }
    });
    ws.on('error', () => { /* close handler cleans up */ });
  });

  // keepalive: drop sockets that stop answering (NAT idle timeouts, dead peers)
  const ping = setInterval(() => {
    for (const ws of wss.clients as Set<WebSocket & { isAlive?: boolean }>) {
      if (ws.isAlive === false) { try { ws.terminate(); } catch { /* */ } continue; }
      ws.isAlive = false;
      try { ws.ping(); } catch { /* */ }
    }
  }, 30_000);
  wss.on('close', () => clearInterval(ping));

  await startListener();
  startLiveServer(sendToAgent); // browser-facing live SSE + per-host viewer lease (sends live:on/off)
  log(`hub listening on 127.0.0.1:${PORT}`);
}
