// Resident control channel: hold one outbound WebSocket to the server and act on pushed verbs
// (collect / update) in near real time. This is a convenience layer over the cron schedule, which
// stays in place as the reliable fallback — if the socket is down, the hourly `run` and the periodic
// check-in still work. The agent only ever RUNS ITSELF (read-only collection); it never executes anything the
// socket hands it, so the set of verbs is fixed and there is no remote-exec surface.
import WebSocket from 'ws';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { loadConfig, saveConfig, minisoc2Home, type AgentConfig } from './config.js';
import { killOtherWaits, writeWaitState, scheduleInstall } from './schedule.js';
import { createLogFollower } from './collect/logs.js';
import { collectProcesses, collectSys } from './collect/process.js';
import { checkForUpdate, pickBuild } from './update.js';

const SELF_UPDATE_MIN = 20; // how often the resident daemon checks for a newer signed build

// A server-pushed config may set ANY collection field, including scope-expanding ones (scanPaths,
// aidePaths, logFiles). This is deliberate and gated on the SERVER: the dashboard requires the operator
// to RE-AUTHENTICATE (password + 2FA) before any such push is sent, so the control channel is the
// operator's own authenticated instruction, not a blind trust of the server. The host token still
// authenticates the channel. (`useSudo`/`pin`/`pythonEnvs` remain host-only.)
const CONFIG_FIELDS: (keyof AgentConfig)[] = ['scanPaths', 'skipDirs', 'aidePaths', 'aideExcludes', 'logFiles', 'journal', 'aide', 'autoUpdate'];

function applyConfig(payload: Record<string, unknown> | undefined): boolean {
  if (!payload) return false;
  const cfg = loadConfig();
  if (!cfg) return false;
  let changed = false;
  for (const k of CONFIG_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(payload, k)) { (cfg as unknown as Record<string, unknown>)[k] = payload[k]; changed = true; }
  }
  if (changed) saveConfig(cfg);
  // Collection interval lives in the OS scheduler (crontab), not config.json — reschedule in the
  // background when the push carries a new interval (1..168h).
  const iv = payload['intervalHours'];
  if (typeof iv === 'number' && iv >= 1 && iv <= 168) {
    scheduleInstall(join(minisoc2Home(), 'minisoc2.mjs'), Math.round(iv)).catch((e) => console.log('[wait] reschedule failed:', String(e)));
    changed = true;
  }
  return changed;
}

function wsUrl(server: string): string {
  const u = server.replace(/\/+$/, '');
  if (u.startsWith('https://')) return 'wss://' + u.slice(8) + '/api/v1/ws';
  if (u.startsWith('http://')) return 'ws://' + u.slice(7) + '/api/v1/ws';
  return u + '/api/v1/ws';
}

export async function waitLoop(cfg: AgentConfig, version: string): Promise<void> {
  const url = wsUrl(cfg.server);
  const self = join(minisoc2Home(), 'minisoc2.mjs');
  killOtherWaits(); // we are the fresh control channel → retire any previous/old-version `wait`
  writeWaitState(version); // record pid+version so `run` can detect an outdated resident wait
  let stopped = false;

  // Keep the long-lived daemon current. The hourly `run` upgrades the COLLECTING binary, but a resident
  // wait only picks a newer build at (re)start, and systemd (Restart=always) restarts it only on a crash —
  // so without this a stable old wait would stream forever on an outdated version (observed 2026-12-12).
  // Here we periodically fetch a newer signed build and, when one has landed locally, exit(0); systemd then
  // restarts `minisoc2.mjs wait` and the entry hand-off (main.ts) re-execs the newest build's wait.
  // pickBuild only returns a strictly-newer local build, so once current it stays put (no restart loop).
  // (Requires the Restart=always unit from the install docs; a bare ensureWait-spawned wait upgrades on the
  // next hourly run instead.)
  const selfUpdate = setInterval(() => {
    void (async () => {
      try {
        await checkForUpdate(cfg, version);
        if (pickBuild(cfg, version)) {
          console.log('[wait] newer build downloaded → exiting to restart into it');
          stopped = true;
          try { ws?.close(); } catch { /* */ }
          process.exit(0);
        }
      } catch { /* try again next interval */ }
    })();
  }, SELF_UPDATE_MIN * 60_000);
  selfUpdate.unref?.();
  let attempt = 0;
  let collecting = false;
  let ws: WebSocket | null = null;

  // Live streaming (view-gated by the server via live:on/off). Overhead exists ONLY while a viewer is
  // watching; when idle the agent stays in normal hourly-batch mode. `send` targets the current socket and
  // becomes a no-op while disconnected; follow loops are torn down on disconnect and re-armed by the server
  // (it re-sends live:on on reconnect if viewers remain).
  type LiveCh = 'logs' | 'procs' | 'exec';
  let send: (type: string, payload: Record<string, unknown>) => void = () => { /* no socket yet */ };
  let connected = false;
  const follow: Record<LiveCh, ReturnType<typeof setInterval> | null> = { logs: null, procs: null, exec: null };
  const stopFollow = (ch: LiveCh) => { if (follow[ch]) { clearInterval(follow[ch]!); follow[ch] = null; console.log(`[wait] live:off ${ch}`); } };
  const stopAllFollow = () => { (['logs', 'procs', 'exec'] as LiveCh[]).forEach(stopFollow); };
  // Only LOGS are view-gated (streamed via live:on/off) — log detection runs inline at ingest, so there is
  // no need to stream logs when nobody is watching. Processes are handled separately (continuous, below).
  const startFollow = (ch: LiveCh) => {
    if (ch !== 'logs' || follow.logs) return;
    const f = createLogFollower(cfg);
    const tick = async () => { try { const e = await f.tick(); if (e.length) send('logs', { entries: e.slice(0, 1000) }); } catch { /* best effort */ } };
    follow.logs = setInterval(() => void tick(), 3000);
    void tick();
    console.log('[wait] live:on logs');
  };

  // Processes are sampled CONTINUOUSLY every 60s whenever connected — independent of any viewer — so the
  // server always has fresh data for detection + lifecycle, at the same quality as pull hosts (and richer:
  // exe/deleted are available to the root agent). The server persists every frame and viewers read it live.
  const procSample = async () => {
    if (!connected) return;
    try {
      const procs = await collectProcesses([]);
      const sys = await collectSys([]);
      send('procs', {
        scannedAt: new Date().toISOString(),
        sys: sys ? { memUsedKb: sys.memTotalKb - sys.memAvailableKb, memTotalKb: sys.memTotalKb, swapUsedKb: sys.swapTotalKb - sys.swapFreeKb, swapTotalKb: sys.swapTotalKb, ncpu: sys.ncpu } : null,
        procs: procs.slice(0, 2000).map((p) => ({ pid: p.pid, ppid: p.ppid, user: p.user, cpu: p.cpu, rss: p.rss, cmd: p.cmd.slice(0, 300), etime: p.etime, exe: p.exe ?? null, deleted: !!p.deleted })),
      });
    } catch { /* best effort */ }
  };
  const procTimer = setInterval(() => void procSample(), 60_000);
  procTimer.unref?.();

  for (const sig of ['SIGINT', 'SIGTERM'] as const) {
    process.on(sig, () => { stopped = true; try { ws?.close(); } catch { /* */ } process.exit(0); });
  }

  // Run a full collect+report in a child process so a self-update (which re-execs) or a failing
  // report (which exits non-zero) never takes down this long-lived daemon.
  const collect = (why: string) => {
    if (collecting) { console.log(`[wait] ${why}: collect already running, skipped`); return; }
    collecting = true;
    console.log(`[wait] ${why}: running collect`);
    const child = spawn(process.execPath, [self, 'run'], { stdio: 'inherit' });
    child.on('exit', (code) => { collecting = false; console.log(`[wait] collect exited ${code}`); });
    child.on('error', (e) => { collecting = false; console.log(`[wait] collect error: ${e.message}`); });
  };

  const connectOnce = () => new Promise<void>((resolve) => {
    const sock = new WebSocket(url, { handshakeTimeout: 15_000 });
    ws = sock;
    let buffer = '';
    let alive: ReturnType<typeof setInterval> | null = null;
    let last = Date.now();

    // Resolve exactly once and free every handle. CRUCIAL: this must run on BOTH 'close' AND 'error'.
    // If an error occurs before the handshake completes (handshake timeout, TCP reset, TLS failure, or a
    // 101 followed by an immediate drop), the `ws` library may emit only 'error' and no 'close'. If 'error'
    // did not resolve, this Promise would hang; with no live handle left the Node event loop would empty and
    // the process would exit 0 — which systemd (Restart=always) turns into a 10s restart loop that floods the
    // journal, instead of the intended in-process exponential-backoff reconnect. terminate() also drops any
    // half-open socket so the loop can back off cleanly.
    let settled = false;
    const done = () => { if (settled) return; settled = true; connected = false; if (alive) clearInterval(alive); send = () => { /* socket gone */ }; stopAllFollow(); try { sock.terminate(); } catch { /* */ } resolve(); };

    sock.on('open', () => {
      attempt = 0;
      last = Date.now();
      send = (type, payload) => { try { if (sock.readyState === WebSocket.OPEN) sock.send(JSON.stringify({ v: 1, type, payload }) + '\n'); } catch { /* ignore */ } };
      sock.send(JSON.stringify({ v: 1, type: 'hello', payload: { token: cfg.hostToken, version } }) + '\n');
      // if the server stops pinging (dead peer / NAT drop), reconnect
      alive = setInterval(() => { if (Date.now() - last > 90_000) { try { sock.terminate(); } catch { /* */ } } }, 30_000);
    });
    sock.on('ping', () => { last = Date.now(); });
    sock.on('pong', () => { last = Date.now(); });
    sock.on('message', (data: WebSocket.RawData) => {
      last = Date.now();
      buffer += data.toString();
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        if (!line.trim()) continue;
        let env: { type?: string; payload?: Record<string, unknown> };
        try { env = JSON.parse(line); } catch { continue; }
        if (env.type === 'welcome') { connected = true; console.log('[wait] connected'); void procSample(); }
        else if (env.type === 'denied') { console.error('[wait] auth denied by server'); try { sock.close(); } catch { /* */ } }
        else if (env.type === 'collect' || env.type === 'update') collect(env.type);
        else if (env.type === 'config') {
          if (applyConfig(env.payload)) { console.log('[wait] config updated from server'); collect('config-applied'); }
          else console.log('[wait] config push ignored (no applicable fields)');
        }
        else if (env.type === 'rematch') { /* server-side only; nothing to do on the host */ }
        else if (env.type === 'live:on') { const ch = String(env.payload?.ch ?? ''); if (ch === 'logs' || ch === 'procs' || ch === 'exec') startFollow(ch); }
        else if (env.type === 'live:off') { const ch = String(env.payload?.ch ?? ''); if (ch === 'logs' || ch === 'procs' || ch === 'exec') stopFollow(ch); }
      }
    });
    sock.on('close', done);
    sock.on('error', () => { done(); }); // must resolve too — 'close' does NOT always follow 'error' (see done)
  });

  console.log(`[wait] control channel to ${url}`);
  while (!stopped) {
    await connectOnce();
    if (stopped) break;
    attempt++;
    const backoff = Math.min(30_000, 1000 * 2 ** Math.min(attempt, 5)) + Math.floor(Math.random() * 1000);
    await new Promise((r) => setTimeout(r, backoff));
  }
}
