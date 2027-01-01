'use server';

import { procKnownByKey } from '@/lib/procmon';
import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { randomUUID } from 'node:crypto';
import { disableTotp, enableTotp, getTotp, requireUser, reauthenticate, startTotpSecret, addUser as authAddUser, deleteUser as authDeleteUser, resetUserPassword as authResetPw, changeUserEmail as authChangeEmail, countUsers } from '@/lib/auth';
import { deletePasskey as authDeletePasskey, renamePasskey as authRenamePasskey } from '@/lib/webauthn';
import { verifyTotp } from '@/lib/totp';
import { pollPull, safePath, DEFAULT_AIDE_EXCLUDES } from '@/lib/pullssh';
import { RUNTIME_PRODUCT_LIST } from '@/lib/runtime';
import { recordEvent } from '@/lib/events';
import { q, q1 } from '@/lib/db';
import { sendMail } from '@/lib/mail';
import { randomToken, sha256hex } from '@/lib/secrets';
import { VEX_JUSTIFICATIONS } from '@/lib/vex';
import { validSystemUrl } from '@/lib/systemmeta';
import { parseTaskKey } from '@/lib/tasks';
import { encryptPassword, getMail, getPolicy, setSetting, getSetting, getIntegrations, type Integrations, type IntegrationKey, type MailSettings, type PolicySettings } from '@/lib/settings';
import { validateIntegration, type KeyCheck } from '@/lib/integrations';
import { parseAllowList } from '@/lib/ipallow';
import { RULES, matchLine } from '@/lib/rules';
import { invalidateRuleCache, getRuleOverrides, builtinDefaults } from '@/lib/ruleconfig';

export type Result = { ok?: string; error?: string; token?: string; id?: string };

export async function createEnrollToken(_: Result, fd: FormData): Promise<Result> {
  await requireUser();
  const token = `enr_${randomToken(24)}`;
  const hours = Math.min(24 * 30, Math.max(1, Number(fd.get('hours') ?? 24)));
  const uses = Math.min(1000, Math.max(1, Number(fd.get('uses') ?? 1)));
  await q("INSERT INTO enroll_tokens(token_hash, label, max_uses, expires_at) VALUES ($1,$2,$3, now() + ($4 || ' hours')::interval)", [
    sha256hex(token), String(fd.get('label') ?? '').slice(0, 100), uses, String(hours),
  ]);
  revalidatePath('/enroll');
  return { token };
}

export async function revokeEnrollToken(id: number): Promise<void> {
  await requireUser();
  await q('DELETE FROM enroll_tokens WHERE id=$1', [id]);
  revalidatePath('/enroll');
}

export async function saveMail(_: Result, fd: FormData): Promise<Result> {
  await requireUser();
  const cur = await getMail();
  const pw = String(fd.get('password') ?? '');
  const next: MailSettings = {
    enabled: fd.get('enabled') === 'on',
    host: String(fd.get('host') ?? '').trim(),
    port: Number(fd.get('port') ?? 587),
    secure: fd.get('secure') === 'on',
    user: String(fd.get('user') ?? '').trim(),
    passwordEnc: pw ? encryptPassword(pw.replace(/\s+/g, '')) : cur.passwordEnc, // Gmail shows app passwords with spaces
    from: String(fd.get('from') ?? '').trim(),
    to: String(fd.get('to') ?? '').trim(),
  };
  await setSetting('mail', next);
  if (fd.get('test') === '1') {
    try {
      await sendMail('[minisoc2] テストメール', 'minisoc2 からのテストメールです。メール通知は正しく届いています。', next);
      return { ok: `保存しました。${next.to} にテストメールを送りました。${next.enabled ? '' : '（「アラートをメールで送る」がオフなので、アラートはまだ送られません）'}` };
    } catch (e) {
      return { error: `保存しましたが、テストメールの送信に失敗しました：${e instanceof Error ? e.message : String(e)}` };
    }
  }
  revalidatePath('/settings');
  return { ok: '保存しました。' };
}

export async function savePolicy(_: Result, fd: FormData): Promise<Result> {
  await requireUser();
  const cur = await getPolicy();
  const num = (k: string, min: number, max: number, d: number) => {
    const n = Number(fd.get(k));
    return Number.isFinite(n) ? Math.min(max, Math.max(min, Math.round(n))) : d;
  };
  const lvl = (k: string, d: PolicySettings['screenLevel']) => { const v = String(fd.get(k)); return (['critical', 'high', 'medium', 'low'].includes(v) ? v : d) as PolicySettings['screenLevel']; };
  const next: PolicySettings = {
    screenLevel: lvl('screenLevel', cur.screenLevel),
    mailLevel: lvl('mailLevel', cur.mailLevel),
    watchAlwaysImmediate: fd.get('watchAlwaysImmediate') === 'on',
    notifyKev: fd.get('notifyKev') === 'on',
    staleHours: num('staleHours', 1, 24 * 30, cur.staleHours),
    fullRematchHour: num('fullRematchHour', 0, 23, cur.fullRematchHour),
    logRetentionDays: num('logRetentionDays', 1, 3650, cur.logRetentionDays),
    diskGuardPercent: num('diskGuardPercent', 50, 99, cur.diskGuardPercent),
    diskUsageAlertPercent: num('diskUsageAlertPercent', 50, 99, cur.diskUsageAlertPercent ?? 90),
    digestHour: num('digestHour', -1, 23, cur.digestHour ?? 8),
    ignoreIps: [], // deprecated — migrated into trustedIps
    trustedIps: fd.get('trustedSection') === '1'
      ? (() => {
          const cidrs = fd.getAll('trustedCidr').map(String);
          const labels = fd.getAll('trustedLabel').map(String);
          const out: { cidr: string; label: string }[] = [];
          for (let i = 0; i < cidrs.length; i++) {
            const c = parseAllowList(cidrs[i]).ok[0]; // validate as IP/CIDR
            if (c) out.push({ cidr: c, label: labels[i]?.trim().slice(0, 40) ?? '' });
          }
          return out.slice(0, 200);
        })()
      : (cur.trustedIps ?? []),
    osvCacheHours: num('osvCacheHours', 1, 168, cur.osvCacheHours),
    defaultAllowedIps: parseAllowList(String(fd.get('defaultAllowedIps') ?? '')).ok.slice(0, 200),
    // Web-analytics thresholds: no form fields yet, preserved from current (defaults in DEFAULT_POLICY).
    webReqFloor: cur.webReqFloor, web4xxFloor: cur.web4xxFloor, web5xxFloor: cur.web5xxFloor,
    webSpikeMult: cur.webSpikeMult, webTransferMB: cur.webTransferMB, fail2banBanFloor: cur.fail2banBanFloor,
    certExpiryDays: num('certExpiryDays', 1, 365, cur.certExpiryDays ?? 7),
    aideFileMax: num('aideFileMax', 100, 200000, cur.aideFileMax ?? 8000),
    pullTimeoutSec: num('pullTimeoutSec', 30, 1800, cur.pullTimeoutSec ?? 180),
    maintenanceWindowMin: num('maintenanceWindowMin', 0, 1440, cur.maintenanceWindowMin ?? 60),
    logSpikeIgnoreSources: String(fd.get('logSpikeIgnoreSources') ?? '').split(/[\n,]/).map((s) => s.trim()).filter(Boolean).slice(0, 100),
    // サーバーソフトの監視対象（opt-out）。section マーカーがある時だけ更新し、他の保存で消さない。
    runtimeDisabled: fd.get('runtimeSection') === '1'
      ? (() => { const on = new Set(fd.getAll('runtimeEnabled').map(String)); return RUNTIME_PRODUCT_LIST.map((p) => p.product).filter((p) => !on.has(p)); })()
      : (cur.runtimeDisabled ?? []),
  };
  await setSetting('policy', next);
  revalidatePath('/settings');
  const bad = parseAllowList(String(fd.get('defaultAllowedIps') ?? '')).bad;
  return { ok: bad.length ? `保存しました。無効な許可IPは無視しました：${bad.slice(0, 5).join(', ')}` : '保存しました。' };
}

// Per-rule tuning for the built-in log rules. Writes a rule_config row only when a rule differs from its
// code default (a row equal to the default is removed, keeping "empty table == stock behaviour"). Takes
// effect immediately: the local cache is dropped and other processes are told to reload via pg_notify.
export async function saveRules(_: Result, fd: FormData): Promise<Result> {
  await requireUser();
  const SEVS = new Set(['critical', 'high', 'medium', 'low', 'info']);
  const NOTIFY = new Set(['web', 'mail', 'off']);
  for (const r of RULES) {
    const d = builtinDefaults(r.id)!;
    const enabled = fd.get(`enabled_${r.id}`) === 'on';
    let sev = String(fd.get(`sev_${r.id}`) ?? d.severity); if (!SEVS.has(sev)) sev = d.severity;
    let notify = String(fd.get(`notify_${r.id}`) ?? d.notify); if (!NOTIFY.has(notify)) notify = d.notify;
    const tcRaw = fd.get(`tc_${r.id}`); const wmRaw = fd.get(`wm_${r.id}`);
    const tc = d.mode === 'threshold' && tcRaw != null && String(tcRaw) !== '' ? Math.max(1, Math.round(Number(tcRaw) || 0)) : d.thresholdCount;
    const wm = d.mode === 'threshold' && wmRaw != null && String(wmRaw) !== '' ? Math.max(1, Math.round(Number(wmRaw) || 0)) : d.windowMin;
    const isDefault = enabled && sev === d.severity && notify === d.notify && tc === d.thresholdCount && wm === d.windowMin;
    if (isDefault) {
      await q('DELETE FROM rule_config WHERE id=$1 AND is_builtin', [r.id]);
    } else {
      await q(
        `INSERT INTO rule_config(id, is_builtin, enabled, title, category, severity, threshold_count, window_min, notify, updated_at)
         VALUES ($1, true, $2, $3, $4, $5, $6, $7, $8, now())
         ON CONFLICT (id) DO UPDATE SET enabled=EXCLUDED.enabled, severity=EXCLUDED.severity, threshold_count=EXCLUDED.threshold_count, window_min=EXCLUDED.window_min, notify=EXCLUDED.notify, updated_at=now()`,
        [r.id, enabled, r.title, d.category, sev, tc, wm, notify],
      );
    }
  }
  invalidateRuleCache();
  try { await q("SELECT pg_notify('rules_changed', '1')"); } catch { /* best effort; the 15s TTL still refreshes */ }
  revalidatePath('/settings');
  return { ok: 'ルールを保存しました（即時反映）。' };
}

// Test which built-in rules a sample log line would trigger (uses the real matcher). Honours current
// enable/disable so the result reflects live behaviour.
export async function testLogLine(_: Result, fd: FormData): Promise<Result> {
  await requireUser();
  const source = String(fd.get('source') ?? '').slice(0, 200);
  const message = String(fd.get('message') ?? '').slice(0, 4000);
  if (!message) return { error: 'テストするログ行を入力してください。' };
  const overrides = await getRuleOverrides();
  const disabled = new Set<string>();
  for (const [id, o] of overrides) if (!o.enabled) disabled.add(id);
  const hits = matchLine(source || 'journal:test', message, new Date(), disabled);
  if (!hits.length) return { ok: 'どのルールにも一致しませんでした。' };
  const titles = hits.map((h) => h.rule.title).join(' / ');
  return { ok: `一致：${titles}` };
}

// Third-party API keys: a non-empty value sets (encrypts) the key; an empty value keeps the current one
// (so the masked form never wipes a saved key); the per-key 「削除」 checkbox removes it (→ falls back to env).
export async function saveIntegrations(fd: FormData): Promise<void> {
  await requireUser();
  const next: Integrations = { ...(await getIntegrations()) };
  for (const k of ['wordfence', 'wpscan', 'nvd', 'github'] as IntegrationKey[]) {
    if (fd.get(`${k}_clear`) === 'on') { delete next[k]; continue; }
    const v = String(fd.get(k) ?? '').trim();
    if (v) next[k] = encryptPassword(v);
  }
  await setSetting('integrations', next);
  await opsEvent('APIキー（連携）設定を更新');
  revalidatePath('/settings');
  redirect('/settings?tab=integrations&intg=saved');
}

// Validate one key (or all) against its provider and persist the result so the settings screen can show it.
export async function testIntegrationAction(fd: FormData): Promise<void> {
  await requireUser();
  const name = String(fd.get('name') ?? '');
  const keys: IntegrationKey[] = name === 'all' ? ['wordfence', 'wpscan', 'nvd', 'github'] : (['wordfence', 'wpscan', 'nvd', 'github'] as IntegrationKey[]).filter((k) => k === name);
  if (!keys.length) return;
  const checks = { ...(await getSetting<Record<string, KeyCheck>>('integration_checks', {})) };
  // Single-key test may carry a just-typed value (validate before saving); 'all' uses the effective keys.
  for (const k of keys) checks[k] = await validateIntegration(k, name === 'all' ? undefined : String(fd.get(k) ?? ''));
  await setSetting('integration_checks', checks);
  revalidatePath('/settings');
  redirect('/settings?tab=integrations&intg=tested');
}

// --- Pull-type (read-only SSH) hosts ---
export async function addPullHost(_: Result, fd: FormData): Promise<Result> {
  await requireUser();
  const str = (k: string, max = 300) => String(fd.get(k) ?? '').trim().slice(0, max);
  const name = str('name', 200) || str('sshHost', 200);
  const sshHost = str('sshHost', 200);
  const sshUser = str('sshUser', 64);
  const port = Math.min(65535, Math.max(1, Number(fd.get('sshPort') ?? 22) || 22));
  const auth = str('auth') === 'password' ? 'password' : 'key';
  const secret = String(fd.get('secret') ?? '');
  const passphrase = auth === 'key' ? String(fd.get('passphrase') ?? '') : '';
  const lines = (k: string) => String(fd.get(k) ?? '').split(/[\n,]/).map((s) => s.trim()).filter(Boolean).slice(0, 100);
  const scanPaths = lines('scanPaths');
  const logGlobs = lines('logGlobs');
  if (!sshHost || !sshUser || !secret) return { error: 'SSHホスト・ユーザー・鍵またはパスワードは必須です。' };
  for (const p of [...scanPaths, ...logGlobs]) if (!safePath(p)) return { error: `使用できない文字を含むパスがあります：${p}` };
  const id = randomUUID();
  await q("INSERT INTO hosts(id, name, hostname, token_hash, kind, platform, os_id) VALUES ($1,$2,$3,$4,'pull','linux','')", [id, name, sshHost, sha256hex(randomToken())]);
  await q(
    `INSERT INTO pull_targets(host_id, ssh_host, ssh_port, ssh_user, auth, secret_enc, passphrase_enc, scan_paths, log_globs, aide_excludes)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [id, sshHost, port, sshUser, auth, encryptPassword(secret), passphrase ? encryptPassword(passphrase) : '', scanPaths, logGlobs, DEFAULT_AIDE_EXCLUDES],
  );
  await opsEvent(`プル型ホスト「${name}」を登録（${sshUser}@${sshHost}）`, id);
  // Register only; the client then runs the connection test with live progress via the SSE endpoint
  // (/api/pull/[id]/test). This avoids a long blocking request and lets the UI show where it stops.
  return { ok: '登録しました。接続テストを開始します。', id };
}

export async function savePullAide(fd: FormData): Promise<void> {
  await requireUser();
  const id = String(fd.get('id'));
  if (!/^[0-9a-f-]{36}$/.test(id)) return;
  const lines = (k: string) => String(fd.get(k) ?? '').split(/[\n,]/).map((s) => s.trim()).filter(Boolean).filter(safePath).slice(0, 100);
  await q('UPDATE pull_targets SET aide_paths=$2, aide_excludes=$3 WHERE host_id=$1', [id, lines('aidePaths'), lines('aideExcludes')]);
  await opsEvent('プル型ホストの改ざん監視ディレクトリ設定を更新', id);
  revalidatePath(`/hosts/${id}`);
}

// Queue an on-demand collection for a push host; its next check-in (within a few minutes) runs it.
// Push an agent config change to a host over the control channel (or on its next reconnect). Only the
// non-credential, non-exec fields are accepted; the agent applies them to its local config and
// re-collects. Solves "a config change can't reach already-installed hosts" without touching them.
export async function pushAgentConfig(fd: FormData): Promise<void> {
  await requireUser();
  const id = String(fd.get('id'));
  if (!/^[0-9a-f-]{36}$/.test(id)) return;
  const list = (k: string): string[] | undefined => {
    const v = fd.get(k);
    if (v == null) return undefined;
    const arr = String(v).split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
    return arr.length ? arr : undefined; // empty field = leave this setting unchanged (never blank it out)
  };
  const onoff = (k: string): boolean | undefined => {
    const v = fd.get(k);
    return v == null ? undefined : String(v) === 'on';
  };
  // SECURITY: only reductive / safe fields are pushable. Fields that expand read scope or read file
  // contents (logFiles, scanPaths, aidePaths, useSudo) are deliberately excluded here AND rejected by
  // the agent, so a compromised server can never turn config push into a file-exfiltration channel.
  const cfg: Record<string, unknown> = {};
  for (const k of ['skipDirs', 'aideExcludes'] as const) {
    const v = list(k);
    if (v) cfg[k] = v;
  }
  for (const k of ['journal', 'aide', 'autoUpdate'] as const) {
    const v = onoff(k);
    if (v !== undefined) cfg[k] = v;
  }
  if (Object.keys(cfg).length === 0) return;
  await q('UPDATE hosts SET desired_config=$2, config_pending=true WHERE id=$1 AND kind<>\'pull\'', [id, JSON.stringify(cfg)]);
  await q('SELECT pg_notify($1, $2)', ['agent_cmd', `${id}:config`]);
  await opsEvent('エージェント設定を配布（接続中なら即時・未接続は次回接続時）', id);
  revalidatePath(`/hosts/${id}`);
}

// Apply the FULL agent collection config from the dashboard — including scope-expanding fields
// (scanPaths / aidePaths / logFiles) and the collection interval — and push it to the agent. Because these
// can make the agent read new files, this is gated behind operator RE-AUTHENTICATION (password + 2FA). An
// empty text field leaves that setting unchanged (it never blanks a setting out).
export async function applyAgentConfig(fd: FormData): Promise<{ ok?: true; error?: string }> {
  const u = await requireUser();
  const id = String(fd.get('id'));
  if (!/^[0-9a-f-]{36}$/.test(id)) return { error: '不正なホストです。' };
  const ra = await reauthenticate(String(fd.get('reauthPassword') ?? ''), String(fd.get('reauthTotp') ?? ''));
  if (!ra.ok) return { error: ra.error };
  const list = (k: string): string[] | undefined => {
    const v = fd.get(k);
    if (v == null) return undefined;
    const arr = String(v).split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
    return arr.length ? arr : undefined; // empty field = leave this setting unchanged
  };
  const onoff = (k: string): boolean | undefined => {
    const v = fd.get(k);
    return v == null ? undefined : String(v) === 'on';
  };
  const cfg: Record<string, unknown> = {};
  for (const k of ['scanPaths', 'skipDirs', 'aidePaths', 'aideExcludes', 'logFiles'] as const) {
    const v = list(k);
    if (v) cfg[k] = v;
  }
  for (const k of ['journal', 'aide', 'autoUpdate'] as const) {
    const v = onoff(k);
    if (v !== undefined) cfg[k] = v;
  }
  const iv = Number(fd.get('intervalHours'));
  if (Number.isFinite(iv) && iv >= 1 && iv <= 168) cfg.intervalHours = Math.round(iv);
  if (Object.keys(cfg).length === 0) return { error: '変更する項目がありません（空欄は変更なし）。' };
  await q('UPDATE hosts SET desired_config=$2, config_pending=true WHERE id=$1 AND kind<>\'pull\'', [id, JSON.stringify(cfg)]);
  await q('SELECT pg_notify($1, $2)', ['agent_cmd', `${id}:config`]);
  await opsEvent(`エージェント設定を配布（再認証済み・${u.email}）：${Object.keys(cfg).join(', ')}`, id);
  revalidatePath(`/hosts/${id}`);
  return { ok: true };
}

// Fleet-wide: ask every agent host to collect now (real time where the channel is live, otherwise on
// the next check-in). Pull hosts are polled on their own schedule and are left alone.
export async function collectAllHosts(): Promise<{ n: number }> {
  await requireUser();
  const hosts = await q<{ id: string }>("UPDATE hosts SET collect_requested=true WHERE kind<>'pull' AND NOT disabled RETURNING id");
  for (const h of hosts) await q('SELECT pg_notify($1, $2)', ['agent_cmd', `${h.id}:collect`]);
  await opsEvent(`全エージェントホストに収集を要求（${hosts.length}台）`);
  revalidatePath('/hosts');
  return { n: hosts.length };
}

// Fleet-wide: re-evaluate every active host against the current feeds/scores using already-collected
// inventory (no host contact). Useful right after a new CVE or KEV update.
export async function rematchAllHosts(): Promise<{ n: number }> {
  await requireUser();
  const r = await q<{ id: string }>('UPDATE hosts SET needs_match=true WHERE NOT disabled AND baseline_done RETURNING id');
  await opsEvent(`全ホストの再照合を予約（${r.length}台）`);
  revalidatePath('/hosts');
  return { n: r.length };
}

// One-click fleet refresh: request a fresh collection from every agent host (new inventory auto-rematches on
// ingest) AND schedule a re-match of every host (covers pull hosts and feed-only changes with no new data).
// Combines 今すぐ収集＋再照合, which had no useful reason to be separate buttons.
export async function refreshAllHosts(): Promise<{ collected: number; rematched: number }> {
  await requireUser();
  const hosts = await q<{ id: string }>("UPDATE hosts SET collect_requested=true WHERE kind<>'pull' AND NOT disabled RETURNING id");
  for (const h of hosts) await q('SELECT pg_notify($1, $2)', ['agent_cmd', `${h.id}:collect`]);
  const r = await q<{ id: string }>('UPDATE hosts SET needs_match=true WHERE NOT disabled AND baseline_done RETURNING id');
  await opsEvent(`全ホストを更新：収集要求 ${hosts.length}台・再照合 ${r.length}台`);
  revalidatePath('/hosts');
  return { collected: hosts.length, rematched: r.length };
}

// Push a "self-update now" to a connected host: the agent fetches the latest signed build and runs it
// (ed25519-verified, same as the scheduled path). Offline hosts update on their next hourly run anyway.
export async function pushUpdate(fd: FormData): Promise<void> {
  await requireUser();
  const id = String(fd.get('id'));
  if (!/^[0-9a-f-]{36}$/.test(id)) return;
  await q('SELECT pg_notify($1, $2)', ['agent_cmd', `${id}:update`]);
  await opsEvent('最新エージェントへの更新を指示（接続中のみ即時）', id);
  revalidatePath(`/hosts/${id}`);
}

export async function requestCollect(fd: FormData): Promise<void> {
  await requireUser();
  const id = String(fd.get('id'));
  if (!/^[0-9a-f-]{36}$/.test(id)) return;
  await q("UPDATE hosts SET collect_requested=true WHERE id=$1 AND kind<>'pull'", [id]);
  // If the host holds a live control socket, this reaches it in real time; the flag above is the
  // fallback for hosts that are offline right now (picked up on the next check-in).
  await q('SELECT pg_notify($1, $2)', ['agent_cmd', `${id}:collect`]);
  await opsEvent('今すぐ収集を要求（接続中なら即時・未接続は次回チェックイン）', id);
  revalidatePath(`/hosts/${id}`);
}

export async function pollPullNow(fd: FormData): Promise<void> {
  await requireUser();
  const id = String(fd.get('id'));
  if (!/^[0-9a-f-]{36}$/.test(id)) return;
  const r = await pollPull(id);
  await opsEvent(`プル型ホストを即時収集：${r.ok ? `パッケージ${r.packages}・ログ${r.logs}行` : `失敗（${r.error}）`}`, id);
  revalidatePath(`/hosts/${id}`);
}

// Toggle "split into sub-projects" on a registered system. When on, the next collection surfaces each
// top-level project directory under it as its own candidate (未登録の候補) so it can be registered and
// evaluated separately. Surfacing happens at ingest, so request a fresh collection; attribution only moves
// once a sub-project is actually registered (the longest registered root wins).
export async function toggleSystemSplit(fd: FormData): Promise<void> {
  await requireUser();
  const id = Number(fd.get('id'));
  const on = fd.get('split') === '1';
  if (!Number.isFinite(id)) return;
  const r = await q<{ host_id: string; name: string; kind: string }>(
    "UPDATE systems s SET split=$2 FROM hosts h WHERE s.id=$1 AND s.host_id=h.id AND s.origin='manual' AND s.root<>'__os__' RETURNING s.host_id, s.name, h.kind", [id, on]);
  if (r[0]) {
    if (r[0].kind !== 'pull') { await q('UPDATE hosts SET collect_requested=true WHERE id=$1', [r[0].host_id]); await q('SELECT pg_notify($1, $2)', ['agent_cmd', `${r[0].host_id}:collect`]); }
    await opsEvent(`プロジェクト「${r[0].name}」のサブプロジェクト分割を${on ? '有効化' : '無効化'}`, r[0].host_id);
    revalidatePath(`/systems/${id}`);
    revalidatePath(`/systems/${id}/settings`);
    revalidatePath('/findings');
  }
}

// --- Admin two-factor (TOTP) ---
export async function startTotp(fd?: FormData): Promise<void> {
  const u = await requireUser();
  // Re-enrolling (generating a new secret) disables the current factor and replaces the key. If 2FA is
  // already enabled, require a valid current code first — otherwise an open/hijacked session (or a direct
  // POST to this action, bypassing the UI) could silently drop 2FA without knowing the current code,
  // defeating the code requirement on disableTotp2fa. First-time enrollment (not yet enabled) needs no code.
  const { enabled, secret } = await getTotp(u.id);
  if (enabled && secret) {
    const code = String(fd?.get('code') ?? '').trim();
    if (!verifyTotp(secret, code)) redirect('/settings?totp=bad');
  }
  await startTotpSecret(u.id);
  revalidatePath('/settings');
  redirect('/settings?totp=setup');
}

export async function confirmTotp(fd: FormData): Promise<void> {
  const u = await requireUser();
  const code = String(fd.get('code') ?? '').trim();
  const { secret } = await getTotp(u.id);
  if (secret && verifyTotp(secret, code)) {
    await enableTotp(u.id);
    await opsEvent('2段階認証を有効化');
    redirect('/settings?totp=done');
  }
  redirect('/settings?totp=bad');
}

export async function disableTotp2fa(fd: FormData): Promise<void> {
  const u = await requireUser();
  // require a current valid code to turn it off (prevents an open session from silently disabling it)
  const code = String(fd.get('code') ?? '').trim();
  const { enabled, secret } = await getTotp(u.id);
  if (enabled && secret && !verifyTotp(secret, code)) {
    redirect('/settings?totp=bad');
  }
  await disableTotp(u.id);
  await opsEvent('2段階認証を無効化');
  redirect('/settings?totp=off');
}

export async function setAlertStatus(ids: string[], status: 'open' | 'ack' | 'resolved'): Promise<void> {
  await requireUser();
  await q('UPDATE alerts SET status=$2 WHERE id = ANY($1::bigint[])', [ids, status]);
  revalidatePath('/alerts');
  revalidatePath('/incidents');
}

export async function alertFormAction(fd: FormData): Promise<void> {
  const ids = fd.getAll('id').map(String);
  const status = String(fd.get('status')) as 'open' | 'ack' | 'resolved';
  if (ids.length && ['open', 'ack', 'resolved'].includes(status)) await setAlertStatus(ids, status);
}

export async function ackAllOpen(): Promise<void> {
  await requireUser();
  await q("UPDATE alerts SET status='ack' WHERE status='open'");
  revalidatePath('/alerts');
}

// Log-threat "benign confirmed" (the log equivalent of a finding VEX): record that this threat topic on
// this host is benign, so the daily job downgrades every future recurrence to digest-only. topic is the
// alert's dedupe stem without the trailing date (e.g. web:<hostid>:<vhost>:recon).
export async function reviewLogThreatBenign(fd: FormData): Promise<void> {
  await requireUser();
  const id = String(fd.get('id') ?? '');
  const hostId = String(fd.get('hostId') ?? '');
  const topic = String(fd.get('topic') ?? '').slice(0, 300);
  const note = String(fd.get('note') ?? '').slice(0, 500);
  if (!/^[0-9a-f-]{36}$/.test(hostId) || !topic) return;
  await q(
    `INSERT INTO log_threat_review(host_id, topic, note) VALUES ($1,$2,$3)
     ON CONFLICT (host_id, topic) DO UPDATE SET note=EXCLUDED.note, reviewed_at=now()`,
    [hostId, topic, note],
  );
  if (id) await setAlertStatus([id], 'ack'); // close the current instance
  revalidatePath('/logs');
}

// Undo a benign review (re-arm full alerting for the topic).
export async function unreviewLogThreat(fd: FormData): Promise<void> {
  await requireUser();
  const hostId = String(fd.get('hostId') ?? '');
  const topic = String(fd.get('topic') ?? '');
  if (!/^[0-9a-f-]{36}$/.test(hostId) || !topic) return;
  await q('DELETE FROM log_threat_review WHERE host_id=$1 AND topic=$2', [hostId, topic]);
  revalidatePath('/logs');
}

// Accept a crypto finding ("今後は通知しない"): record its dedupe stem (minus the date) so the daily crypto
// scan stops re-raising it, and ack the current open instance(s). Reversible via unsuppressCrypto.
export async function suppressCryptoAlert(fd: FormData): Promise<void> {
  await requireUser();
  const id = String(fd.get('id') ?? '');
  if (!/^\d+$/.test(id)) return;
  const a = await q1<{ host_id: string | null; title: string; dedupe_key: string }>(
    "SELECT host_id, title, dedupe_key FROM alerts WHERE id=$1 AND kind='crypto'", [id]);
  if (!a) return;
  const stem = a.dedupe_key.replace(/:\d{4}-\d{2}-\d{2}$/, ''); // crypto:<host>:<key>:<rule>
  await q(
    `INSERT INTO crypto_ack(suppress_key, host_id, label) VALUES ($1,$2,$3)
     ON CONFLICT (suppress_key) DO UPDATE SET label=EXCLUDED.label, created_at=now()`,
    [stem, a.host_id, a.title.replace(/^\[[^\]]+\]\s*/, '').slice(0, 300)]);
  // close every open instance of this exact finding (today's + any lingering earlier day)
  await q("UPDATE alerts SET status='ack' WHERE kind='crypto' AND status='open' AND dedupe_key LIKE $1", [`${stem}:%`]);
  revalidatePath('/crypto');
  revalidatePath('/alerts');
}

// Re-arm alerting for a previously accepted crypto finding.
export async function unsuppressCrypto(fd: FormData): Promise<void> {
  await requireUser();
  const key = String(fd.get('key') ?? '');
  if (!key.startsWith('crypto:')) return;
  await q('DELETE FROM crypto_ack WHERE suppress_key=$1', [key]);
  revalidatePath('/crypto');
}

// Accept a suspicious-process / execution-drift finding ("今後は通知しない（承知）"): record its pid- and
// day-independent stem so the scans stop raising it, and close every open instance. Covers both the
// procscan rules (proc:<host>:<rule>:<id>:<date>) and drift (drift:<host>:<exe>, no date).
const PROC_RULES = ['reverse-shell', 'miner', 'exec-from-tmp', 'deleted-exe', 'cpu-pegged', 'mem-leak'];
export async function suppressProcAlert(fd: FormData): Promise<void> {
  const u = await requireUser();
  const id = String(fd.get('id') ?? '');
  if (!/^\d+$/.test(id)) return;
  const a = await q1<{ host_id: string | null; title: string; detail: string | null; dedupe_key: string }>(
    "SELECT host_id, title, detail, dedupe_key FROM alerts WHERE id=$1 AND kind='proc'", [id]);
  if (!a || !a.host_id) return;
  // Re-derive the pid-/day-independent stem the scans use, so suppression works on BOTH the new identity-based
  // keys (proc:<host>:<rule>:<identity>:<date>) and any older pid-based ones still open.
  let stem: string; let rule = ''; let identity = '';
  if (a.dedupe_key.startsWith('drift:')) {
    stem = a.dedupe_key.replace(/:\d{4}-\d{2}-\d{2}$/, ''); // drift:<host>:<exe> (no date)
    identity = stem.replace(/^drift:[0-9a-f-]+:/, '');
  } else {
    rule = PROC_RULES.find((r) => a.dedupe_key.includes(`:${r}`)) ?? '';
    const exe = (a.detail?.match(/｜exe\s+([^\n｜]+)/)?.[1] ?? '').trim();
    const cmdTok = (a.title.match(/：\s*(\S+?)\s*（pid/)?.[1] ?? '').trim();
    identity = (exe && exe !== '(不明)' ? exe : cmdTok).slice(0, 200);
    stem = `proc:${a.host_id}:${rule}:${identity}`;
  }
  if (!identity) return;
  await q(
    `INSERT INTO proc_ack(suppress_key, host_id, label, created_by) VALUES ($1,$2,$3,$4)
     ON CONFLICT (suppress_key) DO UPDATE SET label=EXCLUDED.label, created_at=now()`,
    [stem, a.host_id, a.title.replace(/^\[[^\]]+\]\s*/, '').slice(0, 300), u.email]);
  // Close every open instance of this finding — the new stem, plus older pid-based rows for the same host +
  // rule + identity (matched via detail/title), so a lingering daily re-fire is cleared too.
  if (a.dedupe_key.startsWith('drift:')) {
    await q("UPDATE alerts SET status='ack' WHERE kind='proc' AND status='open' AND dedupe_key=$1", [stem]);
  } else {
    await q(
      `UPDATE alerts SET status='ack' WHERE kind='proc' AND status='open' AND host_id=$1
         AND dedupe_key LIKE $2 AND (dedupe_key LIKE $3 OR detail LIKE $4 OR title LIKE $5)`,
      [a.host_id, `%:${rule}%`, `${stem}:%`, `%exe ${identity}%`, `%${identity}%`]);
  }
  revalidatePath('/processes');
  revalidatePath('/alerts');
}

// Re-arm alerting for a previously accepted process finding.
export async function unsuppressProc(fd: FormData): Promise<void> {
  await requireUser();
  const key = String(fd.get('key') ?? '');
  if (!/^(proc|drift):/.test(key)) return;
  await q('DELETE FROM proc_ack WHERE suppress_key=$1', [key]);
  revalidatePath('/processes');
}

// VEX-style suppression: the finding stays recorded with a justification.
export async function suppressFinding(fd: FormData): Promise<void> {
  await requireUser();
  const id = String(fd.get('id'));
  const reason = String(fd.get('reason'));
  if (fd.get('undo') === '1') {
    await q("UPDATE findings SET status='open', suppress_reason=NULL, suppress_note=NULL, suppressed_at=NULL WHERE id=$1 AND status='suppressed'", [id]);
    await opsEvent(`脆弱性を未対応に戻しました（#${id}）`);
  } else if ((VEX_JUSTIFICATIONS as readonly string[]).includes(reason)) {
    const r = await q<{ vuln_id: string; pkg: string; host_id: string }>("UPDATE findings SET status='suppressed', suppress_reason=$2, suppress_note=$3, suppressed_at=now() WHERE id=$1 RETURNING vuln_id, pkg, host_id", [id, reason, String(fd.get('note') ?? '').slice(0, 1000)]);
    if (r[0]) await opsEvent(`${r[0].vuln_id}（${r[0].pkg}）を「影響なし」と判断（${reason}）`, r[0].host_id);
  }
  revalidatePath('/findings'); revalidatePath('/findings/list');
  const back = String(fd.get('back') ?? '');
  if (/^\/[A-Za-z0-9/_-]+$/.test(back)) revalidatePath(back);
}

// Bulk per-system VEX: mark several findings "not affected" FOR ONE SYSTEM at once. Stored in
// finding_vex, so a package shared by other systems stays a finding there — matching removes only the
// judged system from each finding's systems[]. One justification for the whole checkbox selection.
export async function suppressSelected(ids: string[], reason: string, note: string, systemRoot: string, back: string): Promise<{ n: number }> {
  const u = await requireUser();
  const clean = (ids || []).filter((x) => /^\d+$/.test(String(x)));
  if (!clean.length || !systemRoot || !(VEX_JUSTIFICATIONS as readonly string[]).includes(reason)) return { n: 0 };
  const rows = await q<{ host_id: string; vuln_id: string; ecosystem: string; pkg: string }>(
    'SELECT host_id, vuln_id, ecosystem, pkg FROM findings WHERE id = ANY($1::bigint[])', [clean]);
  let host = '';
  for (const r of rows) {
    host = r.host_id;
    await q(
      `INSERT INTO finding_vex(host_id, system_root, vuln_id, ecosystem, pkg, reason, note, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       ON CONFLICT (host_id, system_root, vuln_id, ecosystem, pkg)
       DO UPDATE SET reason=EXCLUDED.reason, note=EXCLUDED.note, created_by=EXCLUDED.created_by, created_at=now()`,
      [r.host_id, systemRoot, r.vuln_id, r.ecosystem, r.pkg, reason, String(note ?? '').slice(0, 1000), u.email]);
  }
  if (host) {
    await q('UPDATE hosts SET needs_match=true WHERE id=$1', [host]); // re-match drops the system from these findings
    await opsEvent(`${rows.length}件を「影響なし」と判断（${reason}・${systemRoot.replace(/^.*\//, '') || systemRoot}）`, host);
  }
  revalidatePath('/findings'); revalidatePath('/findings/list');
  if (/^\/[A-Za-z0-9/_-]+$/.test(back)) revalidatePath(back);
  return { n: rows.length };
}

// CVE-centric bulk per-system VEX: mark ONE CVE "not affected" across SEVERAL projects (systems) at once —
// the cross-project counterpart of suppressSelected. Writes finding_vex for each selected system of the same
// (host, vuln, pkg); re-matching then drops those systems from the finding, so only the judged projects stop
// counting while the rest stay critical.
export async function suppressCveSystems(hostId: string, vulnId: string, ecosystem: string, pkg: string, systemRoots: string[], reason: string, note: string): Promise<{ n: number }> {
  const u = await requireUser();
  const roots = (systemRoots || []).filter((r) => typeof r === 'string' && r && r.length < 500);
  if (!/^[0-9a-f-]{36}$/.test(hostId) || !vulnId || !pkg || !roots.length || !(VEX_JUSTIFICATIONS as readonly string[]).includes(reason)) return { n: 0 };
  for (const root of roots) {
    await q(
      `INSERT INTO finding_vex(host_id, system_root, vuln_id, ecosystem, pkg, reason, note, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       ON CONFLICT (host_id, system_root, vuln_id, ecosystem, pkg)
       DO UPDATE SET reason=EXCLUDED.reason, note=EXCLUDED.note, created_by=EXCLUDED.created_by, created_at=now()`,
      [hostId, root, vulnId, ecosystem, pkg, reason, String(note ?? '').slice(0, 1000), u.email]);
  }
  await q('UPDATE hosts SET needs_match=true WHERE id=$1', [hostId]);
  await opsEvent(`${vulnId}（${pkg}）を ${roots.length} プロジェクトで「影響なし」と判断（${reason}）`, hostId);
  revalidatePath(`/cve/${vulnId}`);
  revalidatePath('/findings'); revalidatePath('/findings/list'); revalidatePath('/hosts');
  return { n: roots.length };
}

// Undo a per-system VEX judgment (the "re-evaluate" button). Re-matching restores the system.
export async function unsuppressVex(fd: FormData): Promise<void> {
  await requireUser();
  const id = String(fd.get('id'));
  if (!/^\d+$/.test(id)) return;
  const r = await q<{ host_id: string; vuln_id: string }>('DELETE FROM finding_vex WHERE id=$1 RETURNING host_id, vuln_id', [id]);
  if (r[0]) {
    await q('UPDATE hosts SET needs_match=true WHERE id=$1', [r[0].host_id]);
    await opsEvent(`「影響なし」を取り消し（${r[0].vuln_id}）`, r[0].host_id);
  }
  const back = String(fd.get('back') ?? '');
  if (/^\/[A-Za-z0-9/_-]+$/.test(back)) revalidatePath(back);
}

export async function addWatch(_: Result, fd: FormData): Promise<Result> {
  await requireUser();
  const cve = String(fd.get('cve') ?? '').trim().toUpperCase();
  if (!/^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+)$/i.test(cve)) return { error: 'CVE-2026-12345 のような形式で入力してください。' };
  await q("INSERT INTO watch_cves(cve, note) VALUES ($1,$2) ON CONFLICT (cve) DO UPDATE SET note=EXCLUDED.note, status='watching', archived_at=NULL, resolved_at=NULL", [cve, String(fd.get('note') ?? '').slice(0, 500)]);
  await q('UPDATE hosts SET needs_match=true WHERE NOT disabled');
  await opsEvent(`${cve} を CVE監視に追加`);
  revalidatePath('/watch');
  return { ok: `${cve} の監視を始めました。1分以内に全ホストを再照合します。` };
}

export async function removeWatch(fd: FormData): Promise<void> {
  await requireUser();
  const cve = String(fd.get('cve'));
  const op = String(fd.get('op') ?? 'delete');
  if (op === 'archive') {
    // Retire: keep the row for history but stop all matching + external lookups.
    await q("UPDATE watch_cves SET status='archived', archived_at=now() WHERE cve=$1", [cve]);
    await opsEvent(`${cve} の監視をアーカイブ（履歴は保持）`);
  } else if (op === 'unarchive') {
    await q("UPDATE watch_cves SET status='watching', archived_at=NULL, resolved_at=NULL WHERE cve=$1", [cve]);
    await q('UPDATE hosts SET needs_match=true WHERE NOT disabled');
    await opsEvent(`${cve} の監視を再開`);
  } else {
    await q('DELETE FROM watch_cves WHERE cve=$1', [cve]);
    await opsEvent(`${cve} を CVE監視から削除`);
  }
  revalidatePath('/watch');
}

export async function hostAction(fd: FormData): Promise<void> {
  await requireUser();
  const id = String(fd.get('id'));
  const op = String(fd.get('op'));
  if (op === 'rename') await q('UPDATE hosts SET name=$2 WHERE id=$1', [id, String(fd.get('name') ?? '').slice(0, 200) || 'unnamed']);
  if (op === 'allowips') {
    const ips = parseAllowList(String(fd.get('allowedIps') ?? '')).ok.slice(0, 200);
    await q('UPDATE hosts SET allowed_ips=$2 WHERE id=$1', [id, ips]);
    await opsEvent(`ホストの許可IPを更新（${ips.length ? ips.length + '件' : '制限なし'}）`, id);
  }
  if (op === 'allowip') {
    // one-click: append a single observed source IP to the host's allow list
    const { ok } = parseAllowList(String(fd.get('ip') ?? ''));
    if (ok.length) {
      const cur = (await q1<{ allowed_ips: string[] }>('SELECT allowed_ips FROM hosts WHERE id=$1', [id]))?.allowed_ips ?? [];
      const next = [...new Set([...cur, ok[0]])].slice(0, 200);
      await q('UPDATE hosts SET allowed_ips=$2 WHERE id=$1', [id, next]);
      await opsEvent(`ホストの許可IPに ${ok[0]} を追加（接続元に限定）`, id);
    }
  }
  if (op === 'disable') await q('UPDATE hosts SET disabled=true WHERE id=$1', [id]);
  if (op === 'enable') await q('UPDATE hosts SET disabled=false, needs_match=true WHERE id=$1', [id]);
  if (op === 'rematch') await q('UPDATE hosts SET needs_match=true WHERE id=$1', [id]);
  if (op === 'delete' && fd.get('confirm') === 'delete') {
    await q('DELETE FROM raw_logs WHERE host_id=$1', [id]); // partitioned table has no FK cascade
    await q('DELETE FROM hosts WHERE id=$1', [id]);
  }
  revalidatePath('/hosts');
  revalidatePath(`/hosts/${id}`);
}

export async function systemAction(fd: FormData): Promise<void> {
  await requireUser();
  const id = Number(fd.get('id'));
  const op = String(fd.get('op'));
  if (op === 'rename') await q('UPDATE systems SET name=$2 WHERE id=$1', [id, String(fd.get('name') ?? '').trim().slice(0, 200) || 'unnamed']);
  if (op === 'ignore' || op === 'watch') {
    const r = await q<{ host_id: string; name: string }>("UPDATE systems SET ignored=$2 WHERE id=$1 AND root <> '__os__' RETURNING host_id, name", [id, op === 'ignore']);
    if (r[0]) {
      await q('UPDATE hosts SET needs_match=true WHERE id=$1', [r[0].host_id]);
      await opsEvent(`システム「${r[0].name}」を${op === 'ignore' ? '除外' : '監視に戻す'}`, r[0].host_id);
    }
  }
  revalidatePath('/systems');
}

// Host-specific system roots, one per line ("/srv/apps/*" = every child directory is a system).
export async function saveSystemRoots(fd: FormData): Promise<void> {
  await requireUser();
  const id = String(fd.get('id'));
  const roots = String(fd.get('roots') ?? '').split(/\r?\n/).map((x) => x.trim()).filter((x) => /^(\/|[A-Za-z]:\\)/.test(x)).slice(0, 200);
  await q('UPDATE hosts SET system_roots=$2 WHERE id=$1', [id, roots]);
  revalidatePath(`/hosts/${id}`);
}

export async function watchCve(fd: FormData): Promise<void> {
  await requireUser();
  const cve = String(fd.get('cve') ?? '').trim().toUpperCase();
  if (!/^CVE-\d{4}-\d{4,}$/.test(cve)) return;
  await q("INSERT INTO watch_cves(cve, note) VALUES ($1, 'CVE照会から追加') ON CONFLICT (cve) DO UPDATE SET status='watching', archived_at=NULL, resolved_at=NULL", [cve]);
  await q('UPDATE hosts SET needs_match=true WHERE NOT disabled');
  revalidatePath(`/cve/${cve}`);
  revalidatePath('/watch');
  revalidatePath('/explore');
}

// Create or update a system record. Manual roots decide how packages are grouped from the next report.
export async function saveSystem(fd: FormData): Promise<void> {
  await requireUser();
  const id = Number(fd.get('id') || 0);
  const str = (k: string, max = 300) => String(fd.get(k) ?? '').trim().slice(0, max);
  const pick = (k: string, allowed: string[], d: string) => (allowed.includes(str(k)) ? str(k) : d);
  const attrs = [
    str('name', 200) || 'unnamed',
    pick('exposure', ['public', 'internal', 'unknown'], 'unknown'),
    pick('criticality', ['high', 'normal', 'low'], 'normal'),
    str('url', 500), str('owner', 200), str('stack', 200), str('note', 2000),
    fd.get('monitored') !== 'on',
    pick('environment', ['prod', 'stag', 'dev', 'unknown'], 'unknown'), // display-only label
  ];
  let hostId: string;
  let sysId = id;
  if (id) {
    // Saving via this form registers the project. If it was still auto-detected, reset its baseline
    // so its first evaluation summarises existing findings once instead of alerting each one.
    const r = await q<{ host_id: string }>(
      `UPDATE systems SET name=$2, exposure=$3, criticality=$4, url=$5, owner=$6, stack=$7, note=$8, ignored=$9, environment=$10,
         origin='manual', baselined = CASE WHEN origin='auto' THEN false ELSE baselined END
       WHERE id=$1 RETURNING host_id`,
      [id, ...attrs],
    );
    if (!r[0]) return;
    hostId = r[0].host_id;
    const root = str('root', 1000);
    if (root && /^(\/|[A-Za-z]:\\)/.test(root)) {
      await q("UPDATE systems SET root=$2 WHERE id=$1 AND root <> '__os__' AND root <> $2", [id, root.replace(/[\\/]+$/, '')]);
    }
  } else {
    hostId = str('host', 40);
    const root = str('root', 1000).replace(/[\\/]+$/, '');
    if (!/^[0-9a-f-]{36}$/.test(hostId) || !/^(\/|[A-Za-z]:\\)/.test(root)) return;
    const r = await q<{ id: number }>(
      `INSERT INTO systems(host_id, root, name, exposure, criticality, url, owner, stack, note, ignored, environment, origin, baselined)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'manual',false)
       ON CONFLICT (host_id, root) DO UPDATE SET origin='manual', name=EXCLUDED.name, exposure=EXCLUDED.exposure, criticality=EXCLUDED.criticality,
         url=EXCLUDED.url, owner=EXCLUDED.owner, stack=EXCLUDED.stack, note=EXCLUDED.note, ignored=EXCLUDED.ignored, environment=EXCLUDED.environment,
         baselined = CASE WHEN systems.origin='auto' THEN false ELSE systems.baselined END
       RETURNING id`,
      [hostId, root, ...attrs],
    );
    sysId = r[0].id;
  }
  await q('UPDATE hosts SET needs_match=true WHERE id=$1', [hostId]);
  await opsEvent(`システム「${attrs[0]}」を${id ? '更新' : '登録'}`, hostId);
  revalidatePath('/systems');
  redirect(`/systems/${sysId}?saved=1`);
}

// Quick-register an auto-detected candidate as a monitored project, in place (no detail page needed).
// Resets its baseline so the first evaluation summarises existing findings once instead of alerting each.
export async function registerSystem(fd: FormData): Promise<void> {
  await requireUser();
  const id = Number(fd.get('id'));
  const r = await q<{ host_id: string; name: string }>("UPDATE systems SET origin='manual', baselined=false WHERE id=$1 AND origin='auto' AND root <> '__os__' RETURNING host_id, name", [id]);
  if (r[0]) {
    await q('UPDATE hosts SET needs_match=true WHERE id=$1', [r[0].host_id]);
    await opsEvent(`プロジェクト「${r[0].name}」を登録（監視対象に追加）`, r[0].host_id);
    revalidatePath(`/hosts/${r[0].host_id}`);
  }
}

// Remove a project from monitoring: revert it to an auto-detected candidate (keeps its settings
// such as excludes/exposure, but it is no longer evaluated). Its open findings resolve on re-match.
export async function unregisterSystem(fd: FormData): Promise<void> {
  await requireUser();
  const id = Number(fd.get('id'));
  const r = await q<{ host_id: string; name: string }>("UPDATE systems SET origin='auto', baselined=true WHERE id=$1 AND origin='manual' AND root <> '__os__' RETURNING host_id, name", [id]);
  if (r[0]) {
    await q('UPDATE hosts SET needs_match=true WHERE id=$1', [r[0].host_id]);
    await opsEvent(`プロジェクト「${r[0].name}」を監視対象から外す（登録解除）`, r[0].host_id);
    revalidatePath('/hosts');
    revalidatePath(`/hosts/${r[0].host_id}`);
    redirect(`/hosts/${r[0].host_id}`);
  }
}

export async function deleteSystem(fd: FormData): Promise<void> {
  await requireUser();
  const id = Number(fd.get('id'));
  const r = await q<{ host_id: string }>("DELETE FROM systems WHERE id=$1 AND origin='manual' RETURNING host_id", [id]);
  if (r[0]) await q('UPDATE hosts SET needs_match=true WHERE id=$1', [r[0].host_id]);
  revalidatePath('/systems');
  redirect('/systems');
}

// Bulk edit of the classification attributes (資産 ▸ 一括設定), registered projects only. Only the fields present on a change are
// written; nothing else about the project (root, origin, baseline) is touched. All-or-nothing on validation.
export interface SystemBulkChange { id: number; exposure?: string; environment?: string; criticality?: string; url?: string }
const BULK_ALLOWED: Record<'exposure' | 'environment' | 'criticality', string[]> = {
  exposure: ['public', 'internal', 'unknown'], environment: ['prod', 'stag', 'dev', 'unknown'], criticality: ['high', 'normal', 'low'],
};
export async function saveSystemsBulk(changes: SystemBulkChange[]): Promise<{ saved: number; error?: string }> {
  await requireUser();
  if (!Array.isArray(changes) || changes.length > 2000) return { saved: 0, error: '変更が多すぎます' };
  const clean: { id: number; exposure: string | null; environment: string | null; criticality: string | null; url: string | null }[] = [];
  for (const c of changes) {
    const id = Number(c?.id);
    if (!Number.isInteger(id) || id <= 0) return { saved: 0, error: '不正な指定です' };
    const row = { id, exposure: null as string | null, environment: null as string | null, criticality: null as string | null, url: null as string | null };
    for (const k of ['exposure', 'environment', 'criticality'] as const) {
      if (c[k] === undefined) continue;
      if (!BULK_ALLOWED[k].includes(String(c[k]))) return { saved: 0, error: '不正な値です' };
      row[k] = String(c[k]);
    }
    if (c.url !== undefined) {
      const u = String(c.url).trim();
      if (!validSystemUrl(u)) return { saved: 0, error: 'URL は http:// か https:// で始めてください' };
      row.url = u;
    }
    clean.push(row);
  }
  const hosts = new Set<string>();
  let saved = 0;
  for (const c of clean) {
    const r = await q<{ host_id: string }>(
      `UPDATE systems SET exposure=COALESCE($2, exposure), environment=COALESCE($3, environment),
         criticality=COALESCE($4, criticality), url=COALESCE($5, url)
       WHERE id=$1 AND origin='manual' AND root <> '__os__' RETURNING host_id`,
      [c.id, c.exposure, c.environment, c.criticality, c.url],
    );
    if (r[0]) { saved++; hosts.add(r[0].host_id); }
  }
  for (const h of hosts) {
    await q('UPDATE hosts SET needs_match=true WHERE id=$1', [h]); // exposure / criticality feed prioritisation
    await opsEvent(`プロジェクトの区分・URLを一括更新`, h);
  }
  revalidatePath('/settings/host');
  revalidatePath('/findings');
  return { saved };
}

async function opsEvent(title: string, hostId?: string): Promise<void> {
  const u = await requireUser();
  await recordEvent({ hostId: hostId ?? null, kind: 'ops', important: false, title: `${title}（${u.email}）` });
}

// --- User management (every user is a full admin) ---
export async function addUserAction(_: Result, fd: FormData): Promise<Result> {
  await requireUser();
  const email = String(fd.get('email') ?? '');
  const r = await authAddUser(email, String(fd.get('password') ?? ''));
  if (r.error) return { error: r.error };
  await opsEvent(`ユーザーを追加：${email.trim().toLowerCase()}`);
  revalidatePath('/settings');
  return { ok: `ユーザー ${email.trim().toLowerCase()} を追加しました。本人がログイン後、パスワード変更と2段階認証の登録を行ってください。` };
}

export async function deleteUserAction(fd: FormData): Promise<void> {
  const me = await requireUser();
  const id = Number(fd.get('id'));
  if (!Number.isInteger(id)) return;
  if (id === me.id) redirect('/settings?user=self');
  if ((await countUsers()) <= 1) redirect('/settings?user=last');
  await opsEvent(`ユーザーを削除：id=${id}`);
  await authDeleteUser(id);
  revalidatePath('/settings');
  redirect('/settings?user=deleted');
}

export async function resetUserPasswordAction(fd: FormData): Promise<void> {
  await requireUser();
  const id = Number(fd.get('id'));
  if (!Number.isInteger(id)) return;
  const r = await authResetPw(id, String(fd.get('password') ?? ''));
  if (r.error) redirect('/settings?user=pwerr');
  await opsEvent(`ユーザーのパスワードを再設定：id=${id}`);
  revalidatePath('/settings');
  redirect('/settings?user=pwreset');
}

export async function changeUserEmailAction(fd: FormData): Promise<void> {
  await requireUser();
  const id = Number(fd.get('id'));
  if (!Number.isInteger(id)) return;
  const email = String(fd.get('email') ?? '');
  const r = await authChangeEmail(id, email);
  if (r.error) redirect('/settings?user=emailerr');
  await opsEvent(`ユーザーのメールを変更：id=${id} → ${email.trim().toLowerCase()}`);
  revalidatePath('/settings');
  redirect('/settings?user=emailchanged');
}

export async function deletePasskeyAction(fd: FormData): Promise<void> {
  const u = await requireUser();
  const id = Number(fd.get('id'));
  if (!Number.isInteger(id)) return;
  await authDeletePasskey(u.id, id);
  await opsEvent(`パスキーを削除：id=${id}`);
  revalidatePath('/settings');
}

export async function renamePasskeyAction(fd: FormData): Promise<void> {
  const u = await requireUser();
  const id = Number(fd.get('id'));
  if (!Number.isInteger(id)) return;
  await authRenamePasskey(u.id, id, String(fd.get('name') ?? ''));
  await opsEvent(`パスキー名を変更：id=${id}`);
  redirect('/settings?tab=account');
}

export async function saveTask(fd: FormData): Promise<void> {
  await requireUser();
  const key = String(fd.get('key') ?? '');
  const k = parseTaskKey(key);
  if (!k) return;
  const status = ['todo', 'doing', 'hold'].includes(String(fd.get('status'))) ? String(fd.get('status')) : 'todo';
  const due = /^\d{4}-\d{2}-\d{2}$/.test(String(fd.get('due') ?? '')) ? String(fd.get('due')) : null;
  await q(
    `INSERT INTO tasks(host_id, system_root, status, owner, due_date, note, updated_at) VALUES ($1,$2,$3,$4,$5,$6, now())
     ON CONFLICT (host_id, system_root) DO UPDATE SET status=EXCLUDED.status, owner=EXCLUDED.owner, due_date=EXCLUDED.due_date, note=EXCLUDED.note, updated_at=now()`,
    [k.hostId, k.root, status, String(fd.get('owner') ?? '').slice(0, 100), due, String(fd.get('note') ?? '').slice(0, 2000)],
  );
  await opsEvent(`作業「${k.root === '__os__' ? 'OS' : k.root.split('/').pop()}」を${{ todo: '未着手', doing: '対応中', hold: '保留' }[status]}に変更`, k.hostId);
  revalidatePath('/actions');
  redirect(`/actions/${key}?saved=1`);
}

export async function taskNotAffected(fd: FormData): Promise<void> {
  await requireUser();
  const k = parseTaskKey(String(fd.get('key') ?? ''));
  const reason = String(fd.get('reason'));
  if (!k || !(VEX_JUSTIFICATIONS as readonly string[]).includes(reason)) return;
  const r = await q(
    `UPDATE findings SET status='suppressed', suppress_reason=$3, suppress_note=$4, suppressed_at=now()
     WHERE host_id=$1 AND status='open' AND (kev OR severity='critical')
       AND (CASE WHEN cardinality(systems)=0 THEN ARRAY['__os__'] ELSE systems END) @> ARRAY[$2] RETURNING id`,
    [k.hostId, k.root, reason, String(fd.get('note') ?? '').slice(0, 1000)],
  );
  await opsEvent(`作業「${k.root === '__os__' ? 'OS' : k.root.split('/').pop()}」の ${r.length}件を「影響なし」と判断（${reason}）`, k.hostId);
  revalidatePath('/actions');
  redirect('/actions');
}

export async function ackDetection(fd: FormData): Promise<void> {
  await requireUser();
  await q("UPDATE alerts SET status='ack' WHERE id=$1", [String(fd.get('id'))]);
  revalidatePath('/actions');
}

// Acknowledge an important file change (clears it from the ファイル改ざん badge / "要確認" surface; the row
// stays for history). all=1 acks every un-acked important change in the recent window; undo=1 restores.
const FILE_ACK_WINDOW = 30; // days; matches the "要確認" surface and the badge
export async function ackFileChange(fd: FormData): Promise<void> {
  await requireUser();
  const undo = fd.get('undo') === '1';
  const set = undo ? 'acked_at=NULL' : 'acked_at=now()';
  const cond = undo ? 'acked_at IS NOT NULL' : 'acked_at IS NULL';
  if (fd.get('all') === '1') {
    await q(`UPDATE host_file_day SET ${set} WHERE day > current_date - ${FILE_ACK_WINDOW} AND sev='critical' AND ${cond}`);
  } else {
    const day = String(fd.get('day') ?? '');
    const host = String(fd.get('host_id') ?? ''); const path = String(fd.get('path') ?? '');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || !/^[0-9a-f-]{36}$/.test(host) || !path) return;
    await q(`UPDATE host_file_day SET ${set} WHERE host_id=$1 AND day=$2 AND path=$3`, [host, day, path]);
  }
  revalidatePath('/integrity');
  revalidatePath('/');
}

// "That was me": remember the IP so log rules stop alerting on it, and close the detection.
export async function trustIp(fd: FormData): Promise<void> {
  await requireUser();
  const ip = String(fd.get('ip') ?? '').trim();
  if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) return;
  const policy = await getPolicy();
  if (!(policy.trustedIps ?? []).some((t) => t.cidr === ip)) await setSetting('policy', { ...policy, ignoreIps: [], trustedIps: [...(policy.trustedIps ?? []), { cidr: ip, label: '' }] });
  await q("UPDATE alerts SET status='ack' WHERE status='open' AND kind='log' AND title LIKE $1", [`%${ip}%`]);
  await opsEvent(`${ip} を信頼済みIPとして登録`);
  revalidatePath('/alerts');
  revalidatePath('/');
}

export async function dismissOnboarding(): Promise<void> {
  await requireUser();
  await setSetting('onboarding', { dismissed: true });
  revalidatePath('/');
}

export async function addExclude(fd: FormData): Promise<void> {
  const u = await requireUser();
  const systemId = Number(fd.get('systemId'));
  let pattern = String(fd.get('pattern') ?? '').trim().replace(/^\.?\/+/, '').slice(0, 300);
  const reason = String(fd.get('reason') ?? '').trim().slice(0, 500);
  const review = /^\d{4}-\d{2}-\d{2}$/.test(String(fd.get('review') ?? '')) ? String(fd.get('review')) : null;
  if (!systemId || !pattern || !reason || pattern.includes('..')) return;
  // Patterns are matched RELATIVE to the system root. If the user pasted a full path (absolute, or
  // starting with the root), strip the root prefix so "<root>/data/**" becomes "data/**" and actually
  // matches — otherwise the exclusion silently does nothing.
  const sysRoot = (await q<{ root: string }>('SELECT root FROM systems WHERE id=$1', [systemId]))[0]?.root;
  if (sysRoot) {
    const base = sysRoot.replace(/^\/+/, '').replace(/\/+$/, '');
    if (pattern === base) pattern = '**';
    else if (pattern.startsWith(base + '/')) pattern = pattern.slice(base.length + 1);
  }
  if (!pattern || pattern.includes('..')) return;
  const r = await q<{ host_id: string; name: string }>(
    `WITH ins AS (INSERT INTO system_excludes(system_id, pattern, reason, created_by, review_date) VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (system_id, pattern) DO UPDATE SET reason=EXCLUDED.reason, review_date=EXCLUDED.review_date RETURNING system_id)
     SELECT s.host_id, s.name FROM systems s JOIN ins ON ins.system_id=s.id`,
    [systemId, pattern, reason, u.email, review],
  );
  if (r[0]) await opsEvent(`システム「${r[0].name}」で ${pattern} を除外（理由：${reason}）`, r[0].host_id);
  revalidatePath(`/systems/${systemId}`);
}

export async function removeExclude(fd: FormData): Promise<void> {
  await requireUser();
  const id = Number(fd.get('id'));
  const r = await q<{ system_id: number; pattern: string; host_id: string; name: string }>(
    `DELETE FROM system_excludes e USING systems s WHERE e.id=$1 AND s.id=e.system_id RETURNING e.system_id, e.pattern, s.host_id, s.name`, [id],
  );
  if (r[0]) {
    await opsEvent(`システム「${r[0].name}」の除外 ${r[0].pattern} を解除`, r[0].host_id);
    revalidatePath(`/systems/${r[0].system_id}`);
  }
}

// --- Process monitoring (設定 ▸ プロセス監視): per-host collect/alert mode, criteria, and the normal list ---
async function procmonHost(hostId: string): Promise<boolean> {
  return /^[0-9a-f-]{36}$/i.test(String(hostId)) && !!(await q1('SELECT 1 FROM hosts WHERE id=$1', [hostId]));
}

export async function setProcmonMode(hostId: string, mode: string): Promise<{ ok: boolean; error?: string }> {
  await requireUser();
  if (mode !== 'collect' && mode !== 'alert') return { ok: false, error: '不正な値です' };
  if (!(await procmonHost(hostId))) return { ok: false, error: 'ホストが見つかりません' };
  await q(
    `INSERT INTO host_procmon(host_id, mode) VALUES ($1, $2)
     ON CONFLICT (host_id) DO UPDATE SET mode_since = CASE WHEN host_procmon.mode <> EXCLUDED.mode THEN now() ELSE host_procmon.mode_since END,
       mode = EXCLUDED.mode, updated_at = now()`, [hostId, mode]);
  await opsEvent(`プロセス監視を${mode === 'collect' ? '収集モード（メール通知なし）' : '警戒モード'}に変更`, hostId);
  revalidatePath('/settings');
  return { ok: true };
}

export async function saveProcmonCriteria(hostId: string, c: { cpuOn: boolean; cpuThreshold: number; cpuMinutes: number; notifyUnknown: boolean }): Promise<{ ok: boolean; error?: string }> {
  await requireUser();
  if (!(await procmonHost(hostId))) return { ok: false, error: 'ホストが見つかりません' };
  const thr = Math.round(Number(c?.cpuThreshold)), min = Math.round(Number(c?.cpuMinutes));
  if (!Number.isFinite(thr) || thr < 1 || thr > 100 || !Number.isFinite(min) || min < 1 || min > 120) return { ok: false, error: '基準の値が範囲外です' };
  await q(
    `INSERT INTO host_procmon(host_id, cpu_on, cpu_threshold, cpu_minutes, notify_unknown) VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (host_id) DO UPDATE SET cpu_on = EXCLUDED.cpu_on, cpu_threshold = EXCLUDED.cpu_threshold,
       cpu_minutes = EXCLUDED.cpu_minutes, notify_unknown = EXCLUDED.notify_unknown, updated_at = now()`,
    [hostId, !!c.cpuOn, thr, min, !!c.notifyUnknown]);
  await opsEvent('プロセス監視の通知基準を変更', hostId);
  revalidatePath('/settings');
  return { ok: true };
}

// The entry is named by its opaque key, never by the identity itself (see KNOWN_KEY in lib/procmon).
export async function setProcKnownNormal(hostId: string, key: string, normal: boolean): Promise<{ ok: boolean; error?: string }> {
  const u = await requireUser();
  if (!(await procmonHost(hostId))) return { ok: false, error: 'ホストが見つかりません' };
  const k = await procKnownByKey(hostId, String(key));
  if (!k) return { ok: false, error: 'プロセスが見つかりません' };
  const { ident, usr } = k;
  await q('UPDATE host_proc_known SET normal=$4, decided_by=$5, decided_at=now() WHERE host_id=$1 AND ident=$2 AND usr=$3', [hostId, ident, usr, !!normal, u.email]);
  if (normal) await resolveProcUnknown(hostId, String(ident), String(usr));
  await opsEvent(`平時のプロセスリストを変更：${String(ident).slice(0, 80)} を${normal ? '平時として扱う' : '通知対象にする'}`, hostId);
  revalidatePath('/settings');
  return { ok: true };
}

// A process that is now normal has nothing left to act on: close its open "not in the normal list" alerts.
async function resolveProcUnknown(hostId: string, ident: string, usr: string): Promise<void> {
  const stem = `procmon:${hostId}:unknown:${ident}|${usr}:`;
  await q("UPDATE alerts SET status='resolved' WHERE status='open' AND kind='proc' AND host_id=$1 AND left(dedupe_key, length($2)) = $2", [hostId, stem]);
}

// 資産 ▸ プロセス の判断カード: treat one process as normal (stop notifying) or take that back, with who /
// when / why recorded. When the card showed warning signs the form requires an explicit confirmation.
export async function decideProcKnown(fd: FormData): Promise<void> {
  const u = await requireUser();
  const hostId = String(fd.get('host') ?? '');
  const normal = fd.get('normal') === '1';
  if (!(await procmonHost(hostId))) return;
  const k = await procKnownByKey(hostId, String(fd.get('key') ?? ''));
  if (!k) return;
  const { ident, usr } = k;
  if (normal && fd.get('risky') === '1' && fd.get('confirm') !== 'on') return;
  const note = String(fd.get('note') ?? '').trim().slice(0, 300) || null;
  const r = await q('UPDATE host_proc_known SET normal=$4, decided_by=$5, decided_at=now(), note=$6 WHERE host_id=$1 AND ident=$2 AND usr=$3 RETURNING 1',
    [hostId, ident, usr, normal, u.email, note]);
  if (!r.length) return;
  if (normal) await resolveProcUnknown(hostId, ident, usr);
  await opsEvent(`プロセス ${ident.slice(0, 80)}（${usr || 'ユーザー不明'}）を${normal ? '平時として登録' : '通知対象に戻す'}${note ? `：${note}` : ''}`, hostId);
  revalidatePath('/processes'); revalidatePath('/settings'); revalidatePath('/alerts');
}
