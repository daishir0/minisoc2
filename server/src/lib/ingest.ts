import { randomUUID } from 'node:crypto';
import { raiseAlert } from './alerts';
import { gradeTls, gradeSsh } from './cryptoscan';
import { q, q1, tx } from './db';
import type { HostState, Report } from './payload';
import { randomToken, safeEqual, sha256hex } from './secrets';
import { defaultName, excludedBy, globToRegExp, OS_SYSTEM, serviceOsPackage, serviceRuntime, serviceSystem, systemOf } from './systems';
import { ipAllowed } from './ipallow';
import { getPolicy } from './settings';
import { recordEvent } from './events';
import { ingestFiles } from './fileintegrity';

export interface HostRow {
  id: string;
  name: string;
  hostname: string;
  baseline_done: boolean;
  disabled: boolean;
  state: HostState | Record<string, never>;
  system_roots: string[];
  allowed_ips: string[];
}

// Host tokens look like "<hostId>.<secret>"; only the hash of the whole token is stored.
export async function authenticateHost(authHeader: string | null): Promise<HostRow | null> {
  const token = authHeader?.match(/^Bearer\s+(\S+)$/i)?.[1];
  if (!token) return null;
  const id = token.split('.')[0];
  if (!/^[0-9a-f-]{36}$/.test(id)) return null;
  const h = await q1<HostRow & { token_hash: string }>('SELECT id, name, hostname, baseline_done, disabled, state, system_roots, allowed_ips, token_hash FROM hosts WHERE id=$1', [id]);
  if (!h || h.disabled || !safeEqual(h.token_hash, sha256hex(token))) return null;
  return h;
}

// A host's own allow list wins; an empty one falls back to the global default. Empty both = allow.
export async function hostIpAllowed(host: HostRow, ip: string): Promise<boolean> {
  const list = host.allowed_ips?.length ? host.allowed_ips : (await getPolicy()).defaultAllowedIps;
  return ipAllowed(ip, list);
}

// Enrollment has no host yet, so only the global default applies.
export async function enrollIpAllowed(ip: string): Promise<boolean> {
  return ipAllowed(ip, (await getPolicy()).defaultAllowedIps);
}

// Record the (authenticated) agent's source address so the console can show where an agent connects from
// and offer a one-click "limit to this IP". Best-effort: telemetry must never break ingestion. Recorded
// even when the IP is currently blocked, so a changed address stays visible for recovery. Keeps only the
// most recent few distinct addresses per host.
export async function recordHostIp(hostId: string, ip: string): Promise<void> {
  if (!ip || ip === 'unknown') return;
  try {
    await q('UPDATE hosts SET last_ip=$2 WHERE id=$1', [hostId, ip]);
    await q(
      `INSERT INTO host_seen_ips(host_id, ip) VALUES ($1,$2)
       ON CONFLICT (host_id, ip) DO UPDATE SET last_seen=now(), count=host_seen_ips.count+1`,
      [hostId, ip]);
    await q(
      `DELETE FROM host_seen_ips WHERE host_id=$1 AND ip NOT IN
         (SELECT ip FROM host_seen_ips WHERE host_id=$1 ORDER BY last_seen DESC LIMIT 5)`,
      [hostId]);
  } catch { /* malformed inet / race — ignore */ }
}

// A token-authenticated request arrived from an address outside the allow list. Raise one alert per
// (host, ip) so a misconfiguration (or a changed agent IP that is now locked out) is noticed instead of
// silently dropping reports.
export async function rejectIpAlert(host: HostRow, ip: string): Promise<void> {
  await raiseAlert({
    kind: 'agent', severity: 'medium', hostId: host.id,
    title: `[${host.name}] 許可外の接続元IPからの通信を拒否しました：${ip || '不明'}`,
    detail: 'エージェントのIPが変わった可能性があります。ホスト詳細の「許可する接続元IP」を確認してください。',
    dedupeKey: `agentip:${host.id}:${ip}`,
  });
}

export async function enroll(token: string, hostname: string, platform: string, agentVersion: string): Promise<{ hostId: string; hostToken: string } | null> {
  return tx(async (c) => {
    const r = await c.query(
      'UPDATE enroll_tokens SET uses = uses + 1 WHERE token_hash=$1 AND uses < max_uses AND expires_at > now() RETURNING id',
      [sha256hex(token)],
    );
    if (!r.rowCount) return null;
    const hostId = randomUUID();
    const hostToken = `${hostId}.${randomToken()}`;
    const name = hostname.slice(0, 200) || 'unnamed';
    await c.query(
      'INSERT INTO hosts(id, name, hostname, token_hash, platform, agent_version) VALUES ($1,$2,$2,$3,$4,$5)',
      [hostId, name, sha256hex(hostToken), platform.slice(0, 40), agentVersion.slice(0, 40)],
    );
    return { hostId, hostToken };
  });
}

function stateDiff(host: HostRow, next: HostState): { severity: 'critical' | 'high' | 'medium' | 'low'; title: string; detail: string; key: string }[] {
  const prev = host.state as Partial<HostState>;
  if (!prev.ports) return [];
  const out: { severity: 'critical' | 'high' | 'medium' | 'low'; title: string; detail: string; key: string }[] = [];
  const pk = (p: { proto: string; addr: string; port: number }) => `${p.proto} ${p.addr}:${p.port}`;
  const loopback = (addr: string) => addr === '127.0.0.1' || addr === '::1' || addr.startsWith('127.');
  const before = new Set(prev.ports.map(pk));
  const added = next.ports.filter((p) => !before.has(pk(p)) && !p.proto.startsWith('udp'));
  if (added.length) {
    // A port reachable from the network (0.0.0.0 / ::) is the real signal → high. A new port bound only to
    // loopback (127.0.0.1 / ::1) is NOT externally reachable — a local helper/daemon (incl. the console's own
    // services on a self-monitored host), so it is low, not a mid-priority finding that inflates the badge.
    const exposed = added.some((p) => p.addr === '0.0.0.0' || p.addr === '::');
    const loopbackOnly = added.every((p) => loopback(p.addr));
    out.push({
      severity: exposed ? 'high' : loopbackOnly ? 'low' : 'medium',
      title: `新しい待受ポート${exposed ? '（外部公開）' : loopbackOnly ? '（ローカルのみ）' : ''}：${added.map((p) => p.port).join(', ')}`,
      detail: added.map(pk).join('\n'),
      key: `ports:${added.map(pk).sort().join(',')}`,
    });
  }
  const newUsers = next.users.filter((u) => !(prev.users ?? []).includes(u));
  if (newUsers.length) out.push({ severity: 'critical', title: `ログイン可能なアカウントが増えました：${newUsers.join(', ')}`, detail: '', key: `users:${newUsers.sort().join(',')}` });
  for (const [file, hash] of Object.entries(next.fileHashes)) {
    const old = prev.fileHashes?.[file];
    if (old && old !== hash) {
      // a new SSH key or sudo rule is an intrusion sign; other watched files are detail-level
      const critical = /authorized_keys|sudoers|Administrators group/.test(file);
      out.push({ severity: critical ? 'critical' : 'medium', title: `監視ファイルが変更されました：${file}`, detail: `${old.slice(0, 12)} -> ${hash.slice(0, 12)}`, key: `file:${file}:${hash}` });
    }
  }
  return out;
}

export async function ingestReport(host: HostRow, r: Report): Promise<{ packages: number; advisories: number | null }> {
  // Collapse duplicates (the same npm package appears in many lockfiles).
  const pkgs = new Map<string, { ecosystem: string; name: string; version: string; sources: Set<string>; systems: Set<string> }>();
  const scanPaths = Array.isArray(r.scanPaths) ? r.scanPaths : [];
  const pythonEnvs = Array.isArray(r.pythonEnvs) ? r.pythonEnvs.map(String) : [];
  // manually registered systems decide the grouping (longest root wins)
  const manualRoots = (await q<{ root: string }>("SELECT root FROM systems WHERE host_id=$1 AND origin='manual' AND root <> '__os__'", [host.id])).map((x) => x.root);
  const roots = [...new Set([...(host.system_roots ?? []), ...manualRoots])];
  // intentionally vulnerable paths inside systems (test corpora etc.) are set aside, not matched
  const exRules = new Map<string, { pattern: string; re: RegExp }[]>();
  for (const r of await q<{ root: string; pattern: string }>('SELECT s.root, e.pattern FROM system_excludes e JOIN systems s ON s.id=e.system_id WHERE s.host_id=$1', [host.id])) {
    exRules.set(r.root, [...(exRules.get(r.root) ?? []), { pattern: r.pattern, re: globToRegExp(r.pattern) }]);
  }
  const excluded = new Map<string, { root: string; pattern: string; ecosystem: string; name: string; version: string }>();
  const clean = (x: unknown) => String(x ?? '').replace(/\u0000/g, '').slice(0, 500); // Postgres text rejects NUL
  for (const raw of r.packages) {
    const p = { ecosystem: clean(raw.ecosystem), name: clean(raw.name), version: clean(raw.version), source: clean(raw.source) };
    if (!p.name || !p.version) continue;
    const k = `${p.ecosystem}\u0000${p.name}\u0000${p.version}`;
    const e = pkgs.get(k) ?? { ecosystem: p.ecosystem, name: p.name, version: p.version, sources: new Set<string>(), systems: new Set<string>() };
    const sys = systemOf(p.source, scanPaths, roots, pythonEnvs);
    const ex = exRules.has(sys) ? excludedBy(p.source, sys, exRules.get(sys)!) : null;
    if (ex) {
      excluded.set(`${sys}\u0001${ex}\u0001${k}`, { root: sys, pattern: ex, ecosystem: p.ecosystem, name: p.name, version: p.version });
      if (!pkgs.has(k)) continue;
    } else {
      if (e.sources.size < 5) e.sources.add(p.source);
      e.systems.add(sys);
    }
    pkgs.set(k, e);
  }
  // packages seen only under excluded paths are not part of the inventory
  for (const [k, e] of pkgs) if (!e.systems.size) pkgs.delete(k);
  const allSystems = new Set<string>();
  for (const e of pkgs.values()) e.systems.forEach((x) => allSystems.add(x));
  // services link applications to shared runtimes and OS packages; an application without any
  // lockfile still becomes a system through its service (e.g. a FastAPI app on a conda env)
  const services = (Array.isArray(r.services) ? r.services : []).slice(0, 500).map((sv) => {
    const sysRoot = serviceSystem(clean(sv.cwd), scanPaths, roots);
    return {
      name: clean(sv.name).slice(0, 200), cwd: clean(sv.cwd), bin: clean(sv.bin), user: clean(sv.user).slice(0, 64),
      systemRoot: sysRoot, runtimeRoot: serviceRuntime(clean(sv.bin), sv.condaEnv ? clean(sv.condaEnv) : undefined, pythonEnvs, sysRoot),
      osPkg: serviceOsPackage(sv.execPkg ? clean(sv.execPkg) : undefined),
    };
  });
  for (const sv of services) if (sv.systemRoot) allSystems.add(sv.systemRoot);
  // directories holding a project marker (package.json, composer.json, go.mod ...) become candidate
  // projects too, so a lock-less app is still detected. The sentinel makes systemOf group to the root.
  const projectDirs = (Array.isArray(r.projectDirs) ? r.projectDirs : []).map((d) => clean(d)).filter(Boolean);
  for (const d of projectDirs) {
    const root = systemOf(`${d}/package.json`, scanPaths, roots, pythonEnvs);
    if (root && root !== OS_SYSTEM) allSystems.add(root);
  }
  // Sub-project candidates inside a "split" system: surface each TOP-LEVEL project directory under a split
  // registered system as its own candidate, so the operator can register + evaluate it separately. Adding an
  // auto candidate does NOT change attribution (that follows `roots` = manual systems only); it just appears
  // in 未登録の候補. Once registered, systemOf's longest-root match routes the sub-project's packages to it.
  const splitRoots = (await q<{ root: string }>("SELECT root FROM systems WHERE host_id=$1 AND origin='manual' AND split", [host.id])).map((x) => x.root);
  for (const s of splitRoots) {
    const under = projectDirs.filter((d) => d.startsWith(s + '/'));
    for (const d of under) {
      if (under.some((o) => o !== d && d.startsWith(o + '/'))) continue;           // deeper than another candidate → collapse up
      if (systemOf(`${d}/package.json`, scanPaths, roots, pythonEnvs) !== s) continue; // a deeper registered system already owns it
      allSystems.add(d);                                                            // top-level project dir directly under the split system
    }
  }
  const diffs = host.baseline_done ? stateDiff(host, r.state) : [];

  await tx(async (c) => {
    await c.query(
      `UPDATE hosts SET hostname=$2, platform=$3, os_name=$4, os_version=$5, os_id=$6, kernel=$7, arch=$8, agent_version=$9,
         last_seen_at=now(), stale_alerted=false, needs_match=true, state=$10,
         agent_config=COALESCE($11, agent_config), agent_meta=COALESCE($12, agent_meta),
         config_pending=false WHERE id=$1`,
      [host.id, r.host.hostname, r.host.platform, r.host.osName, r.host.osVersion, r.host.osId, r.host.kernel, r.host.arch, r.agentVersion, JSON.stringify(r.state),
        r.config ? JSON.stringify(r.config) : null, r.agent ? JSON.stringify(r.agent) : null],
    );
    await c.query('DELETE FROM host_packages WHERE host_id=$1', [host.id]);
    const rows = [...pkgs.values()];
    for (let i = 0; i < rows.length; i += 2000) {
      const chunk = rows.slice(i, i + 2000);
      await c.query(
        `INSERT INTO host_packages(host_id, ecosystem, name, version, sources, systems)
         SELECT $1, e, n, v, string_to_array(s, E'\\x1f'), string_to_array(y, E'\\x1f') FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) AS t(e, n, v, s, y)`,
        [host.id, chunk.map((x) => x.ecosystem), chunk.map((x) => x.name), chunk.map((x) => x.version), chunk.map((x) => [...x.sources].join('\x1f')), chunk.map((x) => [...x.systems].join('\x1f'))],
      );
    }
    if (Array.isArray(r.services)) {
      await c.query('DELETE FROM host_services WHERE host_id=$1', [host.id]);
      if (services.length) {
        await c.query(
          `INSERT INTO host_services(host_id, name, cwd, bin, run_user, system_root, runtime_root, os_pkg)
           SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[]) ON CONFLICT DO NOTHING`,
          [host.id, services.map((x) => x.name), services.map((x) => x.cwd), services.map((x) => x.bin), services.map((x) => x.user),
            services.map((x) => x.systemRoot), services.map((x) => x.runtimeRoot), services.map((x) => x.osPkg)],
        );
      }
    }
    await c.query('DELETE FROM host_packages_excluded WHERE host_id=$1', [host.id]);
    const exRows = [...excluded.values()];
    for (let i = 0; i < exRows.length; i += 5000) {
      const ch = exRows.slice(i, i + 5000);
      await c.query(
        `INSERT INTO host_packages_excluded(host_id, system_root, pattern, ecosystem, name, version)
         SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) ON CONFLICT DO NOTHING`,
        [host.id, ch.map((x) => x.root), ch.map((x) => x.pattern), ch.map((x) => x.ecosystem), ch.map((x) => x.name), ch.map((x) => x.version)],
      );
    }
    const sys = [...allSystems];
    if (sys.length) {
      await c.query(
        `INSERT INTO systems(host_id, root, name) SELECT $1, r, n FROM unnest($2::text[], $3::text[]) AS t(r, n)
         ON CONFLICT (host_id, root) DO UPDATE SET last_seen=now()`,
        [host.id, sys, sys.map((x) => defaultName(x, pythonEnvs))],
      );
    }
    // auto-detected systems that no longer exist and were never edited go away
    const stale = await c.query<{ id: number; root: string; name: string }>(
      `SELECT id, root, name FROM systems WHERE host_id=$1 AND origin='auto' AND NOT ignored AND NOT (root = ANY($2::text[]))
         AND exposure='unknown' AND criticality='normal' AND url='' AND owner='' AND note='' AND stack=''`,
      [host.id, sys],
    );
    const drop = stale.rows.filter((x) => x.name === defaultName(x.root, pythonEnvs)).map((x) => x.id);
    if (drop.length) await c.query('DELETE FROM systems WHERE id = ANY($1::int[])', [drop]);
    if (r.osAdvisories) {
      await c.query('DELETE FROM host_os_advisories WHERE host_id=$1', [host.id]);
      const adv = new Map(r.osAdvisories.map((a) => ({ id: clean(a.id), advisory: a.advisory ? clean(a.advisory) : undefined, severity: clean(a.severity), pkg: clean(a.pkg), fixed: clean(a.fixed) })).map((a) => [`${a.id}\u0001${a.pkg}`, a])); // last (newest fix) wins
      const list = [...adv.values()];
      for (let i = 0; i < list.length; i += 2000) {
        const chunk = list.slice(i, i + 2000);
        await c.query(
          `INSERT INTO host_os_advisories(host_id, vuln_id, advisory, severity, pkg, fixed)
           SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[])`,
          [host.id, chunk.map((a) => a.id), chunk.map((a) => a.advisory ?? null), chunk.map((a) => a.severity), chunk.map((a) => a.pkg), chunk.map((a) => a.fixed)],
        );
      }
    }
    if (Array.isArray(r.osFixed)) {
      await c.query('DELETE FROM host_fixed_cves WHERE host_id=$1', [host.id]);
      const fixed = [...new Map(r.osFixed.map((a) => ({ id: clean(a.id), severity: clean(a.severity), pkg: clean(a.pkg), fixed: clean(a.fixed) })).map((a) => [`${a.id}\u0001${a.pkg}`, a])).values()];
      for (let i = 0; i < fixed.length; i += 5000) {
        const ch = fixed.slice(i, i + 5000);
        await c.query(
          `INSERT INTO host_fixed_cves(host_id, vuln_id, severity, pkg, fixed) SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[])`,
          [host.id, ch.map((a) => a.id), ch.map((a) => a.severity), ch.map((a) => a.pkg), ch.map((a) => a.fixed)],
        );
      }
    }
    await c.query(
      'INSERT INTO reports(host_id, agent_version, duration_ms, package_count, advisory_count, errors, update_info) VALUES ($1,$2,$3,$4,$5,$6,$7)',
      [host.id, r.agentVersion, Math.round(r.durationMs), pkgs.size, r.osAdvisories?.length ?? null, JSON.stringify(r.errors.slice(0, 50)), JSON.stringify(r.update ?? null)],
    );
    // Crypto posture (SSH host keys + TLS certs), collected ~daily: replace the host's snapshot.
    if (r.crypto && (r.crypto.ssh?.length || r.crypto.tls?.length)) {
      await c.query('DELETE FROM host_crypto WHERE host_id=$1', [host.id]);
      const now = new Date();
      for (const k of (r.crypto.ssh ?? []).slice(0, 50)) {
        await c.query(
          `INSERT INTO host_crypto(host_id, kind, vhost, key_algo, key_bits, grade, scanned_at) VALUES ($1,'ssh',$2,$3,$4,$5,$6) ON CONFLICT (host_id,kind,vhost) DO NOTHING`,
          [host.id, k.file.slice(0, 200), k.algo, k.bits, gradeSsh(k.algo, k.bits), now]);
      }
      for (const t of (r.crypto.tls ?? []).slice(0, 200)) {
        await c.query(
          `INSERT INTO host_crypto(host_id, kind, vhost, cert_cn, san, key_algo, key_bits, sig_algo, not_before, not_after, protocols, pfs, cipher, hsts, cert_fp, grade, scanned_at, ca_cn, ca_key_algo, ca_key_bits)
           VALUES ($1,'tls',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) ON CONFLICT (host_id,kind,vhost) DO NOTHING`,
          [host.id, t.vhost.slice(0, 200), (t.certCn ?? '').slice(0, 200), (t.san ?? []).slice(0, 50), t.keyAlgo ?? '', t.keyBits ?? 0, (t.sigAlgo ?? '').slice(0, 60),
            t.notBefore ?? null, t.notAfter ?? null, t.protocols ?? [], !!t.pfs, (t.cipher ?? '').slice(0, 80), !!t.hsts, (t.certFp ?? '').slice(0, 64), gradeTls(t), now,
            (t.caCn ?? '').slice(0, 200), (t.caKeyAlgo ?? '').slice(0, 20), t.caKeyBits ?? 0]);
      }
    }
    // Process snapshot: one row per running process at this scan, kept as a short time series.
    if (Array.isArray(r.processes) && r.processes.length) {
      const scannedAt = Number.isNaN(Date.parse(r.startedAt)) ? new Date() : new Date(r.startedAt);
      // System memory/swap/cores at the same instant (for the dashboard ceilings + swap view).
      if (r.sys && r.sys.memTotalKb > 0) {
        const mb = (kb: number) => Math.round((kb || 0) / 1024);
        await c.query(
          `INSERT INTO host_sys(host_id, scanned_at, mem_total_mb, mem_used_mb, swap_total_mb, swap_used_mb, ncpu)
           VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (host_id, scanned_at) DO NOTHING`,
          [host.id, scannedAt, mb(r.sys.memTotalKb), mb(Math.max(0, r.sys.memTotalKb - r.sys.memAvailableKb)),
            mb(r.sys.swapTotalKb), mb(Math.max(0, r.sys.swapTotalKb - r.sys.swapFreeKb)), Math.max(0, Math.round(r.sys.ncpu || 0))],
        );
      }
      // Outbound connections: replace this host's snapshot (latest wins). Best-effort; pid 0 = unknown.
      await c.query('DELETE FROM host_netconn WHERE host_id=$1', [host.id]);
      if (Array.isArray(r.connections) && r.connections.length) {
        const cs = r.connections.slice(0, 2000);
        const seen = new Set<string>();
        const uniq = cs.filter((x) => { const k = `${x.raddr}:${x.rport}:${x.pid ?? 0}`; if (seen.has(k)) return false; seen.add(k); return true; });
        await c.query(
          `INSERT INTO host_netconn(host_id, scanned_at, raddr, rport, laddr, lport, pid, exe, cmd)
           SELECT $1, $2, * FROM unnest($3::text[], $4::int[], $5::text[], $6::int[], $7::int[], $8::text[], $9::text[])
           ON CONFLICT (host_id, raddr, rport, pid) DO NOTHING`,
          [host.id, scannedAt,
            uniq.map((x) => x.raddr), uniq.map((x) => x.rport ?? 0), uniq.map((x) => x.laddr ?? ''), uniq.map((x) => x.lport ?? 0),
            uniq.map((x) => x.pid ?? 0), uniq.map((x) => x.exe ?? null), uniq.map((x) => (x.cmd ?? '').slice(0, 256))],
        );
      }
      const ps = r.processes.slice(0, 5000);
      for (let i = 0; i < ps.length; i += 2000) {
        const ch = ps.slice(i, i + 2000);
        await c.query(
          `INSERT INTO host_proc(host_id, scanned_at, pid, ppid, usr, cpu, rss_kb, vsz_kb, stat, etime, exe, deleted, cmd)
           SELECT $1, $2, * FROM unnest($3::int[], $4::int[], $5::text[], $6::real[], $7::bigint[], $8::bigint[], $9::text[], $10::text[], $11::text[], $12::bool[], $13::text[])
           ON CONFLICT (host_id, scanned_at, pid) DO NOTHING`,
          [host.id, scannedAt,
            ch.map((p) => p.pid), ch.map((p) => p.ppid), ch.map((p) => (p.user ?? '').slice(0, 32)),
            ch.map((p) => p.cpu ?? 0), ch.map((p) => Math.round(p.rss ?? 0)), ch.map((p) => Math.round(p.vsz ?? 0)),
            ch.map((p) => (p.stat ?? '').slice(0, 8)), ch.map((p) => (p.etime ?? '').slice(0, 24)),
            ch.map((p) => p.exe ?? null), ch.map((p) => !!p.deleted), ch.map((p) => (p.cmd ?? '').slice(0, 1024))],
        );
      }
    }
    // Mounted-filesystem usage (df): replace this host's latest per-mount snapshot and roll up a daily
    // point per mount (last write of the day wins) for the storage trend + fill-up projection.
    if (Array.isArray(r.disk) && r.disk.length) {
      const diskAt = Number.isNaN(Date.parse(r.startedAt)) ? new Date() : new Date(r.startedAt);
      const ds = r.disk.filter((d) => d && typeof d.mount === 'string' && d.mount.startsWith('/') && Number(d.totalKb) > 0).slice(0, 64);
      if (ds.length) {
        const mounts = ds.map((d) => d.mount);
        await c.query('DELETE FROM host_disk WHERE host_id=$1 AND NOT (mount = ANY($2::text[]))', [host.id, mounts]);
        await c.query(
          `INSERT INTO host_disk(host_id, mount, fstype, total_kb, used_kb, avail_kb, scanned_at)
           SELECT $1, * , $7 FROM unnest($2::text[], $3::text[], $4::bigint[], $5::bigint[], $6::bigint[])
           ON CONFLICT (host_id, mount) DO UPDATE SET fstype=EXCLUDED.fstype, total_kb=EXCLUDED.total_kb, used_kb=EXCLUDED.used_kb, avail_kb=EXCLUDED.avail_kb, scanned_at=EXCLUDED.scanned_at`,
          [host.id, mounts, ds.map((d) => (d.fstype ?? '').slice(0, 32)),
            ds.map((d) => Math.round(d.totalKb)), ds.map((d) => Math.round(d.usedKb || 0)), ds.map((d) => Math.round(d.availKb || 0)), diskAt]);
        await c.query(
          `INSERT INTO disk_daily(host_id, day, mount, total_kb, used_kb)
           SELECT $1, ($2::timestamptz)::date, * FROM unnest($3::text[], $4::bigint[], $5::bigint[])
           ON CONFLICT (host_id, day, mount) DO UPDATE SET total_kb=EXCLUDED.total_kb, used_kb=EXCLUDED.used_kb`,
          [host.id, diskAt, mounts, ds.map((d) => Math.round(d.totalKb)), ds.map((d) => Math.round(d.usedKb || 0))]);
      }
    }
  });

  // Every data push is logged to the activity timeline (quiet: important=false so it never reaches the
  // home page, only the full /changes view). This is the "エージェントからのデータプッシュ" record.
  await recordEvent({
    hostId: host.id, kind: 'ingest', important: false, count: pkgs.size,
    title: `${host.name}：データ受信（パッケージ ${pkgs.size}${r.osAdvisories?.length ? `・OS更新 ${r.osAdvisories.length}` : ''}・所要 ${(r.durationMs / 1000).toFixed(1)}秒）`,
  });
  for (const d of diffs) {
    await recordEvent({ hostId: host.id, kind: 'host_state', important: d.severity === 'critical', title: `${host.name}：${d.title}`, detail: d.detail });
    await raiseAlert({ kind: 'state', severity: d.severity, hostId: host.id, title: `[${host.name}] ${d.title}`, detail: d.detail, dedupeKey: `state:${host.id}:${d.key}` });
  }
  if (r.update?.error) {
    await raiseAlert({ kind: 'agent', severity: 'medium', hostId: host.id, title: `[${host.name}] エージェントの自己更新に失敗`, detail: r.update.error, dedupeKey: `update:${host.id}:${r.update.latest}:${r.update.error}` });
  }
  await ingestFiles(host, r.files, !!r.filesTruncated);
  // Maintenance-window signals for correlation (see migration 055): persist the approximate boot time and a
  // fingerprint of the OS package set, so a recent reboot / package upgrade can discount the benign findings
  // that normally follow it (deleted-binary, log-volume spike).
  const isOsPkg = (e: string) => e === 'rpm' || e === 'dpkg' || e === 'apk' || /^(Debian|Ubuntu|Alpine):/.test(e);
  const osFp = sha256hex(r.packages.filter((p) => isOsPkg(p.ecosystem)).map((p) => `${p.ecosystem}\t${p.name}\t${p.version}`).sort().join('\n'));
  const up = Math.max(0, Math.round(Number(r.host?.uptimeSec) || 0));
  await q(
    `UPDATE hosts SET
       boot_at = CASE WHEN $2 > 0 THEN now() - ($2 || ' seconds')::interval ELSE boot_at END,
       os_pkg_changed_at = CASE WHEN os_pkg_fp IS NOT NULL AND os_pkg_fp <> $3 THEN now() ELSE os_pkg_changed_at END,
       os_pkg_fp = $3
     WHERE id=$1`, [host.id, up, osFp]);
  return { packages: pkgs.size, advisories: r.osAdvisories?.length ?? null };
}

export async function hostCount(): Promise<number> {
  return Number((await q<{ n: string }>('SELECT count(*) AS n FROM hosts'))[0].n);
}
