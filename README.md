# minisoc2

> minisoc2 is the next generation of minisoc: an AI-era defense system for **Linux servers only** (Amazon Linux 2023, Ubuntu, and other RPM/dpkg/apk distros). On top of SBOM/CVE/log monitoring it adds server-side AIDE-style file-integrity detection, Sigma log-threat detection, suspicious-process and outbound-C2 detection, TLS/SSH crypto grading, optional auditd syscall watches, **real-time log & process monitoring** (live view + continuous background detection), pull-type (read-only SSH) registration for agent-less hosts, grouping of hosts/projects into **Systems** (services), admin TOTP 2FA, per-host allowed-IP lists, a real-time control channel for on-demand collection, a per-host patch-history timeline, and copy-paste Claude Code remediation prompts. Every host is accessed read-only; the server never writes to a host or runs commands on it. Windows/macOS are out of scope.

## Overview
minisoc2 is a lightweight, self-hosted SOC (security operations center) for a handful to a few hundred Linux servers. Every host is accessed **read-only** — the server can never push commands or writes to a host.

- **Agent** (`agent/`): a single dependency-free Node.js file. A scheduler (cron) runs it; it collects installed packages, pending OS security updates, host state, processes and logs, reports to the server and exits. Nothing stays resident unless you enable the optional control channel (see below), and even then the server can only ask the host to collect — never to run arbitrary commands.
- **Server** (`server/`): Next.js + PostgreSQL web console and API, plus a worker that syncs vulnerability/threat feeds, matches every host's inventory, runs the continuous (viewing-independent) detectors, hosts the real-time control channel and live-stream hub, and emails alerts.

What it detects today:

| Area | Source |
|---|---|
| Vulnerable dependencies (npm `package-lock.json`, PyPI `requirements*.txt` pins, Packagist `composer.lock`) | [OSV.dev](https://osv.dev) |
| Debian / Ubuntu / Alpine packages | OSV.dev |
| RPM distros (Amazon Linux, RHEL family): pending security updates | the host's own `dnf updateinfo` (with `--releasever=latest` on Amazon Linux 2023) |
| Actively exploited vulnerabilities | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| Exploit probability (next 30 days) | [FIRST EPSS](https://www.first.org/epss/) |
| Suspicious processes (reverse shell, crypto miner, run-from-`/tmp`, deleted-binary in a world-writable path, a web/DB server spawning a shell, sustained CPU-pegging, runaway memory) | agent/pull process snapshots |
| Outbound connections to known C2 / malware / scanner / Tor endpoints | host connections × threat-intel IoC feeds |
| Weak TLS/SSH crypto (≤1024-bit RSA, DSA, SHA-1 signature, TLS 1.0/1.1, near/after certificate expiry, ECDSA P-256 issuing CA) | agent/pull crypto scan |
| File tampering — changed `authorized_keys` / `sudoers` / `passwd` / binaries / cron / systemd units (AIDE-style), and optional auditd syscall watches | agent host state / auditd |
| New listening ports, new login accounts | agent host state |
| Log threats (SSH logins from new IPs, brute force, sudo failures/by new users, account creation, sensitive web paths answered with 200, 404 scan bursts, volume spikes) | journald + log files + Sigma rules |
| Storage pressure, hosts that stopped reporting, stale feeds, agent version drift | the server itself |
| Watched CVEs (alert when they appear and when the fix lands) | the server itself |

The first report from a host sets a baseline (one summary mail). After that, only new findings are alerted. A finding you have judged "not affected" can be suppressed with a CycloneDX VEX justification, so the decision is recorded. Scan-based "condition" alerts (vulnerabilities, suspicious processes, bad outbound endpoints, weak crypto) **auto-resolve** once the condition clears on the next scan; one-shot "event" alerts (log threats, host-state changes) age out after a few days — so the alert list and the notification bell reflect what is currently true, not a growing pile.

E-mail is action-first: an **immediate** mail covers only the "Act now" items (KEV, high-EPSS, plus host/feed/disk health and intrusion signals), and a **daily digest** leads with today's top remediation tasks (and how many were resolved in the last 24h). Every line links straight to the page where the fix prompt is one click away — so ordinary low-EPSS criticals no longer flood the inbox. Immediate e-mail is off by default per rule; the always-on **notification bell** in the console carries real-time awareness instead, and each notification deep-links to the exact filtered screen for that event.

AI-defense features (implemented):
- **Prioritisation — "which do I do first"**: every finding is placed in **Act / Attend / Track** buckets from KEV, EPSS (exploit probability), public exposure and severity, so a long list collapses into today's few. The home page leads with the top tasks, `/findings` sorts by this priority and shows EPSS% and the bucket, and e-mail is Act-driven.
- **Remediation units**: a host's findings are grouped by *how they are fixed* — **kernel** (reboot), **the rest of the OS** (one bulk `dnf upgrade --security` / `apt upgrade`, not per-CVE) and **each project / shared runtime env** — each one click from its copy-paste Claude Code prompt and a per-unit trend sparkline.
- **OS fix status**: still-open OS findings are colour-coded **released** (a fixed version is available → upgrade resolves it) vs **pending** (the vendor fix is not yet published → nothing to apply now), using the distro's own security tracker (Ubuntu) and `dnf` advisories (RPM) as the authority.
- **Trend charts**: the home and host pages show a 90-day stacked-area history of open findings by severity (with a live "today" point) so the backlog and how far it has been cut down are visible at a glance.
- **File-integrity (AIDE-style) + auditd**: the agent hashes watched system paths read-only; the baseline lives on the server and auto-promotes, and changes to SSH keys, sudoers, passwd/shadow, binaries, cron or systemd units raise alerts. Where the kernel audit subsystem is armed, auditd watch-key matches are ingested too.
- **Log threat detection (Sigma)**: SigmaHQ Linux rules are synced and compiled to line matchers, run alongside the built-in high-signal rules. Per-category rule tuning (severity, mute, immediate-mail) is configurable in **Settings → Detection rules** and applied instantly.
- **Suspicious-process & outbound-C2 detection**: process snapshots are scanned for reverse shells, miners, run-from-`/tmp`, self-deleted droppers and unexpected parent→child chains; established outbound connections are matched against C2/malware/scanner/Tor IoC feeds.
- **Crypto grading**: each host's TLS vhosts and SSH host keys are graded; weak keys, DSA, SHA-1 signatures, TLS 1.0/1.1, imminent/expired certificates and Chrome-2027 P-256-CA chains are surfaced.
- **Pull-type hosts (read-only SSH)**: for hosts that cannot run the agent (e.g. shared hosting / Sakura rental server) — lockfile SBOM, runtime versions, ports, crypto and daily logs over SSH, no root required, no writes. One persistent SSH session per host samples processes continuously (no per-poll re-login).
- **Systems**: hosts and their projects can be grouped into **Systems** (a deployed service), with service links, protected-system flagging, impact layers and a per-system SBOM — so findings can be read in terms of the service they affect.
- **Projects**: evaluation runs only on registered projects; the agent's auto-detected directories are shown as candidates to approve. Sub-directories can be excluded, and non-deployed work copies (`outputs/`, backup dirs) are skipped so stale backups don't produce false findings.
- **Per-project remediation**: findings are shown with the versions actually installed under that project (no cross-project version mixing), and the suggested upgrade target stays on the installed version's own major release line (never a cross-major downgrade).
- **Patch history**: each host has a "patch record" timeline of resolved vulnerabilities in the order they were observed, with before → after versions, the kind of fix (updated / removed / excluded) and a running count — so improvements visibly accumulate.
- **Allowed-IP lists** per host (and a global default), **TOTP 2FA** for the console, and **copy-paste Claude Code remediation prompts** per fix.

### Real-time log & process monitoring
Beyond the scheduled reports, the console offers live, viewing-gated streams and continuous background detection:

- **Live process dashboard** (`/processes`): a sortable `ps` table at the top with a freshness indicator (seconds since the last sample, counting up while it waits), changed cells flashed on each update, per-host CPU/RSS trends, and a process **lifecycle history** (when each lasting process started, derived from `ps etime`, and when it ended).
- **Live log tail** (`/logs`): new raw lines stream in and are briefly highlighted so you can see exactly what was added, with host/category/rule filtering.
- **Continuous detection**: process and log detection runs on the server **independently of whether anyone is watching** — a viewer only turns on the extra live *stream*, never the detection. Push hosts sample processes every 60s whenever their control channel is connected; pull hosts are sampled every 60s over their persistent SSH session.
- **Notification bell**: an always-on header bell shows a time-ordered history of notification-worthy alerts (live-appended over SSE, with a transient toast for fresh events). Each row deep-links to the exact filtered screen — the affected host, the specific alert ringed — so one tap lands on the event, not a flat list. Per-rule immediate e-mail stays separate and off by default, so real-time awareness never floods the inbox.
- **Browser transport** is Server-Sent Events (SSE), proxied through the session-authenticated console; there is no extra inbound port and no client secret.

### On-demand collection and the real-time control channel
Normally the agent reports on its schedule (hourly) and a lightweight check-in (every 30 minutes) lets the console request a one-off collection, so after you apply a fix it shows as resolved without waiting for the next hourly run.

For near-instant feedback you can also run the agent as a resident service, `minisoc2-agent wait`: it holds one **outbound** WebSocket to the server (NAT-friendly; no inbound port). The server then pushes on-demand collections in seconds, the console shows the host as online, and processes are sampled continuously for the live view and detection. The channel carries a fixed set of verbs only (`collect` / `rematch` / `update` / `config`) — the agent still only ever collects read-only, so there is no remote-exec surface. The cron schedule stays in place as the reliable fallback if the channel is down.

The console's "confirm fix / collect now" button uses this: after you remediate, press it and the page refreshes automatically once a fresh report lands.

### Agent updates
Each run fetches `<server>/agent/manifest.json`. If a newer build is listed, it is downloaded, its sha256 and **ed25519 signature** are checked against the public key embedded in the running agent, and then it runs; if anything fails, the newest build already on disk runs instead. The resident `wait` service also checks periodically and, when a newer signed build has landed, exits so its supervisor restarts it into the new version. You can pin a version (`minisoc2-agent config --pin <version>`) or turn updates off (`--auto-update off`).

Hosts that can reach the minisoc2 server but not npm or the internet work the same way, because the agent is served by your minisoc2 server. Hosts that cannot reach the server are out of scope.

## Installation

Requirements: Node.js 20.9+, PostgreSQL 14+, a reverse proxy with TLS (e.g. Apache or nginx).

```bash
git clone https://github.com/daishir0/minisoc2.git
cd minisoc2
npm install                 # build tools for the agent
(cd server && npm install)

# 1. database
sudo -u postgres psql -c "CREATE USER minisoc2 WITH PASSWORD 'secret';" -c "CREATE DATABASE minisoc2 OWNER minisoc2;"

# 2. configuration
cp server/.env.example server/.env    # then edit every value (DATABASE_URL, PUBLIC_URL, MINISOC2_SECRET, SETUP_TOKEN, …)
npm run keygen                       # ed25519 key pair that signs agent builds
npm run agent:release                # build + sign the agent into server/data/agent

# 3. server
cd server
npm run migrate
npm run build
npm run start      # web console + API on port 3042
npm run worker     # background jobs + control-channel hub (run as a second service)
```

Run both `npm run start` and `npm run worker` under systemd (or another supervisor). Put the reverse proxy in front of port 3042.

If you use ModSecurity with the OWASP CRS, exclude `/api/v1/enroll`, `/api/v1/report`, `/api/v1/logs` and `/api/v1/ws` from body inspection. The agent sends gzip bodies with `Content-Encoding: gzip`, which CRS rule 920450 blocks. Also, the console's Server Actions POST their RPC as `text/plain` with a `Next-Action` header, which CRS content-type rules reject — allow requests that carry that header, e.g.:

```apache
SecRule REQUEST_HEADERS:Next-Action "@rx ." "id:1000503,phase:1,nolog,pass,ctl:ruleRemoveById=920420,ctl:ruleRemoveById=920450,ctl:ruleRemoveById=920470"
```

The worker opens a WebSocket hub on `127.0.0.1:3043` (override with `AGENT_WS_PORT`) for the control channel, and an SSE live-stream hub on `127.0.0.1:3044`. Proxy `/api/v1/ws` to the WS hub as a WebSocket upgrade **before** the catch-all proxy (the live-stream SSE goes through the normal `/` proxy to port 3042, which fans out to 3044 internally), e.g. with Apache's `mod_proxy_wstunnel`:

```apache
ProxyPass        /api/v1/ws ws://127.0.0.1:3043/
ProxyPassReverse /api/v1/ws ws://127.0.0.1:3043/
ProxyPass        /          http://127.0.0.1:3042/
ProxyPassReverse /          http://127.0.0.1:3042/
```

Vercel and other serverless hosts are not supported: the worker must run continuously and PostgreSQL is required.

## Usage
1. Open `https://<your-server>/setup` and create the administrator. You need the `SETUP_TOKEN` from `.env`.
2. **Settings**: turn on email. For Gmail, use an app password: Google Account → Security → 2-Step Verification → App passwords. Then send a test mail. Tune detection rules under **Settings → Detection rules**.
3. **Add host**: create an enroll token and run the command shown on the target host, for example:
   ```bash
   sudo npx -y https://<your-server>/agent/minisoc2-agent.tgz install \
     --server https://<your-server> --token <enroll-token> --scan /srv,/var/www,/home
   ```
   This registers the host, copies the agent to `~/.minisoc2/`, schedules an hourly run plus a 30-minute check-in, and sends the first report. Add `--sudo on` to read logs through passwordless sudo when not running as root.
   For hosts that cannot run the agent (shared hosting), use **Hosts → Add pull host (SSH)** instead: the server collects over read-only SSH.
4. (Optional) For near-instant on-demand collection and the live process view, run the control channel as a service on the host:
   ```ini
   # /etc/systemd/system/minisoc2-agent-wait.service
   [Unit]
   Description=minisoc2 agent control channel
   # Flap protection: if the process restarts too fast, stop instead of looping silently.
   StartLimitIntervalSec=120
   StartLimitBurst=5

   [Service]
   ExecStart=/usr/bin/node /root/.minisoc2/minisoc2.mjs wait
   Restart=always
   RestartSec=10

   [Install]
   WantedBy=multi-user.target
   ```
   `systemctl enable --now minisoc2-agent-wait.service`. The host then shows as online and collects within seconds when you press "collect now".
5. Review **Vulnerabilities / Findings**, **Alerts**, **Hosts**, **Processes**, **Crypto**, **Storage** and **Systems**. Each host has a **patch record** of what has been fixed. Add CVEs you must track to **Watched CVEs**.

Agent commands:

```
minisoc2-agent run [--no-update] [--dry-run]
minisoc2-agent checkin                                       # cheap poll; collects only if requested
minisoc2-agent wait                                          # resident control channel (real-time on-demand collect + live process sampling)
minisoc2-agent send-log --source <name> [--file <path>]      # or pipe lines on stdin
minisoc2-agent config [--scan <dir,dir>] [--skip <name,name>] [--auto-update on|off] [--pin <version>|--unpin]
                     [--log-files <path,glob>] [--journal on|off] [--sudo on|off] [--python-envs <dir,dir>]
                     [--aide on|off] [--aide-paths <dir,dir>] [--aide-excludes <dir,dir>]
minisoc2-agent schedule install|remove|show [--every <hours>]
minisoc2-agent version
```

## Updating / upgrading

**Agents converge on their own.** Once the server publishes a newer signed build (`npm run agent:release`), every host picks it up on its next hourly `run` (and the resident `wait` service restarts into it) — signature-verified, no action on the host. To force it immediately on one host: `sudo node /root/.minisoc2/minisoc2.mjs run`, or press **update** for that host in the console (control-channel hosts only). A host whose agent has fallen behind the published build is flagged in the console and the daily digest.

You rarely need to re-install just to update — self-update covers it, and a normal `run` also refreshes the schedule (including migrating an older check-in cadence to the current one). **To re-install** (e.g. to re-point a host at a different server, or to recover a broken agent), mint a fresh enroll token in the console (tokens are limited-use and expire) and run the install command again on the host.

**Upgrading the server:**
```bash
cd minisoc2
git pull
(cd server && npm ci)
cd server
npm run migrate            # migrations are forward-only and idempotent
npm run build
sudo systemctl restart minisoc2 minisoc2-worker   # whatever your unit names are
cd .. && npm run agent:release                     # publish the new signed agent so hosts can self-update
```
Take a `pg_dump -Fc` before a major upgrade. Rolling back is `git checkout <previous>` + `npm ci && npm run build` + restart; the database schema is forward-only, so restore the dump if a migration must be undone.

## Notes
- Run the agent as root to read system-wide files. Without root, unreadable items are skipped and reported as collection errors. Alternatively run it as a user with passwordless sudo and set `config --sudo on`; logs are then read through `sudo -n`.
- Only exact pins (`==`) in `requirements.txt` can be matched. Ranges are skipped.
- Keep the signing private key off the hosts. Replacing it (`npm run keygen -- --force`) makes existing agents reject new builds until they are reinstalled.

## License
This project is licensed under the MIT License - see the LICENSE file for details.

---

# minisoc2（日本語）

> minisoc2 は minisoc の次世代版で、**Linux サーバー専用**（Amazon Linux 2023・Ubuntu、その他 RPM/dpkg/apk 系）の、AI 時代の防御システムです。SBOM／CVE／ログ監視に加え、サーバー側 AIDE 相当のファイル改ざん検知、Sigma によるログ脅威検知、不審プロセス・外部 C2 通信の検知、TLS/SSH 暗号グレーディング、任意の auditd syscall 監視、**ログとプロセスのリアルタイム監視**（ライブ表示＋常時バックグラウンド検知）、エージェントを置けないホスト向けのプル型（読み取り専用 SSH）登録、ホスト／プロジェクトを束ねる **システム（サービス）**、管理者の TOTP 2FA、ホストごとの許可 IP、オンデマンド収集のためのリアルタイム制御チャネル、ホストごとの「対処の記録（パッチ適用履歴）」、コピペで使える Claude Code 修復プロンプトを備えます。ホストへのアクセスは必ず読み取り専用で、サーバーからホストへ書き込みや命令は行いません。Windows / macOS は対象外です。

## 概要
minisoc2 は、数台〜数百台の Linux サーバーを見守る軽量なセルフホスト型 SOC（セキュリティ監視センター）です。ホストへのアクセスは必ず**読み取り専用**で、サーバーからホストへ命令や書き込みを送る経路はありません。

- **エージェント**（`agent/`）：依存ゼロの Node.js 単一ファイル。cron（スケジューラ）から起動され、インストール済みパッケージ・OS の未適用セキュリティ更新・ホストの状態・プロセス・ログを集めてサーバーへ送り、終了します。常駐するのは任意の制御チャネルを有効にしたときだけで、その場合もサーバーができるのは「収集して」と頼むことだけ（任意コマンドの実行経路はありません）。
- **サーバー**（`server/`）：Next.js + PostgreSQL の管理画面と API に加え、脆弱性／脅威フィードの同期・全ホストの照合・常時（視聴に依存しない）検知・リアルタイム制御チャネル・ライブ配信ハブ・メール通知を行うワーカーで構成されます。

現在検知できるもの：

| 対象 | 情報源 |
|---|---|
| アプリ依存の脆弱性（npm の `package-lock.json`、PyPI の `requirements*.txt` の固定版、Packagist の `composer.lock`） | [OSV.dev](https://osv.dev) |
| Debian / Ubuntu / Alpine のパッケージ | OSV.dev |
| RPM 系（Amazon Linux・RHEL 系）の未適用セキュリティ更新 | ホスト自身の `dnf updateinfo`（AL2023 では `--releasever=latest`） |
| 悪用が確認された脆弱性 | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| 悪用確率（今後30日） | [FIRST EPSS](https://www.first.org/epss/) |
| 不審プロセス（リバースシェル、暗号マイナー、`/tmp` 実行、書込可能領域の削除済みバイナリ、Web/DB サーバが起動した子シェル、CPU 張り付き、メモリ暴走） | エージェント／プルのプロセススナップショット |
| 既知の C2／マルウェア／スキャナ／Tor への外向き通信 | ホストの通信先 × 脅威インテリ IoC |
| 弱い TLS/SSH 暗号（RSA ≤1024bit・DSA・SHA-1 署名・TLS1.0/1.1・証明書の期限間近/失効・ECDSA P-256 発行 CA） | エージェント／プルの暗号スキャン |
| ファイル改ざん — `authorized_keys`／`sudoers`／`passwd`／バイナリ／cron／systemd ユニットの変更（AIDE 相当）、任意で auditd の syscall 監視 | エージェントのホスト状態／auditd |
| 新しい待受ポート、新規ログインアカウント | エージェントのホスト状態 |
| ログ脅威（新 IP からの SSH ログイン、ブルートフォース、sudo 失敗／新規ユーザーの sudo、アカウント作成、200 応答した機微な Web パス、404 スキャン多発、ログ量の急増） | journald ＋ ログファイル ＋ Sigma ルール |
| ストレージ逼迫、報告が途絶えたホスト、古いフィード、エージェントの版陳腐化 | サーバー自身 |
| 監視中の CVE（出現時と修正到達時に通知） | サーバー自身 |

ホストの初回報告は基準線になります（まとめメール1通）。以降は新しく見つかったものだけを通知します。「影響なし」と判断した項目は CycloneDX VEX の理由付きで抑止でき、判断が記録として残ります。スキャン型の「状態」アラート（脆弱性・不審プロセス・不正な通信先・弱い暗号）は、次回スキャンで条件が消えると**自動的に解決**し、単発の「イベント」アラート（ログ脅威・ホスト状態変化）は数日で自動的に古くなり落ちます。アラート一覧と通知ベルは、積み上がった履歴ではなく「今まさに真であること」を映します。

メールは行動ファーストです。**即時メール**は「今すぐ対応（Act）」だけ（KEV・EPSS高＋ホスト/フィード/ディスクの健全性・侵入の兆候）を送り、**日次ダイジェスト**は今日やるべき上位タスク（と直近24時間で解消した件数）を先頭に出します。各行はプロンプトを1クリックでコピーできる対応ページへ直リンク。EPSS の低い通常の緊急がメールを埋め尽くすことはなくなります。即時メールは既定でルール単位オフで、常時表示の**通知ベル**がリアルタイムの気づきを担い、各通知はその事象の絞り込み画面へ直リンクします。

AI 防御機能（実装済み）：
- **優先順位付け（どれからやるか）**：各脆弱性を **今すぐ（Act）／今週（Attend）／様子見（Track）** のバケツに分類します（KEV・EPSS＝悪用確率・公開露出・深刻度で判定）。長い一覧が「今日やる数件」に畳まれます。ホームは上位タスクを先頭に出し、`/findings` はこの優先度で並べ EPSS% とバケツを表示、メールも Act 駆動です。
- **対応ユニット（直し方で束ねる）**：ホストの脆弱性を「直し方」でまとめます。**カーネル**（要再起動）／**カーネル以外の OS**（1発の `dnf upgrade --security`・`apt upgrade` の一括更新。CVE 個別ではない）／**各プロジェクト・共有実行環境**。それぞれ 1クリックでコピペ用プロンプトへ行け、ユニットごとの推移スパークライン付き。
- **OS の対処可否**：未解消の OS 脆弱性を **released（修正版あり＝上げれば直る）** と **pending（配布元が未リリース＝今は対処不能）** に色分けします。判定は配布元トラッカー（Ubuntu）と `dnf` 勧告（RPM）を権威に。
- **推移グラフ**：ホームとホスト画面に、未解消件数の90日積み上げ推移（現在値の点つき）を表示。残量と「どれだけ減らせたか」が一目で分かります。
- **ファイル改ざん検知（AIDE 相当）＋ auditd**：エージェントが監視対象のシステムパスを読み取り専用でハッシュ化。基準線はサーバー側で自動確定し、SSH 鍵・sudoers・passwd/shadow・バイナリ・cron・systemd ユニットの変更を通知します。カーネル監査が有効なホストでは auditd の監視キー一致も取り込みます。
- **ログ脅威検知（Sigma）**：SigmaHQ の Linux ルールを同期・行マッチャにコンパイルし、内蔵の高シグナルルールと併用します。カテゴリ別のルール調整（深刻度・ミュート・即時メール）は**設定 → 検知ルール**で行え、即座に反映されます。
- **不審プロセス・外部 C2 検知**：プロセススナップショットからリバースシェル・マイナー・`/tmp` 実行・自己削除ドロッパ・想定外の親子起動を検出し、確立済みの外向き通信を C2/マルウェア/スキャナ/Tor の IoC と突き合わせます。
- **暗号グレーディング**：各ホストの TLS vhost と SSH ホスト鍵を採点し、弱鍵・DSA・SHA-1 署名・TLS1.0/1.1・期限間近/失効の証明書・Chrome 2027 の P-256 CA 連鎖を可視化します。
- **プル型ホスト（読み取り専用 SSH）**：エージェントを動かせないホスト（共用ホスティング／さくらのレンタルサーバー等）向けに、lockfile の SBOM・実行環境のバージョン・ポート・暗号・日次ログを SSH で収集。root 不要・書き込みなし。ホストごとに **1本の持続 SSH セッション**でプロセスを常時サンプリング（毎回ログインし直さない）。
- **システム**：ホストとそのプロジェクトを **システム**（デプロイされたサービス）として束ね、サービスリンク・保護対象フラグ・影響レイヤ・システム単位の SBOM を持てます。脆弱性を「どのサービスに効くか」で読めます。
- **プロジェクト**：評価は登録済みプロジェクトだけに行い、自動検出したディレクトリは承認候補として提示します。サブディレクトリは除外でき、非デプロイの作業控え（`outputs/` やバックアップ）はスキャン対象外にして、古い控えによる誤検知を防ぎます。
- **プロジェクト単位の修復**：脆弱性は「そのプロジェクト配下に実在するバージョン」で表示し（他プロジェクトのバージョンを混在させない）、修正版の目安は導入版と同じメジャー系列に収めます（別系列へのダウングレードは提案しません）。
- **対処の記録（パッチ適用履歴）**：ホストごとに、解消した脆弱性を観測順のタイムラインで表示します（before → after のバージョン、種別＝更新／削除／除外、累積件数）。改善が目に見えて積み上がります。
- ホストごとの**許可 IP**（と全体の既定）、管理画面の **TOTP 2FA**、修正ごとの**コピペ用 Claude Code 修復プロンプト**。

### ログとプロセスのリアルタイム監視
定期報告に加えて、視聴時のみ流れるライブストリームと、常時走るバックグラウンド検知を備えます。

- **ライブ・プロセス画面**（`/processes`）：上部に並び替え可能な `ps` 表（最終サンプルからの経過秒を数える鮮度インジケータ付き・更新のたびに変化セルが一瞬ハイライト）、ホストごとの CPU/RSS 推移、プロセスの**ライフサイクル履歴**（`ps etime` から導いた「いつ起動したか」と「いつ終了したか」）。
- **ライブ・ログ追尾**（`/logs`）：新着の生ログが流れ込み、追加分が一瞬ハイライトされるので「何が増えたか」が見えます。ホスト／カテゴリ／ルールで絞り込み可能。
- **常時検知**：プロセスとログの検知は**誰も見ていなくてもサーバー側で動き続け**、視聴者は追加の“配信”を点けるだけで検知には影響しません。プッシュ型は制御チャネル接続中は 60 秒ごと、プル型は持続 SSH セッションで 60 秒ごとにプロセスをサンプリングします。
- **通知ベル**：常時表示のヘッダーベルが、通知対象アラートの時系列履歴を表示（SSE でライブ追記、新着は一瞬トースト）。各行はその事象の絞り込み画面（対象ホスト・該当アラートをリング強調）へ直リンクし、1タップで事象そのものに着地します。ルール単位の即時メールは別管理・既定オフなので、リアルタイムの気づきで受信箱が溢れることはありません。
- **ブラウザ配信**は Server-Sent Events（SSE）で、セッション認証済みの管理画面経由。追加の inbound ポートもクライアント秘密も不要です。

### オンデマンド収集とリアルタイム制御チャネル
通常はエージェントが定期（毎時）報告し、軽量なチェックイン（30分おき）で画面からの単発収集要求を拾うので、対処後は次の毎時実行を待たずに「解消」へ反映されます。

さらに即時性が欲しい場合は、エージェントを常駐サービス `minisoc2-agent wait` として動かせます。サーバーへ**外向き**の WebSocket を1本張り続け（NAT 越え不要・inbound なし）、サーバーは数秒でオンデマンド収集を push、画面にはオンライン表示が出て、プロセスがライブ表示・検知のため常時サンプリングされます。チャネルで送れるのは固定の動詞（`collect` / `rematch` / `update` / `config`）だけで、エージェントは依然として読み取り専用の収集しか行わないため、任意コマンド実行の面はありません。cron のスケジュールは、チャネル不通時の確実なフォールバックとして併存します。

画面の「対処を確認（今すぐ収集）」ボタンがこれを使います。対処後に押すと、新しい報告が届き次第ページが自動更新されます。

### エージェントの更新
各実行で `<server>/agent/manifest.json` を確認します。新しい版があればダウンロードし、sha256 と **ed25519 署名**を実行中エージェントに埋め込まれた公開鍵で検証してから実行します。どこかで失敗した場合は、ディスク上の最新版で動きます。常駐の `wait` サービスも定期的に確認し、新しい署名ビルドが届いていれば一度終了して、スーパーバイザが新版で起動し直します。版の固定（`minisoc2-agent config --pin <version>`）や更新の停止（`--auto-update off`）が可能です。

minisoc2 サーバーには到達できるが npm やインターネットには出られないホストでも、エージェントは minisoc2 サーバーが配信するため同じように動きます。サーバーに到達できないホストは対象外です。

## インストール

要件：Node.js 20.9+、PostgreSQL 14+、TLS 付きリバースプロキシ（Apache や nginx 等）。

```bash
git clone https://github.com/daishir0/minisoc2.git
cd minisoc2
npm install                 # エージェントのビルドツール
(cd server && npm install)

# 1. データベース
sudo -u postgres psql -c "CREATE USER minisoc2 WITH PASSWORD 'secret';" -c "CREATE DATABASE minisoc2 OWNER minisoc2;"

# 2. 設定
cp server/.env.example server/.env    # すべての値を編集（DATABASE_URL, PUBLIC_URL, MINISOC2_SECRET, SETUP_TOKEN ほか）
npm run keygen                       # エージェントの署名用 ed25519 鍵ペア
npm run agent:release                # エージェントをビルド・署名して server/data/agent へ

# 3. サーバー
cd server
npm run migrate
npm run build
npm run start      # 管理画面 + API（ポート 3042）
npm run worker     # バックグラウンドジョブ + 制御チャネルのハブ（別サービスとして常駐）
```

`npm run start` と `npm run worker` の両方を systemd（等のスーパーバイザ）で常駐させ、リバースプロキシをポート 3042 の前段に置きます。

ModSecurity + OWASP CRS を使う場合は、`/api/v1/enroll`・`/api/v1/report`・`/api/v1/logs`・`/api/v1/ws` をボディ検査から除外してください（エージェントは `Content-Encoding: gzip` の本文を送るため、CRS ルール 920450 が阻害します）。また、管理画面の Server Actions は RPC を `text/plain`＋`Next-Action` ヘッダで POST するため CRS のコンテンツタイプ系ルールに弾かれます。次のように当ヘッダを持つリクエストを許可してください：

```apache
SecRule REQUEST_HEADERS:Next-Action "@rx ." "id:1000503,phase:1,nolog,pass,ctl:ruleRemoveById=920420,ctl:ruleRemoveById=920450,ctl:ruleRemoveById=920470"
```

ワーカーは制御チャネル用の WebSocket ハブを `127.0.0.1:3043`（`AGENT_WS_PORT` で変更可）、ライブ配信用の SSE ハブを `127.0.0.1:3044` で開きます。`/api/v1/ws` を、全体のプロキシより**前**に WebSocket アップグレードとしてプロキシしてください（ライブ配信 SSE は通常の `/`→3042 経由で、内部的に 3044 へ中継されます）。Apache の `mod_proxy_wstunnel` 例：

```apache
ProxyPass        /api/v1/ws ws://127.0.0.1:3043/
ProxyPassReverse /api/v1/ws ws://127.0.0.1:3043/
ProxyPass        /          http://127.0.0.1:3042/
ProxyPassReverse /          http://127.0.0.1:3042/
```

Vercel 等のサーバーレスは非対応です（ワーカーの常駐と PostgreSQL が必須）。

## 使い方
1. `https://<your-server>/setup` を開き、管理者を作成します（`.env` の `SETUP_TOKEN` が必要）。
2. **設定**：メールを有効化します。Gmail はアプリパスワード（Google アカウント → セキュリティ → 2段階認証 → アプリパスワード）を使い、テスト送信します。**設定 → 検知ルール**でルールを調整できます。
3. **ホスト追加**：登録トークンを作り、対象ホストで表示されたコマンドを実行します。例：
   ```bash
   sudo npx -y https://<your-server>/agent/minisoc2-agent.tgz install \
     --server https://<your-server> --token <enroll-token> --scan /srv,/var/www,/home
   ```
   ホストを登録し、エージェントを `~/.minisoc2/` にコピーし、毎時実行と30分おきのチェックインを設定し、初回報告を送ります。root で動かさずログを読むには `--sudo on`（パスワード不要 sudo）を付けます。
   エージェントを動かせないホスト（共用ホスティング）は、代わりに **ホスト → プル型を追加（SSH）** を使います（サーバーが読み取り専用 SSH で収集）。
4. （任意）即時のオンデマンド収集とライブ・プロセス表示が欲しい場合は、ホストで制御チャネルを常駐サービスにします：
   ```ini
   # /etc/systemd/system/minisoc2-agent-wait.service
   [Unit]
   Description=minisoc2 agent control channel
   # フラップ保護：短時間に再起動を繰り返したら、黙って無限ループせず停止する。
   StartLimitIntervalSec=120
   StartLimitBurst=5

   [Service]
   ExecStart=/usr/bin/node /root/.minisoc2/minisoc2.mjs wait
   Restart=always
   RestartSec=10

   [Install]
   WantedBy=multi-user.target
   ```
   `systemctl enable --now minisoc2-agent-wait.service`。以降、画面にオンライン表示が出て、「今すぐ収集」で数秒で反映されます。
5. **脆弱性／Findings**・**アラート**・**ホスト**・**プロセス**・**暗号**・**ストレージ**・**システム**を確認します。各ホストには「**対処の記録**」があり、何を直したかが時系列で残ります。必ず追う CVE は **監視中の CVE** に登録します。

エージェントのコマンド：

```
minisoc2-agent run [--no-update] [--dry-run]
minisoc2-agent checkin                                       # 軽量ポーリング。要求時のみ収集
minisoc2-agent wait                                          # 常駐の制御チャネル（リアルタイムのオンデマンド収集＋ライブ・プロセスサンプリング）
minisoc2-agent send-log --source <name> [--file <path>]      # または標準入力で行を渡す
minisoc2-agent config [--scan <dir,dir>] [--skip <name,name>] [--auto-update on|off] [--pin <version>|--unpin]
                     [--log-files <path,glob>] [--journal on|off] [--sudo on|off] [--python-envs <dir,dir>]
                     [--aide on|off] [--aide-paths <dir,dir>] [--aide-excludes <dir,dir>]
minisoc2-agent schedule install|remove|show [--every <hours>]
minisoc2-agent version
```

## 更新・アップグレード

**エージェントは自動で最新に揃います。** サーバーが新しい署名ビルドを公開（`npm run agent:release`）すると、各ホストは次の毎時 `run` で取り込み（常駐 `wait` も新版で起動し直し）、署名検証のうえ適用します。ホスト側の操作は不要です。1台だけ即時に反映したいときは `sudo node /root/.minisoc2/minisoc2.mjs run`、または画面の該当ホストの **update**（制御チャネル接続中のみ）。公開版より古いままのホストは画面と日次ダイジェストで可視化されます。

更新のためだけに再インストールする必要はほぼありません（自己更新で足り、通常の `run` でもスケジュール＝古いチェックイン間隔の現行への移行を含む＝が更新されます）。**再インストール**（別サーバーへの付け替えや、壊れたエージェントの復旧）が必要なときは、画面で新しい登録トークンを発行し（トークンは使用回数制限・有効期限あり）、ホストで install コマンドを再実行します。

**サーバーのアップグレード：**
```bash
cd minisoc2
git pull
(cd server && npm ci)
cd server
npm run migrate            # マイグレーションは前方専用・冪等
npm run build
sudo systemctl restart minisoc2 minisoc2-worker   # ユニット名は環境に合わせて
cd .. && npm run agent:release                     # 新しい署名エージェントを公開し、各ホストが自己更新できるようにする
```
大きめのアップグレード前は `pg_dump -Fc` を取得してください。コードのロールバックは `git checkout <前のSHA>` ＋ `npm ci && npm run build` ＋再起動。スキーマは前方専用のため、マイグレーションを戻す必要がある場合はダンプから復元します。

## 注意
- システム全体のファイルを読むにはエージェントを root で実行します。root でない場合、読めない項目はスキップされ収集エラーとして報告されます。あるいはパスワード不要 sudo のユーザーで実行し `config --sudo on` を設定すると、ログは `sudo -n` 経由で読みます。
- `requirements.txt` は厳密な固定（`==`）のみ照合できます。範囲指定はスキップします。
- 署名用の秘密鍵はホストに置かないでください。鍵を差し替える（`npm run keygen -- --force`）と、既存エージェントは再インストールするまで新しいビルドを拒否します。

## ライセンス
本プロジェクトは MIT ライセンスです。詳細は LICENSE ファイルを参照してください。
