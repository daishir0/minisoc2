'use client';

import { Fragment, useMemo, useState } from 'react';
import { CopyBlock } from '@/components/CopyBlock';
import { Masked, useMask } from '@/components/Mask';
import { tlsPrompt, type CryptoPromptTls, type CryptoPromptSsh } from '@/lib/tlsprompt';

// 資産 ▸ 暗号/鍵. One table of TLS certificates (grouped per certificate — a wildcard shared by N vhosts is
// one row, expandable to its member domains) and one of SSH host keys. The server page shapes the rows so
// this client component stays free of server-only imports. Tick certs/keys → one READ-ONLY Claude Code
// audit prompt per host (host-guard prevents cross-host mixing), mirroring LogThreatPicker.
export interface TlsCertRow {
  id: string;            // hostId:certFp (selection key)
  hostId: string; host: string; address: string;
  cn: string;
  domains: string[];     // vhost + SAN union served by this cert
  keyAlgo: string; keyBits: number; sigAlgo: string;
  notAfter: string | null; expiryDays: number | null;
  protocols: string[]; pfs: boolean; hsts: boolean; cipher: string;
  grade: string;
  scannedAt: string;
  caCn: string; caKeyAlgo: string; caKeyBits: number;
  members: { vhost: string; protocols: string[]; cipher: string; hsts: boolean }[];
}
export interface SshKeyRow {
  id: string; hostId: string; host: string; address: string;
  file: string; algo: string; bits: number; grade: string; scannedAt: string;
}

const GRADE_TONE: Record<string, string> = { A: 'bg-emerald-600', B: 'bg-emerald-600', C: 'bg-amber-500', D: 'bg-amber-500', F: 'bg-red-600' };
function Grade({ g }: { g: string }) {
  return <span className={`inline-block rounded px-1.5 text-[11px] font-semibold leading-5 text-white ${GRADE_TONE[g] ?? 'bg-gray-500'}`}>{g || '—'}</span>;
}
// Column header whose meaning is revealed on BOTH hover (desktop) and tap (touch). The ⓘ marker toggles a
// small popover; title= keeps the native desktop tooltip too. Tap again or tap elsewhere (blur) to close.
function Th({ label, help, className = '' }: { label: string; help: string; className?: string }) {
  const [open, setOpen] = useState(false);
  return (
    <th className={`whitespace-nowrap px-2 py-1.5 text-left font-medium ${className}`}>
      <button type="button" title={help} onClick={() => setOpen((o) => !o)} onBlur={() => setOpen(false)}
        className="relative inline-flex cursor-help items-center gap-0.5 text-left font-medium">
        <span className="border-b border-dotted border-muted/60">{label}</span>
        <span aria-hidden className="text-[9px] text-muted">ⓘ</span>
        {open && (
          <span className="absolute left-0 top-full z-30 mt-1 w-56 whitespace-normal rounded-md border border-line bg-panel p-2 text-[11px] font-normal leading-snug text-fg shadow-lg">{help}</span>
        )}
      </button>
    </th>
  );
}
const fmtDate = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString('ja-JP', { year: 'numeric', month: '2-digit', day: '2-digit' }) : '—');
const hasOldProto = (p: string[]) => p.some((x) => /TLS1\.?[01]|SSLv/i.test(x));
const isEcP256 = (algo: string, bits: number) => /ec(dsa)?/i.test(algo) && bits === 256;
const isEd = (algo: string) => /ed25519/i.test(algo);

function Expiry({ days, date }: { days: number | null; date: string | null }) {
  if (days == null) return <span className="text-muted">—</span>;
  const tone = days < 0 ? 'text-red-600 font-semibold' : days <= 7 ? 'text-red-600 font-semibold' : days <= 30 ? 'text-amber-600 font-semibold' : 'text-fg';
  const txt = days < 0 ? `失効(${-days}日前)` : `あと${days}日`;
  return <span className={tone} title={fmtDate(date)}>{txt}</span>;
}

export function CryptoTable({ tls, ssh }: { tls: TlsCertRow[]; ssh: SshKeyRow[] }) {
  const [onlyAttn, setOnlyAttn] = useState(false);
  const [sort, setSort] = useState<'grade' | 'expiry' | 'host'>('grade');
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [show, setShow] = useState(false);

  const tlsAttn = (r: TlsCertRow) => r.grade === "F" || r.grade === "C" || (r.expiryDays != null && r.expiryDays <= 30) || hasOldProto(r.protocols) || isEcP256(r.caKeyAlgo, r.caKeyBits);
  const sshAttn = (r: SshKeyRow) => r.grade !== 'A' && r.grade !== '';

  const tlsRows = useMemo(() => {
    let rows = onlyAttn ? tls.filter(tlsAttn) : tls.slice();
    const gradeRank = (g: string) => ({ F: 0, D: 1, C: 2, B: 3, A: 4 } as Record<string, number>)[g] ?? 5;
    rows.sort((a, b) =>
      sort === 'expiry' ? (a.expiryDays ?? 1e9) - (b.expiryDays ?? 1e9)
        : sort === 'host' ? a.host.localeCompare(b.host) || a.cn.localeCompare(b.cn)
          : gradeRank(a.grade) - gradeRank(b.grade) || (a.expiryDays ?? 1e9) - (b.expiryDays ?? 1e9));
    return rows;
  }, [tls, onlyAttn, sort]);
  const sshRows = useMemo(() => (onlyAttn ? ssh.filter(sshAttn) : ssh).slice().sort((a, b) => a.host.localeCompare(b.host) || a.file.localeCompare(b.file)), [ssh, onlyAttn]);

  const toggle = (set: Set<string>, id: string, upd: (s: Set<string>) => void) => { const n = new Set(set); if (n.has(id)) n.delete(id); else n.add(id); upd(n); };
  const toggleSel = (id: string) => toggle(sel, id, setSel);
  const toggleOpen = (id: string) => toggle(open, id, setOpen);

  const selectableIds = useMemo(() => [...tlsRows.map((r) => r.id), ...sshRows.map((r) => r.id)], [tlsRows, sshRows]);
  const allOn = selectableIds.length > 0 && selectableIds.every((id) => sel.has(id));

  // Selected items grouped by host → one audit prompt per host.
  const groups = useMemo(() => {
    const by = new Map<string, { host: string; address: string; hostId: string; tls: CryptoPromptTls[]; ssh: CryptoPromptSsh[] }>();
    const g = (hostId: string, host: string, address: string) => {
      let e = by.get(hostId);
      if (!e) { e = { host, address, hostId, tls: [], ssh: [] }; by.set(hostId, e); }
      return e;
    };
    for (const r of tlsRows) if (sel.has(r.id)) g(r.hostId, r.host, r.address).tls.push({ cn: r.cn, domains: r.domains, keyAlgo: r.keyAlgo, keyBits: r.keyBits, sigAlgo: r.sigAlgo, notAfter: r.notAfter, protocols: r.protocols, pfs: r.pfs, hsts: r.hsts });
    for (const r of sshRows) if (sel.has(r.id)) g(r.hostId, r.host, r.address).ssh.push({ file: r.file, algo: r.algo, bits: r.bits });
    return [...by.values()];
  }, [tlsRows, sshRows, sel]);

  // Markdown export of the two tables (the rows currently shown, honoring the 要対処 filter and sort).
  const masked = useMask();
  const [mdCopied, setMdCopied] = useState(false);
  const esc = (s: string) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
  const chrome = (r: TlsCertRow) => (!r.caKeyAlgo ? '—' : isEcP256(r.caKeyAlgo, r.caKeyBits) ? '要再発行' : '対象外');
  const pqc = (r: TlsCertRow) => (isEcP256(r.keyAlgo, r.keyBits) || isEd(r.keyAlgo) ? '候補' : '—');
  const expiry = (r: TlsCertRow) => (r.expiryDays == null ? '—' : r.expiryDays < 0 ? `失効${-r.expiryDays}日前` : `あと${r.expiryDays}日`);
  const buildMd = () => {
    const t = ['## TLS証明書',
      '| グレード | 証明書(CN) | ホスト | 鍵 | 発行CA | CA鍵 | Chrome2027 | PQC移行 | 署名 | プロトコル | PFS | HSTS | 有効期限 | 更新日時 |',
      '|---|---|---|---|---|---|---|---|---|---|---|---|---|---|',
      ...tlsRows.map((r) => `| ${r.grade || '—'} | ${esc(r.cn || r.domains[0] || '')}${r.domains.length > 1 ? ` (+${r.domains.length - 1})` : ''} | ${esc(r.host)} | ${esc(r.keyAlgo)} ${r.keyBits || ''} | ${esc(r.caCn || '—')} | ${r.caKeyAlgo ? `${esc(r.caKeyAlgo)} ${r.caKeyBits || ''}` : '—'} | ${chrome(r)} | ${pqc(r)} | ${esc(r.sigAlgo || '—')} | ${esc(r.protocols.join(', ') || '—')} | ${r.pfs ? '✓' : '—'} | ${r.hsts ? '✓' : '—'} | ${expiry(r)} | ${fmtDate(r.scannedAt)} |`)];
    const s = ['', '## SSHホスト鍵',
      '| グレード | ホスト | 鍵ファイル | アルゴリズム | ビット | 更新日時 |',
      '|---|---|---|---|---|---|',
      ...sshRows.map((r) => `| ${r.grade || '—'} | ${esc(r.host)} | ${esc(r.file)} | ${esc(r.algo || '—')} | ${r.bits || '—'} | ${fmtDate(r.scannedAt)} |`)];
    return [...t, ...s].join('\n');
  };
  const copyMd = async () => {
    if (masked) return;
    try { await navigator.clipboard.writeText(buildMd()); setMdCopied(true); setTimeout(() => setMdCopied(false), 1500); } catch { /* clipboard blocked */ }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <label className="flex items-center gap-1.5 text-xs text-muted">
          <input type="checkbox" checked={onlyAttn} onChange={(e) => setOnlyAttn(e.target.checked)} /> 要対処のみ
        </label>
        <label className="flex items-center gap-1.5 text-xs text-muted">
          並び替え
          <select value={sort} onChange={(e) => setSort(e.target.value as typeof sort)} className="rounded border border-line bg-bg px-1 py-0.5 text-xs">
            <option value="grade">グレード</option>
            <option value="expiry">期限が近い順</option>
            <option value="host">ホスト名</option>
          </select>
        </label>
        <label className="flex items-center gap-1.5 text-xs text-muted">
          <input type="checkbox" checked={allOn} onChange={(e) => setSel(e.target.checked ? new Set(selectableIds) : new Set())} /> すべて選択
        </label>
        <button type="button" onClick={() => setShow((v) => !v)} disabled={!sel.size} className="btn text-xs disabled:opacity-50">
          {show ? '閉じる' : `📋 選択した対象の点検プロンプトを生成（${sel.size}）`}
        </button>
        {show && groups.length > 1 && <span className="text-xs text-muted">※ 複数ホストはホストごとに分割（取り違え防止）</span>}
        <button type="button" onClick={copyMd} disabled={masked} title={masked ? 'デモ用マスク中はコピーできません（解除してください）' : '表示中の全テーブルをMarkdownでコピー'} className="btn-ghost text-xs disabled:opacity-50">
          {masked ? '🕶 マスク中（コピー不可）' : mdCopied ? 'コピーしました' : '📋 全テーブルをMarkdownでコピー'}
        </button>
      </div>

      {/* --- TLS certificates --- */}
      <div>
        <h3 className="mb-1 text-sm font-semibold">TLS証明書 <span className="text-xs font-normal text-muted">（{tlsRows.length}件・証明書単位。ワイルドカードは1行にまとめ、▸で対象ドメインを展開）</span></h3>
        {tlsRows.length === 0 ? <p className="text-sm text-muted">該当なし。</p> : (
          <div className="overflow-x-auto rounded-lg border border-line">
            <table className="w-full min-w-[1000px] text-xs">
              <thead className="border-b border-line bg-panel text-muted">
                <tr>
                  <th className="w-8 px-2 py-1.5"></th>
                  <Th label="グレード" help="証明書の総合評価。A=問題なし、C=旧プロトコル/SHA-1署名など要改善、F=弱鍵・失効など危険。" />
                  <Th label="証明書 (CN)" help="証明書のコモンネーム。ワイルドカード(*.example.com)は複数ドメインを1枚で担います。" />
                  <Th label="ホスト" help="この証明書を提供しているサーバー(minisoc2の管理ホスト)。" />
                  <Th label="鍵" help="リーフ証明書の公開鍵のアルゴリズムと強度。RSAは2048bit以上必須(1024bit以下は危険)。ECDSA/Ed25519は短くても強い。" />
                  <Th label="発行CA" help="この証明書を発行した中間CA。Chrome 2027-03の信頼停止はこのCAの鍵で決まります。" />
                  <Th label="CA鍵" help="発行CAの鍵アルゴリズム/強度。ECDSA P-256 のCAはChromeが2027-03-15に信頼停止します。P-384やRSAは対象外。" />
                  <Th label="Chrome 2027-03" help="発行CAがECDSA P-256なら🔴要再発行（2027-03-15以降Chromeが全画面警告）。それ以外は✅対象外。" />
                  <Th label="PQC移行" help="リーフ鍵がECDSA P-256/Ed25519なら🟡移行候補（将来のPQC/量子対策で推奨。ブロックではない）。RSA-2048/3072・P-384以上は—。" />
                  <Th label="署名" help="証明書の署名アルゴリズム。SHA-256以上が必須。SHA-1/MD5は危険。" />
                  <Th label="プロトコル" help="有効なTLSバージョン。TLS1.2/1.3のみが安全。TLS1.0/1.1・SSLv3は脆弱(POODLE/BEAST)。" />
                  <Th label="PFS" help="前方秘匿性(ECDHE)。ありなら将来鍵が漏れても過去通信は復号されません。" />
                  <Th label="HSTS" help="HTTP Strict Transport Security。常時HTTPS強制のヘッダ。HTTPSサイトでは設定推奨。" />
                  <Th label="有効期限" help="証明書の失効まで。30日以内は要更新、失効は即対応(Let's Encryptの自動更新稼働を確認)。" />
                  <Th label="更新日時" help="minisoc2がこの情報を最後に収集した日時(約1日ごと)。" />
                </tr>
              </thead>
              <tbody>
                {tlsRows.map((r) => {
                  const isOpen = open.has(r.id);
                  const extra = Math.max(0, r.domains.length - 1);
                  return (
                    <Fragment key={r.id}>
                      <tr className={`border-b border-line/60 ${tlsAttn(r) ? 'bg-amber-500/5' : ''}`}>
                        <td className="px-2 py-1.5 align-top"><input type="checkbox" checked={sel.has(r.id)} onChange={() => toggleSel(r.id)} aria-label="点検対象に追加" /></td>
                        <td className="px-2 py-1.5 align-top"><Grade g={r.grade} /></td>
                        <td className="px-2 py-1.5 align-top">
                          <button type="button" onClick={() => toggleOpen(r.id)} className="text-left font-medium hover:underline">
                            <span className="mr-1 inline-block text-muted">{extra > 0 ? (isOpen ? '▾' : '▸') : ''}</span>
                            <Masked kind="domain">{r.cn || '(CN不明)'}</Masked>
                            {extra > 0 && <span className="ml-1 text-[10px] text-muted">+{extra}ドメイン</span>}
                          </button>
                        </td>
                        <td className="px-2 py-1.5 align-top"><Masked kind="host">{r.host}</Masked></td>
                        <td className="px-2 py-1.5 align-top whitespace-nowrap">{r.keyAlgo} {r.keyBits || ''}</td>
                        <td className="px-2 py-1.5 align-top whitespace-nowrap"><Masked kind="generic">{r.caCn || '—'}</Masked></td>
                        <td className="px-2 py-1.5 align-top whitespace-nowrap"><span className={isEcP256(r.caKeyAlgo, r.caKeyBits) ? 'text-red-600 font-semibold' : ''}>{r.caKeyAlgo ? `${r.caKeyAlgo} ${r.caKeyBits || ''}` : '—'}</span></td>
                        <td className="px-2 py-1.5 align-top whitespace-nowrap">{!r.caKeyAlgo ? <span className="text-muted">—</span> : isEcP256(r.caKeyAlgo, r.caKeyBits) ? <span className="rounded bg-red-100 px-1 text-[10px] text-red-700 dark:bg-red-950 dark:text-red-200" title="2027-03-15以降Chromeが全画面警告。P-256以外のCAへ再発行を">🔴 要再発行</span> : <span className="rounded bg-emerald-100 px-1 text-[10px] text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">✅ 対象外</span>}</td>
                        <td className="px-2 py-1.5 align-top whitespace-nowrap">{isEcP256(r.keyAlgo, r.keyBits) || isEd(r.keyAlgo) ? <span className="rounded bg-amber-100 px-1 text-[10px] text-amber-800 dark:bg-amber-950 dark:text-amber-200" title="将来のPQC/量子対策で移行推奨（ブロックではない）">🟡 候補</span> : <span className="text-muted">—</span>}</td>
                        <td className="px-2 py-1.5 align-top whitespace-nowrap">{r.sigAlgo || '—'}</td>
                        <td className="px-2 py-1.5 align-top whitespace-nowrap">
                          <span className={hasOldProto(r.protocols) ? 'text-amber-600 font-semibold' : ''}>{r.protocols.join(', ') || '—'}</span>
                        </td>
                        <td className="px-2 py-1.5 align-top">{r.pfs ? '✓' : <span className="text-amber-600">—</span>}</td>
                        <td className="px-2 py-1.5 align-top">{r.hsts ? '✓' : <span className="text-amber-600" title="HSTS未設定">🟡</span>}</td>
                        <td className="px-2 py-1.5 align-top whitespace-nowrap"><Expiry days={r.expiryDays} date={r.notAfter} /></td>
                        <td className="px-2 py-1.5 align-top whitespace-nowrap text-muted">{fmtDate(r.scannedAt)}</td>
                      </tr>
                      {isOpen && (
                        <tr className="border-b border-line/60 bg-bg">
                          <td></td>
                          <td colSpan={14} className="px-3 py-2">
                            <div className="text-[11px] text-muted mb-1">この証明書が提供するドメイン（{r.domains.length}）</div>
                            <div className="flex flex-wrap gap-1.5">
                              {r.domains.map((d) => <span key={d} className="rounded bg-panel px-1.5 py-0.5 text-[11px]"><Masked kind="domain">{d}</Masked></span>)}
                            </div>
                            {r.members.length > 1 && (
                              <div className="mt-2 space-y-0.5 text-[11px] text-muted">
                                {r.members.map((m) => (
                                  <div key={m.vhost}><Masked kind="domain">{m.vhost}</Masked>：{m.protocols.join(', ') || '—'}{m.cipher ? ` / ${m.cipher}` : ''}{m.hsts ? ' / HSTS' : ''}</div>
                                ))}
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* --- SSH host keys --- */}
      <div>
        <h3 className="mb-1 text-sm font-semibold">SSHホスト鍵 <span className="text-xs font-normal text-muted">（{sshRows.length}件）</span></h3>
        {sshRows.length === 0 ? <p className="text-sm text-muted">該当なし。</p> : (
          <div className="overflow-x-auto rounded-lg border border-line">
            <table className="w-full min-w-[520px] text-xs">
              <thead className="border-b border-line bg-panel text-muted">
                <tr>
                  <th className="w-8 px-2 py-1.5"></th>
                  <Th label="グレード" help="SSHホスト鍵の評価。A=問題なし、F=DSA・RSA-1024以下など危険。" />
                  <Th label="ホスト" help="この鍵を持つサーバー。" />
                  <Th label="鍵ファイル" help="SSHホスト鍵の公開鍵ファイル名。" />
                  <Th label="アルゴリズム" help="Ed25519/ECDSAが推奨。RSAは2048bit以上。DSAは非推奨。" />
                  <Th label="ビット" help="鍵長。RSAは2048bit以上必須。EC系は短くても強い。" />
                  <Th label="更新日時" help="minisoc2がこの情報を最後に収集した日時。" />
                </tr>
              </thead>
              <tbody>
                {sshRows.map((r) => (
                  <tr key={r.id} className={`border-b border-line/60 ${sshAttn(r) ? 'bg-amber-500/5' : ''}`}>
                    <td className="px-2 py-1.5"><input type="checkbox" checked={sel.has(r.id)} onChange={() => toggleSel(r.id)} aria-label="点検対象に追加" /></td>
                    <td className="px-2 py-1.5"><Grade g={r.grade} /></td>
                    <td className="px-2 py-1.5"><Masked kind="host">{r.host}</Masked></td>
                    <td className="px-2 py-1.5 font-mono text-[11px]">{r.file}</td>
                    <td className="px-2 py-1.5 whitespace-nowrap">{r.algo || '—'}</td>
                    <td className="px-2 py-1.5">{r.bits || '—'}</td>
                    <td className="px-2 py-1.5 whitespace-nowrap text-muted">{fmtDate(r.scannedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* --- generated prompts (one per host) --- */}
      {show && groups.map((g) => (
        <div key={g.hostId} className="rounded-lg border border-line p-2">
          {groups.length > 1 && <div className="mb-1 text-xs font-semibold"><Masked kind="host">{g.host}</Masked>（TLS {g.tls.length} / SSH {g.ssh.length}）</div>}
          <CopyBlock
            text={tlsPrompt({ host: g.host, address: g.address, hostId: g.hostId }, g.tls, g.ssh)}
            mask={[{ from: g.host, kind: 'host' }, { from: g.address, kind: 'addr' }]}
          />
        </div>
      ))}
    </div>
  );
}
