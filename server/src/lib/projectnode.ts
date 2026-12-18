// Which Node.js each project (system) on a host uses. Three signals, most-authoritative first:
//   1. declared in-repo: package.json engines.node / .nvmrc / .node-version (ecosystem 'node-engine')
//   2. actual: the node binary a running service for that project executes (host_services.bin/runtime_root)
//   3. fallback: the host's default node interpreter (host_packages ecosystem 'runtime' name 'node')
// Generic/portable — no host-specific assumptions.
import { q } from './db';

export interface ProjectNode {
  declared: string[];      // declared constraints/pins (may be several across files/subdirs)
  declaredSource: string;  // where the declaration came from (engines / .nvmrc / .node-version)
  actual: string;          // concrete node version the service runs (resolved), '' if unknown
  usesHostDefault: boolean; // actual resolved to the host's default node (no project-specific pin)
}

// Pull a concrete X.Y.Z out of a node binary path (nvm: .../node/v20.11.0/bin/node, volta/fnm similar).
function versionInPath(p: string): string {
  const m = p.match(/(?:node[\/\\]v?|[\/\\]v)(\d+\.\d+\.\d+)/) ?? p.match(/(\d+\.\d+\.\d+)/);
  return m ? m[1] : '';
}

const srcLabel = (s: string): string =>
  s.endsWith('.nvmrc') ? '.nvmrc' : s.endsWith('.node-version') ? '.node-version' : s.endsWith('package.json') ? 'engines.node' : '';

export async function projectNodes(hostId: string): Promise<{ byRoot: Map<string, ProjectNode>; hostDefault: string }> {
  // host default node interpreter
  const def = await q<{ version: string }>("SELECT version FROM host_packages WHERE host_id=$1 AND ecosystem='runtime' AND name='node' ORDER BY version DESC LIMIT 1", [hostId]);
  const hostDefault = def[0]?.version ?? '';

  // declared node-engine rows, expanded per system root
  const declared = await q<{ version: string; sources: string[]; systems: string[] }>("SELECT version, sources, systems FROM host_packages WHERE host_id=$1 AND ecosystem='node-engine'", [hostId]);
  const byRoot = new Map<string, ProjectNode>();
  const ensure = (root: string): ProjectNode => {
    let e = byRoot.get(root);
    if (!e) { e = { declared: [], declaredSource: '', actual: '', usesHostDefault: false }; byRoot.set(root, e); }
    return e;
  };
  for (const r of declared) {
    for (const root of r.systems ?? []) {
      const e = ensure(root);
      if (!e.declared.includes(r.version)) e.declared.push(r.version);
      const lbl = (r.sources ?? []).map(srcLabel).find(Boolean) ?? '';
      if (lbl && !e.declaredSource) e.declaredSource = lbl;
    }
  }

  // actual node from node-running services
  const svcs = await q<{ system_root: string | null; bin: string | null; runtime_root: string | null }>("SELECT system_root, bin, runtime_root FROM host_services WHERE host_id=$1 AND system_root IS NOT NULL AND (bin ILIKE '%node%' OR runtime_root ILIKE '%node%')", [hostId]);
  for (const s of svcs) {
    const root = s.system_root!;
    const e = ensure(root);
    const path = `${s.runtime_root ?? ''} ${s.bin ?? ''}`;
    const inPath = versionInPath(path);
    if (inPath) { e.actual = inPath; }
    else if (hostDefault) { e.actual = hostDefault; e.usesHostDefault = true; }
  }
  return { byRoot, hostDefault };
}

// One-line label for a project's node (compact, for list rows).
export function nodeLabel(pn: ProjectNode | undefined, hostDefault: string): { text: string; title: string } | null {
  if (pn) {
    if (pn.actual && !pn.usesHostDefault) return { text: `node ${pn.actual}`, title: `サービスが実行するNode: ${pn.actual}` };
    if (pn.declared.length) return { text: `node ${pn.declared.join(' / ')}`, title: `宣言（${pn.declaredSource || 'engines/.nvmrc'}）: ${pn.declared.join(', ')}` };
    if (pn.usesHostDefault && hostDefault) return { text: `node ${hostDefault}`, title: `ホスト既定のNodeで実行: ${hostDefault}` };
  }
  if (hostDefault) return { text: `node ${hostDefault}`, title: `ホスト既定のNode（プロジェクト固有の指定なし）: ${hostDefault}` };
  return null;
}
