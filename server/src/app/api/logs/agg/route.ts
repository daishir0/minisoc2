import { currentUser } from '@/lib/auth';
import { aggregate, aggregateDeviation } from '@/lib/logagg';
import { MEASURES, type DimKey, type MeasureKey } from '@/lib/logexplore';
import { getPolicy } from '@/lib/settings';
import { isTrusted } from '@/lib/ipallow';

// Aggregated log data for the explorer panel.
//   ?measure=&dim=&range=&mode=total|ratio|wow&host=&cat=&vhost=&rule=&source=&ip=&day=
// total → {days, rows:[{k,d,v}]}; ratio/wow → {mode, rows:[{k,cur,base,ratio}]} (anomaly ranking).
export async function GET(req: Request) {
  if (!(await currentUser())) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const sp = new URL(req.url).searchParams;
  const md = MEASURES.find((m) => m.k === sp.get('measure'));
  if (!md) return Response.json({ error: 'bad measure' }, { status: 400 });
  const dim = sp.get('dim') as DimKey;
  if (!md.dims.includes(dim)) return Response.json({ error: 'bad dim for measure' }, { status: 400 });
  const days = Math.min(90, Math.max(1, Number(sp.get('range') ?? 30) || 30));
  const filters: Record<string, string | undefined> = {};
  for (const k of ['host', 'cat', 'vhost', 'rule', 'source', 'ip', 'day', 'status', 'path']) { const v = sp.get(k); if (v) filters[k] = v; }
  const mode = sp.get('mode');
  const res = (mode === 'ratio' || mode === 'wow')
    ? await aggregateDeviation({ measure: md.k as MeasureKey, dim, days, filters }, mode)
    : await aggregate({ measure: md.k as MeasureKey, dim, days, filters });
  // Per-IP view: drop trusted IPs by default (toggle ?trusted=show keeps them), matching the raw-log viewer.
  if (dim === 'ip' && sp.get('trusted') !== 'show' && Array.isArray((res as { rows?: { k: string }[] }).rows)) {
    const trusted = (await getPolicy()).trustedIps ?? [];
    if (trusted.length) {
      const r = res as { rows: { k: string }[] };
      r.rows = r.rows.filter((row) => !isTrusted(row.k, trusted));
    }
  }
  return Response.json(res);
}
