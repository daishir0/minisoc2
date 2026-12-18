// Shared WHERE builder for the findings list, so the page and the CSV export apply identical filters
// (status / severity view / host / KEV / source / system / free-text). Single source of truth: if the
// filtering rules change, both the on-screen table and the downloaded CSV change together.
import { getPolicy } from './settings';
import { sevInSql } from './severity';

export const SEV_VALUES = ['critical', 'high', 'medium', 'low', 'unknown'];

export interface FindingsFilter {
  status: string;
  withAcked: boolean;
  whereSql: string;
  params: unknown[];
  showAll: boolean;
  sevParam: string;
  screenLevel: string;
}

export async function buildFindingsWhere(sp: Record<string, string | undefined>): Promise<FindingsFilter> {
  const status = ['open', 'suppressed', 'resolved'].includes(sp.status ?? '') ? sp.status! : 'open';
  // "acked=1" widens the default 未対応 view to ALSO include 確認済み（影響なし/VEX）, so acked items stay
  // visible on demand. Off by default (open only); ignored when an explicit non-open status is chosen.
  const withAcked = sp.acked === '1' && status === 'open';
  const where: string[] = [];
  const params: unknown[] = [];
  if (withAcked) where.push("f.status IN ('open','suppressed')");
  else { params.push(status); where.push('f.status=$1'); }
  // The severity dropdown carries the active view so it can never disagree with the results:
  //   __act__ (default) = KEV・対応ライン only, __all__ = every severity, or a specific severity.
  const sevParam = SEV_VALUES.includes(sp.severity ?? '') ? sp.severity! : '';
  const showAll = sp.all === '1' || sp.severity === '__all__' || !!sevParam;
  const screenLevel = (await getPolicy()).screenLevel;
  if (sevParam) { params.push(sevParam); where.push(`f.severity=$${params.length}`); }
  else if (!showAll && sp.kev !== '1') where.push(`(f.kev OR f.severity IN (${sevInSql(screenLevel)}))`);
  if (sp.host && /^[0-9a-f-]{36}$/.test(sp.host)) { params.push(sp.host); where.push(`f.host_id=$${params.length}`); }
  if (sp.kev === '1') where.push('f.kev');
  // パッチ有無: has = 修正版あり（今すぐ対応可）, none = 修正版なし（ベンダー未提供・監視）。
  if (sp.fix === 'has') where.push("f.fixed <> ''");
  else if (sp.fix === 'none') where.push("f.fixed = ''");
  if (sp.source) { params.push(sp.source); where.push(`f.source=$${params.length}`); }
  if (sp.system) { params.push(sp.system); where.push(`$${params.length} = ANY(f.systems)`); }
  if (sp.q) { params.push(`%${sp.q}%`); where.push(`(f.vuln_id ILIKE $${params.length} OR f.pkg ILIKE $${params.length})`); }
  return { status, withAcked, whereSql: where.join(' AND '), params, showAll, sevParam, screenLevel };
}
