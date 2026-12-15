import { currentUser } from '@/lib/auth';
import { persistIntegrations } from '@/lib/integrations';
import { type IntegrationKey } from '@/lib/settings';
import { recordEvent } from '@/lib/events';
import { revalidatePath } from 'next/cache';

const KEYS: IntegrationKey[] = ['wordfence', 'wpscan', 'nvd', 'github'];

// Save API keys: `set` {name: value} for non-empty new values, `clear` [name] to remove (→ env fallback).
export async function POST(req: Request) {
  if (!(await currentUser())) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const body = await req.json().catch(() => null);
  const set: Partial<Record<IntegrationKey, string>> = {};
  for (const k of KEYS) { const v = body?.set?.[k]; if (typeof v === 'string' && v.trim()) set[k] = v.trim(); }
  const clear = Array.isArray(body?.clear) ? (body.clear as string[]).filter((k): k is IntegrationKey => KEYS.includes(k as IntegrationKey)) : [];
  await persistIntegrations(set, clear);
  await recordEvent({ kind: 'ops', important: false, title: 'APIキー（連携）設定を更新' });
  revalidatePath('/settings');
  return Response.json({ ok: true });
}
