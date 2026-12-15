import { currentUser } from '@/lib/auth';
import { validateIntegration, type KeyCheck } from '@/lib/integrations';
import { getSetting, setSetting, type IntegrationKey } from '@/lib/settings';

const KEYS: IntegrationKey[] = ['wordfence', 'wpscan', 'nvd', 'github'];

// Validate one API key (the just-typed value if provided, else the stored/env key) and persist the result.
export async function POST(req: Request) {
  if (!(await currentUser())) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const body = await req.json().catch(() => null);
  const name = String(body?.name ?? '') as IntegrationKey;
  if (!KEYS.includes(name)) return Response.json({ error: 'bad name' }, { status: 400 });
  const check = await validateIntegration(name, typeof body?.key === 'string' ? body.key : undefined);
  const all = { ...(await getSetting<Record<string, KeyCheck>>('integration_checks', {})) };
  all[name] = check;
  await setSetting('integration_checks', all);
  return Response.json(check);
}
