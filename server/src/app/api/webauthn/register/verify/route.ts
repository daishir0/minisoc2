import { currentUser } from '@/lib/auth';
import { passkeyRegVerify } from '@/lib/webauthn';
import { recordEvent } from '@/lib/events';

// Passkey registration — step 2: verify the authenticator's attestation and store the credential.
export async function POST(req: Request) {
  const u = await currentUser();
  if (!u) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const body = await req.json().catch(() => null);
  if (!body?.response) return Response.json({ error: 'bad request' }, { status: 400 });
  const r = await passkeyRegVerify(u.id, body.response, String(body.deviceName ?? ''));
  if (r.error) return Response.json({ error: r.error }, { status: 400 });
  await recordEvent({ kind: 'ops', important: false, title: `パスキーを登録：${u.email}` });
  return Response.json({ ok: true });
}
