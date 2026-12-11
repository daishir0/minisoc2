import { headers } from 'next/headers';
import { startSession, safeNext } from '@/lib/auth';
import { passkeyAuthVerify } from '@/lib/webauthn';
import { isLimited, pickClientIp, rateLimited } from '@/lib/body';
import { recordEvent } from '@/lib/events';
import { q1 } from '@/lib/db';

// Passkey login — step 2: verify the assertion and, on success, mint the normal session (same as a password
// login). Rate-limited per client IP like the password form.
export async function POST(req: Request) {
  const ip = pickClientIp((await headers()).get('x-forwarded-for'));
  const key = `pklogin:${ip}`;
  if (isLimited(key, 10)) return Response.json({ error: '試行回数が多すぎます。しばらくしてからやり直してください。' }, { status: 429 });
  const body = await req.json().catch(() => null);
  if (!body?.response) return Response.json({ error: 'bad request' }, { status: 400 });
  const r = await passkeyAuthVerify(body.response);
  if (r.error || !r.userId) {
    rateLimited(key, 10, 10 * 60_000);
    return Response.json({ error: r.error ?? '認証に失敗しました。' }, { status: 400 });
  }
  await startSession(r.userId);
  const email = (await q1<{ email: string }>('SELECT email FROM admin_users WHERE id=$1', [r.userId]))?.email ?? '';
  await recordEvent({ kind: 'ops', important: false, title: `パスキーでログイン成功：${email}（${ip}）` });
  return Response.json({ ok: true, next: safeNext(String(body.next ?? '')) || '/' });
}
