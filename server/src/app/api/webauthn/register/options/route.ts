import { currentUser } from '@/lib/auth';
import { passkeyRegOptions } from '@/lib/webauthn';

// Passkey registration — step 1: issue creation options for the logged-in user (challenge stored in a cookie).
export async function POST() {
  const u = await currentUser();
  if (!u) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const options = await passkeyRegOptions(u.id, u.email);
  return Response.json(options);
}
