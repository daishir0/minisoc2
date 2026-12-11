import { passkeyAuthOptions } from '@/lib/webauthn';

// Passkey login — step 1: issue usernameless authentication options (challenge stored in a cookie). Public:
// it only returns a random challenge; the credential is proven in step 2.
export async function POST() {
  const options = await passkeyAuthOptions();
  return Response.json(options);
}
