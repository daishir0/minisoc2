// Passkey (WebAuthn/FIDO2) ceremonies for the admin console. Thin wrapper over @simplewebauthn/server:
// registration enrolls an authenticator for the logged-in user; authentication is usernameless (the browser
// offers any discoverable credential for this site) and, on success, hands back the user id so the caller
// mints the normal session. The per-ceremony challenge is kept in a short-lived httpOnly cookie (stateless;
// no table). RP ID / origin are derived from PUBLIC_URL, so each self-hosted deployment is scoped to its own
// domain. Generic / portable — no host-specific values.
import { cookies } from 'next/headers';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
  type RegistrationResponseJSON, type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON, type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/server';
import { q, q1 } from './db';

const REG_CHAL = 'wa_reg_chal';
const AUTH_CHAL = 'wa_auth_chal';
const prod = process.env.NODE_ENV === 'production';

export function rpInfo(): { rpID: string; origin: string; rpName: string } {
  const url = new URL(process.env.PUBLIC_URL || 'https://localhost');
  return { rpID: url.hostname, origin: url.origin, rpName: 'minisoc2' };
}

async function setChallenge(name: string, value: string): Promise<void> {
  (await cookies()).set(name, value, { httpOnly: true, secure: prod, sameSite: 'lax', path: '/', maxAge: 300 });
}

export interface PasskeyRow { id: number; device_name: string; created_at: Date; last_used_at: Date | null }
export async function listPasskeys(userId: number): Promise<PasskeyRow[]> {
  return q<PasskeyRow>('SELECT id, device_name, created_at, last_used_at FROM webauthn_credentials WHERE user_id=$1 ORDER BY created_at', [userId]);
}
export async function hasPasskeys(userId: number): Promise<boolean> {
  return !!(await q1('SELECT 1 FROM webauthn_credentials WHERE user_id=$1 LIMIT 1', [userId]));
}
export async function deletePasskey(userId: number, id: number): Promise<void> {
  await q('DELETE FROM webauthn_credentials WHERE id=$1 AND user_id=$2', [id, userId]);
}
export async function renamePasskey(userId: number, id: number, name: string): Promise<void> {
  await q('UPDATE webauthn_credentials SET device_name=$3 WHERE id=$1 AND user_id=$2', [id, userId, (name || '').trim().slice(0, 64) || 'パスキー']);
}

export async function passkeyRegOptions(userId: number, email: string): Promise<PublicKeyCredentialCreationOptionsJSON> {
  const { rpID, rpName } = rpInfo();
  const existing = await q<{ credential_id: string; transports: string[] }>('SELECT credential_id, transports FROM webauthn_credentials WHERE user_id=$1', [userId]);
  const options = await generateRegistrationOptions({
    rpName, rpID,
    userName: email,
    userID: new TextEncoder().encode(String(userId)),
    attestationType: 'none',
    excludeCredentials: existing.map((c) => ({ id: c.credential_id, transports: (c.transports ?? []) as AuthenticatorTransportFuture[] })),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
  });
  await setChallenge(REG_CHAL, options.challenge);
  return options;
}

export async function passkeyRegVerify(userId: number, response: RegistrationResponseJSON, deviceName: string): Promise<{ ok?: true; error?: string }> {
  const jar = await cookies();
  const expectedChallenge = jar.get(REG_CHAL)?.value;
  if (!expectedChallenge) return { error: 'チャレンジが失効しました。もう一度お試しください。' };
  const { rpID, origin } = rpInfo();
  let v;
  try {
    v = await verifyRegistrationResponse({ response, expectedChallenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: false });
  } catch (e) {
    return { error: String((e as Error).message).slice(0, 200) };
  } finally {
    jar.delete(REG_CHAL);
  }
  if (!v.verified || !v.registrationInfo) return { error: 'パスキーの検証に失敗しました。' };
  const c = v.registrationInfo.credential;
  const pk = Buffer.from(c.publicKey).toString('base64url');
  await q(
    `INSERT INTO webauthn_credentials(user_id, credential_id, public_key, counter, transports, device_name)
     VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (credential_id) DO NOTHING`,
    [userId, c.id, pk, c.counter ?? 0, c.transports ?? [], (deviceName || '').trim().slice(0, 64) || 'パスキー'],
  );
  return { ok: true };
}

export async function passkeyAuthOptions(): Promise<PublicKeyCredentialRequestOptionsJSON> {
  const { rpID } = rpInfo();
  // No allowCredentials → usernameless: the browser offers any discoverable passkey for this site.
  const options = await generateAuthenticationOptions({ rpID, userVerification: 'preferred' });
  await setChallenge(AUTH_CHAL, options.challenge);
  return options;
}

export async function passkeyAuthVerify(response: AuthenticationResponseJSON): Promise<{ userId?: number; error?: string }> {
  const jar = await cookies();
  const expectedChallenge = jar.get(AUTH_CHAL)?.value;
  if (!expectedChallenge) return { error: 'チャレンジが失効しました。もう一度お試しください。' };
  const cred = await q1<{ id: number; user_id: number; public_key: string; counter: string; transports: string[] }>(
    'SELECT id, user_id, public_key, counter, transports FROM webauthn_credentials WHERE credential_id=$1', [response.id]);
  if (!cred) { jar.delete(AUTH_CHAL); return { error: '登録されていないパスキーです。' }; }
  const { rpID, origin } = rpInfo();
  let v;
  try {
    v = await verifyAuthenticationResponse({
      response, expectedChallenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: false,
      credential: { id: response.id, publicKey: new Uint8Array(Buffer.from(cred.public_key, 'base64url')), counter: Number(cred.counter), transports: (cred.transports ?? []) as AuthenticatorTransportFuture[] },
    });
  } catch (e) {
    return { error: String((e as Error).message).slice(0, 200) };
  } finally {
    jar.delete(AUTH_CHAL);
  }
  if (!v.verified) return { error: 'パスキーの検証に失敗しました。' };
  await q('UPDATE webauthn_credentials SET counter=$2, last_used_at=now() WHERE id=$1', [cred.id, v.authenticationInfo.newCounter]);
  return { userId: cred.user_id };
}

// Local alias for the transport type (kept here so callers don't import simplewebauthn's deep types).
type AuthenticatorTransportFuture = 'ble' | 'cable' | 'hybrid' | 'internal' | 'nfc' | 'smart-card' | 'usb';
