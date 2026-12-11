-- Passkeys (WebAuthn/FIDO2): phishing-resistant login that supplements the email+password form. Each user
-- may register several authenticators (laptop, phone, security key). Password stays as the recovery path, so
-- a lost passkey never locks anyone out. RP ID is the deployment's own domain (derived from PUBLIC_URL).
CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id           serial PRIMARY KEY,
  user_id      integer NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
  credential_id text NOT NULL UNIQUE,         -- base64url credential id
  public_key   text NOT NULL,                 -- base64url COSE public key
  counter      bigint NOT NULL DEFAULT 0,     -- signature counter (clone detection)
  transports   text[] NOT NULL DEFAULT '{}',
  device_name  text NOT NULL DEFAULT '',
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);
CREATE INDEX IF NOT EXISTS webauthn_cred_user ON webauthn_credentials(user_id);
