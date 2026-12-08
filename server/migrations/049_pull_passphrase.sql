-- Optional passphrase for an encrypted PEM private key on a pull host (stored encrypted, like the key/
-- password). Empty = key has no passphrase (or password auth). Lets us register hosts whose .pem is
-- passphrase-protected; pullssh decrypts the key to an ephemeral unencrypted copy per poll.
ALTER TABLE pull_targets ADD COLUMN IF NOT EXISTS passphrase_enc text NOT NULL DEFAULT '';
