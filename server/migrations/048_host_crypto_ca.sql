-- Issuing CA (chain) key for each TLS endpoint, so minisoc2 can flag certs that chain to an ECDSA P-256 CA
-- (Chrome stops trusting these from 2027-03-15) and mark P-256/Ed25519 leaf keys as PQC-migration candidates.
ALTER TABLE host_crypto ADD COLUMN IF NOT EXISTS ca_cn text NOT NULL DEFAULT '';
ALTER TABLE host_crypto ADD COLUMN IF NOT EXISTS ca_key_algo text NOT NULL DEFAULT '';
ALTER TABLE host_crypto ADD COLUMN IF NOT EXISTS ca_key_bits int NOT NULL DEFAULT 0;
