-- Sliding-expiry sessions: a session now renews on use (idle window) up to an absolute cap measured from
-- its creation. That cap needs the creation time, which the table did not store — add it. Existing rows
-- get now() as their start, which simply restarts their absolute clock (harmless).
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();
