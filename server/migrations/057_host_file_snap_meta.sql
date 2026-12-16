-- File integrity now detects changes by size+mtime (cheap, full-coverage) as well as SHA (code subset).
-- The daily snapshot/diff (worker fileDailySnapshot) needs size+mtime too, so carry them on host_file_snap.
ALTER TABLE host_file_snap ADD COLUMN IF NOT EXISTS size  bigint NOT NULL DEFAULT 0;
ALTER TABLE host_file_snap ADD COLUMN IF NOT EXISTS mtime bigint NOT NULL DEFAULT 0;
