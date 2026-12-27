-- Split the single "exposure" classification into two independent axes:
--   exposure    = external exposure (public | internal | unknown)  — drives findings priority, dashboard
--                 "externally exposed" count, SBOM metadata, CSV (unchanged behaviour).
--   environment = lifecycle label (prod | stag | dev | unknown)    — DISPLAY ONLY, wired to no logic.
-- The old exposure='dev' value conflated environment with exposure; move it to the new column losslessly
-- (environment='dev', exposure reset to 'unknown'). Generic/portable (prod/stag/dev are universal; no
-- host-specific names).
ALTER TABLE systems ADD COLUMN IF NOT EXISTS environment text NOT NULL DEFAULT 'unknown';
UPDATE systems SET environment='dev', exposure='unknown' WHERE exposure='dev';
