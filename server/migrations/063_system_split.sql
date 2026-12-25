-- "Split" a registered system into its sub-projects: when on, the collection surfaces each top-level
-- project directory under this system as its own candidate, so nested projects (e.g. a monorepo's
-- apps, or tools kept under one parent) can be registered and evaluated individually. Default off keeps
-- the current behaviour (the whole subtree is one system). Attribution already follows the longest
-- registered root, so once a sub-project is registered its packages/findings move to it automatically.
ALTER TABLE systems ADD COLUMN IF NOT EXISTS split boolean NOT NULL DEFAULT false;
