-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- When the uz on a work package was last heard of (ADR-0005)
--
-- A uz says every minute that it's still on its package. `alive_at` is the
-- last time it did, NULL until the first: one from before this never says
-- it. A package in progress whose uz has gone silent goes back to the
-- backlog (src/work/alive.rs).

ALTER TABLE work_packages ADD COLUMN alive_at TIMESTAMP WITH TIME ZONE;
