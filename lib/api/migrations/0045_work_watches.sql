-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- The builds the board keeps an eye on (ADR-0005)
--
-- A person says yes once, to `body`; when `workflow` fails on the primary
-- branch of `repo`, the board makes a package of it, approved on that yes,
-- which goes before all others (src/work/watch.rs). Only the numbers of the
-- builds are filled in.

CREATE TABLE work_watches (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repo TEXT NOT NULL CHECK (repo ~ '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'),
    workflow TEXT NOT NULL CHECK (workflow ~ '^[A-Za-z0-9_.-]+[.]ya?ml$'),
    body TEXT NOT NULL CHECK (body <> ''),
    needs TEXT[] NOT NULL DEFAULT '{}',
    approved_by UUID NOT NULL,
    approved_at TIMESTAMP WITH TIME ZONE NOT NULL,
    -- The last package it made; a plain column, as for projects.
    package_id BIGINT,
    -- The newest run that says nothing new any more; NULL until the first look.
    seen_run BIGINT,
    UNIQUE (repo, workflow)
);
