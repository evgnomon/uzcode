-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- What a work package needs, and what each uz has (ADR-0005)
--
-- Not every uz can do every package: one may reach a cluster, have a
-- secret, or run on Arm. `needs` holds capabilities (`kube:core`,
-- `tool:podman`), and `POST /work/next` gives a uz only packages whose
-- needs are all among what it says it has.

ALTER TABLE work_packages ADD COLUMN needs TEXT[] NOT NULL DEFAULT '{}';

-- The uz that ask for work, each by the name it gives itself: what it had
-- the last time it asked, and when that was. For the board, to say what no
-- running uz can do; `next` goes by what the caller sends.
CREATE TABLE work_workers (
    name TEXT PRIMARY KEY CHECK (name <> ''),
    -- The machine or workspace it runs on: several may run on one.
    machine TEXT NOT NULL CHECK (machine <> ''),
    has TEXT[] NOT NULL,
    seen_at TIMESTAMP WITH TIME ZONE NOT NULL
);
