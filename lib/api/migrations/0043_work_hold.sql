-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- A package that waits for a set time (ADR-0005)
--
-- `POST /work/next` leaves a package in the backlog alone until
-- `held_until`; `held_for` says what it waits for, in a line. Taking it
-- clears both, and its log keeps them.

ALTER TABLE work_packages
    ADD COLUMN held_until TIMESTAMP WITH TIME ZONE,
    ADD COLUMN held_for TEXT CHECK (held_for <> ''),
    ADD CHECK ((held_until IS NULL) = (held_for IS NULL));
