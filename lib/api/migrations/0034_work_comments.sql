-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Comments on a work package (ADR-0005)
--
-- What a person holding work.answer writes on a package without moving it:
-- a line of its append-only log, and part of drive's input the next time
-- it takes the package, like an answer.

ALTER TABLE work_package_events DROP CONSTRAINT work_package_events_kind_check;
ALTER TABLE work_package_events ADD CONSTRAINT work_package_events_kind_check
    CHECK (kind IN ('transition', 'update', 'decision', 'answer', 'comment', 'summary', 'edit'));
