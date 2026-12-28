-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Which uz is on a work package (ADR-0005)
--
-- More than one `uz --drive` may run at a time, all of them as uz-drive.
-- Each names itself in its calls: `worker` on a package is the uz that took
-- it last, NULL for one that gave no name, and only that uz may park, title
-- or hand in the package while it's in progress. `worker` on an event is
-- the uz that wrote it, NULL for a person's.

ALTER TABLE work_packages ADD COLUMN worker TEXT CHECK (worker <> '');
ALTER TABLE work_package_events ADD COLUMN worker TEXT CHECK (worker <> '');
