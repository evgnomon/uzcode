-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- A package's branch says what the package is (ADR-0005)
--
-- `branch` is the one a package's work goes to, in every repository it
-- touches: its key and its title (`wp-42-pages-load-fast`), given as a uz
-- first takes it, and the same from then on, whatever it's titled later.
-- One that was begun before this keeps the branch it has, its key alone.

ALTER TABLE work_packages ADD COLUMN branch TEXT CHECK (branch <> '');

UPDATE work_packages p SET branch = lower(p.key)
WHERE EXISTS (SELECT 1 FROM work_package_events e
              WHERE e.package_id = p.id AND e.to_state = 'in_progress');
