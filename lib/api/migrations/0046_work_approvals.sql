-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Nothing reaches drive that nobody meant to approve (#260, ADR-0005)
--
-- `asked_ahead`: the package is parked on a question drive asked while it
-- was waiting in the backlog, not at work on it. The answer to such a one
-- goes in the body, and the package back to `proposal` for a new approval.
--
-- `via` on an event is where an approval was made: `console`, `api-key`,
-- or the IAM client of the program it came from (`uz-work`). NULL on every
-- other event, and on the approvals from before this.

ALTER TABLE work_packages ADD COLUMN asked_ahead BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE work_package_events ADD COLUMN via TEXT CHECK (via <> '');

UPDATE work_packages p SET asked_ahead = true
WHERE p.state = 'parked' AND (
    SELECT e.from_state FROM work_package_events e
    WHERE e.package_id = p.id AND e.to_state = 'parked'
    ORDER BY e.id DESC LIMIT 1
) = 'backlog';
