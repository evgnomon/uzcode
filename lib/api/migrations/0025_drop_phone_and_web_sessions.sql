-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Drop what phone sign-in and the old chat page left (#161, #173)
--
-- 7c6f463 took both out; since then no code reads or writes these, and that
-- build is live, so no instance still running during a deploy needs them.
-- On uzcode.ai they were empty and no user had a phone.

DROP TABLE web_sessions, otps, user_directory;
ALTER TABLE users DROP COLUMN phone;
DELETE FROM shard_ranges WHERE "table" IN ('otps', 'user_directory', 'web_sessions');
