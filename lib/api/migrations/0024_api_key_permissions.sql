-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- API keys carry the permissions chosen for them (ADR-0003, #166)
--
-- A browser session (`session`) carries all of its user's permissions, as
-- they are at each request. Any other key carries only `permissions`, and
-- at use never more than its user still has. Keys may run out
-- (`expires_at`), so `expires_at` no longer tells a session from a key.
--
-- Until now only sessions ran out, so a key with an end is a session.
-- Keys made before this get what `uz daemon register` needs and nothing
-- more (`legacy`, which the console says on its keys list).

ALTER TABLE api_keys ADD COLUMN session BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE api_keys ADD COLUMN permissions TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE api_keys ADD COLUMN legacy BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE api_keys SET session = TRUE WHERE expires_at IS NOT NULL;
UPDATE api_keys SET permissions = ARRAY['hosts.enroll'], legacy = TRUE
 WHERE NOT session;
