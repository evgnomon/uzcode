-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- When IAM last vouched for an identity (#210)
--
-- An account deleted at IAM takes its rows here with it: the API erases
-- them when IAM says it has no such identity, and a sweep asks IAM about
-- the identities it hasn't vouched for in a while, so an account deleted
-- while nobody calls the API goes too. `seen_at` is when IAM last said the
-- identity is there. The rows from before start at their `created_at`, so
-- the first sweep asks about all of them.

ALTER TABLE users ADD COLUMN seen_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now();
UPDATE users SET seen_at = created_at;
CREATE INDEX ix_users_seen_at ON users (seen_at);
