-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- How long we keep what people give us to bootstrap their cluster (#208)
--
-- A provider key is kept while it has work to do: servers made with it
-- through uzcode.ai, which closing a host deletes with the same key, or a
-- host still coming up on one. Once none is left and the key hasn't been
-- used for `store::PROVIDER_KEY_IDLE_DAYS`, the bootstrap is done or was
-- abandoned and the key goes. `last_used_at` is when it was last read to
-- talk to the provider. Enrolment tokens go once they run out (a used one
-- is already gone).

ALTER TABLE provider_credentials ADD COLUMN last_used_at TIMESTAMP WITH TIME ZONE;
UPDATE provider_credentials SET last_used_at = updated_at;
ALTER TABLE provider_credentials ALTER COLUMN last_used_at SET NOT NULL;
CREATE INDEX ix_host_enrollments_expires_at ON host_enrollments (expires_at);
