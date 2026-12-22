-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Staff powers only behind a passkey touch (#186): a browser session
-- carries `catalog.sync` and `iam.manage` only for `iam::TOUCH_HOURS`
-- after the passkey touch its login at IAM came with (the ID token's
-- `passkey_at`). API keys never carry them.

ALTER TABLE api_keys ADD COLUMN touched_at TIMESTAMP WITH TIME ZONE;
