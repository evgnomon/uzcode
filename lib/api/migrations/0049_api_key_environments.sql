-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- api keys: each is for one environment, and a list of yours
--
-- The second step of ADR-0008: a call can name its environment, by its id or
-- its name.
--
-- A key made so far is for its maker's first environment, the only one they
-- could have. A browser's session is for none: it goes wherever its user has
-- a grant. The build before this one writes no `environment_id`, so the
-- trigger of migration 0048 fills it in for the keys it makes.
--
-- `user_environments` lists the environments someone has a grant in, as
-- `user_api_keys` lists their keys: it lives with the user, while a grant
-- lives with its environment, maybe on another instance (so
-- `environment_id` is no foreign key). It only helps to find them. What
-- opens one is the grant.

-- Nobody signs up until this commits, so none is missed.
LOCK TABLE users IN SHARE MODE;

CREATE TABLE user_environments (
    user_id UUID NOT NULL,
    environment_id UUID NOT NULL,
    PRIMARY KEY (user_id, environment_id),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
INSERT INTO user_environments (user_id, environment_id) SELECT id, id FROM users;

-- As in 0048, and listed.
CREATE OR REPLACE FUNCTION first_environment() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO environments (id, name) VALUES (NEW.id, NEW.username)
        ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name
        WHERE environments.name IS NULL;
    INSERT INTO environment_grants (environment_id, user_id, role, granted_by)
        VALUES (NEW.id, NEW.id, 'owner', 'first-environment')
        ON CONFLICT DO NOTHING;
    INSERT INTO user_environments (user_id, environment_id) VALUES (NEW.id, NEW.id)
        ON CONFLICT DO NOTHING;
    RETURN NULL;
END $$;

ALTER TABLE api_keys ADD COLUMN environment_id UUID;
UPDATE api_keys SET environment_id = user_id WHERE NOT session;
CREATE TRIGGER environment_or_user BEFORE INSERT ON api_keys
    FOR EACH ROW WHEN (NOT NEW.session) EXECUTE FUNCTION environment_or_user();
ALTER TABLE api_keys ADD CONSTRAINT ck_api_keys_environment
    CHECK (session OR environment_id IS NOT NULL);
