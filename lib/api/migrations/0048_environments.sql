-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- environments: hosts, servers and provider keys belong to one, not to a user
--
-- The first step of ADR-0008. Every user gets a first environment, whose id
-- is the user's id, with the user as its owner, and what they own goes in
-- it. Since the ids are the same no row moves: `environments` has the shard
-- map `users` has, and the shard in front of a host's secret or an
-- enrolment token still leads to its row.
--
-- The build before this one knows only `user_id`, and runs on this schema
-- during the rollout. So `user_id` stays for now, and triggers keep both
-- builds right: a row written with one of the two columns gets the other,
-- and a new user gets an environment whichever build makes it. Until
-- `user_id` is dropped, its foreign key to `users` also means that only a
-- first environment can own anything.

CREATE TABLE environments (
    id UUID NOT NULL,
    -- A first environment's is its user's username, which IAM keeps unique;
    -- null while they have none.
    name VARCHAR,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    PRIMARY KEY (id)
);

-- Who may be in an environment, and as what. `user_id` is no foreign key: a
-- user can be on another instance than an environment they're in.
CREATE TABLE environment_grants (
    environment_id UUID NOT NULL,
    user_id UUID NOT NULL,
    role VARCHAR NOT NULL,
    -- Null for one that doesn't end by itself.
    until TIMESTAMP WITH TIME ZONE,
    granted_by VARCHAR NOT NULL,
    granted_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    PRIMARY KEY (environment_id, user_id, role),
    FOREIGN KEY (environment_id) REFERENCES environments (id) ON DELETE CASCADE
);
CREATE INDEX ix_environment_grants_user_id ON environment_grants (user_id);

-- Every user has a first environment, from their first row on.
CREATE FUNCTION first_environment() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO environments (id, name) VALUES (NEW.id, NEW.username)
        ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name
        WHERE environments.name IS NULL;
    INSERT INTO environment_grants (environment_id, user_id, role, granted_by)
        VALUES (NEW.id, NEW.id, 'owner', 'first-environment')
        ON CONFLICT DO NOTHING;
    RETURN NULL;
END $$;
CREATE TRIGGER first_environment AFTER INSERT ON users
    FOR EACH ROW EXECUTE FUNCTION first_environment();
-- IAM lets someone pick a username later, once.
CREATE TRIGGER first_environment_name AFTER UPDATE OF username ON users
    FOR EACH ROW WHEN (OLD.username IS NULL AND NEW.username IS NOT NULL)
    EXECUTE FUNCTION first_environment();

-- It goes with its user, unless someone else owns it too.
CREATE FUNCTION drop_first_environment() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM environments e WHERE e.id = OLD.id AND NOT EXISTS (
        SELECT 1 FROM environment_grants g
        WHERE g.environment_id = e.id AND g.role = 'owner' AND g.user_id <> OLD.id);
    RETURN NULL;
END $$;
CREATE TRIGGER drop_first_environment AFTER DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION drop_first_environment();

-- The triggers hold off new users until this commits, so none is missed.
INSERT INTO environments (id, name, created_at)
    SELECT id, username, created_at FROM users;
INSERT INTO environment_grants (environment_id, user_id, role, granted_by)
    SELECT id, id, 'owner', 'first-environment' FROM users;

ALTER TABLE provider_credentials ADD COLUMN environment_id UUID;
ALTER TABLE servers ADD COLUMN environment_id UUID;
ALTER TABLE host_enrollments ADD COLUMN environment_id UUID;
ALTER TABLE hosts ADD COLUMN environment_id UUID;
ALTER TABLE user_tasks ADD COLUMN environment_id UUID;
-- Hashed on its assignee, so a plain column, as its `user_id` is.
ALTER TABLE tasks ADD COLUMN environment_id UUID;

UPDATE provider_credentials SET environment_id = user_id;
UPDATE servers SET environment_id = user_id;
UPDATE host_enrollments SET environment_id = user_id;
UPDATE hosts SET environment_id = user_id;
UPDATE user_tasks SET environment_id = user_id;
UPDATE tasks SET environment_id = user_id;

ALTER TABLE provider_credentials ALTER COLUMN environment_id SET NOT NULL,
    ADD FOREIGN KEY (environment_id) REFERENCES environments (id) ON DELETE CASCADE,
    ADD CONSTRAINT uq_provider_credentials_environment UNIQUE (environment_id, provider);
ALTER TABLE servers ALTER COLUMN environment_id SET NOT NULL,
    ADD FOREIGN KEY (environment_id) REFERENCES environments (id) ON DELETE CASCADE;
ALTER TABLE host_enrollments ALTER COLUMN environment_id SET NOT NULL,
    ADD FOREIGN KEY (environment_id) REFERENCES environments (id) ON DELETE CASCADE;
ALTER TABLE hosts ALTER COLUMN environment_id SET NOT NULL,
    ADD FOREIGN KEY (environment_id) REFERENCES environments (id) ON DELETE CASCADE,
    ADD CONSTRAINT uq_hosts_environment_machine UNIQUE (environment_id, machine_id);
ALTER TABLE user_tasks ALTER COLUMN environment_id SET NOT NULL,
    ADD FOREIGN KEY (environment_id) REFERENCES environments (id) ON DELETE CASCADE,
    ADD CONSTRAINT uq_user_tasks_environment UNIQUE (environment_id, task_id);
ALTER TABLE tasks ALTER COLUMN environment_id SET NOT NULL;

CREATE INDEX ix_servers_environment_id ON servers (environment_id);
CREATE INDEX ix_host_enrollments_environment_id ON host_enrollments (environment_id);
-- The console pages through an environment's hosts by name.
CREATE INDEX ix_hosts_environment_name ON hosts (environment_id, name, id);

-- The build before this one writes `user_id` only, this one
-- `environment_id` only.
CREATE FUNCTION environment_or_user() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.environment_id := COALESCE(NEW.environment_id, NEW.user_id);
    NEW.user_id := COALESCE(NEW.user_id, NEW.environment_id);
    RETURN NEW;
END $$;
CREATE TRIGGER environment_or_user BEFORE INSERT ON provider_credentials
    FOR EACH ROW EXECUTE FUNCTION environment_or_user();
CREATE TRIGGER environment_or_user BEFORE INSERT ON servers
    FOR EACH ROW EXECUTE FUNCTION environment_or_user();
CREATE TRIGGER environment_or_user BEFORE INSERT ON host_enrollments
    FOR EACH ROW EXECUTE FUNCTION environment_or_user();
CREATE TRIGGER environment_or_user BEFORE INSERT ON hosts
    FOR EACH ROW EXECUTE FUNCTION environment_or_user();
CREATE TRIGGER environment_or_user BEFORE INSERT ON user_tasks
    FOR EACH ROW EXECUTE FUNCTION environment_or_user();
CREATE TRIGGER environment_or_user BEFORE INSERT ON tasks
    FOR EACH ROW EXECUTE FUNCTION environment_or_user();
