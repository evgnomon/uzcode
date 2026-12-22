-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- groups, roles and permissions, with nothing allowed by default
--
-- ADR-0003 (#162, #163). What a user may do is the union of what their
-- current roles and their groups' roles give; a user with neither gets
-- nothing. lib/iam reads and writes these tables.
--
-- Roles and groups are part of what the product is, so they come with the
-- code: this migration (and later ones) seeds them. Migrations run on every
-- instance, so every instance holds the whole of `roles` and `groups`, and
-- nothing else writes them (schema.rs: Replicated). Who holds which is data,
-- kept with the user, so a request's permissions are one query on the
-- user's own instance.

CREATE TABLE roles (
    name VARCHAR NOT NULL,
    permissions TEXT[] NOT NULL,
    description TEXT NOT NULL,
    PRIMARY KEY (name)
);

CREATE TABLE groups (
    name VARCHAR NOT NULL,
    roles TEXT[] NOT NULL,
    description TEXT NOT NULL,
    PRIMARY KEY (name)
);

-- A role held directly, until `until` (NULL: until it's taken away).
CREATE TABLE user_roles (
    user_id UUID NOT NULL,
    role VARCHAR NOT NULL,
    until TIMESTAMP WITH TIME ZONE,
    granted_by TEXT NOT NULL,
    granted_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (user_id, role),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (role) REFERENCES roles (name)
);

-- Being in a group: its roles, for as long as one is in it.
CREATE TABLE group_members (
    user_id UUID NOT NULL,
    group_name VARCHAR NOT NULL,
    granted_by TEXT NOT NULL,
    granted_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (user_id, group_name),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (group_name) REFERENCES groups (name)
);

INSERT INTO roles (name, permissions, description) VALUES
    ('member', ARRAY[
        'hosts.list', 'hosts.enroll', 'hosts.delete',
        'groups.list', 'groups.rotate',
        'workspaces.list', 'workspaces.manage', 'workspaces.shell',
        'shell.admin',
        'servers.list', 'servers.create', 'servers.delete',
        'providers.credentials',
        'tasks.list', 'tasks.cancel',
        'api_keys.manage'
    ], 'what a paying user does with their own hosts, workspaces, groups, servers, providers, tasks and API keys'),
    ('staff', ARRAY[
        'membership.waived', 'login.forgejo', 'catalog.sync', 'iam.manage'
    ], 'what staff need beyond a member: no end to membership, Forgejo, the shared catalog, and granting access');

INSERT INTO groups (name, roles, description) VALUES
    ('staff', ARRAY['member', 'staff'], 'the people running uzcode');
