-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Tiers inside one IAM (ADR-0004, #206): `owner` above `staff`. It holds
-- everything staff do, and `iam.grant_privileged`, which alone gives or
-- takes away `staff` and `owner`, or a place in group `staff`. Like
-- `iam.manage` it's a staff power, opened only by a passkey touch.
--
-- Nobody holds it yet: the first owner is made on the database, with
-- `uz-iam iam grant EMAIL role owner` (the bootstrap and break-glass way).

INSERT INTO roles (name, permissions, description) VALUES
    ('owner', ARRAY[
        'membership.waived', 'login.forgejo', 'catalog.sync', 'iam.manage',
        'iam.grant_privileged'
    ], 'everything staff hold, and making and unmaking staff and owners: the people who answer for this IAM');
