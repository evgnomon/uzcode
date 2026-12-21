-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- hosts made as cloud servers from the console
--
-- "New host" on the hosts page makes a server with the user's own
-- provider token, and the server's first boot installs uzcoded with a
-- one-time enrollment token. The enrollment learns which server it went
-- on once the provider answers the create, and hands that to the host it
-- registers, so the host knows its server: closing it from the console
-- deletes the server, and deleting the server forgets the host.
-- `made_as_host` marks the servers made that way, so the hosts page shows
-- the ones still coming up (and lets you close one that never calls).

ALTER TABLE host_enrollments ADD COLUMN provider VARCHAR;
ALTER TABLE host_enrollments ADD COLUMN provider_server_id VARCHAR;
ALTER TABLE hosts ADD COLUMN provider VARCHAR;
ALTER TABLE hosts ADD COLUMN provider_server_id VARCHAR;
ALTER TABLE servers ADD COLUMN made_as_host BOOLEAN NOT NULL DEFAULT false;
