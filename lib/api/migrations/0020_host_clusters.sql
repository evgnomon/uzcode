-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- hosts that run a cluster of their own
--
-- An enrollment token can ask for the host to be a single-node
-- Kubernetes cluster (`cluster = 'single'`), so a host got from the
-- console runs workspaces with nothing else (#145). The host it
-- registers keeps what was asked for, and the API hands the host its kube
-- settings when it registers and with every heartbeat, so the host never
-- holds the only copy. NULL is a host whose Kubernetes, if any, is the
-- admin's (`uz kube`).

ALTER TABLE host_enrollments ADD COLUMN cluster VARCHAR;
ALTER TABLE hosts ADD COLUMN cluster VARCHAR;
