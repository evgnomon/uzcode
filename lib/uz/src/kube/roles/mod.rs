// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What `uz kube sync` sets up on a cluster, one module per role, as in
//! [`configure::roles`](crate::configure::roles). Task ids are
//! `<role>/<step>`, so `-t hcloud_csi` selects a role.

pub mod autoscaler;
pub mod ci;
pub mod clusterlean;
pub mod cnpg;
pub mod console;
pub mod control_plane;
pub mod controllers;
pub mod databases;
pub mod dns;
pub mod edge_pods;
pub mod envoy_gateway;
pub mod forgejo;
pub mod ha;
pub mod hcloud_csi;
pub mod iam;
pub mod isolation;
pub mod mail;
pub mod mesh;
pub mod netpol;
pub mod obs;
pub mod registry;
pub mod rustfs;
pub mod sandbox;
pub mod static_site;
pub mod tokens;
pub mod vault_sync;
pub mod vaultwarden;
pub mod web;
pub mod workspace;
