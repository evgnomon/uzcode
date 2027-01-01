// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The uzcode daemon and its tools. `uzcoded` is the one binary on
//! every host: `uzcoded run` is the daemon ([`daemon`]), which grows by
//! modules - the WireGuard mesh, the firewall, Kubernetes (k3s) and calling
//! home to uzcode.ai. `uz-daemon-ctl` puts it on a host
//! from the control node (`uz daemon install`) and reloads it there
//! (`uz daemon reload`), and `uz-net-mesh` is the mesh's own CLI.
//! Each binary is a thin front over the modules here.

#[macro_use]
pub mod error;

pub mod address;
pub mod app;
pub mod apply;
pub mod bundle;
pub mod callhome;
pub mod config;
pub mod daemon;
pub mod firewall;
pub mod flags;
pub mod forget;
pub mod install;
pub mod inventory;
pub mod iptables;
pub mod keys;
pub mod kube;
pub mod kube_groups;
pub mod kube_login;
pub mod net;
pub mod node_groups;
pub mod publish;
pub mod register;
pub mod relay;
pub mod reload;
pub mod remote;
pub mod setup;
pub mod signer;
pub mod steer;
pub mod tls;
pub mod wg;
