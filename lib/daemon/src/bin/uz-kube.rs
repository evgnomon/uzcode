// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz kube`: Kubernetes (k3s) controllers and workers on your hosts, from wherever
//! you run `uz`. See [`uz_daemon::kube`] for what a host does with it.
//!
//! Like `uz net firewall`, every change is worked out against the host's
//! current /etc/uz/kube.toml and delivered back as a [`Bundle`] the
//! daemon there joins - it writes the file, reloads, and takes it from
//! there: downloads k3s, starts it, joins the others. `connect` then
//! puts the cluster in your kubeconfig.

use std::fs;
use std::io::Write;
use std::net::{IpAddr, ToSocketAddrs};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use serde_yaml::{Mapping, Value};
use uz_daemon::bundle::Bundle;
use uz_daemon::error::{Context, Result};
use uz_daemon::flags::{usage_of, wants_help};
use uz_daemon::inventory::{self, Inventory, KUBE_CONTROLLER, KUBE_WORKER};
use uz_daemon::kube::{self, Settings};
use uz_daemon::kube_groups;
use uz_daemon::kube_login::{self, Enrollment, Offer};
use uz_daemon::remote::{Target, inventory_host};
use uz_daemon::setup::BINARY_PATH;
use uz_daemon::{bail, err};

const SUMMARY: &str = "Kubernetes (k3s) on your hosts, and kubectl for them";

const USAGE: &str = "usage: uz kube COMMAND [ARGS...]

Kubernetes on your hosts, run by the uzcode daemon there as a k3s
controller or worker. You say what you want; the daemon downloads k3s,
starts it, and keeps it running.

  enable HOST [HOST...] --to CONTROLLER
                              make HOST a worker of CONTROLLER's cluster:
                              it runs your pods, the controllers run the
                              cluster
      --version VERSION       run this k3s release (default: the
                              controller's)
      --zone ZONE             put HOST in a zone (ADR-0001): ingress
                              (the edge proxies), worker (the product),
                              workspace (uz ws) or ci (CI jobs). Labels
                              the node node-restriction.kubernetes.io/
                              zone=ZONE, which a node can't set on itself.
                              ingress, workspace and ci nodes are tainted
                              uzcode.ai/zone=ZONE:NoExecute: only pods of
                              a namespace labelled uzcode.ai/zone=ZONE
                              may tolerate it (an admission policy, put on
                              the cluster with the first zone). workspace
                              and ci nodes reach the others on the API and
                              flannel only. ServiceLB answers on the
                              ingress nodes only. Once a worker can take
                              the apps, each controller taints itself
                              uzcode.ai/zone=controllers:NoExecute, one
                              at a time: the controllers run the control
                              plane and what reads every Secret, the
                              namespaces labelled uzcode.ai/zone-
                              controllers=true
      Workers join with a one-hour bootstrap token, never the cluster's
      server token (which is admin to the whole cluster).
  enable HOST [HOST...] --control
                              make HOST a controller and add the cluster to
                              your kubeconfig. One host is a cluster of its
                              own; three or more are one HA control plane
                              (embedded etcd), founded by the first. List
                              the whole control plane every time you grow
                              it: uz kube enable a b c --control
      --version VERSION       run this k3s release (e.g. v1.31.4+k3s1)
                              instead of the current stable one
      --no-harden             found the cluster without hardening (also
                              UZ_NO_HARDEN=1, or no_harden: true under uz:
                              in config.yaml). A new cluster is hardened
                              (ADR-0001): restricted Pod Security, audit
                              logs, Secrets encrypted, seccomp by default,
                              no Traefik (Envoy Gateway instead, from
                              uz kube sync), controllers for
                              system pods only, the ingress zone guarded.
                              A cluster keeps what it was founded with.
                              Either way its API is locked from the
                              first boot: the nodes and the bastion only
                              (see lock)
      --no-connect            don't touch your kubeconfig
  connect HOST                add HOST's cluster to your kubeconfig and
                              switch kubectl to it. kubectl goes through
                              the bastion, never straight to HOST: this
                              machine has to be in the mesh, and a
                              bastion has to pass 6443 on to HOST. The
                              context logs in with `uz kube login`: this
                              machine is added to the cluster's list, and
                              no key goes into the kubeconfig. Only a
                              cluster that doesn't offer that yet (no oidc
                              in its controllers' group) gives its admin
                              certificate, with a warning. So do enable
                              --control and replace
      --name NAME             the context's name (default: HOST)
      --server ADDRESS        the address kubectl uses (default: the
                              API's Floating IP when the controllers'
                              group has one, else the one ssh reaches
                              HOST by)
      --admin ID              which of the cluster's admins you are, when
                              it has a few and this machine is new to it
  login                       log kubectl in with no credential on disk:
                              your login at IAM and a key in this
                              machine's keyring, both. `uz kube login -h`
  context add NAME            a kubeconfig context that logs in that way:
                              only the server, its CA and the command.
                              `uz kube context -h`
  config [CONTEXT...]         point kubectl at the cluster's API Floating
                              IP (#112), which a healthy controller holds
                              and which stays put as controllers are
                              replaced: the controllers' group's
                              floating_ips entry for api in groups.yaml
                              (`uz kube group apply` makes it). First
                              every controller gets it in its certificate,
                              its allow-list and on its interface, one at
                              a time, and a bastion passing the API on to
                              kube-controllers passes it on too; then the
                              kubeconfig's cluster points at it. Default:
                              every context with one. connect and enable
                              --control use it by themselves
  replace OLD NEW             swap OLD for NEW in its cluster, in the same
                              role: NEW joins at the release the cluster
                              runs, and once it's ready OLD is removed
                              (below). The control plane keeps its
                              quorum all the way
      --version VERSION       run this k3s release on NEW instead
      --via CONTROLLER        work through this controller (when OLD
                              can't be reached any more)
      --no-drain              don't wait for OLD's pods to move first
      --no-connect            don't point kubectl at NEW (controllers)
  remove HOST                 take HOST out of its cluster for good: drain
                              it, delete its node (and etcd member),
                              uninstall k3s there, and tell the rest -
                              forget its address, and join through
                              another controller if they joined through it
      --via CONTROLLER        work through this controller (when HOST
                              can't be reached any more)
      --no-drain              don't wait for HOST's pods to move first
  status HOST                 the settings, k3s, and the nodes
  disable HOST                stop k3s on HOST (its data is kept)
      --purge                 uninstall k3s and delete its data; a worker
                              stays listed until you kubectl delete node
  lock CONTROLLER [CONTROLLER...]
                              close the Kubernetes API (6443) to the
                              internet: only the nodes, the bastions that
                              pass it on (a mesh host whose
                              uzcode_gateway has tcp:6443) and the
                              --from sources reach it. A new cluster is
                              locked from the start; this is for one
                              founded before, or after a new bastion.
                              The list is kept as api_from in the
                              controllers' group (~/.config/uzcode/kube/
                              <context>/groups.yaml, and the cluster's
                              copy), and enable --control and replace
                              give new controllers the same. Without
                              --from, lock delivers the group's list
      --from SOURCE           also an address, CIDR or host name (its
                              public address); repeatable. The list
                              replaces the kept one
      --save                  keep the list CONTROLLER has in the
                              controllers' group, changing nothing on it
  unlock CONTROLLER [CONTROLLER...]
                              open the API to anyone again (api_from:
                              [0.0.0.0/0, ::/0] in the group)
  traefik off CONTROLLER [CONTROLLER...]
                              turn k3s's own Traefik off on a cluster
                              founded without hardening, so Envoy Gateway
                              (uz kube sync) takes ports 80 and 443. One
                              controller at a time, each back before the
                              next, so etcd keeps its quorum; list every
                              controller. Then uz kube sync moves the
                              roles' names, mail and DNS onto the edge
  traefik on CONTROLLER [CONTROLLER...]
                              bring it back
  sync [OPTIONS]              set up the cluster kubectl points at, like
                              `uz sync` does this machine: Hetzner
                              Cloud Volumes for your PVCs, for a start.
                              `uz kube sync -h` for the options
  logs [OPTIONS] [WORDS...]   the logs of every container on the cluster,
                              by namespace, pod, label, node or words;
                              `uz kube logs -h` for the options
  usage [OPTIONS]             CPU, memory, disk and network of the
                              cluster: each node, namespace and the
                              busiest pods, next to what they request;
                              `uz kube usage -h`
  group [ls|check|apply|save|add]
                              the node groups (ADR-0002): every node in a
                              group that keeps itself at its size. They
                              live in ~/.config/uzcode/kube/<context>/
                              groups.yaml; apply delivers them to the
                              cluster, save takes them back, add makes a
                              node that joins by itself on first boot.
                              `uz kube group -h`
  snapshot [list|apply|save|now|verify]
                              etcd's snapshots, every hour from each
                              controller to a bucket outside the cluster
                              (UpCloud object storage), a week of them
                              kept. apply makes the bucket and delivers
                              its keys, now takes one, verify restores one
                              into a throwaway server. `uz kube snapshot -h`
  vault [list|apply|now|verify|key]
                              the password vault's backups (Vaultwarden,
                              vaultwarden_host), every hour to a bucket of
                              its own there, encrypted to a key the
                              cluster doesn't have. `uz kube vault -h`
  kit [keys|apply|access|pull|open]
                              the recovery kit: what brings the cluster
                              back when it's gone, outside it and opened
                              by you only. `uz kube kit -h`
  restore                     the cluster with every controller gone, back
                              from its newest snapshot and the kit: one
                              new controller, on the same API address,
                              and the autoscaler brings the rest. Refuses
                              while a controller is still there. `uz
                              kube restore -h`
  egress                      the egress Floating IPs (#113): who holds
                              each, and what leaves the cluster from it.
                              `uz kube egress -h`
  exposure                    what the cluster answers to someone on the
                              internet: each name and address, port by
                              port. Run it off the mesh.
                              `uz kube exposure -h`
  outsider [api|console|ci]   prove that no outsider starts a pod: an
                              account made for it asks the API server,
                              the console and CI for one, and each has to
                              say no. `uz kube outsider -h`
  volume [ls|move]            the claims and where their volumes are;
                              move takes a claim's data to another
                              location or provider (#106), the app down
                              only for the last copy, the old volume kept
                              until --purge. `uz kube volume -h`

HOST is an inventory name or any ssh destination ([USER@]HOST or an alias
from ~/.ssh/config). The daemon has to be on it: `uz daemon install HOST`.
enable, replace, remove and disable --purge keep each inventory host's
part (uzcode_kube in its host_vars), and a bastion whose uzcode_gateway
names kube-nodes or kube-controllers follows: `uz net mesh apply` runs,
and the nodes let SSH in from the bastion only.";

/// How long `connect` waits for a freshly started k3s to write its
/// kubeconfig. The first start downloads images, so be generous.
const READY_TIMEOUT: Duration = Duration::from_secs(300);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("uz kube: error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return Ok(());
    };
    match cmd.as_str() {
        "--summary" => {
            println!("{SUMMARY}");
            Ok(())
        }
        "help" | "-h" | "--help" => {
            println!("{USAGE}");
            Ok(())
        }
        // sync, logs, usage, group, snapshot, kit, login, context, restore,
        // egress, exposure, outsider and volume answer -h themselves.
        "enable" | "connect" | "config" | "status" | "disable" | "lock" | "unlock" | "remove"
        | "replace" | "traefik"
            if wants_help(rest) =>
        {
            let section = usage_of(USAGE, &format!("  {cmd} "));
            let host = USAGE.rsplit("\n\n").next().unwrap_or_default();
            println!("usage: uz kube {cmd} ...\n\n{section}\n{host}");
            Ok(())
        }
        "enable" => enable(rest),
        "connect" => connect_cmd(rest),
        "config" => config_cmd(rest),
        "status" => status(rest),
        "disable" => disable(rest),
        "lock" => lock(rest, false),
        "unlock" => lock(rest, true),
        "traefik" => traefik(rest),
        "remove" => remove(rest),
        "replace" => replace(rest),
        "sync" => hand_over("uz-kube-sync", rest),
        "logs" => hand_over("uz-kube-logs", rest),
        "usage" => hand_over("uz-kube-usage", rest),
        "group" => hand_over("uz-kube-group", rest),
        "snapshot" => hand_over("uz-kube-snapshot", rest),
        "vault" => hand_over("uz-kube-vault", rest),
        "kit" => hand_over("uz-kube-kit", rest),
        "login" => hand_over("uz-kube-login", rest),
        "context" => hand_over("uz-kube-context", rest),
        "restore" => hand_over("uz-kube-restore", rest),
        "egress" => hand_over("uz-kube-egress", rest),
        "exposure" => hand_over("uz-kube-exposure", rest),
        "outsider" => hand_over("uz-kube-outsider", rest),
        "volume" => hand_over("uz-kube-volume", rest),
        other => bail!("{USAGE}\n\nunknown command {other:?}"),
    }
}

/// Hands over to `program` (`uz-kube-sync`, `uz-kube-logs`, `uz-kube-usage`,
/// `uz-kube-group`, `uz-kube-snapshot`), found next to this executable or
/// on PATH. It only returns when that cannot be run.
fn hand_over(program: &str, args: &[String]) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let err = sibling(program).args(args).exec();
    bail!("running {program}: {err}")
}

/// `program`, next to this executable or on PATH.
fn sibling(program: &str) -> Command {
    use std::os::unix::process::CommandExt;
    let beside = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join(program)))
        .filter(|p| p.is_file());
    let mut cmd = match beside {
        Some(path) => Command::new(path),
        None => Command::new(program),
    };
    cmd.arg0(program);
    cmd
}

/// Positional words and `(--flag, value)` pairs, as [`parse`] splits them.
type Parsed<'a> = (Vec<&'a str>, Vec<(&'a str, &'a str)>);

/// Split `args` into positional words and `--flag [value]` options, the
/// ones in `valued` taking a value.
fn parse<'a>(args: &'a [String], valued: &[&str], bare: &[&str]) -> Result<Parsed<'a>> {
    let mut words = Vec::new();
    let mut flags = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let arg = arg.as_str();
        if valued.contains(&arg) {
            let value = it.next().ok_or_else(|| err!("{arg} needs a value"))?;
            flags.push((arg, value.as_str()));
        } else if bare.contains(&arg) {
            flags.push((arg, ""));
        } else if arg.starts_with("--") {
            bail!("unknown option {arg}");
        } else {
            words.push(arg);
        }
    }
    Ok((words, flags))
}

fn flag<'a>(flags: &[(&str, &'a str)], name: &str) -> Option<&'a str> {
    flags.iter().find(|(f, _)| *f == name).map(|(_, v)| *v)
}

/// One host of the control plane being set up.
struct Node {
    name: String,
    target: Target,
    settings: Settings,
    /// Where kubectl (and the certificate) reaches it.
    public: String,
    /// Where the other controllers reach it: its mesh address when it is
    /// in the mesh, its public one otherwise.
    cluster: String,
}

const ENABLE_USAGE: &str =
    "usage: uz kube enable HOST [HOST...] --to CONTROLLER [--zone ZONE] [--version VERSION]
       uz kube enable HOST [HOST...] --control [--no-harden] [--version VERSION] [--no-connect]";

/// Workers by default; controllers with `--control`.
fn enable(args: &[String]) -> Result<()> {
    let (names, flags) = parse(
        args,
        &["--to", "--version", "--zone"],
        &["--control", "--no-connect", "--no-harden"],
    )?;
    if names.is_empty() {
        bail!("{ENABLE_USAGE}");
    }
    match (flag(&flags, "--control"), flag(&flags, "--to")) {
        (Some(_), None) if flag(&flags, "--zone").is_some() => {
            bail!("--zone is for workers (--to): the controllers are a zone of their own")
        }
        (Some(_), None) => enable_control(&names, &flags),
        (None, Some(_)) if flag(&flags, "--no-harden").is_some() => {
            bail!("--no-harden is for founding a cluster (--control); workers follow their cluster")
        }
        (None, Some(ctrl)) if flag(&flags, "--no-connect").is_none() => {
            enable_workers(&names, ctrl, &flags)
        }
        (None, Some(_)) => bail!("--no-connect is for controllers (--control)"),
        (Some(_), Some(_)) => bail!(
            "--control and --to don't go together: a host is a controller or a worker\n\n{ENABLE_USAGE}"
        ),
        (None, None) => bail!(
            "say which cluster the worker(s) join with --to CONTROLLER, or make them \
             controllers with --control\n\n{ENABLE_USAGE}"
        ),
    }
}

/// Make `names` the control plane: one host alone, or the first founding
/// an HA one the rest join.
fn enable_control(names: &[&str], flags: &[(&str, &str)]) -> Result<()> {
    if names.len() == 2 {
        eprintln!(
            "note: an HA control plane needs three controllers to survive losing one; \
             two is less available than one. Add a third when you can."
        );
    }

    let mut nodes = Vec::new();
    for name in names {
        let target = Target::reach(name)?;
        let settings = read_settings(&target)?;
        if settings.agent && settings.enabled {
            bail!(
                "{name} is a worker; `uz kube disable {name} --purge` first to make it a controller"
            );
        }
        let public = public_address(name)?;
        let cluster = cluster_address(name, &public)?;
        nodes.push(Node {
            name: name.to_string(),
            target,
            settings,
            public,
            cluster,
        });
    }

    // Hardening is chosen when the cluster is founded: k3s refuses a
    // controller whose secrets-encryption differs from the others', and
    // the controllers' taint only applies when a node registers.
    let founded = Settings {
        purge: false,
        ..nodes[0].settings.clone()
    } != Settings::default();
    // A new one is hardened unless asked not to be.
    let hardened = if founded {
        nodes[0].settings.hardened
    } else {
        !no_harden(flags)
    };
    if founded && hardened && flag(flags, "--no-harden").is_some() {
        bail!(
            "{}'s cluster is hardened, and k3s can't drop that in place (secrets-encryption \
             has to be the same on every controller); found a new cluster with --no-harden \
             and move over to it",
            nodes[0].name
        );
    }
    if founded && !hardened {
        eprintln!(
            "note: {}'s cluster isn't hardened (it was founded without it), and k3s can't be \
             hardened in place; a new cluster is hardened by default (ADR-0001)",
            nodes[0].name
        );
    }

    // Traefik is off on every controller or none (uz kube traefik): new
    // ones follow the founder.
    let no_traefik = founded && nodes[0].settings.no_traefik;

    // A new cluster's API is closed to the internet from the first boot:
    // the nodes and the bastions reach it, nobody else (ADR-0001). The
    // controllers of a running cluster take the controllers' group's
    // allow-list (#60), or follow the founder when there's no group.
    let stored = if founded {
        api_store(&nodes.iter().collect::<Vec<_>>()).and_then(|s| s.group)
    } else {
        None
    };
    let publics: Vec<&str> = nodes.iter().map(|n| n.public.as_str()).collect();
    let api_from = match &stored {
        Some(group) => kube_groups::deliverable(
            group.api_from.as_deref(),
            &group.with_api_ips(&api_bastions_of(&publics)?),
        ),
        None if founded => nodes[0].settings.api_from.clone(),
        None => Some(api_bastions_of(&publics)?),
    };

    // The API's Floating IPs (#112), which every controller answers on.
    let api_ips: Vec<String> = stored
        .as_ref()
        .map(|g| g.api_ips.clone())
        .unwrap_or_default();

    let ha = nodes.len() > 1;
    // The token every controller shares: the one the founder already has
    // (it may have run alone until now), or a new one.
    let token = if ha {
        let founder = &nodes[0];
        if !founder.settings.token.is_empty() {
            founder.settings.token.clone()
        } else {
            match read_token(&founder.target)? {
                Some(t) => t,
                None => new_token()?,
            }
        }
    } else {
        String::new()
    };
    let server = format!("https://{}:{}", bracket(&nodes[0].cluster), kube::API_PORT);
    let cluster_addrs: Vec<String> = nodes.iter().map(|n| n.cluster.clone()).collect();

    // A controller joining a running cluster takes its admins' logins too.
    let oidc = nodes[0].settings.oidc.clone();
    for (i, node) in nodes.iter_mut().enumerate() {
        let s = &mut node.settings;
        if !s.enabled && s.oidc.is_none() {
            s.oidc = oidc.clone();
        }
        s.enabled = true;
        s.purge = false;
        s.agent = false;
        s.zone.clear();
        s.hardened = hardened;
        s.no_traefik = no_traefik && !hardened;
        if stored.is_some() || s.api_from.is_none() {
            s.api_from = api_from.clone();
        }
        if let Some(v) = flag(flags, "--version") {
            s.version = v.to_string();
        }
        if !s.tls_san.contains(&node.public) {
            s.tls_san.push(node.public.clone());
        }
        take_api_ips(s, &api_ips);
        if ha {
            s.cluster_init = i == 0;
            s.server = if i == 0 {
                String::new()
            } else {
                server.clone()
            };
            s.token = token.clone();
            // Keep the peers it has (its workers) and add the others.
            add_peers(s, &cluster_addrs, &node.cluster);
        }
        add_controllers(s, &cluster_addrs, &node.cluster);
        // A single host keeps whatever cluster it was part of: enabling it
        // again after a disable shouldn't make it leave its control plane.
        s.validate()?;
    }

    // The founder first, so the others have someone to join.
    for node in &nodes {
        deliver(&node.target, &node.name, &node.settings)?;
        deliver_api_addresses(&node.target, &node.name, &api_ips)?;
        println!(
            "{}: Kubernetes controller{}",
            node.name,
            match (ha, node.settings.cluster_init) {
                (false, _) => String::new(),
                (true, true) => " (founds the HA control plane)".into(),
                (true, false) => format!(" (joins {})", nodes[0].name),
            }
        );
    }

    tell_the_rest(&nodes, &cluster_addrs)?;

    let roles: Vec<(&str, &str)> = nodes
        .iter()
        .map(|n| (n.name.as_str(), KUBE_CONTROLLER))
        .collect();
    follow(&roles);
    // A controller joining a running cluster keeps its untrusted zones'
    // pods off too.
    if founded {
        guard_pods_of(&nodes);
    }
    if hardened && !founded {
        println!(
            "\nHardened (ADR-0001): the controllers run the cluster's own pods only, so \
             add workers for yours (uz kube enable HOST --to {} [--zone ingress|worker|workspace|ci]). \
             Namespaces enforce the restricted Pod Security standard; label one \
             pod-security.kubernetes.io/enforce=baseline if it must run less strictly \
             (--no-harden founds a cluster without all this).",
            nodes[0].name
        );
    }

    match &nodes[0].settings.api_from {
        None => println!(
            "\nThe API is open to the internet (the cluster was founded so); \
             `uz kube lock {}` closes it to all but the nodes and the bastion.",
            names.join(" ")
        ),
        Some(b) if b.is_empty() => println!("\nThe API takes the nodes only: {NO_BASTION}."),
        Some(b) => println!(
            "\nThe API takes the nodes and the bastion ({}) only.",
            b.join(", ")
        ),
    }

    if flag(flags, "--no-connect").is_some() {
        println!("\nWhen it's up: uz kube connect {}", nodes[0].name);
        return Ok(());
    }
    let first = &nodes[0];
    let address = api_ips.first().unwrap_or(&first.public);
    if let Err(e) = through_bastion(address) {
        println!(
            "\nNot connecting kubectl: {e}\n\nWhen there's a way: uz kube connect {}",
            first.name
        );
        return Ok(());
    }
    // At the API's Floating IP, the context whose groups gave it.
    let context = api_store(&nodes.iter().collect::<Vec<_>>())
        .filter(|_| !api_ips.is_empty())
        .map(|s| s.context)
        .unwrap_or_else(|| first.name.clone());
    connect(&first.target, &first.name, &context, address, None)
}

/// Hand the rest of the cluster - the nodes the controllers know as peers
/// but weren't named, its workers - the control plane `controllers`, the
/// way `enable --to` hands every node a new worker. Off the mesh, a
/// worker's firewall goes by address, so a new controller wouldn't get in
/// (kubelet, flannel, node-exporter) until `uz kube lock` ran again.
fn tell_the_rest(nodes: &[Node], controllers: &[String]) -> Result<()> {
    let mut rest: Vec<&String> = Vec::new();
    for node in nodes {
        for p in &node.settings.peers {
            if !controllers.contains(p) && !rest.contains(&p) {
                rest.push(p);
            }
        }
    }
    let mut missed = Vec::new();
    for addr in rest {
        let Some(name) = inventory_name_at(addr) else {
            missed.push(addr.clone());
            continue;
        };
        let target = match Target::reach(&name) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("note: {name}: {e}; it may not let the new controller(s) in yet");
                continue;
            }
        };
        let mut settings = read_settings(&target)?;
        if !settings.enabled {
            continue;
        }
        if learn_controllers(&mut settings, controllers, addr) {
            deliver(&target, &name, &settings)?;
            println!("{name}: lets the new controller(s) in");
        }
    }
    if !missed.is_empty() {
        eprintln!(
            "note: no inventory host has the address {}; if it's off the mesh, its \
             firewall may not let the new controller(s) in yet",
            missed.join(", ")
        );
    }
    Ok(())
}

/// Add the control plane `controllers` to the peers of a node at `own`,
/// and to the controllers it knows of when it knows them (left unknown,
/// every peer gets in on every port; naming only the new ones would shut
/// the others out of etcd). Whether anything changed.
fn learn_controllers(settings: &mut Settings, controllers: &[String], own: &str) -> bool {
    let before = settings.clone();
    add_peers(settings, controllers, own);
    if settings.controllers.is_some() {
        add_controllers(settings, controllers, own);
    }
    *settings != before
}

/// Whether a new cluster is founded without hardening: `--no-harden`,
/// else `UZ_NO_HARDEN`, else `no_harden` under `uz:` in the user config
/// (`~/.config/uzcode/config.yaml`). `0`, `false`, `no`, `off` or empty
/// turn it off.
fn no_harden(flags: &[(&str, &str)]) -> bool {
    if flag(flags, "--no-harden").is_some() {
        return true;
    }
    if let Ok(value) = std::env::var("UZ_NO_HARDEN") {
        return truthy(&value);
    }
    let Ok(dir) = inventory::find() else {
        return false;
    };
    let Some(file) = dir.parent().map(|d| d.join("config.yaml")) else {
        return false;
    };
    let Some(config) = fs::read_to_string(file)
        .ok()
        .and_then(|body| serde_yaml::from_str::<Value>(&body).ok())
    else {
        return false;
    };
    match &config["uz"]["no_harden"] {
        Value::Bool(b) => *b,
        Value::String(s) => truthy(s),
        Value::Number(n) => n.as_f64() != Some(0.0),
        _ => false,
    }
}

fn truthy(value: &str) -> bool {
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "no" | "off"
    )
}

/// Make `names` workers of the cluster `ctrl_name` is a controller of.
fn enable_workers(names: &[&str], ctrl_name: &str, flags: &[(&str, &str)]) -> Result<()> {
    let ctrl = Target::reach(ctrl_name)?;
    let ctrl_settings = read_settings(&ctrl)?;
    if !ctrl_settings.enabled || ctrl_settings.agent {
        bail!(
            "{ctrl_name} is not a Kubernetes controller; `uz kube enable {ctrl_name} --control` makes it one"
        );
    }
    let zone = flag(flags, "--zone").unwrap_or_default();
    if !zone.is_empty() && !kube::ZONES.contains(&zone) {
        bail!("--zone {zone:?}: want one of {}", kube::ZONES.join(", "));
    }
    let ctrl_cluster = cluster_address(ctrl_name, &public_address(ctrl_name)?)?;
    let server = format!("https://{}:{}", bracket(&ctrl_cluster), kube::API_PORT);
    let version = flag(flags, "--version").unwrap_or(&ctrl_settings.version);

    let mut workers = Vec::new();
    for name in names {
        let target = Target::reach(name)?;
        let settings = read_settings(&target)?;
        if settings.enabled && !settings.agent {
            bail!(
                "{name} is a controller; `uz kube disable {name} --purge` first to make it a worker"
            );
        }
        let public = public_address(name)?;
        let cluster = cluster_address(name, &public)?;
        workers.push(Node {
            name: name.to_string(),
            target,
            settings,
            public,
            cluster,
        });
    }
    let worker_addrs: Vec<String> = workers.iter().map(|w| w.cluster.clone()).collect();
    // A worker stays in its zone unless told another one.
    let zone_of = |w: &Node| {
        if zone.is_empty() && w.settings.agent {
            w.settings.zone.clone()
        } else {
            zone.to_string()
        }
    };
    // The new workers by whether their zone is untrusted: the others let
    // those in on the API and flannel only.
    let (untrusted, trusted): (Vec<&Node>, Vec<&Node>) = workers
        .iter()
        .partition(|w| kube::UNTRUSTED_ZONES.contains(&zone_of(w).as_str()));
    let untrusted: Vec<String> = untrusted.iter().map(|w| w.cluster.clone()).collect();
    let trusted: Vec<String> = trusted.iter().map(|w| w.cluster.clone()).collect();

    // Every node already in the cluster lets the new workers in (it only
    // matters off the mesh, where the firewall goes by address). The
    // controller knows them all as its peers.
    let mut known = vec![ctrl_cluster.clone()];
    known.extend(ctrl_settings.peers.iter().cloned());
    let mut missed = Vec::new();
    for addr in &known {
        if worker_addrs.contains(addr) {
            continue;
        }
        let Some(name) = host_at(addr, ctrl_name, &ctrl_cluster) else {
            missed.push(addr.clone());
            continue;
        };
        let target = Target::reach(&name)?;
        let mut settings = read_settings(&target)?;
        if !settings.enabled {
            continue;
        }
        let before = settings.clone();
        add_peers(&mut settings, &worker_addrs, addr);
        mark_untrusted(&mut settings, &untrusted, &trusted);
        if settings != before {
            deliver(&target, &name, &settings)?;
            println!("{name}: lets the new worker(s) in");
        }
    }

    for w in &mut workers {
        let zone = zone_of(w);
        let s = &mut w.settings;
        // A worker that joined with a bootstrap token keeps it (it may
        // have expired, which is fine once the node is in); any other one
        // gets a new one, so no worker holds the server token.
        let token = if s.agent && s.server == server && kube::is_bootstrap_token(&s.token) {
            s.token.clone()
        } else {
            join_token(&ctrl, ctrl_name, &w.name)?
        };
        *s = Settings {
            enabled: true,
            agent: true,
            server: server.clone(),
            token,
            version: version.to_string(),
            peers: s.peers.clone(),
            // The controller and the controllers it knows; unknown while
            // the controller doesn't know them either (`uz kube lock`).
            controllers: ctrl_settings.controllers.as_ref().map(|c| {
                let mut all = vec![ctrl_cluster.clone()];
                all.extend(c.iter().filter(|a| **a != w.cluster).cloned());
                all
            }),
            hardened: ctrl_settings.hardened,
            zone,
            // The untrusted nodes the controller knows of, and their pods.
            untrusted: ctrl_settings.untrusted.clone(),
            untrusted_pods: ctrl_settings.untrusted_pods.clone(),
            ..Settings::default()
        };
        add_peers(s, &known, &w.cluster);
        add_peers(s, &worker_addrs, &w.cluster);
        mark_untrusted(s, &untrusted, &trusted);
        s.untrusted.retain(|a| *a != w.cluster);
        s.validate()?;
        deliver(&w.target, &w.name, s)?;
        println!(
            "{}: Kubernetes worker (joins {ctrl_name}{})",
            w.name,
            if s.zone.is_empty() {
                String::new()
            } else {
                format!(", zone {}", s.zone)
            }
        );
    }

    if !missed.is_empty() {
        eprintln!(
            "note: no inventory host has the address {}; if it's off the mesh, its \
             firewall may not let the new workers in yet",
            missed.join(", ")
        );
    }
    let roles: Vec<(&str, &str)> = workers
        .iter()
        .map(|w| (w.name.as_str(), KUBE_WORKER))
        .collect();
    follow(&roles);
    let zoned: Vec<&Node> = workers
        .iter()
        .filter(|w| !w.settings.zone.is_empty())
        .collect();
    if zoned.is_empty() {
        println!("\nThey show up in a minute or so: kubectl get nodes");
        return Ok(());
    }
    // The zone label is the admin's to set, so it waits for the node.
    for w in zoned {
        let node = wait_for_node(&ctrl, w)?;
        place_in_zone(&ctrl, &node, &w.settings.zone)?;
        println!("{}: in zone {} (node {node})", w.name, w.settings.zone);
    }
    guard_pods(&ctrl, ctrl_name);
    Ok(())
}

/// A bootstrap token for `worker` to join through the controller `ctrl`:
/// it joins agents only, and expires in an hour (`k3s token create`).
fn join_token(ctrl: &Target, ctrl_name: &str, worker: &str) -> Result<String> {
    let out = ctrl
        .output_as_root(&[
            "k3s".to_string(),
            "token".to_string(),
            "create".to_string(),
            "--ttl".to_string(),
            "1h".to_string(),
            "--description".to_string(),
            format!("uz kube: {worker} joins"),
        ])
        .map_err(|e| {
            err!(
                "k3s on {ctrl_name} can't make a join token ({e}); is it up? \
                 `uz kube status {ctrl_name}`"
            )
        })?;
    let token = out.lines().map(str::trim).rfind(|l| !l.is_empty());
    match token {
        Some(t) if kube::is_bootstrap_token(t) => Ok(t.to_string()),
        _ => bail!("unexpected `k3s token create` on {ctrl_name}: {out}"),
    }
}

/// Label `node` with its zone, which only the admin can do, and taint it
/// when its zone is tainted (again: it registered with the taint, this
/// keeps it). The cluster gets the zones' admission policy first, so no
/// pod tolerates the taint that shouldn't. An ingress node is where
/// ServiceLB answers; a node of another zone is not.
fn place_in_zone(via: &Target, node: &str, zone: &str) -> Result<()> {
    apply_zones_policy(via)?;
    let label = format!("{}={zone}", kube::ZONE_LABEL);
    kubectl(via, &["label", "node", node, &label, "--overwrite"])?;
    if let Some(taint) = kube::zone_taint(zone) {
        kubectl(via, &["taint", "node", node, &taint, "--overwrite"])?;
    }
    if zone == kube::ZONE_INGRESS {
        let lb = format!("{}=true", kube::ENABLE_LB_LABEL);
        kubectl(via, &["label", "node", node, &lb, "--overwrite"])?;
    } else {
        let lb = format!("{}-", kube::ENABLE_LB_LABEL);
        kubectl(via, &["label", "node", node, &lb])?;
    }
    Ok(())
}

/// Put the zones' admission policy ([`kube::zones_policy`]) on the
/// cluster of the controller `via`. A hardened cluster has it from the
/// start (k3s applies it from its manifests); this is the same policy, so
/// a cluster founded without hardening is guarded once it has zones.
fn apply_zones_policy(via: &Target) -> Result<()> {
    let local = tempfile::Builder::new()
        .prefix("uz-kube-")
        .tempdir()
        .ctx("create a staging directory")?;
    let path = local.path().join("zones.yaml");
    fs::write(&path, kube::zones_policy()).ctx("write the zones policy")?;
    let dir = via.stage(&[("zones.yaml", path.as_path())])?;
    let file = format!("{dir}/zones.yaml");
    let result = kubectl(
        via,
        &[
            "apply",
            "--server-side",
            "--force-conflicts",
            "--field-manager=uz-kube",
            "-f",
            &file,
        ],
    );
    via.remove_all(&dir);
    result.ctx("apply the zones' admission policy")?;
    Ok(())
}

/// Mark the nodes at `untrusted` as in an untrusted zone in `settings`,
/// and the ones at `trusted` as not (a node moved to another zone).
fn mark_untrusted(settings: &mut Settings, untrusted: &[String], trusted: &[String]) {
    settings.untrusted.retain(|a| !trusted.contains(a));
    for a in untrusted {
        if !settings.untrusted.contains(a) {
            settings.untrusted.push(a.clone());
        }
    }
}

/// Add `addrs` to the peers of `settings`, all but the node's own
/// address `own`, and only addresses (the firewall can't use names).
fn add_peers(settings: &mut Settings, addrs: &[String], own: &str) {
    for a in addrs {
        if a != own && a.parse::<IpAddr>().is_ok() && !settings.peers.contains(a) {
            settings.peers.push(a.clone());
        }
    }
}

/// Add `addrs`, controllers' addresses, to the controllers `settings`
/// knows of, all but the node's own address `own`. A node that knows its
/// controllers lets the others in by role (only the controllers reach
/// etcd); an empty list still says no other node is one.
fn add_controllers(settings: &mut Settings, addrs: &[String], own: &str) {
    let list = settings.controllers.get_or_insert_with(Vec::new);
    for a in addrs {
        if a != own && a.parse::<IpAddr>().is_ok() && !list.contains(a) {
            list.push(a.clone());
        }
    }
}

/// The inventory host the cluster reaches at `addr`, if there is one.
/// The controller itself is known by the name it was given.
fn host_at(addr: &str, ctrl_name: &str, ctrl_cluster: &str) -> Option<String> {
    if addr == ctrl_cluster {
        return Some(ctrl_name.to_string());
    }
    inventory_name_at(addr)
}

/// The inventory host the cluster reaches at `addr`, if there is one.
fn inventory_name_at(addr: &str) -> Option<String> {
    let inv = inventory::find()
        .ok()
        .and_then(|dir| Inventory::load(&dir).ok())?;
    inv.hosts
        .iter()
        .find(|h| {
            public_address(&h.name)
                .and_then(|p| cluster_address(&h.name, &p))
                .is_ok_and(|a| a == addr)
        })
        .map(|h| h.name.clone())
}

fn connect_cmd(args: &[String]) -> Result<()> {
    let usage = "usage: uz kube connect HOST [--name NAME] [--server ADDRESS] [--admin ID]";
    let (words, flags) = parse(args, &["--name", "--server", "--admin"], &[])?;
    let [name] = words.as_slice() else {
        bail!("{usage}");
    };
    let target = Target::reach(name)?;
    let context = flag(&flags, "--name").unwrap_or(name);
    // The API's Floating IP when the controllers' group has one (#112):
    // it stays put as controllers come and go.
    let api_ips = api_ips_of(context);
    let address = match (flag(&flags, "--server"), api_ips.first()) {
        (Some(a), _) => a.to_string(),
        (None, Some(ip)) => ip.clone(),
        (None, None) => public_address(name)?,
    };

    // The API certificate has to be valid for the address kubectl uses.
    let mut settings = read_settings(&target)?;
    if !settings.enabled || settings.agent {
        bail!(
            "{name} is not a Kubernetes controller; `uz kube enable {name} --control` makes it one"
        );
    }
    through_bastion(&address)?;
    let before = settings.clone();
    if !settings.tls_san.contains(&address) && !api_ips.contains(&address) {
        settings.tls_san.push(address.clone());
    }
    take_api_ips(&mut settings, &api_ips);
    if settings != before {
        deliver(&target, name, &settings)?;
    }
    deliver_api_addresses(&target, name, &api_ips)?;

    connect(&target, name, context, &address, flag(&flags, "--admin"))
}

/// The API's Floating IPs (#112) of the kubeconfig context `context`:
/// the `api` ones of its controllers' group in groups.yaml.
fn api_ips_of(context: &str) -> Vec<String> {
    let Some(home) = std::env::var_os("HOME") else {
        return Vec::new();
    };
    let path = kube_groups::groups_path(std::path::Path::new(&home), context);
    match kube_groups::read(&path) {
        Ok(group) => group.map(|g| g.api_ips).unwrap_or_default(),
        Err(e) => {
            eprintln!("note: {e}");
            Vec::new()
        }
    }
}

/// Give a controller's settings the API's Floating IPs (#112): in its
/// certificate's names, so a kubeconfig pointing at them trusts whichever
/// controller holds them, and in its allow-list unless that's open (#60).
fn take_api_ips(settings: &mut Settings, ips: &[String]) {
    for ip in ips {
        if !settings.tls_san.contains(ip) {
            settings.tls_san.push(ip.clone());
        }
        if let Some(from) = settings.api_from.as_mut()
            && !from.contains(ip)
        {
            from.push(ip.clone());
        }
    }
}

/// Put the API's Floating IPs on a controller's interface (the daemon's
/// address module), so the one the provider sends them to answers;
/// whether anything changed.
fn deliver_api_addresses(target: &Target, name: &str, ips: &[String]) -> Result<bool> {
    if ips.is_empty() {
        return Ok(false);
    }
    let body = target
        .output_as_root(&sh(&format!(
            "cat {} 2>/dev/null || true",
            uz_daemon::address::SETTINGS_PATH
        )))
        .ctx("read the addresses (root, through sudo -n)")?;
    let mut settings: uz_daemon::address::Settings = if body.trim().is_empty() {
        Default::default()
    } else {
        toml::from_str(&body).ctx("parse the host's addresses")?
    };
    let before = settings.clone();
    for ip in ips {
        if !settings.floating_ips.contains(ip) {
            settings.floating_ips.push(ip.clone());
        }
    }
    if settings == before {
        return Ok(false);
    }
    deliver_bundle(
        target,
        name,
        &Bundle {
            host: name.to_string(),
            address: Some(settings),
            ..Bundle::default()
        },
    )?;
    println!(
        "{name}: answers on the API's Floating IP {}",
        ips.join(", ")
    );
    Ok(true)
}

const CONFIG_USAGE: &str = "usage: uz kube config [CONTEXT...]";

/// `uz kube config`: point each context at its cluster's API Floating IP
/// (#112), once every controller answers on it and the bastion passes it
/// on.
fn config_cmd(args: &[String]) -> Result<()> {
    let (words, _) = parse(args, &[], &[])?;
    let path = local_kubeconfig()?;
    let body = fs::read_to_string(&path).with_ctx(|| format!("read {}", path.display()))?;
    let mut config: Value =
        serde_yaml::from_str(&body).with_ctx(|| format!("parse {}", path.display()))?;
    let contexts: Vec<String> = if words.is_empty() {
        context_names(&config)
            .into_iter()
            .filter(|c| !api_ips_of(c).is_empty())
            .collect()
    } else {
        words.iter().map(|w| w.to_string()).collect()
    };
    if contexts.is_empty() {
        println!(
            "No context in {} has an API Floating IP. Give the controllers' group one in its \
             groups.yaml (floating_ips: [{{for: api}}]) and `uz kube group apply` makes it.\n\n\
             {CONFIG_USAGE}",
            path.display()
        );
        return Ok(());
    }
    let mut changed = false;
    for context in &contexts {
        let ips = api_ips_of(context);
        let Some(ip) = ips.first() else {
            bail!(
                "{context} has no API Floating IP: give its controllers' group one in groups.yaml \
                 (floating_ips: [{{for: api}}]), and `uz kube group apply` makes it"
            );
        };
        controllers_take(context, &ips)?;
        mesh_carries(ip)?;
        let server = api_url(ip);
        match point_context(&mut config, context, &server) {
            Some(true) => {
                changed = true;
                println!("kubectl: {context} talks to {server} now");
            }
            Some(false) => println!("kubectl: {context} talks to {server} already"),
            None => bail!("{} has no context {context}", path.display()),
        }
    }
    if changed {
        write_private(
            &path,
            &serde_yaml::to_string(&config).ctx("encode kubeconfig")?,
        )?;
    }
    Ok(())
}

/// The names of a kubeconfig's contexts.
fn context_names(config: &Value) -> Vec<String> {
    config
        .get("contexts")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|c| c.get("name")?.as_str().map(str::to_string))
        .collect()
}

/// Point the cluster of `context` at `server`: whether it changed, `None`
/// when there's no such context.
fn point_context(config: &mut Value, context: &str, server: &str) -> Option<bool> {
    let cluster = config
        .get("contexts")?
        .as_sequence()?
        .iter()
        .find(|c| c.get("name").and_then(Value::as_str) == Some(context))?
        .get("context")?
        .get("cluster")?
        .as_str()?
        .to_string();
    let entry = config
        .get_mut("clusters")?
        .as_sequence_mut()?
        .iter_mut()
        .find(|c| c.get("name").and_then(Value::as_str) == Some(cluster.as_str()))?;
    let slot = entry.get_mut("cluster")?.get_mut("server")?;
    if slot.as_str() == Some(server) {
        return Some(false);
    }
    *slot = server.into();
    Some(true)
}

/// Every controller of `context`'s cluster that `uz kube` reaches gets the
/// API's Floating IPs (certificate, allow-list, interface), one at a
/// time: a new certificate restarts k3s, and each is back before the
/// next. The ones the autoscaler made have them from their join bundle.
fn controllers_take(context: &str, ips: &[String]) -> Result<()> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "--request-timeout=20s",
            "get",
            "nodes",
            "-l",
            "node-role.kubernetes.io/control-plane=true",
            "-o",
            "jsonpath={.items[*].metadata.name}",
        ])
        .output()
        .ctx("run kubectl")?;
    if !out.status.success() {
        bail!(
            "kubectl --context {context} get nodes: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let names = String::from_utf8_lossy(&out.stdout).into_owned();
    for name in names.split_whitespace() {
        let mut node = match node_for(name) {
            Ok(n) => n,
            Err(e) => {
                eprintln!(
                    "note: {name}: {e}. A controller the autoscaler made after the IP was has it \
                     from its join bundle; one made before gets it when it's replaced (`uz kube \
                     group rotate`), and the autoscaler keeps the IP off it meanwhile"
                );
                continue;
            }
        };
        if !node.settings.enabled || node.settings.agent {
            continue;
        }
        let before = node.settings.clone();
        take_api_ips(&mut node.settings, ips);
        deliver_api_addresses(&node.target, name, ips)?;
        if node.settings != before {
            redeliver(&node, &before)?;
            println!(
                "{name}: its certificate and allow-list name {}",
                ips.join(", ")
            );
        }
    }
    Ok(())
}

/// Make sure the mesh carries kubectl to the API's Floating IP `ip`: a
/// bastion passing the API on to `kube-controllers` passes it on to `ip`
/// too once `uz net mesh apply` ran with it, and this machine sends it
/// into the tunnel.
fn mesh_carries(ip: &str) -> Result<()> {
    through_bastion(ip)?;
    if tunnelled(ip) {
        return Ok(());
    }
    println!("\nThe bastion passes the API's Floating IP {ip} on: uz net mesh apply");
    let applied = uz_daemon::apply::run(&[]);
    // Hosts that are gone don't matter, as long as this machine and the
    // bastion have it now.
    match applied {
        Err(e) if tunnelled(ip) => {
            eprintln!("note: {e}");
            Ok(())
        }
        other => other.ctx("carrying the API's Floating IP through the mesh"),
    }
}

/// Whether this machine sends `ip` into the mesh's tunnel: the daemon
/// routes the bastions' destinations into it in a table of their own,
/// for the traffic it marks.
fn tunnelled(ip: &str) -> bool {
    let routes = Command::new("ip")
        .args(["route", "show", "table", "all"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let iface = inventory::find()
        .ok()
        .and_then(|dir| Inventory::load(&dir).ok())
        .map(|inv| inv.settings.interface)
        .filter(|i| !i.is_empty())
        .unwrap_or_else(|| "wg-uzcode".into());
    routes.lines().any(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let to = words.first().map(|w| w.trim_end_matches("/32"));
        to == Some(ip) && words.windows(2).any(|w| w == ["dev", iface.as_str()])
    })
}

/// Wait for k3s on `target` to come up, then put its cluster into the local
/// kubeconfig as context `context`, pointing at `address`, and switch to it.
/// The context logs in with `uz kube login` when the cluster offers that
/// ([`kube_login`]); only one that doesn't yet gets the admin certificate.
fn connect(
    target: &Target,
    host: &str,
    context: &str,
    address: &str,
    admin: Option<&str>,
) -> Result<()> {
    wait_for_api(target, host)?;
    let server = format!(
        "https://{}:{}",
        bracket(address.trim_start_matches("https://")),
        kube::API_PORT
    );
    let path = local_kubeconfig()?;
    let mut local: Value = match fs::read_to_string(&path) {
        Ok(body) if !body.trim().is_empty() => {
            serde_yaml::from_str(&body).with_ctx(|| format!("parse {}", path.display()))?
        }
        Ok(_) => Value::Null,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Value::Null,
        Err(e) => bail!("read {}: {e}", path.display()),
    };

    let offer = kube_login::offer(target)
        .with_ctx(|| format!("ask {host} whether its cluster offers `uz kube login`"))?;
    if let Some(offer) = &offer {
        connect_login(target, offer, &local, context, &server, admin).ctx(
            "connecting kubectl with `uz kube login`; your kubeconfig is as it was, and no admin \
             certificate went into it",
        )?;
    } else {
        let remote = target
            .output_as_root(&["cat".into(), kube::KUBECONFIG_PATH.into()])
            .ctx("read the kubeconfig (root, through sudo -n)")?;
        let mut incoming: Value =
            serde_yaml::from_str(&remote).ctx("parse the host's kubeconfig")?;
        rename_and_point(&mut incoming, context, &server)?;
        merge(&mut local, &incoming, context)?;
        write_private(
            &path,
            &serde_yaml::to_string(&local).ctx("encode kubeconfig")?,
        )?;
        eprintln!(
            "\nwarning: this cluster doesn't offer `uz kube login` yet, so {} holds its admin \
             certificate now: whoever gets that file is cluster admin. Once its controllers' \
             group has `oidc`, `uz kube login --context {context}` and `uz kube context add \
             {context} --replace` take the certificate out",
            path.display()
        );
    }

    println!(
        "\nkubectl now talks to {context} ({server}), saved in {}.\nTry: kubectl get nodes",
        path.display()
    );
    Ok(())
}

/// Write the context `context` for `server` with `uz kube login`, once that
/// login gets in: this machine is added to the cluster's list first, as root
/// on the controller `target`.
fn connect_login(
    target: &Target,
    offer: &Offer,
    local: &Value,
    context: &str,
    server: &str,
    admin: Option<&str>,
) -> Result<()> {
    let iam = offer.machines.iam.as_str();
    let mut ask = sibling("uz-kube-login");
    ask.args(["--enrollment", "--context", context, "--iam-host", iam]);
    let api = match kube_login::known_api(local, &offer.cluster) {
        Some(api) => Some(api),
        None => kube_login::endpoint(target)?,
    };
    if let Some(api) = &api {
        ask.args(["--api", api]);
    }
    let out = ask
        .stderr(std::process::Stdio::inherit())
        .output()
        .ctx("run uz-kube-login")?;
    if !out.status.success() {
        bail!("this machine has no key to log in with");
    }
    let me: Enrollment = serde_json::from_slice(&out.stdout).ctx("read what uz-kube-login said")?;
    if offer.enroll(target, &me, admin)? {
        println!(
            "the cluster knows {} now; its controllers take that in within a minute",
            me.name
        );
    }
    let status = sibling("uz-kube-context")
        .args(["add", context, "--replace", "--switch"])
        .args(["--server", server, "--ca", &kube_login::ca(target)?])
        .args(["--cluster", &offer.cluster])
        .args(["--api", &me.api, "--iam-host", iam])
        .status()
        .ctx("run uz-kube-context")?;
    if !status.success() {
        bail!("the login didn't get in");
    }
    Ok(())
}

/// Wait for k3s on `host` to have written its admin kubeconfig, and for its
/// API to answer.
fn wait_for_api(target: &Target, host: &str) -> Result<()> {
    let started = Instant::now();
    let mut said = false;
    loop {
        let written = target
            .output_as_root(&sh(&format!(
                "test -s {} && echo yes || true",
                kube::KUBECONFIG_PATH
            )))
            .ctx("look for the kubeconfig (root, through sudo -n)")?;
        if written == "yes" && kube_login::api_ready(target)? {
            return Ok(());
        }
        if started.elapsed() > READY_TIMEOUT {
            bail!(
                "k3s on {host} hasn't come up in {}s; `uz kube status {host}` shows what it's \
                 doing, and `uz kube connect {host}` picks up from here",
                READY_TIMEOUT.as_secs()
            );
        }
        if !said {
            println!("waiting for k3s on {host} to come up (the first start takes a minute)...");
            said = true;
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// k3s calls everything in its kubeconfig "default" and points it at
/// 127.0.0.1. Rename the cluster, user and context to `name` and point
/// the cluster at `server`.
fn rename_and_point(config: &mut Value, name: &str, server: &str) -> Result<()> {
    for (list, inner) in [
        ("clusters", "cluster"),
        ("users", "user"),
        ("contexts", "context"),
    ] {
        let entries = config
            .get_mut(list)
            .and_then(Value::as_sequence_mut)
            .ok_or_else(|| err!("the host's kubeconfig has no {list}"))?;
        for entry in entries {
            entry["name"] = name.into();
            match list {
                "clusters" => entry[inner]["server"] = server.into(),
                "contexts" => {
                    entry[inner]["cluster"] = name.into();
                    entry[inner]["user"] = name.into();
                }
                _ => {}
            }
        }
    }
    config["current-context"] = name.into();
    Ok(())
}

/// Put `incoming`'s clusters, users and contexts into `local`, replacing
/// entries of the same name, and make `context` the current one.
fn merge(local: &mut Value, incoming: &Value, context: &str) -> Result<()> {
    if !local.is_mapping() {
        let mut m = Mapping::new();
        m.insert("apiVersion".into(), "v1".into());
        m.insert("kind".into(), "Config".into());
        m.insert("preferences".into(), Value::Mapping(Mapping::new()));
        *local = Value::Mapping(m);
    }
    for list in ["clusters", "users", "contexts"] {
        let new = incoming
            .get(list)
            .and_then(Value::as_sequence)
            .cloned()
            .unwrap_or_default();
        let slot = &mut local[list];
        if !slot.is_sequence() {
            *slot = Value::Sequence(Vec::new());
        }
        let entries = slot.as_sequence_mut().expect("just made a sequence");
        for entry in new {
            let name = entry.get("name").cloned();
            entries.retain(|e| e.get("name") != name.as_ref());
            entries.push(entry);
        }
    }
    local["current-context"] = context.into();
    Ok(())
}

/// The kubeconfig kubectl reads: the first file in $KUBECONFIG, or
/// ~/.kube/config.
fn local_kubeconfig() -> Result<PathBuf> {
    if let Some(first) = std::env::var_os("KUBECONFIG")
        .as_ref()
        .and_then(|v| std::env::split_paths(v).find(|p| !p.as_os_str().is_empty()))
    {
        return Ok(first);
    }
    let home = std::env::var_os("HOME").ok_or_else(|| err!("HOME is not set"))?;
    Ok(PathBuf::from(home).join(".kube").join("config"))
}

/// Write `body` to `path`, readable by you alone: it holds the cluster's
/// admin credentials.
fn write_private(path: &PathBuf, body: &str) -> Result<()> {
    if let Some(dir) = path.parent()
        && !dir.exists()
    {
        fs::create_dir_all(dir).with_ctx(|| format!("create {}", dir.display()))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_ctx(|| format!("chmod {}", dir.display()))?;
    }
    let tmp = path.with_extension("uz-tmp");
    let write = || -> std::io::Result<()> {
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        err!("write {}: {e}", path.display())
    })
}

fn status(args: &[String]) -> Result<()> {
    let [name] = args else {
        bail!("usage: uz kube status HOST");
    };
    let target = Target::reach(name)?;
    let s = read_settings(&target)?;

    println!(
        "{name}: Kubernetes {}",
        if s.enabled { "on" } else { "off" }
    );
    if s.agent {
        println!("  role      worker, joined to {}", s.server);
        if !s.zone.is_empty() {
            println!("  zone      {}", s.zone);
        }
    } else if s.cluster_init {
        println!("  role      first controller of an HA control plane");
    } else if !s.server.is_empty() {
        println!("  role      controller, joined to {}", s.server);
    } else if s.enabled {
        println!("  role      single controller");
    }
    if s.hardened {
        println!("  hardened  yes (ADR-0001)");
    }
    if s.no_traefik && !s.agent {
        println!("  traefik   off: Envoy Gateway is the edge (uz kube traefik on {name})");
    }
    println!(
        "  version   {}",
        if s.version.is_empty() {
            "stable"
        } else {
            &s.version
        }
    );
    for san in &s.tls_san {
        println!("  api name  {san}");
    }
    for peer in &s.peers {
        if s.untrusted.contains(peer) {
            println!("  peer      {peer} (untrusted zone: API and flannel only)");
        } else {
            println!("  peer      {peer}");
        }
    }
    for range in &s.untrusted_pods {
        println!("  no pods   {range} (an untrusted zone's: kept off the nodes)");
    }
    if s.enabled && !s.agent {
        match &s.api_from {
            None => println!("  api from  anyone (uz kube lock {name} to close it)"),
            Some(sources) if sources.is_empty() => println!("  api from  the nodes only"),
            Some(sources) => println!("  api from  the nodes and {}", sources.join(", ")),
        }
    }

    let unit = if s.agent { "k3s-agent" } else { "k3s" };
    let k3s = target
        .output_as_root(&sh(&format!(
            "systemctl is-active {unit} 2>/dev/null || true"
        )))
        .unwrap_or_else(|e| e.to_string());
    println!(
        "\nk3s: {}",
        if k3s.is_empty() {
            "not installed"
        } else {
            &k3s
        }
    );
    if k3s == "active" && !s.agent {
        match target.output_as_root(&sh("k3s kubectl get nodes -o wide 2>&1")) {
            Ok(nodes) => println!("\n{nodes}"),
            Err(e) => println!("\nnodes: {e}"),
        }
    }
    Ok(())
}

fn disable(args: &[String]) -> Result<()> {
    let (words, flags) = parse(args, &[], &["--purge"])?;
    let [name] = words.as_slice() else {
        bail!("usage: uz kube disable HOST [--purge]");
    };
    let target = Target::reach(name)?;
    let mut settings = read_settings(&target)?;
    settings.enabled = false;
    settings.purge = flag(&flags, "--purge").is_some();
    if settings.purge {
        // Nothing of the old cluster is left to rejoin.
        settings = Settings {
            purge: true,
            ..Settings::default()
        };
    }
    deliver(&target, name, &settings)?;
    if settings.purge {
        follow(&[(&name[..], "")]);
    }
    println!(
        "{name}: Kubernetes {}",
        if settings.purge {
            "uninstalled"
        } else {
            "stopped (its data is kept)"
        }
    );
    Ok(())
}

/// How long `replace` waits for the new node to join and be ready. It
/// downloads k3s and its images first.
const JOIN_TIMEOUT: Duration = Duration::from_secs(600);

const LOCK_USAGE: &str =
    "usage: uz kube lock CONTROLLER [CONTROLLER...] [--from SOURCE]... | --save";

/// Close the API of `names` to everyone but the nodes, the bastions and
/// the `--from` sources (else the controllers' group's), or (`open`) give
/// it back to anyone; or (`--save`) keep what they have in the group.
fn lock(args: &[String], open: bool) -> Result<()> {
    let (names, flags) = parse(args, &["--from"], &["--save"])?;
    if names.is_empty() {
        bail!(
            "{}",
            if open {
                "usage: uz kube unlock CONTROLLER [CONTROLLER...]"
            } else {
                LOCK_USAGE
            }
        );
    }
    let given_from = flag(&flags, "--from").is_some();
    let save = flag(&flags, "--save").is_some();
    if open && (given_from || save) {
        bail!("unlock opens the API to anyone; --from and --save are for lock");
    }
    if save && given_from {
        bail!("--save keeps the list the controllers have; --from gives them a new one");
    }

    // Every one first, so nothing changes unless each is a controller.
    let mut nodes = Vec::new();
    for name in &names {
        let node = node_for(name)?;
        if !node.settings.enabled || node.settings.agent {
            bail!("{name} is not a Kubernetes controller; only controllers serve the API");
        }
        nodes.push(node);
    }
    let publics: Vec<&str> = nodes.iter().map(|n| n.public.as_str()).collect();
    // The bastions are always let in: they're the way to the API. And
    // the API's Floating IPs (#112).
    let passing = api_bastions_of(&publics)?;
    let store = api_store(&nodes.iter().collect::<Vec<_>>());
    let bastions = match store.as_ref().and_then(|s| s.group.as_ref()) {
        Some(group) => group.with_api_ips(&passing),
        None => passing.clone(),
    };
    if save {
        return save_api_from(&nodes, &bastions, store);
    }
    if !open && passing.is_empty() {
        eprintln!("note: {NO_BASTION}");
    }
    let mut from = Vec::new();
    for (_, source) in flags.iter().filter(|(f, _)| *f == "--from") {
        let addr = source_address(source)?;
        if !from.contains(&addr) {
            from.push(addr);
        }
    }
    // What the controllers' group keeps (#60): the --from sources when
    // given, else what it has (but a lock closes an API it says is open).
    let stored: Option<Vec<String>> = if open {
        Some(kube_groups::OPEN.iter().map(|s| s.to_string()).collect())
    } else if given_from {
        kube_groups::storable(Some(&from), &bastions)
    } else {
        store
            .as_ref()
            .and_then(|s| s.group.as_ref())
            .and_then(|g| g.api_from.clone())
            .filter(|f| !kube_groups::is_open(f))
    };
    let api_from = kube_groups::deliverable(stored.as_deref(), &bastions);

    // Which nodes are controllers, so every node lets the others in by
    // role: etcd for the controllers only (ADR-0001, "Nodes").
    // And which are in an untrusted zone: they reach the API and flannel
    // only.
    // And the pods of those, which no node lets in at all.
    let (control, untrusted, untrusted_pods): (Vec<String>, Vec<String>, Vec<String>) =
        match kube_nodes(&nodes[0].target) {
            Ok(nodes) => (
                nodes
                    .iter()
                    .filter(|n| n.control)
                    .flat_map(|n| n.addresses.clone())
                    .collect(),
                nodes
                    .iter()
                    .filter(|n| kube::UNTRUSTED_ZONES.contains(&n.zone.as_str()))
                    .flat_map(|n| n.addresses.clone())
                    .collect(),
                untrusted_pod_ranges(&nodes),
            ),
            Err(e) => {
                eprintln!(
                    "note: can't list the nodes on {} ({e}); the nodes keep letting each other \
                     in on every port",
                    names[0]
                );
                (Vec::new(), Vec::new(), Vec::new())
            }
        };
    let roles = |s: &mut Settings| {
        if !control.is_empty() {
            s.controllers = Some(
                s.peers
                    .iter()
                    .filter(|p| control.contains(p))
                    .cloned()
                    .collect(),
            );
            s.untrusted = s
                .peers
                .iter()
                .filter(|p| untrusted.contains(p))
                .cloned()
                .collect();
            s.untrusted_pods = untrusted_pods.clone();
        }
    };

    for node in &mut nodes {
        let name = &node.name;
        let settings = &mut node.settings;
        settings.api_from = api_from.clone();
        roles(settings);
        settings.validate()?;
        deliver(&node.target, name, settings)?;
        match &settings.api_from {
            None => println!("{name}: Kubernetes API open to anyone"),
            Some(s) if s.is_empty() => println!("{name}: Kubernetes API for the nodes only"),
            Some(s) => println!("{name}: Kubernetes API for the nodes and {}", s.join(", ")),
        }
    }
    keep_api_from(store, stored.as_deref(), &nodes[0]);

    // The rest of the cluster - its workers, and controllers not named -
    // learns the roles too.
    if control.is_empty() {
        return Ok(());
    }
    let others: Vec<String> = inventory::find()
        .ok()
        .and_then(|dir| Inventory::load(&dir).ok())
        .map(|inv| inv.hosts)
        .unwrap_or_default()
        .into_iter()
        .filter(|h| !h.kube.is_empty() && !names.contains(&h.name.as_str()))
        .map(|h| h.name)
        .collect();
    for name in &others {
        let target = match Target::reach(name) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("note: {name}: {e}; it keeps letting the nodes in on every port");
                continue;
            }
        };
        let mut settings = read_settings(&target)?;
        // Of this cluster: it knows one of its controllers.
        if !settings.enabled || !settings.peers.iter().any(|p| control.contains(p)) {
            continue;
        }
        let before = settings.clone();
        roles(&mut settings);
        if settings == before {
            continue;
        }
        deliver(&target, name, &settings)?;
        println!("{name}: lets the other nodes in by role");
    }
    Ok(())
}

/// The bastions that pass the API of the controller at `public` on, by
/// the address their traffic arrives with (ADR-0001's `mgmt` zone): the
/// one way to the API from outside the cluster. Empty without an
/// inventory or a bastion.
fn api_bastions(public: &str) -> Result<Vec<String>> {
    let Some(inv) = inventory::find()
        .ok()
        .and_then(|dir| Inventory::load(&dir).ok())
    else {
        return Ok(Vec::new());
    };
    inv.bastions_to(public, kube::API_PORT)
}

/// The bastions that pass on the API of any of the controllers at
/// `publics`.
fn api_bastions_of(publics: &[&str]) -> Result<Vec<String>> {
    let mut bastions = Vec::new();
    for public in publics {
        for addr in api_bastions(public)? {
            if !bastions.contains(&addr) {
                bastions.push(addr);
            }
        }
    }
    Ok(bastions)
}

/// Where a cluster's API allow-list lives in the user config (#60): its
/// kubeconfig context's groups.yaml, and the controllers' group there.
struct ApiStore {
    context: String,
    path: PathBuf,
    group: Option<kube_groups::Controllers>,
}

/// What the cluster of `nodes` is known by: their names and addresses,
/// the names their API answers on (its Floating IP, what a kubeconfig
/// points at, #112), the controllers they know of and join, and the
/// inventory hosts at those, by name and public address.
fn cluster_ids(nodes: &[&Node]) -> Vec<String> {
    fn add(ids: &mut Vec<String>, id: &str) {
        if !id.is_empty() && !ids.iter().any(|i| i == id) {
            ids.push(id.to_string());
        }
    }
    let mut ids = Vec::new();
    let mut known = Vec::new();
    for node in nodes {
        add(&mut ids, &node.name);
        add(&mut ids, &node.public);
        add(&mut ids, &node.cluster);
        for name in &node.settings.tls_san {
            add(&mut ids, name);
        }
        known.extend(node.settings.controllers.iter().flatten().cloned());
        known.extend(server_address(&node.settings.server));
    }
    for addr in known {
        if ids.contains(&addr) {
            continue;
        }
        add(&mut ids, &addr);
        if let Some(name) = inventory_name_at(&addr) {
            add(&mut ids, &name);
            if let Ok(public) = public_address(&name) {
                add(&mut ids, &public);
            }
        }
    }
    ids
}

/// The groups of the cluster of `nodes`, by the kubeconfig context that
/// points at one of its controllers; none without one. A groups file that
/// can't be read is a note, and the hosts' own lists go on.
fn api_store(nodes: &[&Node]) -> Option<ApiStore> {
    let kubeconfig: Value = fs::read_to_string(local_kubeconfig().ok()?)
        .ok()
        .and_then(|body| serde_yaml::from_str(&body).ok())?;
    let context = kube_groups::context_for(&kubeconfig, &cluster_ids(nodes))?;
    let home = std::env::var_os("HOME")?;
    let path = kube_groups::groups_path(std::path::Path::new(&home), &context);
    let group = match kube_groups::read(&path) {
        Ok(group) => group,
        Err(e) => {
            eprintln!("note: {e}; going by the controllers' own API allow-list");
            None
        }
    };
    Some(ApiStore {
        context,
        path,
        group,
    })
}

/// Keep the API's allow-list `from` (the group's `api_from`) in the
/// controllers' group: in groups.yaml, and in the cluster's copy of the
/// groups when it has one, so `uz kube group save` keeps it too. The
/// controllers have it by now, so a failure here is a note.
fn keep_api_from(store: Option<ApiStore>, from: Option<&[String]>, via: &Node) {
    let Some(store) = store else {
        eprintln!(
            "note: no kubeconfig context points at this cluster, so no controllers' group \
             keeps the API's allow-list and the controllers hold the only copy; `uz kube \
             connect {}` makes one",
            via.name
        );
        return;
    };
    let Some(group) = &store.group else {
        eprintln!(
            "note: {} has no controllers' group to keep the API's allow-list in, so the \
             controllers hold the only copy (`uz kube group -h`)",
            store.path.display()
        );
        return;
    };
    match kube_groups::write(&store.path, from) {
        Ok(true) => println!(
            "kept in {} (group {}, api_from)",
            store.path.display(),
            group.name
        ),
        Ok(false) => println!(
            "{} has it already (group {})",
            store.path.display(),
            group.name
        ),
        Err(e) => eprintln!("note: {e}"),
    }
    match sync_cluster_groups(&via.target, from) {
        Ok(true) => println!(
            "and in {}'s copy ({}/{})",
            store.context,
            kube_groups::NAMESPACE,
            kube_groups::CONFIG
        ),
        Ok(false) => {}
        Err(e) => eprintln!(
            "note: {}/{} on {} keeps the old allow-list: {e}",
            kube_groups::NAMESPACE,
            kube_groups::CONFIG,
            store.context
        ),
    }
}

/// Set the controllers' `api_from` in the groups `uz kube group apply`
/// delivered to the cluster, through the controller `via`. Whether it
/// changed; nothing to do when the cluster has none.
fn sync_cluster_groups(via: &Target, from: Option<&[String]>) -> Result<bool> {
    let out = kubectl(
        via,
        &[
            "-n",
            kube_groups::NAMESPACE,
            "get",
            "configmap",
            kube_groups::CONFIG,
            "--ignore-not-found",
            "-o",
            "json",
        ],
    )?;
    if out.trim().is_empty() {
        return Ok(false);
    }
    let config: serde_json::Value = serde_json::from_str(&out).ctx("parse the ConfigMap")?;
    let Some(groups) = config["data"][kube_groups::CONFIG_KEY].as_str() else {
        return Ok(false);
    };
    let Some(new) = kube_groups::config_with_api_from(groups, from)? else {
        return Ok(false);
    };
    let patch = serde_json::json!({"data": {kube_groups::CONFIG_KEY: new}}).to_string();
    kubectl(
        via,
        &[
            "-n",
            kube_groups::NAMESPACE,
            "patch",
            "configmap",
            kube_groups::CONFIG,
            "--type",
            "merge",
            "-p",
            &patch,
        ],
    )?;
    Ok(true)
}

/// `uz kube lock --save`: keep the allow-list the controllers have in the
/// controllers' group, changing nothing on them.
fn save_api_from(nodes: &[Node], bastions: &[String], store: Option<ApiStore>) -> Result<()> {
    let first = &nodes[0];
    let have = first.settings.api_from.as_deref();
    for node in &nodes[1..] {
        if node.settings.api_from.as_deref() != have {
            eprintln!(
                "note: {} and {} differ in who reaches the API; keeping {}'s (`uz kube lock` \
                 them all to make them the same)",
                first.name, node.name, first.name
            );
        }
    }
    let stored = kube_groups::storable(have, bastions);
    match &stored {
        Some(s) if kube_groups::is_open(s) => {
            println!("{}: Kubernetes API open to anyone", first.name)
        }
        None => println!(
            "{}: Kubernetes API for the nodes and the bastions",
            first.name
        ),
        Some(s) => println!(
            "{}: Kubernetes API for the nodes, the bastions and {}",
            first.name,
            s.join(", ")
        ),
    }
    let keeps = store.as_ref().is_some_and(|s| s.group.is_some());
    keep_api_from(store, stored.as_deref(), first);
    if !keeps {
        bail!("the allow-list wasn't kept anywhere (see the note above)");
    }
    Ok(())
}

/// How to get a bastion, for when there is none.
const NO_BASTION: &str = "no bastion passes the Kubernetes API on, so only the nodes reach it. \
     Make one: a mesh host whose host_vars say\n\n  uzcode_gateway:\n    - \
     tcp:6443:kube-controllers\n    - tcp:22:kube-nodes\n\nthen `uz net mesh apply` and \
     `uz kube lock` the controllers again";

/// Make sure kubectl here reaches the API at `address` through a bastion,
/// never straight: a bastion passes 6443 on to it, and this machine is in
/// the mesh, so its daemon steers the traffic into the tunnel.
fn through_bastion(address: &str) -> Result<()> {
    if api_bastions(address)?.is_empty() {
        bail!("{address}: {NO_BASTION}");
    }
    let iface = inventory::find()
        .ok()
        .and_then(|dir| Inventory::load(&dir).ok())
        .map(|inv| inv.settings.interface)
        .filter(|i| !i.is_empty())
        .unwrap_or_else(|| "wg-uzcode".into());
    if !std::path::Path::new("/sys/class/net").join(&iface).exists() {
        bail!(
            "this machine isn't in the mesh (no {iface}), so kubectl would go straight to \
             {address}, which only takes the nodes and the bastion. Join it: `uz net mesh add \
             <this host>` and `uz net mesh apply`"
        );
    }
    Ok(())
}

/// A `--from` source as the controllers see it: an address or CIDR as
/// given, or a host's public address - never its mesh address, since the
/// controllers are reached from outside the mesh.
fn source_address(from: &str) -> Result<String> {
    if from.parse::<IpAddr>().is_ok() || uz_daemon::net::parse_cidr(from).is_ok() {
        return Ok(from.to_string());
    }
    let public = public_address(from)?;
    if public.parse::<IpAddr>().is_ok() {
        return Ok(public);
    }
    (public.as_str(), 0)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.find(|a| a.is_ipv4()))
        .map(|a| a.ip().to_string())
        .ok_or_else(|| err!("can't resolve {public} ({from}) to an address"))
}

const TRAEFIK_USAGE: &str = "usage: uz kube traefik off|on CONTROLLER [CONTROLLER...]";

/// Where Traefik was turned off by hand before `uz kube traefik` did it
/// (lib/infra/README.md, "The edge").
const EDGE_DROP_IN: &str = "/etc/rancher/k3s/config.yaml.d/90-edge.yaml";

/// How long k3s may take to remove Traefik once every controller has it
/// off.
const TRAEFIK_GONE_TIMEOUT: Duration = Duration::from_secs(300);

/// Turn k3s's own Traefik off (or back on) on the controllers `names`,
/// one at a time: each restarts k3s and serves again before the next is
/// touched, so the control plane keeps its quorum.
fn traefik(args: &[String]) -> Result<()> {
    let (words, _) = parse(args, &[], &[])?;
    let Some((state, names)) = words.split_first() else {
        bail!("{TRAEFIK_USAGE}");
    };
    let off = match *state {
        "off" => true,
        "on" => false,
        _ => bail!("{TRAEFIK_USAGE}"),
    };
    if names.is_empty() {
        bail!("{TRAEFIK_USAGE}");
    }

    // Read them all first, so nothing changes unless every one can.
    let mut nodes = Vec::new();
    for name in names {
        let target = Target::reach(name)?;
        let settings = read_settings(&target)?;
        if !settings.enabled || settings.agent {
            bail!("{name} is not a Kubernetes controller; Traefik runs from the controllers");
        }
        if settings.hardened && !off {
            bail!(
                "{name}'s cluster is hardened: it has no Traefik, Envoy Gateway is its edge \
                 (ADR-0001)"
            );
        }
        nodes.push(Node {
            name: name.to_string(),
            target,
            settings,
            public: String::new(),
            cluster: String::new(),
        });
    }
    // Every controller applies k3s's addons, so one left out brings
    // Traefik back.
    if off && let Ok(all) = kube_nodes(&nodes[0].target) {
        let controllers: Vec<&str> = all
            .iter()
            .filter(|n| n.control)
            .map(|n| n.name.as_str())
            .collect();
        if controllers.len() > nodes.len() {
            bail!(
                "the cluster has {} controllers ({}) and you named {}: Traefik only stays off \
                 once every controller has it off, so list them all",
                controllers.len(),
                controllers.join(", "),
                nodes.len()
            );
        }
    }

    for node in &mut nodes {
        let before = node.settings.clone();
        // A hardened controller has it off already.
        node.settings.no_traefik = off && !node.settings.hardened;
        node.settings.validate()?;
        if node.settings == before {
            println!("{}: Traefik is {state} already", node.name);
        } else {
            println!("{}: turning Traefik {state} (k3s restarts)...", node.name);
            redeliver(node, &before)?;
            println!("{}: k3s is back", node.name);
        }
        let drop_in = node
            .target
            .output_as_root(&sh(&format!("test -e {EDGE_DROP_IN} && echo yes || true")))
            .unwrap_or_default();
        if drop_in == "yes" {
            if off {
                eprintln!(
                    "note: {EDGE_DROP_IN} on {} turned Traefik off by hand; the daemon's \
                     config does it now, so it can go",
                    node.name
                );
            } else {
                eprintln!(
                    "warning: {EDGE_DROP_IN} on {} still turns Traefik off there: remove it \
                     and restart k3s",
                    node.name
                );
            }
        }
    }

    if !off {
        println!(
            "\nk3s brings Traefik back, and its ServiceLB pods wait for ports 80 and 443 \
             until Envoy lets go of them. `uz kube sync` gives the roles their Ingresses \
             again."
        );
        return Ok(());
    }
    // k3s uninstalls it once no controller has it any more.
    let via = &nodes[0];
    print!("waiting for k3s to remove Traefik...");
    let _ = std::io::stdout().flush();
    let started = Instant::now();
    loop {
        // What `uz kube sync` goes by, too.
        let found = kubectl(
            &via.target,
            &[
                "get",
                "ingressclass",
                "traefik",
                "-o",
                "name",
                "--ignore-not-found",
            ],
        );
        if found.is_ok_and(|f| f.trim().is_empty()) {
            println!(" gone");
            break;
        }
        if started.elapsed() > TRAEFIK_GONE_TIMEOUT {
            println!();
            bail!(
                "Traefik is still there after {}s (k3s kubectl -n kube-system get helmchart \
                 on {} shows why); once it's gone, run `uz kube sync`",
                TRAEFIK_GONE_TIMEOUT.as_secs(),
                via.name
            );
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    println!(
        "\nEnvoy's ServiceLB pods take ports 80 and 443 now. Next, `uz kube sync`: the \
         roles delete what they kept for Traefik, mail and DNS move onto the edge, and \
         their namespaces only take connections from the Envoys. Then `uz mail configure` \
         (Stalwart trusts the Envoys' PROXY protocol, and the mail name points at the \
         edge), and lib/infra/dns.sh for the other names."
    );
    Ok(())
}

/// Tell the inventory what part `roles` hosts now play in Kubernetes,
/// and have a bastion that follows the cluster follow it
/// ([`uz_daemon::apply::follow_kube`]). The cluster change itself is
/// done by now, so a failure here is a note, not an error.
fn follow(roles: &[(&str, &str)]) {
    if let Err(e) = uz_daemon::apply::follow_kube(roles) {
        eprintln!("note: {e}");
    }
}

const REMOVE_USAGE: &str = "usage: uz kube remove HOST [--via CONTROLLER] [--no-drain]";

const REPLACE_USAGE: &str = "usage: uz kube replace OLD NEW [--version VERSION] \
     [--via CONTROLLER] [--no-drain] [--no-connect]";

fn remove(args: &[String]) -> Result<()> {
    let (words, flags) = parse(args, &["--via"], &["--no-drain"])?;
    let [name] = words.as_slice() else {
        bail!("{REMOVE_USAGE}");
    };
    let old = Leaving::find(name)?;
    let mut rest = cluster_without(&old, flag(&flags, "--via"))?;
    let took_controller = take_out(&old, &mut rest, flag(&flags, "--no-drain").is_none())?;
    follow(&[(&name[..], "")]);
    guard_pods_of(&rest);
    if took_controller {
        let successor = rest
            .iter_mut()
            .filter(|n| !n.settings.agent)
            .max_by_key(|n| n.settings.cluster_init)
            .expect("take_out leaves a controller");
        retire_kubeconfig(&old, successor)?;
    }
    Ok(())
}

fn replace(args: &[String]) -> Result<()> {
    let (words, flags) = parse(
        args,
        &["--via", "--version"],
        &["--no-drain", "--no-connect"],
    )?;
    let [old_name, new_name] = words.as_slice() else {
        bail!("{REPLACE_USAGE}");
    };
    let mut old = Leaving::find(old_name)?;
    let mut new = node_for(new_name)?;
    if new.cluster == old.cluster {
        bail!("{old_name} and {new_name} are the same host");
    }
    if new.settings.enabled {
        bail!(
            "{new_name} already runs Kubernetes; `uz kube disable {new_name} --purge` first \
             to start it fresh"
        );
    }
    let mut rest = cluster_without(&old, flag(&flags, "--via"))?;

    // Who the new node joins through: a controller staying in the
    // cluster, or the old one when it is the only one.
    let lone = !rest.iter().any(|n| !n.settings.agent);
    if lone {
        let Some(node) = old.node.as_mut().filter(|n| !n.settings.agent) else {
            bail!(
                "found no controller of {old_name}'s cluster to work through; name one with \
                 --via CONTROLLER"
            );
        };
        found_control_plane(node)?;
    }
    let via_at = rest.iter().position(|n| !n.settings.agent);
    let via = match via_at {
        Some(i) => &rest[i],
        None => old.node.as_ref().expect("checked above"),
    };

    let (control, zone) = match &old.node {
        Some(n) if n.settings.enabled => (!n.settings.agent, n.settings.zone.clone()),
        _ => {
            let nodes = kube_nodes(&via.target)?;
            let node = find_node(&nodes, &old.addresses(), &old.names())
                .ok_or_else(|| err!("{} has no node for {old_name}", via.name))?;
            (node.control, node.zone.clone())
        }
    };
    let version = match (flag(&flags, "--version"), &old.node) {
        (Some(v), _) => v.to_string(),
        (None, Some(n)) if !n.settings.version.is_empty() => n.settings.version.clone(),
        (None, _) => running_version(&via.target)
            .with_ctx(|| format!("ask {} which k3s it runs", via.name))?,
    };
    // A controller joins with the server token; a worker with a bootstrap
    // token of its own, never the server token.
    let token = match via.settings.token.as_str() {
        _ if !control => join_token(&via.target, &via.name, &new.name)?,
        "" => read_token(&via.target)?.ok_or_else(|| {
            err!(
                "k3s on {} isn't up; `uz kube status {}`",
                via.name,
                via.name
            )
        })?,
        t => t.to_string(),
    };

    // A new controller is locked the way the controllers' group says
    // (#60), else the way the one it joins through is.
    let group = if control {
        let members: Vec<&Node> = rest
            .iter()
            .filter(|n| !n.settings.agent)
            .chain(old.node.as_ref())
            .collect();
        api_store(&members).and_then(|s| s.group)
    } else {
        None
    };
    let api_from = match &group {
        Some(group) => {
            let bastions = group.with_api_ips(&api_bastions(&new.public)?);
            kube_groups::deliverable(group.api_from.as_deref(), &bastions)
        }
        None if control => via.settings.api_from.clone(),
        None => None,
    };
    // The API's Floating IPs (#112): in the new controller's certificate
    // and on its interface.
    let api_ips: Vec<String> = group.map(|g| g.api_ips).unwrap_or_default();

    let mut everyone: Vec<String> = rest.iter().map(|n| n.cluster.clone()).collect();
    everyone.push(old.cluster.clone());
    new.settings = Settings {
        enabled: true,
        agent: !control,
        server: api_url(&via.cluster),
        token,
        version,
        tls_san: if control {
            vec![new.public.clone()]
        } else {
            Vec::new()
        },
        api_from,
        // The cluster is hardened or not as a whole; the new node takes
        // the old one's zone.
        hardened: via.settings.hardened,
        // So are the admins' logins: kubectl talks to the new one next.
        oidc: via.settings.oidc.clone().filter(|_| control),
        // So is Traefik off on every controller, or on.
        no_traefik: control && via.settings.no_traefik,
        zone: if control { String::new() } else { zone },
        // The untrusted nodes the one it joins through knows of.
        untrusted: via
            .settings
            .untrusted
            .iter()
            .filter(|a| **a != old.cluster)
            .cloned()
            .collect(),
        // And their pods, until the node is in and they are listed again.
        untrusted_pods: via.settings.untrusted_pods.clone(),
        ..Settings::default()
    };
    add_peers(&mut new.settings, &everyone, &new.cluster);
    if control {
        let api_from = new.settings.api_from.clone();
        take_api_ips(&mut new.settings, &api_ips);
        // Its allow-list has them already, as the group says.
        new.settings.api_from = api_from;
    }
    // In an untrusted zone, everyone lets it in on the API and flannel only.
    let untrusted = if kube::UNTRUSTED_ZONES.contains(&new.settings.zone.as_str()) {
        vec![new.cluster.clone()]
    } else {
        Vec::new()
    };
    // The new node knows the controllers when the one it joins through
    // does.
    if via.settings.controllers.is_some() {
        let controllers: Vec<String> = rest
            .iter()
            .filter(|n| n.settings.enabled && !n.settings.agent)
            .map(|n| n.cluster.clone())
            .collect();
        add_controllers(&mut new.settings, &controllers, &new.cluster);
    }
    new.settings.validate()?;
    let via_name = via.name.clone();

    // Everyone lets the new node in before it knocks.
    for node in rest.iter_mut().chain(old.node.as_mut()) {
        let before = node.settings.clone();
        add_peers(
            &mut node.settings,
            std::slice::from_ref(&new.cluster),
            &node.cluster,
        );
        if control && node.settings.controllers.is_some() {
            add_controllers(
                &mut node.settings,
                std::slice::from_ref(&new.cluster),
                &node.cluster,
            );
        }
        mark_untrusted(&mut node.settings, &untrusted, &[]);
        redeliver(node, &before)?;
    }
    deliver(&new.target, &new.name, &new.settings)?;
    deliver_api_addresses(&new.target, &new.name, &api_ips)?;
    let role = if control { "controller" } else { "worker" };
    println!(
        "{}: Kubernetes {role} (joins {}, k3s {})",
        new.name, via_name, new.settings.version
    );
    let via = match via_at {
        Some(i) => &rest[i],
        None => old.node.as_ref().expect("checked above"),
    };
    let node = wait_for_node(&via.target, &new)?;
    if !new.settings.zone.is_empty() {
        place_in_zone(&via.target, &node, &new.settings.zone)?;
    }
    println!("{}: ready", new.name);

    rest.push(new);
    take_out(&old, &mut rest, flag(&flags, "--no-drain").is_none())?;
    guard_pods_of(&rest);
    let role = if control {
        KUBE_CONTROLLER
    } else {
        KUBE_WORKER
    };
    follow(&[(&new_name[..], role), (&old_name[..], "")]);

    let new = rest.last_mut().expect("just pushed");
    if !control {
        return Ok(());
    }
    retire_kubeconfig(&old, new)?;
    if flag(&flags, "--no-connect").is_some() {
        println!("Point kubectl at it: uz kube connect {}", new.name);
        return Ok(());
    }
    connect(&new.target, &new.name, &new.name, &new.public, None)
}

/// The host leaving its cluster, as far as it can still be reached.
struct Leaving {
    name: String,
    public: String,
    cluster: String,
    /// The host itself, when it can be reached and runs the daemon.
    node: Option<Node>,
    /// Its host name, which k3s names the node by.
    hostname: Option<String>,
}

impl Leaving {
    /// Find `name`, carrying on without it when it's gone: its addresses
    /// come from the inventory or ssh's config either way.
    fn find(name: &str) -> Result<Leaving> {
        let public = public_address(name)?;
        // A gone host may be known by its node name only.
        let cluster = cluster_address(name, &public).unwrap_or_else(|_| public.clone());
        let node = match Target::reach(name).and_then(|target| {
            let settings = read_settings(&target)?;
            Ok((target, settings))
        }) {
            Ok((target, settings)) => Some(Node {
                name: name.to_string(),
                target,
                settings,
                public: public.clone(),
                cluster: cluster.clone(),
            }),
            Err(e) => {
                eprintln!("note: {name} can't be reached ({e}); going on without it");
                None
            }
        };
        let hostname = node.as_ref().and_then(|n| n.target.output("hostname").ok());
        Ok(Leaving {
            name: name.to_string(),
            public,
            cluster,
            node,
            hostname,
        })
    }

    fn addresses(&self) -> Vec<&str> {
        vec![&self.cluster, &self.public]
    }

    fn names(&self) -> Vec<&str> {
        let mut names = vec![self.name.as_str()];
        names.extend(self.hostname.as_deref());
        names
    }
}

/// `name` as a member of a cluster.
fn node_for(name: &str) -> Result<Node> {
    let target = Target::reach(name)?;
    let settings = read_settings(&target)?;
    let public = public_address(name)?;
    let cluster = cluster_address(name, &public)?;
    Ok(Node {
        name: name.to_string(),
        target,
        settings,
        public,
        cluster,
    })
}

/// The rest of `old`'s cluster: every node the cluster lists, found by
/// ssh, `via` (a controller named on the command line) first. Nodes that
/// are down are left out; a node that is up but can't be found by ssh
/// stops it here, before anything has changed.
fn cluster_without(old: &Leaving, via: Option<&str>) -> Result<Vec<Node>> {
    let mut rest = Vec::new();
    if let Some(v) = via {
        let node = node_for(v)?;
        if !node.settings.enabled || node.settings.agent {
            bail!("{v} is not a Kubernetes controller");
        }
        rest.push(node);
    }
    // Who lists the nodes: `via`, or the old host while it still runs
    // as a controller, or the controller a worker joined through.
    let lister = match (rest.first(), &old.node) {
        (Some(v), _) => &v.target,
        (None, Some(n)) if n.settings.enabled && !n.settings.agent => &n.target,
        (None, Some(n)) if n.settings.enabled => {
            let addr = server_address(&n.settings.server).unwrap_or_default();
            let name = destination_for(None, std::slice::from_ref(&addr))
                .ok_or_else(|| err!("can't reach {addr}, the controller {} joined", old.name))?;
            rest.push(node_for(&name)?);
            &rest[0].target
        }
        _ => bail!(
            "can't tell which cluster {} is in; name one of its controllers with --via CONTROLLER",
            old.name
        ),
    };
    let nodes = kube_nodes(lister)
        .ctx("list the cluster's nodes (name a running controller with --via CONTROLLER)")?;
    if old.node.is_none() && find_node(&nodes, &old.addresses(), &old.names()).is_none() {
        let names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
        bail!(
            "the cluster has no node named {} or at {}; nothing was changed. Its nodes are: \
             {}. Name the one to take out by its node name",
            old.name,
            old.cluster,
            names.join(", ")
        );
    }

    let mut lost = Vec::new();
    for kn in &nodes {
        let is = |n: &Node| kn.addresses.contains(&n.cluster) || kn.name == n.name;
        if find_node(std::slice::from_ref(kn), &old.addresses(), &old.names()).is_some()
            || rest.iter().any(is)
        {
            continue;
        }
        match destination_for(Some(&kn.name), &kn.addresses).map(|d| node_for(&d)) {
            Some(Ok(mut node)) if node.settings.enabled => {
                // The cluster knows it by its node address (its mesh
                // address, for one ssh reaches by another).
                if !kn.addresses.contains(&node.cluster)
                    && let Some(a) = kn.addresses.first()
                {
                    node.cluster = a.clone();
                }
                rest.push(node);
            }
            _ if !kn.ready => {
                eprintln!("note: {} is down; it's left as it is", kn.name)
            }
            _ => lost.push(format!("{} ({})", kn.name, kn.addresses.join(", "))),
        }
    }
    if !lost.is_empty() {
        bail!(
            "can't reach {} by ssh, so it couldn't be told; nothing was changed. Add it to \
             the inventory or ~/.ssh/config (and `uz daemon install` it), then run this again",
            lost.join(", ")
        );
    }
    Ok(rest)
}

/// An ssh destination for the node `name` at `addresses`: the inventory
/// host at one of them, or else the first of its name and addresses ssh
/// gets into without asking, that says it is that node.
fn destination_for(name: Option<&str>, addresses: &[String]) -> Option<String> {
    if let Some(host) = addresses.iter().find_map(|a| inventory_name_at(a)) {
        return Some(host);
    }
    name.into_iter()
        .chain(addresses.iter().map(String::as_str))
        .find(|dest| {
            Command::new("ssh")
                .args([
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=5",
                    dest,
                    "hostname",
                ])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .is_ok_and(|out| {
                    let host = String::from_utf8_lossy(&out.stdout).trim().to_lowercase();
                    out.status.success() && name.is_none_or(|n| n.eq_ignore_ascii_case(&host))
                })
        })
        .map(str::to_string)
}

/// The address in an API URL like `https://[2001:db8::1]:6443`.
fn server_address(url: &str) -> Option<String> {
    let (host, _port) = url.strip_prefix("https://")?.rsplit_once(':')?;
    Some(
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
    )
}

fn api_url(addr: &str) -> String {
    format!("https://{}:{}", bracket(addr), kube::API_PORT)
}

/// Take `old` out of the cluster that is left as `rest`: drain and delete
/// its node (k3s drops its etcd member with it), uninstall k3s there, and
/// tell the rest. Controllers that have to restart for it do so one at a
/// time, so the control plane keeps its quorum.
fn take_out(old: &Leaving, rest: &mut [Node], drain: bool) -> Result<bool> {
    let Some(via) = rest.iter().find(|n| !n.settings.agent) else {
        bail!(
            "found no other controller in {name}'s cluster. Name one with --via CONTROLLER; or, \
             if {name} is the only one, `uz kube disable {name} --purge` takes the cluster down \
             with it",
            name = old.name
        );
    };

    let nodes = kube_nodes(&via.target).with_ctx(|| format!("list the nodes on {}", via.name))?;
    let was_control = match find_node(&nodes, &old.addresses(), &old.names()) {
        Some(node) => {
            if drain && old.node.is_some() {
                println!(
                    "{}: draining (its pods move to the other nodes)...",
                    old.name
                );
                kubectl(
                    &via.target,
                    &[
                        "drain",
                        &node.name,
                        "--ignore-daemonsets",
                        "--delete-emptydir-data",
                        "--timeout=300s",
                    ],
                )
                .map_err(|e| {
                    err!(
                        "drain {}: {e}. `kubectl drain {}` shows what's holding it up, and \
                         --no-drain skips this",
                        old.name,
                        node.name
                    )
                })?;
            }
            if node.control {
                etcd_leave(&via.target, &old.name, &node.name)?;
            }
            kubectl(&via.target, &["delete", "node", &node.name])?;
            println!("{}: node {} deleted", old.name, node.name);
            node.control
        }
        None => {
            eprintln!(
                "note: the cluster has no node for {}; nothing to delete",
                old.name
            );
            old.node.as_ref().is_some_and(|n| !n.settings.agent)
        }
    };
    if was_control {
        etcd_forget(via, old)?;
    }

    match &old.node {
        Some(node) => match deliver(
            &node.target,
            &old.name,
            &Settings {
                purge: true,
                ..Settings::default()
            },
        ) {
            Ok(()) => println!("{}: k3s uninstalled", old.name),
            Err(e) => eprintln!("note: uninstalling k3s on {}: {e}", old.name),
        },
        None => eprintln!(
            "note: k3s is still installed on {name}; `uz kube disable {name} --purge` if it \
             comes back",
            name = old.name
        ),
    }

    let before: Vec<Settings> = rest.iter().map(|n| n.settings.clone()).collect();
    let mut members: Vec<(String, Settings)> = rest
        .iter()
        .map(|n| (n.cluster.clone(), n.settings.clone()))
        .collect();
    repoint(&mut members, &old.cluster);
    for (node, (_, settings)) in rest.iter_mut().zip(members) {
        node.settings = settings;
    }
    // Controllers first, one by one, then the workers.
    let order = (0..rest.len())
        .filter(|&i| !rest[i].settings.agent)
        .chain((0..rest.len()).filter(|&i| rest[i].settings.agent));
    for i in order {
        let (node, was) = (&rest[i], &before[i]);
        if node.settings.cluster_init && !was.cluster_init {
            println!(
                "{}: leads the control plane now (restarting k3s)...",
                node.name
            );
        } else if node.settings.server != was.server {
            println!(
                "{}: joins through {} now",
                node.name,
                server_address(&node.settings.server).unwrap_or_default()
            );
        }
        redeliver(node, was)?;
    }

    println!("\n{} is out of the cluster.", old.name);
    let controllers = rest.iter().filter(|n| !n.settings.agent).count();
    if was_control && controllers == 2 {
        eprintln!(
            "note: two controllers can't lose one; add a third: uz kube enable ... --control"
        );
    }
    Ok(was_control)
}

/// k3s's label on a controller's Node: its etcd member controller only
/// looks at Nodes with it.
const ETCD_ROLE_LABEL: &str = "node-role.kubernetes.io/etcd";
/// The etcd member of a controller's Node, as k3s names it on the Node.
const ETCD_NAME_ANNOTATION: &str = "etcd.k3s.cattle.io/node-name";
/// The address of that member (its peer URL's host).
const ETCD_ADDRESS_ANNOTATION: &str = "etcd.k3s.cattle.io/node-address";
/// k3s removes a Node's etcd member once it has this, set to `true`...
const ETCD_REMOVE_ANNOTATION: &str = "etcd.k3s.cattle.io/remove";
/// ...and says it did with this, set to the member's name.
const ETCD_REMOVED_ANNOTATION: &str = "etcd.k3s.cattle.io/removed-node-name";
/// What marks the stand-in Node [`etcd_forget`] makes for a member left
/// behind, and keeps pods off it.
const STAND_IN_TAINT: &str = "uzcode.ai/etcd-member-left-behind";

/// How long k3s gets to drop a deleted controller's etcd member itself.
const ETCD_GRACE: Duration = Duration::from_secs(30);
/// How long k3s gets to remove an etcd member it's asked to remove.
const ETCD_REMOVAL_WAIT: Duration = Duration::from_secs(90);

/// Have k3s remove the etcd member of the controller Node `node` (of the
/// host `name`) before the Node goes, and wait until it says it did: the
/// way k3s documents, and the autoscaler takes (#101). Nothing to do when
/// the Node has no member (its etcd never started, or it's out already).
fn etcd_leave(via: &Target, name: &str, node: &str) -> Result<()> {
    let annotation = |key: &str| {
        kubectl(
            via,
            &[
                "get",
                "node",
                node,
                "--ignore-not-found",
                "-o",
                &format!("jsonpath={{.metadata.annotations.{}}}", jsonpath_key(key)),
            ],
        )
    };
    let member = annotation(ETCD_NAME_ANNOTATION)?;
    if member.is_empty() {
        return Ok(());
    }
    kubectl(
        via,
        &[
            "annotate",
            "node",
            node,
            "--overwrite",
            &format!("{ETCD_REMOVE_ANNOTATION}=true"),
        ],
    )?;
    println!("{name}: asked k3s to remove its etcd member {member}...");
    wait_removed(via, name, node, &member)
}

/// Wait until k3s says it removed `member`, the etcd member of the Node
/// `node` asked to go ([`ETCD_REMOVE_ANNOTATION`]).
fn wait_removed(via: &Target, name: &str, node: &str, member: &str) -> Result<()> {
    let started = Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(3));
        let out = kubectl(
            via,
            &[
                "get",
                "node",
                node,
                "--ignore-not-found",
                "-o",
                &format!(
                    "jsonpath={{.metadata.annotations.{}}}{{\"\\t\"}}{{.metadata.annotations.{}}}",
                    jsonpath_key(ETCD_REMOVED_ANNOTATION),
                    jsonpath_key(ETCD_REMOVE_ANNOTATION)
                ),
            ],
        )?;
        let (removed, asked) = out.split_once('\t').unwrap_or((out.as_str(), ""));
        if removed == member {
            println!("{name}: etcd member {member} removed");
            return Ok(());
        }
        if out.is_empty() {
            bail!("{name}: Node {node} went before k3s said it removed etcd member {member}");
        }
        if asked.is_empty() {
            // k3s takes the annotation back when etcd refuses (#101).
            bail!(
                "{name}: etcd refused to remove member {member}: it can't lose it now \
                 (the only voter, or too few started). `uz kube status` shows the members"
            );
        }
        if started.elapsed() > ETCD_REMOVAL_WAIT {
            bail!(
                "{name}: k3s didn't remove etcd member {member} in {}s; the control plane may \
                 not have quorum: `uz kube status`",
                ETCD_REMOVAL_WAIT.as_secs()
            );
        }
    }
}

/// An annotation's key as a kubectl jsonpath key (its dots escaped).
fn jsonpath_key(key: &str) -> String {
    key.replace('.', "\\.")
}

/// Make sure `old` is out of etcd, after its Node is deleted. k3s drops
/// the member when the Node goes; if it hasn't in a while, or the Node
/// was gone already, k3s is made to remove it all the same: through a
/// stand-in Node naming the member, asked to have it removed
/// ([`ETCD_REMOVE_ANNOTATION`]), deleted once k3s did. k3s's etcd serves
/// no HTTP API, so this is the way to its member removal (#129).
fn etcd_forget(via: &Node, old: &Leaving) -> Result<()> {
    if !via.settings.cluster_init && via.settings.server.is_empty() {
        return Ok(()); // a lone controller: no etcd to leave
    }
    let started = Instant::now();
    let member = loop {
        let members = etcd_members(&via.target)?;
        match etcd_member(&members, &old.addresses(), &old.names()) {
            None => return Ok(()),
            Some(m) if started.elapsed() > ETCD_GRACE => break m,
            Some(_) => std::thread::sleep(Duration::from_secs(3)),
        }
    };
    println!(
        "{}: k3s left its etcd member {} behind; having k3s remove it...",
        old.name, member.name
    );
    let stand_in = stand_in_node(&member);
    kubectl(
        &via.target,
        &["delete", "node", &member.name, "--ignore-not-found"],
    )?;
    via.target
        .output_as_root(&sh_args(
            "printf %s \"$1\" | k3s kubectl create -f -",
            &[&stand_in.to_string()],
        ))
        .with_ctx(|| format!("make a stand-in Node for etcd member {}", member.name))?;
    let removed = wait_removed(&via.target, &old.name, &member.name, &member.name);
    let deleted = kubectl(
        &via.target,
        &["delete", "node", &member.name, "--ignore-not-found"],
    );
    removed?;
    deleted?;
    if etcd_member(&etcd_members(&via.target)?, &old.addresses(), &old.names()).is_some() {
        bail!(
            "{}'s etcd member {} is still there after k3s removed it; `uz kube status {}`",
            old.name,
            member.name,
            via.name
        );
    }
    Ok(())
}

/// A stand-in Node for the etcd member `member` left behind: named after
/// it, with what k3s's etcd member controller needs to remove it, and
/// asking it to. Pods stay off it.
fn stand_in_node(member: &EtcdMember) -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {
            "name": member.name,
            "labels": {ETCD_ROLE_LABEL: "true"},
            "annotations": {
                ETCD_NAME_ANNOTATION: member.name,
                ETCD_ADDRESS_ANNOTATION: member.address,
                ETCD_REMOVE_ANNOTATION: "true",
            },
        },
        "spec": {
            "unschedulable": true,
            "taints": [
                {"key": STAND_IN_TAINT, "effect": "NoSchedule"},
                {"key": STAND_IN_TAINT, "effect": "NoExecute"},
            ],
        },
    })
}

/// `sh -c script sh args...`: the script reads its arguments as `$1`...,
/// unquoted by nothing in between.
fn sh_args(script: &str, args: &[&str]) -> Vec<String> {
    let mut argv = sh(script);
    argv.push("sh".into());
    argv.extend(args.iter().map(|a| a.to_string()));
    argv
}

/// etcd's members, as k3s lists them on the controller `via`
/// (`/db/info`, which k3s answers for whoever asks from the host itself).
fn etcd_members(via: &Target) -> Result<Value> {
    let out = kubectl(via, &["get", "--raw", "/db/info"]).ctx("list etcd's members")?;
    serde_yaml::from_str(&out).ctx("parse etcd's members")
}

/// An etcd member, as k3s's member controller knows it.
#[derive(Debug, PartialEq)]
struct EtcdMember {
    /// `<node>-<random>`.
    name: String,
    /// Its peer URL's host.
    address: String,
}

/// The etcd member, in a member list, of the node at one of `addresses`
/// or named one of `names` (k3s names members `<node>-<random>`).
fn etcd_member(list: &Value, addresses: &[&str], names: &[&str]) -> Option<EtcdMember> {
    let peers = |m: &Value| -> Vec<String> {
        m.get("peerURLs")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(server_address)
            .collect()
    };
    let member = list.get("members")?.as_sequence()?.iter().find(|m| {
        let peer = peers(m).iter().any(|a| addresses.contains(&a.as_str()));
        let named = m
            .get("name")
            .and_then(Value::as_str)
            .and_then(|n| n.rsplit_once('-'))
            .is_some_and(|(node, _)| names.iter().any(|w| w.eq_ignore_ascii_case(node)));
        peer || named
    })?;
    Some(EtcdMember {
        name: member.get("name")?.as_str()?.to_string(),
        address: peers(member).into_iter().next()?,
    })
}

/// Point what in the local kubeconfig talked to `old` at `successor`, a
/// controller of the same cluster (same CA, same credentials); entries
/// named after `old` take `successor`'s name.
fn retire_kubeconfig(old: &Leaving, successor: &mut Node) -> Result<()> {
    let path = local_kubeconfig()?;
    let Ok(body) = fs::read_to_string(&path) else {
        return Ok(());
    };
    let Ok(mut config) = serde_yaml::from_str::<Value>(&body) else {
        return Ok(());
    };
    let mut ids = old.addresses();
    ids.extend(old.names());
    let touched = point_clusters(&mut config, &ids, &api_url(&successor.public));
    if touched.is_empty() {
        return Ok(());
    }
    if touched.contains(&old.name) {
        rename_entries(&mut config, &old.name, &successor.name);
    }
    // Its certificate has to name the address kubectl now uses.
    if !successor.settings.tls_san.contains(&successor.public) {
        let before = successor.settings.clone();
        successor.settings.tls_san.push(successor.public.clone());
        redeliver(successor, &before)?;
    }
    write_private(
        &path,
        &serde_yaml::to_string(&config).ctx("encode kubeconfig")?,
    )?;
    println!(
        "kubectl: {} talks to {} now",
        touched.join(", "),
        successor.name
    );
    Ok(())
}

/// Point the clusters whose server is one of `ids` at `server`; their
/// names.
fn point_clusters(config: &mut Value, ids: &[&str], server: &str) -> Vec<String> {
    let mut touched = Vec::new();
    let Some(clusters) = config.get_mut("clusters").and_then(Value::as_sequence_mut) else {
        return touched;
    };
    for entry in clusters {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let Some(slot) = entry.get_mut("cluster").and_then(|c| c.get_mut("server")) else {
            continue;
        };
        if slot
            .as_str()
            .and_then(server_address)
            .is_some_and(|h| ids.contains(&h.as_str()))
        {
            *slot = server.into();
            touched.push(name);
        }
    }
    touched
}

/// Rename the cluster, user and context `from` to `to`, or drop them
/// where `to` is there already, and follow along in the references.
fn rename_entries(config: &mut Value, from: &str, to: &str) {
    for list in ["clusters", "users", "contexts"] {
        let Some(entries) = config.get_mut(list).and_then(Value::as_sequence_mut) else {
            continue;
        };
        let named = |e: &Value, n: &str| e.get("name").and_then(Value::as_str) == Some(n);
        if entries.iter().any(|e| named(e, to)) {
            entries.retain(|e| !named(e, from));
        } else if let Some(e) = entries.iter_mut().find(|e| named(e, from)) {
            e["name"] = to.into();
        }
    }
    if let Some(contexts) = config.get_mut("contexts").and_then(Value::as_sequence_mut) {
        for ctx in contexts.iter_mut().filter_map(|c| c.get_mut("context")) {
            for key in ["cluster", "user"] {
                if ctx.get(key).and_then(Value::as_str) == Some(from) {
                    ctx[key] = to.into();
                }
            }
        }
    }
    if config.get("current-context").and_then(Value::as_str) == Some(from) {
        config["current-context"] = to.into();
    }
}

/// What the rest of a cluster, as `(address, settings)`, changes once the
/// node at `gone` has left: nobody lets it in any more, and whoever joined
/// through it joins through the founder - one of the rest, if `gone` was
/// the founder.
fn repoint(members: &mut [(String, Settings)], gone: &str) {
    for (_, s) in members.iter_mut() {
        s.peers.retain(|p| p != gone);
        s.untrusted.retain(|p| p != gone);
        if let Some(c) = &mut s.controllers {
            c.retain(|p| p != gone);
        }
    }
    let control = |s: &Settings| s.enabled && !s.agent;
    let Some(founder) = members
        .iter()
        .position(|(_, s)| control(s) && s.cluster_init)
        .or_else(|| members.iter().position(|(_, s)| control(s)))
    else {
        return;
    };
    let gone_url = api_url(gone);
    let (addr, s) = &mut members[founder];
    if s.server == gone_url {
        s.cluster_init = true;
        s.server.clear();
    }
    let to = api_url(addr);
    for (i, (_, s)) in members.iter_mut().enumerate() {
        if i != founder && s.server == gone_url {
            s.server = to.clone();
        }
    }
}

/// Make a lone controller the founder of an HA control plane, so another
/// can join it: k3s moves its data over to etcd when it restarts.
fn found_control_plane(node: &mut Node) -> Result<()> {
    if node.settings.cluster_init || !node.settings.server.is_empty() {
        return Ok(());
    }
    let before = node.settings.clone();
    node.settings.cluster_init = true;
    if node.settings.token.is_empty() {
        node.settings.token = match read_token(&node.target)? {
            Some(t) => t,
            None => new_token()?,
        };
    }
    println!(
        "{}: moving to embedded etcd so another controller can join (restarting k3s)...",
        node.name
    );
    redeliver(node, &before)
}

/// Hand `node` its changed settings. A controller whose k3s restarts for
/// them is waited for until it serves again.
fn redeliver(node: &Node, before: &Settings) -> Result<()> {
    if node.settings == *before {
        return Ok(());
    }
    // Peers and API sources only change the firewall, not k3s.
    let without_peers = |s: &Settings| Settings {
        peers: Vec::new(),
        controllers: None,
        api_from: None,
        ..s.clone()
    };
    let restarts = !node.settings.agent && without_peers(&node.settings) != without_peers(before);
    let pid = if restarts {
        main_pid(&node.target)
    } else {
        String::new()
    };
    deliver(&node.target, &node.name, &node.settings)?;
    if restarts && pid != "0" && !pid.is_empty() {
        wait_restarted(node, &pid)?;
    }
    Ok(())
}

fn main_pid(target: &Target) -> String {
    target
        .output("systemctl show -p MainPID --value k3s")
        .unwrap_or_default()
}

/// Wait for k3s on `node` to run as a new process (not `pid`) and serve
/// the API.
fn wait_restarted(node: &Node, pid: &str) -> Result<()> {
    let started = Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(3));
        let now = main_pid(&node.target);
        // The daemon restarts k3s only when its config file changed; a
        // process that is still the same well after is one that didn't
        // have to.
        let settled = now != pid || started.elapsed() > Duration::from_secs(30);
        if settled && now != "0" && !now.is_empty() {
            let ready = node
                .target
                .output_as_root(&sh("k3s kubectl get --raw=/readyz 2>/dev/null || true"))
                .unwrap_or_default();
            if ready == "ok" {
                return Ok(());
            }
        }
        if started.elapsed() > READY_TIMEOUT {
            bail!(
                "k3s on {name} hasn't come back in {}s; `uz kube status {name}` shows what \
                 it's doing. Nothing else was touched after it",
                READY_TIMEOUT.as_secs(),
                name = node.name
            );
        }
    }
}

/// Wait for `new` to show up Ready in the nodes `via` lists; its name
/// there.
fn wait_for_node(via: &Target, new: &Node) -> Result<String> {
    println!(
        "waiting for {} to join (the first start takes a few minutes)...",
        new.name
    );
    let hostname = new.target.output("hostname").ok();
    let mut names = vec![new.name.as_str()];
    names.extend(hostname.as_deref());
    let started = Instant::now();
    loop {
        let nodes = kube_nodes(via).unwrap_or_default();
        if let Some(node) = find_node(&nodes, &[&new.cluster, &new.public], &names)
            && node.ready
        {
            return Ok(node.name.clone());
        }
        if started.elapsed() > JOIN_TIMEOUT {
            bail!(
                "{name} hasn't joined in {}s, so nothing was removed; `uz kube status {name}` \
                 shows what it's doing, and running the same replace again picks up from here",
                JOIN_TIMEOUT.as_secs(),
                name = new.name
            );
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// The k3s release `target` runs, from `k3s --version`.
fn running_version(target: &Target) -> Result<String> {
    let out = target.output("k3s --version")?;
    out.split_whitespace()
        .skip_while(|w| *w != "version")
        .nth(1)
        .map(str::to_string)
        .ok_or_else(|| err!("unexpected `k3s --version`: {out}"))
}

/// A node as the cluster lists it.
#[derive(Debug, PartialEq)]
struct KubeNode {
    name: String,
    addresses: Vec<String>,
    ready: bool,
    control: bool,
    /// Its [`kube::ZONE_LABEL`], empty for none.
    zone: String,
    /// The addresses its pods get (`spec.podCIDRs`).
    pod_cidrs: Vec<String>,
}

/// The cluster's nodes, as the controller `via` lists them.
fn kube_nodes(via: &Target) -> Result<Vec<KubeNode>> {
    let out = kubectl(
        via,
        &[
            "get",
            "nodes",
            "-o",
            r#"jsonpath={range .items[*]}{.metadata.name}{"\t"}{.status.addresses[?(@.type=="InternalIP")].address}{"\t"}{.status.conditions[?(@.type=="Ready")].status}{"\t"}{.metadata.labels.node-role\.kubernetes\.io/control-plane}{"\t"}{.metadata.labels.node-restriction\.kubernetes\.io/zone}{"\t"}{.spec.podCIDRs[*]}{"\n"}{end}"#,
        ],
    )?;
    Ok(parse_nodes(&out))
}

fn parse_nodes(out: &str) -> Vec<KubeNode> {
    out.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let mut fields = line.split('\t');
            let mut next = || fields.next().unwrap_or("").trim().to_string();
            KubeNode {
                name: next(),
                addresses: next().split_whitespace().map(str::to_string).collect(),
                ready: next() == "True",
                control: next() == "true",
                zone: next(),
                pod_cidrs: next().split_whitespace().map(str::to_string).collect(),
            }
        })
        .collect()
}

/// The node with one of `addresses`, or else one of `names`.
fn find_node<'a>(
    nodes: &'a [KubeNode],
    addresses: &[&str],
    names: &[&str],
) -> Option<&'a KubeNode> {
    nodes
        .iter()
        .find(|n| n.addresses.iter().any(|a| addresses.contains(&a.as_str())))
        .or_else(|| nodes.iter().find(|n| names.contains(&n.name.as_str())))
}

/// The pod ranges of the nodes in an untrusted zone, which every node
/// keeps off its own addresses ([`kube::pod_guard_rules`]).
fn untrusted_pod_ranges(nodes: &[KubeNode]) -> Vec<String> {
    let mut ranges: Vec<String> = nodes
        .iter()
        .filter(|n| kube::UNTRUSTED_ZONES.contains(&n.zone.as_str()))
        .flat_map(|n| n.pod_cidrs.clone())
        .collect();
    ranges.sort();
    ranges.dedup();
    ranges
}

/// Tell every node of the cluster the controller `via` (`via_name`) is in
/// which pod ranges are the untrusted zones', as the cluster lists them
/// now: a node gets its range when it joins, and a range a node left may
/// go to the next one. The nodes are the inventory's Kubernetes hosts that
/// know one of the cluster's nodes. What can't be reached is a note, not
/// a failure: the next `uz kube lock` tries again.
fn guard_pods(via: &Target, via_name: &str) {
    if let Err(e) = try_guard_pods(via) {
        eprintln!(
            "note: the nodes don't know the untrusted zones' pod ranges ({e}); \
             `uz kube lock {via_name}` tells them"
        );
    }
}

fn try_guard_pods(via: &Target) -> Result<()> {
    let nodes = kube_nodes(via)?;
    let ranges = untrusted_pod_ranges(&nodes);
    let addresses: Vec<&String> = nodes.iter().flat_map(|n| &n.addresses).collect();
    let hosts = inventory::find()
        .ok()
        .and_then(|dir| Inventory::load(&dir).ok())
        .map(|inv| inv.hosts)
        .unwrap_or_default();
    for host in hosts.iter().filter(|h| !h.kube.is_empty()) {
        let target = match Target::reach(&host.name) {
            Ok(t) => t,
            Err(e) => {
                eprintln!(
                    "note: {}: {e}; it doesn't know the untrusted pod ranges",
                    host.name
                );
                continue;
            }
        };
        let mut settings = read_settings(&target)?;
        if !settings.enabled || !settings.peers.iter().any(|p| addresses.contains(&p)) {
            continue;
        }
        if settings.untrusted_pods == ranges {
            continue;
        }
        settings.untrusted_pods = ranges.clone();
        settings.validate()?;
        deliver(&target, &host.name, &settings)?;
        println!(
            "{}: keeps the untrusted zones' pods ({}) off its addresses",
            host.name,
            if ranges.is_empty() {
                "none now".to_string()
            } else {
                ranges.join(", ")
            }
        );
    }
    Ok(())
}

/// [`guard_pods`] through a controller among `nodes`.
fn guard_pods_of(nodes: &[Node]) {
    if let Some(ctrl) = nodes
        .iter()
        .find(|n| n.settings.enabled && !n.settings.agent)
    {
        guard_pods(&ctrl.target, &ctrl.name);
    }
}

/// Run kubectl on the controller `via`, as root (k3s's kubeconfig is).
fn kubectl(via: &Target, args: &[&str]) -> Result<String> {
    let mut argv = vec!["k3s".to_string(), "kubectl".to_string()];
    argv.extend(args.iter().map(|a| a.to_string()));
    via.output_as_root(&argv)
}

fn sh(script: &str) -> Vec<String> {
    vec!["sh".into(), "-c".into(), script.into()]
}

/// The host's current settings; no file is Kubernetes off. The file is
/// root's (it holds the token), so it's read through sudo.
fn read_settings(target: &Target) -> Result<Settings> {
    let body = target
        .output_as_root(&sh(&format!(
            "cat {} 2>/dev/null || true",
            kube::SETTINGS_PATH
        )))
        .ctx("read the kube settings (root, through sudo -n)")?;
    if body.trim().is_empty() {
        return Ok(Settings::default());
    }
    Settings::parse(&body)
}

/// The join token of a k3s server that is already running, if it is.
fn read_token(target: &Target) -> Result<Option<String>> {
    let token = target.output_as_root(&sh(&format!(
        "cat {} 2>/dev/null || true",
        kube::TOKEN_PATH
    )))?;
    Ok((!token.is_empty()).then_some(token))
}

fn new_token() -> Result<String> {
    let mut raw = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut raw))
        .ctx("generate a token")?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

/// The address `name` is reached by from here: the inventory's
/// `ansible_host`, or the host name ssh resolves it to (so aliases from
/// ~/.ssh/config work).
fn public_address(name: &str) -> Result<String> {
    if let Some(host) = inventory_host(name) {
        if host.ansible_connection == "local" {
            return Ok("127.0.0.1".into());
        }
        if !host.ansible_host.is_empty() {
            return Ok(host.ansible_host);
        }
    }
    let dest = name.rsplit('@').next().unwrap_or(name);
    let out = Command::new("ssh")
        .args(["-G", name])
        .output()
        .ctx("run ssh -G")?;
    let resolved = String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("hostname ").map(str::to_string));
    Ok(resolved.unwrap_or_else(|| dest.to_string()))
}

/// The address the other controllers reach `name` by: its mesh address
/// when it is in the mesh, else its public address as an IP.
fn cluster_address(name: &str, public: &str) -> Result<String> {
    if let Some(host) = inventory_host(name)
        && host.mesh_enabled
        && !host.address.is_empty()
    {
        return Ok(host.address);
    }
    if public.parse::<IpAddr>().is_ok() {
        return Ok(public.to_string());
    }
    (public, 0)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.next())
        .map(|a| a.ip().to_string())
        .ok_or_else(|| err!("can't resolve {public} ({name}) to an address"))
}

/// An IPv6 address in brackets, as a URL wants it.
fn bracket(addr: &str) -> String {
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{addr}]"),
        _ => addr.to_string(),
    }
}

/// Hand the settings to the host's daemon through `uzcoded join`, the
/// same way `uz net firewall` does, so the daemon writes the file and
/// reloads with an answer.
fn deliver(target: &Target, name: &str, settings: &Settings) -> Result<()> {
    let bundle = Bundle {
        host: name.to_string(),
        kube: Some(settings.clone()),
        ..Bundle::default()
    };
    deliver_bundle(target, name, &bundle)
}

/// Hand `bundle` to the host's daemon through `uzcoded join`.
fn deliver_bundle(target: &Target, name: &str, bundle: &Bundle) -> Result<()> {
    let local = tempfile::Builder::new()
        .prefix("uz-kube-")
        .tempdir()
        .ctx("create a staging directory")?;
    let path = local.path().join("bundle.toml");
    fs::write(&path, bundle.encode()?).ctx("write the bundle")?;

    let dir = target.stage(&[("bundle.toml", path.as_path())])?;
    let result = target
        .run_as_root(&[
            BINARY_PATH.to_string(),
            "join".to_string(),
            format!("{dir}/bundle.toml"),
        ])
        .with_ctx(|| {
            format!(
                "join (if the daemon is missing or older than this, `uz daemon install {name}` \
                 first)"
            )
        });
    target.remove_all(&dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const K3S_YAML: &str = "apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: Q0E=
    server: https://127.0.0.1:6443
  name: default
contexts:
- context:
    cluster: default
    user: default
  name: default
current-context: default
kind: Config
preferences: {}
users:
- name: default
  user:
    client-certificate-data: Q0VSVA==
    client-key-data: S0VZ
";

    #[test]
    fn the_hosts_kubeconfig_is_renamed_and_pointed_at_the_host() {
        let mut config: Value = serde_yaml::from_str(K3S_YAML).unwrap();
        rename_and_point(&mut config, "edge", "https://203.0.113.7:6443").unwrap();
        assert_eq!(config["clusters"][0]["name"], "edge");
        assert_eq!(
            config["clusters"][0]["cluster"]["server"],
            "https://203.0.113.7:6443"
        );
        assert_eq!(config["contexts"][0]["context"]["cluster"], "edge");
        assert_eq!(config["contexts"][0]["context"]["user"], "edge");
        assert_eq!(config["users"][0]["name"], "edge");
    }

    #[test]
    fn merging_replaces_the_same_name_and_keeps_the_rest() {
        let mut incoming: Value = serde_yaml::from_str(K3S_YAML).unwrap();
        rename_and_point(&mut incoming, "edge", "https://a:6443").unwrap();

        let mut local: Value = serde_yaml::from_str(
            "apiVersion: v1\nkind: Config\ncurrent-context: work\n\
             clusters:\n- name: work\n  cluster: {server: https://w}\n\
             - name: edge\n  cluster: {server: https://old}\n\
             contexts:\n- name: work\n  context: {cluster: work, user: work}\n\
             users:\n- name: work\n  user: {token: t}\n",
        )
        .unwrap();
        merge(&mut local, &incoming, "edge").unwrap();

        let clusters = local["clusters"].as_sequence().unwrap();
        assert_eq!(clusters.len(), 2);
        assert_eq!(clusters[1]["cluster"]["server"], "https://a:6443");
        assert_eq!(local["contexts"].as_sequence().unwrap().len(), 2);
        assert_eq!(local["current-context"], "edge");
    }

    #[test]
    fn merging_into_nothing_makes_a_kubeconfig() {
        let incoming: Value = serde_yaml::from_str(K3S_YAML).unwrap();
        let mut local = Value::Null;
        merge(&mut local, &incoming, "default").unwrap();
        assert_eq!(local["kind"], "Config");
        assert_eq!(local["clusters"].as_sequence().unwrap().len(), 1);
    }

    #[test]
    fn options_and_hosts_are_told_apart() {
        let args: Vec<String> = ["a", "--version", "v1.31.4+k3s1", "b", "--no-connect"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (words, flags) = parse(&args, &["--version"], &["--no-connect"]).unwrap();
        assert_eq!(words, vec!["a", "b"]);
        assert_eq!(flag(&flags, "--version"), Some("v1.31.4+k3s1"));
        assert!(flag(&flags, "--no-connect").is_some());
        assert!(parse(&args, &[], &[]).is_err());
    }

    #[test]
    fn peers_are_added_once_without_the_node_itself() {
        let mut s = Settings {
            peers: vec!["10.10.0.5".into()],
            ..Settings::default()
        };
        let addrs: Vec<String> = ["10.10.0.2", "10.10.0.5", "10.10.0.9", "edge.example.com"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        add_peers(&mut s, &addrs, "10.10.0.9");
        assert_eq!(s.peers, vec!["10.10.0.5", "10.10.0.2"]);
    }

    #[test]
    fn nodes_moved_into_or_out_of_an_untrusted_zone_are_marked_so() {
        let mut s = Settings {
            untrusted: vec!["10.10.0.7".into(), "10.10.0.8".into()],
            ..Settings::default()
        };
        let untrusted = ["10.10.0.9".to_string(), "10.10.0.7".to_string()];
        mark_untrusted(&mut s, &untrusted, &["10.10.0.8".into()]);
        assert_eq!(s.untrusted, vec!["10.10.0.7", "10.10.0.9"]);
    }

    #[test]
    fn a_worker_learns_a_new_controller() {
        let plane: Vec<String> = ["10.10.0.2", "10.10.0.3", "10.10.0.4"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // It knew the first two, by role.
        let mut w = Settings {
            enabled: true,
            agent: true,
            peers: vec!["10.10.0.2".into(), "10.10.0.3".into()],
            controllers: Some(vec!["10.10.0.2".into(), "10.10.0.3".into()]),
            ..Settings::default()
        };
        assert!(learn_controllers(&mut w, &plane, "10.10.0.9"));
        assert_eq!(w.peers, plane);
        assert_eq!(w.controllers.as_deref(), Some(&plane[..]));
        // Told again, nothing changes (nothing is delivered).
        assert!(!learn_controllers(&mut w, &plane, "10.10.0.9"));

        // One that doesn't know the roles yet stays that way: every peer
        // gets in on every port, the new controller too.
        let mut old = Settings {
            enabled: true,
            agent: true,
            peers: vec!["10.10.0.2".into()],
            ..Settings::default()
        };
        assert!(learn_controllers(&mut old, &plane, "10.10.0.9"));
        assert_eq!(old.peers, plane);
        assert!(old.controllers.is_none());
    }

    fn controller(server: &str, cluster_init: bool, peers: &[&str]) -> Settings {
        Settings {
            enabled: true,
            cluster_init,
            server: server.into(),
            token: "t".into(),
            peers: peers.iter().map(|p| p.to_string()).collect(),
            ..Settings::default()
        }
    }

    #[test]
    fn a_context_is_pointed_at_the_apis_floating_ip() {
        let mut config: Value = serde_yaml::from_str(
            "contexts:\n- {name: prod, context: {cluster: prod-c, user: u}}\n\
             - {name: work, context: {cluster: work, user: u}}\n\
             clusters:\n- {name: prod-c, cluster: {server: 'https://203.0.113.3:6443'}}\n\
             - {name: work, cluster: {server: 'https://w:6443'}}\n",
        )
        .unwrap();
        let server = api_url("203.0.113.50");
        assert_eq!(point_context(&mut config, "prod", &server), Some(true));
        assert_eq!(point_context(&mut config, "prod", &server), Some(false));
        assert_eq!(point_context(&mut config, "nope", &server), None);
        assert_eq!(config["clusters"][0]["cluster"]["server"], server.as_str());
        assert_eq!(config["clusters"][1]["cluster"]["server"], "https://w:6443");
        assert_eq!(context_names(&config), ["prod", "work"]);
    }

    #[test]
    fn a_controller_takes_the_apis_ip_in_its_names_and_a_closed_allow_list() {
        let ips = vec!["203.0.113.50".to_string()];
        let mut s = controller("", true, &[]);
        s.api_from = Some(vec!["81.27.109.188".into()]);
        take_api_ips(&mut s, &ips);
        take_api_ips(&mut s, &ips);
        assert_eq!(s.tls_san, ips);
        assert_eq!(
            s.api_from.as_deref().unwrap(),
            ["81.27.109.188", "203.0.113.50"]
        );
        // Open stays open.
        let mut s = controller("", true, &[]);
        take_api_ips(&mut s, &ips);
        assert_eq!(s.api_from, None);
    }

    #[test]
    fn losing_the_founder_makes_the_next_controller_lead() {
        let gone = "https://10.10.0.2:6443";
        let mut members = vec![
            (
                "10.10.0.3".to_string(),
                controller(gone, false, &["10.10.0.2", "10.10.0.4"]),
            ),
            (
                "10.10.0.4".to_string(),
                controller(gone, false, &["10.10.0.2", "10.10.0.3"]),
            ),
            (
                "10.10.0.9".to_string(),
                Settings {
                    agent: true,
                    ..controller(gone, false, &["10.10.0.2"])
                },
            ),
        ];
        repoint(&mut members, "10.10.0.2");
        let [(_, a), (_, b), (_, w)] = &members[..] else {
            unreachable!()
        };
        assert!(a.cluster_init && a.server.is_empty(), "{a:?}");
        assert_eq!(a.peers, vec!["10.10.0.4"]);
        assert_eq!(b.server, "https://10.10.0.3:6443");
        assert!(!b.cluster_init);
        assert_eq!(w.server, "https://10.10.0.3:6443");
        assert!(w.peers.is_empty());
    }

    #[test]
    fn losing_another_controller_only_drops_its_address() {
        let founder = "https://10.10.0.2:6443";
        let mut members = vec![
            (
                "10.10.0.2".to_string(),
                controller("", true, &["10.10.0.3", "10.10.0.4"]),
            ),
            (
                "10.10.0.4".to_string(),
                controller(founder, false, &["10.10.0.2", "10.10.0.3"]),
            ),
        ];
        let before = members.clone();
        repoint(&mut members, "10.10.0.3");
        assert_eq!(members[0].1.peers, vec!["10.10.0.4"]);
        assert_eq!(members[1].1.peers, vec!["10.10.0.2"]);
        assert_eq!(members[0].1.cluster_init, before[0].1.cluster_init);
        assert_eq!(members[1].1.server, founder);
    }

    #[test]
    fn nodes_are_read_from_kubectl_and_found_by_address_or_name() {
        let out = "edge\t10.10.0.2\tTrue\ttrue\ncave\t10.10.0.3 fd00::3\tFalse\ttrue\nbox-1\t10.10.0.9\tTrue";
        let nodes = parse_nodes(out);
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[1].addresses, vec!["10.10.0.3", "fd00::3"]);
        assert!(!nodes[1].ready && nodes[1].control);
        assert!(nodes[2].ready && !nodes[2].control);
        assert_eq!(find_node(&nodes, &["fd00::3"], &[]).unwrap().name, "cave");
        assert!(nodes[0].pod_cidrs.is_empty());
        assert_eq!(
            find_node(&nodes, &["1.2.3.4"], &["box-1"]).unwrap().name,
            "box-1"
        );
        assert!(find_node(&nodes, &["1.2.3.4"], &["attic"]).is_none());
    }

    #[test]
    fn the_untrusted_zones_pod_ranges_come_from_the_nodes() {
        let out = "cp-1\t10.0.0.2\tTrue\ttrue\t\t10.42.0.0/24\n\
                   worker-1\t10.0.0.3\tTrue\t\tworker\t10.42.3.0/24\n\
                   workspace-1\t10.0.0.4\tTrue\t\tworkspace\t10.42.9.0/24 fd42:9::/64\n\
                   ci-1\t10.0.0.5\tTrue\t\tci\t10.42.10.0/24\n\
                   ci-2\t10.0.0.6\tFalse\t\tci\t\n";
        let nodes = parse_nodes(out);
        assert_eq!(nodes[2].pod_cidrs, ["10.42.9.0/24", "fd42:9::/64"]);
        assert!(nodes[4].pod_cidrs.is_empty());
        assert_eq!(
            untrusted_pod_ranges(&nodes),
            ["10.42.10.0/24", "10.42.9.0/24", "fd42:9::/64"]
        );
    }

    #[test]
    fn the_address_is_taken_out_of_an_api_url() {
        assert_eq!(
            server_address("https://10.10.0.2:6443").as_deref(),
            Some("10.10.0.2")
        );
        assert_eq!(
            server_address("https://[2001:db8::1]:6443").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(server_address(""), None);
        assert_eq!(api_url("2001:db8::1"), "https://[2001:db8::1]:6443");
    }

    #[test]
    fn the_etcd_member_is_found_by_peer_address_or_node_name() {
        // As k3s's /db/info answers: IDs are numbers, past i64's range too.
        let list: Value = serde_yaml::from_str(
            r#"{"members":[
                {"ID":14251481378618324593,"name":"edge-1a2b3c4d","peerURLs":["https://10.10.0.2:2380"]},
                {"ID":12,"name":"cave-5e6f7a8b","peerURLs":["https://[2001:db8::3]:2380"]}]}"#,
        )
        .unwrap();
        let member = |name: &str, address: &str| {
            Some(EtcdMember {
                name: name.into(),
                address: address.into(),
            })
        };
        assert_eq!(
            etcd_member(&list, &["2001:db8::3"], &[]),
            member("cave-5e6f7a8b", "2001:db8::3")
        );
        assert_eq!(
            etcd_member(&list, &["1.2.3.4"], &["EDGE"]),
            member("edge-1a2b3c4d", "10.10.0.2")
        );
        assert_eq!(etcd_member(&list, &["1.2.3.4"], &["attic"]), None);
    }

    #[test]
    fn a_member_left_behind_gets_a_stand_in_node_k3s_removes_it_through() {
        let node = stand_in_node(&EtcdMember {
            name: "cp-2-5c43cd37".into(),
            address: "2001:db8::2".into(),
        });
        let meta = &node["metadata"];
        assert_eq!(meta["name"], "cp-2-5c43cd37");
        assert_eq!(meta["labels"][ETCD_ROLE_LABEL], "true");
        assert_eq!(meta["annotations"][ETCD_NAME_ANNOTATION], "cp-2-5c43cd37");
        assert_eq!(meta["annotations"][ETCD_ADDRESS_ANNOTATION], "2001:db8::2");
        assert_eq!(meta["annotations"][ETCD_REMOVE_ANNOTATION], "true");
        assert_eq!(node["spec"]["unschedulable"], true);
        assert_eq!(
            jsonpath_key(ETCD_REMOVE_ANNOTATION),
            "etcd\\.k3s\\.cattle\\.io/remove"
        );
    }

    #[test]
    fn kubectl_follows_the_cluster_to_the_successor() {
        let mut config: Value = serde_yaml::from_str(
            "clusters:\n\
             - {name: cave, cluster: {server: 'https://203.0.113.3:6443'}}\n\
             - {name: prod, cluster: {server: 'https://203.0.113.3:6443'}}\n\
             - {name: work, cluster: {server: 'https://w:6443'}}\n\
             users:\n- {name: cave, user: {}}\n- {name: work, user: {}}\n\
             contexts:\n- {name: cave, context: {cluster: cave, user: cave}}\n\
             - {name: work, context: {cluster: work, user: work}}\n\
             current-context: cave\n",
        )
        .unwrap();
        let touched = point_clusters(&mut config, &["203.0.113.3", "cave"], "https://den:6443");
        assert_eq!(touched, vec!["cave", "prod"]);
        rename_entries(&mut config, "cave", "den");
        assert_eq!(config["clusters"][0]["name"], "den");
        assert_eq!(
            config["clusters"][0]["cluster"]["server"],
            "https://den:6443"
        );
        assert_eq!(
            config["clusters"][1]["cluster"]["server"],
            "https://den:6443"
        );
        assert_eq!(config["clusters"][2]["cluster"]["server"], "https://w:6443");
        assert_eq!(config["users"][0]["name"], "den");
        assert_eq!(config["contexts"][0]["context"]["cluster"], "den");
        assert_eq!(config["current-context"], "den");

        // Where the successor has entries already, the old ones go.
        rename_entries(&mut config, "work", "den");
        assert_eq!(config["contexts"].as_sequence().unwrap().len(), 1);
    }

    #[test]
    fn ipv6_is_bracketed_in_urls() {
        assert_eq!(bracket("2001:db8::1"), "[2001:db8::1]");
        assert_eq!(bracket("10.0.0.1"), "10.0.0.1");
        assert_eq!(bracket("edge.example.com"), "edge.example.com");
    }
}
