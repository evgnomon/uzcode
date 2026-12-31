// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz kube exposure`: what a cluster answers to someone on the internet
//! (ADR-0006, step 1).
//!
//! Two halves, because no one machine always sees both sides. [`Targets`]
//! says what to try: the names from the [`Site`]s of the kube roles, those
//! of any other Gateway on the edge, and the addresses the edge answers on.
//! That takes the cluster, whose API may only be open to the mesh.
//! [`probe`] then tries them, from a machine off the mesh
//! ([`not_outside`]), with nothing but the targets.

use crate::configure::vars::Vars;
use crate::kube::groups::{self, Groups, Purpose, groups_from_config};
use crate::kube::remote::{kubectl, kubectl_json};
use crate::kube::roles::envoy_gateway::{self, CLASS, Exposure, STAFF_PORT, Site, envoys};
use crate::kube::roles::{
    clusterlean, console, forgejo, iam, mail, registry, rustfs, static_site, vaultwarden,
};
use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Every port that's tried, on every address.
pub const PORTS: [u16; 9] = [25, 53, 80, 443, 465, 587, 993, 995, STAFF_PORT];
/// Those where the edge goes by the name asked for. On the others it passes
/// the bytes on without looking, so a name makes no difference there.
const NAMED_PORTS: [u16; 3] = [80, 443, STAFF_PORT];

/// How long a port gets to take a connection. The kernel sends a lost SYN
/// again after one and three seconds, so that's three tries.
const CONNECT: Duration = Duration::from_secs(5);
/// How long what took it gets to say something: a mail server may look the
/// caller up before it greets.
const SPEAK: Duration = Duration::from_secs(10);
/// How many ports are tried at the same time.
const AT_ONCE: usize = 24;

/// What to try. Made where the cluster can be read, and good to take to a
/// machine that can't.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Targets {
    /// The kubeconfig context they're from.
    pub context: String,
    pub names: Vec<Name>,
    /// The edge's addresses.
    pub addresses: Vec<IpAddr>,
    /// The bastions' addresses in the mesh, which answer on the mesh only.
    #[serde(default)]
    pub mesh: Vec<IpAddr>,
}

/// A name the cluster serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Name {
    pub name: String,
    /// The Gateway that serves it, `namespace/name`.
    pub gateway: String,
    /// Who its [`Site`] says it's for: `public`, `staff` or `internal`.
    /// None for a Gateway that isn't a kube role's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<String>,
}

impl Targets {
    /// Reads them: the roles' sites from `vars`, the rest from the cluster.
    pub async fn load(context: &str, vars: &Vars) -> Result<Targets> {
        let services = ["-n", envoy_gateway::NAMESPACE, "get", "services", "-l"];
        let selector = envoys();
        let services = [services.as_slice(), &[&selector]].concat();
        let services = kubectl_json(context, &services).await?;
        let gateways = kubectl_json(context, &["get", "gateways", "-A"]).await?;
        let namespaces = kubectl_json(context, &["get", "namespaces"]).await?;
        let configmaps = [&["get"], &static_site::CONFIGMAPS[..]].concat();
        let configmaps = kubectl_json(context, &configmaps).await?;
        let sites = static_site::found(&namespaces, &configmaps);
        let config = kubectl(
            context,
            &[
                "-n",
                groups::NAMESPACE,
                "get",
                "configmap",
                groups::CONFIG,
                "--ignore-not-found",
                "-o",
                "json",
            ],
        )
        .await?;
        let groups = match config.trim() {
            "" => Groups::new(),
            text => groups_from_config(&serde_json::from_str(text)?)?,
        };
        let addresses = edge_addresses(&services, &groups);
        if addresses.is_empty() {
            bail!("the edge of {context} has no address yet: uz kube sync -t envoy_gateway");
        }
        Ok(Targets {
            context: context.to_string(),
            names: with_gateways(site_names(vars, &sites)?, &gateways),
            addresses,
            mesh: mesh_addresses(&groups),
        })
    }
}

/// Every name in the kube roles' [`Site`]s, for the roles that are set up,
/// and those of the static `sites`.
pub fn site_names(vars: &Vars, sites: &[static_site::Found]) -> Result<Vec<Name>> {
    let mut names = Vec::new();
    // A role without its host is off, and its site has no name.
    let mut add = |site: Site| {
        if site.host.is_empty() {
            return;
        }
        let exposure = match site.exposure {
            Exposure::Public => "public",
            Exposure::Staff(_) => "staff",
            Exposure::Internal(_) => "internal",
        };
        let hosts = [site.host].into_iter();
        for host in hosts.chain(site.also.iter().chain(site.moved).map(String::as_str)) {
            names.push(Name {
                name: host.to_string(),
                gateway: format!("{}/{}", site.namespace, site.name),
                exposure: Some(exposure.to_string()),
            });
        }
    };
    add(clusterlean::Settings::load(vars)?.site());
    let console = console::Settings::load(vars)?;
    if console.host.is_some() {
        console
            .sites(&console.api_host())
            .into_iter()
            .for_each(&mut add);
    }
    add(forgejo::Settings::load(vars)?.site());
    add(iam::Settings::load(vars)?.site());
    add(mail::Settings::load(vars)?.site());
    add(registry::Settings::load(vars)?.site());
    add(rustfs::Settings::load(vars)?.site());
    add(vaultwarden::Settings::load(vars)?.site());
    // One whose settings can't be read still has its Gateway, if it ran.
    for site in sites {
        if let Ok(site) = static_site::Settings::read(site) {
            add(site.site());
        }
    }
    names.sort_by(|a, b| a.name.cmp(&b.name));
    names.dedup_by(|a, b| a.name == b.name);
    Ok(names)
}

/// `names` and those of the other Gateways of the edge's class, which apps
/// bring along themselves.
fn with_gateways(mut names: Vec<Name>, gateways: &Value) -> Vec<Name> {
    let mut known: BTreeSet<String> = names.iter().map(|n| n.name.clone()).collect();
    for gateway in gateways["items"].as_array().into_iter().flatten() {
        if gateway["spec"]["gatewayClassName"] != CLASS {
            continue;
        }
        let meta = |key: &str| gateway["metadata"][key].as_str().unwrap_or_default();
        for listener in gateway["spec"]["listeners"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let Some(host) = listener["hostname"].as_str() else {
                continue;
            };
            // A wildcard takes any name under it, so one stands for all.
            let host = host.replacen("*.", "any.", 1).to_lowercase();
            if known.insert(host.clone()) {
                names.push(Name {
                    name: host,
                    gateway: format!("{}/{}", meta("namespace"), meta("name")),
                    exposure: None,
                });
            }
        }
    }
    names.sort_by(|a, b| a.name.cmp(&b.name));
    names
}

/// Every address the edge answers on: its nodes' own, which ServiceLB
/// gives the Envoys' Service, and the Floating IPs of the ingress groups.
fn edge_addresses(services: &Value, groups: &Groups) -> Vec<IpAddr> {
    let external = services["items"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|s| s["spec"]["externalIPs"].as_array().into_iter().flatten())
        .filter_map(|ip| ip.as_str()?.parse().ok());
    let all: BTreeSet<IpAddr> = envoy_gateway::answers(services)
        .into_iter()
        .chain(external)
        .chain(groups::edge_ips(groups))
        .collect();
    all.into_iter().collect()
}

/// The addresses the bastions have in the mesh.
fn mesh_addresses(groups: &Groups) -> Vec<IpAddr> {
    groups
        .values()
        .filter(|g| {
            g.floating_ips
                .iter()
                .any(|ip| ip.purpose == Purpose::Bastion)
        })
        .filter_map(|g| g.mesh.as_ref()?.address.parse().ok())
        .collect()
}

/// Why this machine can't tell what the internet sees, as far as it can
/// say by itself: it has a WireGuard tunnel, so the staff port goes through
/// the bastion, or it's a pod, which the edge's firewall lets in.
pub fn not_outside() -> Option<String> {
    if std::env::var_os("KUBERNETES_SERVICE_HOST").is_some() {
        return Some("this is a pod in a cluster".into());
    }
    let tunnel = tunnels(Path::new("/sys/class/net")).into_iter().next()?;
    Some(format!(
        "this machine is on the mesh: {tunnel} is a WireGuard tunnel"
    ))
}

/// The WireGuard interfaces among those in `dir`.
fn tunnels(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            std::fs::read_to_string(e.path().join("uevent"))
                .is_ok_and(|text| text.lines().any(|l| l == "DEVTYPE=wireguard"))
        })
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    found.sort();
    found
}

/// The bastion that answers on its address in the mesh, so this machine is
/// behind a member of it without having the tunnel itself: a container or a
/// VM there, whose connections the member steers like its own.
async fn behind_the_mesh(targets: &Targets) -> Option<IpAddr> {
    for ip in &targets.mesh {
        if connect(SocketAddr::new(*ip, 22)).await.is_ok() {
            return Some(*ip);
        }
    }
    None
}

/// What a port does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Something speaks there.
    Answers,
    /// It takes connections, but nothing speaks: not for this name, or not
    /// what belongs on the port.
    Open,
    /// It turns connections down.
    Closed,
    /// Nothing comes back.
    Silent,
}

/// One port tried on one address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    /// The name asked for; none where the edge doesn't go by it.
    pub name: Option<String>,
    pub address: IpAddr,
    pub port: u16,
    pub state: State,
    /// What answers, or why nothing does.
    pub what: String,
}

/// What came back from outside.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub context: String,
    pub at: String,
    pub addresses: Vec<IpAddr>,
    /// Where each name's DNS record leads from here; empty without one.
    pub dns: BTreeMap<String, Vec<IpAddr>>,
    pub names: Vec<Name>,
    pub rows: Vec<Row>,
}

/// Tries every port on every address, for every name where that matters.
/// An address a name's DNS record leads to that isn't the edge's is tried
/// for that name too.
pub async fn probe(targets: &Targets) -> Result<Report> {
    if targets.addresses.is_empty() {
        bail!("there's no address to try");
    }
    if let Some(ip) = behind_the_mesh(targets).await {
        bail!(
            "{}",
            refusal(&format!(
                "this machine is behind a member of the mesh: a bastion answers on {ip}"
            ))
        );
    }
    let dns: BTreeMap<String, Vec<IpAddr>> = futures_util::stream::iter(&targets.names)
        .map(|n| async { (n.name.clone(), resolve(&n.name).await) })
        .buffer_unordered(AT_ONCE)
        .collect()
        .await;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(any_server()?));
    let mut rows: Vec<Row> = futures_util::stream::iter(plan(targets, &dns))
        .map(|(name, address, port)| {
            let tls = tls.clone();
            async move {
                let (state, what) = ask(&tls, name.as_deref(), address, port).await;
                Row {
                    name,
                    address,
                    port,
                    state,
                    what,
                }
            }
        })
        .buffer_unordered(AT_ONCE)
        .collect()
        .await;
    rows.sort_by(|a, b| (&a.name, a.port, a.address).cmp(&(&b.name, b.port, b.address)));
    if rows.iter().all(|r| r.state == State::Silent) {
        bail!(
            "not one port answers, which says more about this machine's network than about the cluster"
        );
    }
    Ok(Report {
        context: targets.context.clone(),
        at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        addresses: targets.addresses.clone(),
        dns,
        names: targets.names.clone(),
        rows,
    })
}

/// `why` this isn't outside, and what to do instead.
pub fn refusal(why: &str) -> String {
    format!(
        "{why}. It would show what gets in from there, not what the internet sees.\n\
         Take the list to a machine that's on neither the mesh nor the cluster:\n  \
         uz kube exposure --targets > targets.json     here, or on a mesh member\n  \
         uz kube exposure --from targets.json          there"
    )
}

/// Every (name, address, port) to try.
fn plan(
    targets: &Targets,
    dns: &BTreeMap<String, Vec<IpAddr>>,
) -> Vec<(Option<String>, IpAddr, u16)> {
    let mut all = Vec::new();
    for address in &targets.addresses {
        for port in PORTS.iter().filter(|p| !NAMED_PORTS.contains(p)) {
            all.push((None, *address, *port));
        }
        for name in &targets.names {
            for port in NAMED_PORTS {
                all.push((Some(name.name.clone()), *address, port));
            }
        }
    }
    for (name, addresses) in dns {
        for address in addresses.iter().filter(|a| !targets.addresses.contains(a)) {
            for port in PORTS {
                all.push((Some(name.clone()), *address, port));
            }
        }
    }
    all
}

async fn resolve(name: &str) -> Vec<IpAddr> {
    let found: BTreeSet<IpAddr> = match tokio::net::lookup_host((name, 0)).await {
        Ok(addresses) => addresses.map(|a| a.ip()).collect(),
        Err(_) => BTreeSet::new(),
    };
    found.into_iter().collect()
}

async fn connect(to: SocketAddr) -> std::io::Result<TcpStream> {
    match tokio::time::timeout(CONNECT, TcpStream::connect(to)).await {
        Ok(stream) => stream,
        Err(_) => Err(ErrorKind::TimedOut.into()),
    }
}

/// What a connection that failed says about the port.
fn unanswered(err: &std::io::Error) -> (State, String) {
    match err.kind() {
        ErrorKind::ConnectionRefused => (State::Closed, "refused".into()),
        ErrorKind::TimedOut => (State::Silent, "nothing, it times out".into()),
        _ => (State::Silent, format!("nothing: {err}")),
    }
}

/// Tries one port.
async fn ask(
    tls: &tokio_rustls::TlsConnector,
    name: Option<&str>,
    address: IpAddr,
    port: u16,
) -> (State, String) {
    if port == 53 {
        return ask_dns(address).await;
    }
    let mut stream = match connect(SocketAddr::new(address, port)).await {
        Ok(stream) => stream,
        Err(err) => return unanswered(&err),
    };
    let encrypted = matches!(port, 443 | 465 | 993 | 995 | STAFF_PORT);
    let said = tokio::time::timeout(SPEAK, async {
        if !encrypted {
            return speak(&mut stream, name, address, port).await;
        }
        let server = match name {
            Some(name) => ServerName::try_from(name.to_string())?,
            None => ServerName::from(address),
        };
        let mut stream = tls.connect(server, stream).await.context("no TLS")?;
        speak(&mut stream, name, address, port).await
    })
    .await;
    match said {
        Ok(Ok(what)) => (State::Answers, what),
        Ok(Err(err)) => (
            State::Open,
            format!("takes a connection, then {}", clean(&format!("{err:#}"))),
        ),
        Err(_) => (State::Open, "takes a connection, then says nothing".into()),
    }
}

/// Says hello in the port's protocol and names what comes back.
async fn speak<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    name: Option<&str>,
    address: IpAddr,
    port: u16,
) -> Result<String> {
    if NAMED_PORTS.contains(&port) {
        let host = name.map_or_else(|| address.to_string(), str::to_string);
        let host = match port {
            STAFF_PORT => format!("{host}:{port}"),
            _ => host,
        };
        let hello = format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: uz-kube-exposure\r\n\
             Accept: */*\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(hello.as_bytes()).await?;
        let head = read_until(stream, |text| text.contains("\r\n\r\n")).await?;
        let scheme = if port == 80 { "HTTP" } else { "HTTPS" };
        return http(scheme, &head).ok_or_else(|| anyhow!("no HTTP"));
    }
    let greeting = read_until(stream, |text| text.contains('\n')).await?;
    let first = greeting.lines().next().unwrap_or_default();
    if first.trim().is_empty() {
        bail!("closes it");
    }
    let protocol = match port {
        993 => "IMAPS",
        995 => "POP3S",
        465 => "SMTPS",
        _ => "SMTP",
    };
    if !protocol.starts_with("SMTP") {
        return Ok(format!("{protocol}: {}", without_code(first)));
    }
    stream.write_all(b"EHLO exposure.invalid\r\n").await?;
    // The last line of the answer has a space after its code.
    let offers = read_until(stream, |text| {
        text.ends_with('\n')
            && text
                .lines()
                .last()
                .is_some_and(|l| l.get(3..4) == Some(" "))
    })
    .await
    .unwrap_or_default();
    let _ = stream.write_all(b"QUIT\r\n").await;
    Ok(format!(
        "{protocol}: {}{}",
        clean(first),
        smtp_offers(&offers)
    ))
}

/// An IMAP greeting without its `[CAPABILITY ...]`, which is longer than
/// what's left.
fn without_code(greeting: &str) -> String {
    match greeting.split_once('[') {
        Some((before, rest)) => {
            let after = rest.split_once(']').map_or("", |(_, after)| after);
            clean(&format!("{}{after}", before.trim_end()))
        }
        None => clean(greeting),
    }
}

/// Reads until `done`, the other side is finished, or 8 KiB.
async fn read_until<S: AsyncRead + Unpin>(
    stream: &mut S,
    done: impl Fn(&str) -> bool,
) -> Result<String> {
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let text = String::from_utf8_lossy(&got);
        if done(&text) || got.len() >= 8192 {
            return Ok(text.into_owned());
        }
        match stream.read(&mut buf).await {
            Ok(0) => return Ok(text.into_owned()),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            // Some close TLS without a goodbye, which rustls calls an error.
            Err(err) if !got.is_empty() || err.kind() == ErrorKind::UnexpectedEof => {
                return Ok(text.into_owned());
            }
            Err(err) => return Err(err.into()),
        }
    }
}

/// `HTTPS 301 to https://...` from an answer's head.
fn http(scheme: &str, head: &str) -> Option<String> {
    let mut lines = head.lines();
    let code = lines
        .next()?
        .strip_prefix("HTTP/")?
        .split_whitespace()
        .nth(1)?;
    let to = lines
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case("location"))
        .map(|(_, value)| format!(" to {}", clean(value)))
        .unwrap_or_default();
    Some(format!("{scheme} {}{to}", clean(code)))
}

/// What of a mail server's EHLO answer matters here: whether it takes a
/// login right away, and whether it can encrypt first.
fn smtp_offers(answer: &str) -> String {
    let offered = |what: &str| {
        answer.lines().filter_map(|l| l.get(4..)).any(|l| {
            l.split([' ', '='])
                .next()
                .is_some_and(|w| w.eq_ignore_ascii_case(what))
        })
    };
    ["STARTTLS", "AUTH"]
        .into_iter()
        .filter(|what| offered(what))
        .map(|what| format!(", {what}"))
        .collect()
}

/// Text from the network, fit for a terminal and one line of a table.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Asks for the root's SOA over UDP and TCP. A name server that only knows
/// its own zones refuses; one that knows the answer works for anyone.
async fn ask_dns(address: IpAddr) -> (State, String) {
    let to = SocketAddr::new(address, 53);
    let (udp, tcp) = tokio::join!(dns_over_udp(to), dns_over_tcp(to));
    match (udp, tcp) {
        (Ok(udp), Ok(tcp)) if udp == tcp => {
            (State::Answers, format!("DNS over UDP and TCP: {udp}"))
        }
        (Ok(udp), Ok(tcp)) => (
            State::Answers,
            format!("DNS over UDP: {udp}, over TCP: {tcp}"),
        ),
        (Ok(udp), Err(_)) => (State::Answers, format!("DNS over UDP only: {udp}")),
        (Err(_), Ok(tcp)) => (State::Answers, format!("DNS over TCP only: {tcp}")),
        (Err(_), Err(err)) => unanswered(&err),
    }
}

/// The question: a header with `id`, recursion wanted and one question,
/// then the root's name, SOA, IN.
fn dns_question(id: [u8; 2]) -> Vec<u8> {
    let mut query = id.to_vec();
    query.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend([0, 0, 6, 0, 1]);
    query
}

/// What the answer to [`dns_question`] says, if it is one.
fn dns_answer(id: [u8; 2], answer: &[u8]) -> Option<String> {
    if answer.len() < 12 || answer[..2] != id || answer[2] & 0x80 == 0 {
        return None;
    }
    let code = match answer[3] & 0x0f {
        0 => "no error".to_string(),
        2 => "server failure".to_string(),
        5 => "its own zones only".to_string(),
        code => format!("code {code}"),
    };
    let recursive = answer[3] & 0x80 != 0;
    Some(if recursive {
        format!("{code}, looks up any name for anyone")
    } else {
        code
    })
}

fn dns_id() -> std::io::Result<[u8; 2]> {
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).map_err(std::io::Error::other)?;
    Ok(id)
}

async fn dns_over_udp(to: SocketAddr) -> std::io::Result<String> {
    let any = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(any).await?;
    socket.connect(to).await?;
    let id = dns_id()?;
    let mut buf = [0u8; 512];
    for _ in 0..3 {
        socket.send(&dns_question(id)).await?;
        let got = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf)).await;
        if let Ok(got) = got
            && let Some(answer) = dns_answer(id, &buf[..got?])
        {
            return Ok(answer);
        }
    }
    Err(ErrorKind::TimedOut.into())
}

async fn dns_over_tcp(to: SocketAddr) -> std::io::Result<String> {
    let mut stream = connect(to).await?;
    let id = dns_id()?;
    let question = dns_question(id);
    // Over TCP a message comes after its length.
    let mut message = (question.len() as u16).to_be_bytes().to_vec();
    message.extend(question);
    let exchange = async {
        stream.write_all(&message).await?;
        let mut answer = vec![0u8; stream.read_u16().await?.into()];
        stream.read_exact(&mut answer).await?;
        dns_answer(id, &answer).ok_or_else(|| ErrorKind::InvalidData.into())
    };
    match tokio::time::timeout(SPEAK, exchange).await {
        Ok(answer) => answer,
        Err(_) => Err(ErrorKind::TimedOut.into()),
    }
}

/// TLS that takes any certificate: this looks at who answers and sends
/// nothing that's secret.
fn any_server() -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls_graviola::default_provider());
    Ok(
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServer(provider)))
            .with_no_client_auth(),
    )
}

#[derive(Debug)]
struct AnyServer(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// How a row reads in the table: name, address, port, what answers.
type Line = [String; 4];

impl Report {
    /// The table. Addresses that do the same are on one line, and so are
    /// the names when all of them do.
    pub fn table(&self) -> String {
        let mut lines: Vec<Line> =
            vec![["NAME", "ADDRESS", "PORT", "WHAT ANSWERS"].map(Into::into)];
        lines.extend(self.lines());
        let width = |i: usize| lines.iter().map(|l| l[i].len()).max().unwrap_or_default();
        let (name, address, port) = (width(0), width(1), width(2));
        let mut out = format!(
            "{} from outside, {}\nThe edge's addresses: {}\n\n",
            self.context,
            self.at,
            self.addresses
                .iter()
                .map(IpAddr::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
        for l in &lines {
            let line = format!(
                "{:name$}  {:address$}  {:>port$}  {}",
                l[0], l[1], l[2], l[3]
            );
            out.push_str(line.trim_end());
            out.push('\n');
        }
        let lost: Vec<&str> = self
            .dns
            .iter()
            .filter(|(_, to)| to.is_empty())
            .map(|(name, _)| name.as_str())
            .collect();
        if !lost.is_empty() {
            out.push_str(&format!("\nNo DNS record found for: {}\n", lost.join(", ")));
        }
        let mail: Vec<&Row> = self.rows.iter().filter(|r| r.port == 25).collect();
        if !mail.is_empty() && mail.iter().all(|r| r.state == State::Silent) {
            out.push_str(
                "\nPort 25 is silent everywhere. Many networks don't let anyone out on it, so \
                 that may be this one.\n",
            );
        }
        out
    }

    fn lines(&self) -> Vec<Line> {
        // What each name does on a port, by the addresses that do it.
        type Did<'a> = BTreeMap<(State, &'a str), Vec<IpAddr>>;
        let mut did: BTreeMap<(u16, Option<&str>), Did> = BTreeMap::new();
        for r in &self.rows {
            did.entry((r.port, r.name.as_deref()))
                .or_default()
                .entry((r.state, &r.what))
                .or_default()
                .push(r.address);
        }
        let mut lines: BTreeMap<(Option<&str>, u16), Vec<Line>> = BTreeMap::new();
        for port in PORTS {
            let names: Vec<(Option<&str>, &Did)> = did
                .iter()
                .filter(|((p, _), _)| *p == port)
                .map(|((_, name), did)| (*name, did))
                .collect();
            let same = names.len() == self.names.len().max(1)
                && names.windows(2).all(|pair| pair[0].1 == pair[1].1);
            let kept = if same { &names[..1] } else { &names[..] };
            for (name, did) in kept {
                let name = if same { None } else { *name };
                for ((_, what), addresses) in *did {
                    lines.entry((name, port)).or_default().push([
                        name.unwrap_or("(any)").to_string(),
                        self.addresses_text(addresses),
                        port.to_string(),
                        what.to_string(),
                    ]);
                }
            }
        }
        lines.into_values().flatten().collect()
    }

    fn addresses_text(&self, addresses: &[IpAddr]) -> String {
        if addresses.len() > 1 && addresses == self.addresses {
            return format!("all {}", addresses.len());
        }
        let all: Vec<String> = addresses.iter().map(IpAddr::to_string).collect();
        all.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vars(config: Value) -> Vars {
        let mut vars = Vars::for_tests();
        vars.template = minijinja::Value::from_serialize(config);
        vars
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn name(name: &str) -> Name {
        Name {
            name: name.into(),
            gateway: "shop/web".into(),
            exposure: None,
        }
    }

    #[test]
    fn the_names_are_those_of_the_roles_sites() {
        let vars = vars(json!({
            "clusterlean_host": "company.example",
            "console_host": "app.example",
            "console_old_hosts": ["old.example"],
            "iam_host": "id.example",
            "vaultwarden_host": "vault.example",
            "vaultwarden_owner": "ada@company.example",
            // Set up, and with no site of its own.
            "obs_enabled": true,
        }));
        let pages = static_site::Found {
            namespace: "example-org".into(),
            data: Some(BTreeMap::from([
                ("host".into(), "example.org".into()),
                ("image".into(), "pages:1".into()),
            ])),
        };
        let names = site_names(&vars, &[pages]).unwrap();
        let said: Vec<(&str, &str, &str)> = names
            .iter()
            .map(|n| {
                let exposure = n.exposure.as_deref().unwrap();
                (n.name.as_str(), n.gateway.as_str(), exposure)
            })
            .collect();
        assert_eq!(
            said,
            [
                ("api.app.example", "console/api", "staff"),
                ("api.old.example", "console/api", "staff"),
                ("app.example", "console/console", "public"),
                ("company.example", "clusterlean/web", "public"),
                ("example.org", "example-org/web", "public"),
                ("id.example", "iam/iam", "staff"),
                ("old.example", "console/console", "public"),
                ("vault.example", "vaultwarden/vaultwarden", "public"),
                ("www.company.example", "clusterlean/web", "public"),
                ("www.example.org", "example-org/web", "public"),
            ]
        );
    }

    #[test]
    fn a_cluster_with_nothing_set_up_has_no_names() {
        assert_eq!(site_names(&vars(json!({})), &[]).unwrap(), []);
    }

    #[test]
    fn gateways_that_arent_a_roles_are_there_too() {
        let gateway = |class: &str, name: &str, hosts: &[Value]| {
            let listeners: Vec<Value> = hosts.iter().map(|h| json!({"hostname": h})).collect();
            json!({
                "metadata": {"namespace": "shop", "name": name},
                "spec": {"gatewayClassName": class, "listeners": listeners},
            })
        };
        let gateways = json!({"items": [
            gateway(CLASS, "web", &[json!("b.example"), json!("*.c.example"), json!(null)]),
            gateway(CLASS, "same", &[json!("a.example")]),
            gateway("another", "elsewhere", &[json!("d.example")]),
        ]});
        let ours = Name {
            exposure: Some("public".into()),
            ..name("a.example")
        };
        let names = with_gateways(vec![ours.clone()], &gateways);
        assert_eq!(names, [ours, name("any.c.example"), name("b.example")]);
    }

    #[test]
    fn the_edge_answers_on_its_nodes_and_its_floating_ips() {
        let services = json!({"items": [{
            "spec": {"externalIPs": ["198.51.100.1"]},
            "status": {"loadBalancer": {"ingress": [{"ip": "192.0.2.2"}, {"ip": "192.0.2.1"}]}},
        }]});
        let groups: Groups = serde_json::from_value(json!({
            "edge": {"role": "ingress", "providers": [], "floating_ips": [
                {"for": "ingress", "ip": "198.51.100.1", "provider": "p", "location": "l"},
                {"for": "ingress", "ip": "198.51.100.2", "provider": "p", "location": "l"},
            ]},
            "way-in": {"role": "bastion", "providers": [], "floating_ips": [
                {"for": "bastion", "ip": "198.51.100.9", "provider": "p", "location": "l"},
            ], "mesh": {"address": "10.9.0.1", "public_key": "k"}},
        }))
        .unwrap();
        let edge = ["192.0.2.1", "192.0.2.2", "198.51.100.1", "198.51.100.2"].map(ip);
        assert_eq!(edge_addresses(&services, &groups), edge);
        assert_eq!(mesh_addresses(&groups), [ip("10.9.0.1")]);
    }

    #[test]
    fn every_port_is_tried_and_a_name_only_where_it_matters() {
        let targets = Targets {
            names: vec![name("a.example"), name("b.example")],
            addresses: vec![ip("192.0.2.1"), ip("192.0.2.2")],
            ..Targets::default()
        };
        let elsewhere = ip("203.0.113.5");
        let dns = BTreeMap::from([
            ("a.example".to_string(), vec![ip("192.0.2.1")]),
            ("b.example".to_string(), vec![elsewhere]),
        ]);
        let all = plan(&targets, &dns);
        // Six ports without a name and three for each name, on both
        // addresses; and all nine where b.example really leads.
        assert_eq!(all.len(), 2 * (6 + 2 * 3) + 9);
        assert!(all.contains(&(None, ip("192.0.2.2"), 25)));
        assert!(all.contains(&(Some("a.example".into()), ip("192.0.2.2"), 8443)));
        assert!(all.contains(&(Some("b.example".into()), elsewhere, 25)));
        assert!(!all.contains(&(Some("a.example".into()), elsewhere, 443)));
    }

    fn report(rows: Vec<Row>) -> Report {
        Report {
            context: "prod".into(),
            at: "2026-01-02T03:04:05Z".into(),
            addresses: vec![ip("192.0.2.1"), ip("192.0.2.2")],
            dns: BTreeMap::from([
                ("a.example".into(), vec![ip("192.0.2.1")]),
                ("b.example".into(), vec![]),
            ]),
            names: vec![name("a.example"), name("b.example")],
            rows,
        }
    }

    fn row(name: Option<&str>, address: &str, port: u16, state: State, what: &str) -> Row {
        Row {
            name: name.map(Into::into),
            address: ip(address),
            port,
            state,
            what: what.into(),
        }
    }

    #[test]
    fn the_table_says_the_same_thing_once() {
        let (a, b) = (Some("a.example"), Some("b.example"));
        let (one, two) = ("192.0.2.1", "192.0.2.2");
        let mut rows = vec![
            row(None, one, 25, State::Answers, "SMTP: 220 hi"),
            row(None, two, 25, State::Closed, "refused"),
            row(None, one, 993, State::Answers, "IMAPS: * OK"),
            row(None, two, 993, State::Answers, "IMAPS: * OK"),
            row(a, one, 443, State::Answers, "HTTPS 200"),
            row(a, two, 443, State::Answers, "HTTPS 200"),
            row(b, one, 443, State::Answers, "HTTPS 404"),
            row(b, two, 443, State::Answers, "HTTPS 404"),
        ];
        for name in [a, b] {
            for address in [one, two] {
                rows.push(row(name, address, 8443, State::Silent, "nothing"));
            }
        }
        assert_eq!(
            report(rows).table(),
            "\
prod from outside, 2026-01-02T03:04:05Z
The edge's addresses: 192.0.2.1, 192.0.2.2

NAME       ADDRESS    PORT  WHAT ANSWERS
(any)      192.0.2.1    25  SMTP: 220 hi
(any)      192.0.2.2    25  refused
(any)      all 2       993  IMAPS: * OK
(any)      all 2      8443  nothing
a.example  all 2       443  HTTPS 200
b.example  all 2       443  HTTPS 404

No DNS record found for: b.example
"
        );
    }

    #[test]
    fn a_name_that_leads_elsewhere_is_never_lost_in_the_rest() {
        let rows = vec![
            row(None, "192.0.2.1", 25, State::Silent, "nothing"),
            row(
                Some("b.example"),
                "203.0.113.5",
                25,
                State::Silent,
                "nothing",
            ),
        ];
        let table = report(rows).table();
        assert!(
            table.contains("(any)      192.0.2.1      25  nothing\n"),
            "{table}"
        );
        assert!(
            table.contains("b.example  203.0.113.5    25  nothing\n"),
            "{table}"
        );
        assert!(table.contains("Port 25 is silent everywhere"), "{table}");
    }

    #[test]
    fn a_wireguard_tunnel_means_this_isnt_outside() {
        let dir = tempfile::tempdir().unwrap();
        for (name, uevent) in [
            ("eth0", "INTERFACE=eth0\n"),
            ("wg-mesh", "DEVTYPE=wireguard\nINTERFACE=wg-mesh\n"),
        ] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
            std::fs::write(dir.path().join(name).join("uevent"), uevent).unwrap();
        }
        assert_eq!(tunnels(dir.path()), ["wg-mesh"]);
        std::fs::remove_file(dir.path().join("wg-mesh/uevent")).unwrap();
        assert!(tunnels(dir.path()).is_empty());
    }

    #[test]
    fn answers_read_like_a_line() {
        let head = "HTTP/1.1 301 Moved\r\nserver: x\r\nLocation: https://a.example/\r\n\r\n";
        assert_eq!(
            http("HTTP", head).unwrap(),
            "HTTP 301 to https://a.example/"
        );
        assert_eq!(
            http("HTTPS", "HTTP/1.1 200 OK\r\n\r\n").unwrap(),
            "HTTPS 200"
        );
        assert_eq!(http("HTTP", "SSH-2.0-x\r\n"), None);
        assert_eq!(clean("\x1b[31mred\r\n"), "[31mred");
        assert_eq!(without_code("* OK [CAPABILITY A B] hello"), "* OK hello");
        assert_eq!(without_code("+OK hello"), "+OK hello");
    }

    #[test]
    fn dns_answers_say_who_they_work_for() {
        let id = [1, 2];
        let answer = |flags: [u8; 2]| [&id[..], &flags, &[0; 8]].concat();
        assert_eq!(
            dns_answer(id, &answer([0x80, 5])).unwrap(),
            "its own zones only"
        );
        assert_eq!(
            dns_answer(id, &answer([0x80, 0x80])).unwrap(),
            "no error, looks up any name for anyone"
        );
        // The question itself, another's answer, half of one.
        assert_eq!(dns_answer(id, &dns_question(id)), None);
        assert_eq!(dns_answer([9, 9], &answer([0x80, 0])), None);
        assert_eq!(dns_answer(id, &id), None);
    }

    #[tokio::test]
    async fn a_mail_server_is_asked_what_it_offers() {
        let (mut here, mut there) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            there.write_all(b"220 mx.example ESMTP\r\n").await.unwrap();
            let mut said = [0u8; 64];
            let n = there.read(&mut said).await.unwrap();
            assert_eq!(&said[..n], b"EHLO exposure.invalid\r\n");
            there
                .write_all(b"250-mx.example\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n")
                .await
                .unwrap();
            there
        });
        let what = speak(&mut here, None, ip("192.0.2.1"), 25).await.unwrap();
        assert_eq!(what, "SMTP: 220 mx.example ESMTP, STARTTLS, AUTH");
        server.await.unwrap();
    }
}
