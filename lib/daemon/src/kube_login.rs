// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Connecting kubectl with `uz kube login` instead of the cluster's admin
//! certificate (#153).
//!
//! A cluster offers that login once its controllers have a signer
//! ([`crate::signer`]) and admins, and know the IAM its admins log in at.
//! `uz kube connect`, `enable --control` and `replace` ask a controller for
//! all that, as root there ([`offer`]): nothing secret comes back. Then the
//! certificate stays on the controllers, and this machine is added to those
//! that may log in ([`Offer::enroll`]), which the same root access is good
//! for. The key, the login and the kubeconfig are `uz kube login`'s and
//! `uz kube context add`'s (lib/uz's `kube::login`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::callhome;
use crate::error::{Context, Result};
use crate::kube::{ADMINS_BINDING, KUBECONFIG_PATH};
use crate::remote::Target;
use crate::signer::{self, Machine, Machines};

/// What an admin's name starts with in [`ADMINS_BINDING`].
const ADMIN_PREFIX: &str = "uzcode:";

/// A cluster's login, as its controllers say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The cluster's id: kube-system's uid.
    pub cluster: String,
    pub admins: Vec<String>,
    pub machines: Machines,
    /// The machines' Secret as it was read, so nobody's change in between
    /// is lost.
    version: String,
}

/// What `uz kube login --enrollment` says about the machine it runs on.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Enrollment {
    /// The API that carries the login.
    pub api: String,
    pub name: String,
    pub public_key: String,
}

fn kubectl(via: &Target, args: &[&str]) -> Result<String> {
    let mut argv = vec!["k3s".to_string(), "kubectl".to_string()];
    argv.extend(args.iter().map(|a| a.to_string()));
    via.output_as_root(&argv)
}

fn sh(via: &Target, script: &str) -> Result<String> {
    via.output_as_root(&["sh".into(), "-c".into(), script.into()])
}

/// Whether the API server on the controller `via` is up. Quiet: it's asked
/// again and again while k3s starts.
pub fn api_ready(via: &Target) -> Result<bool> {
    let up = sh(
        via,
        "k3s kubectl get --raw /readyz >/dev/null 2>&1 && echo up || true",
    )?;
    Ok(up == "up")
}

/// The login the cluster of the controller `via` offers, `None` when it has
/// none. A question that fails is an error, never a no: a no puts the admin
/// certificate in a kubeconfig.
pub fn offer(via: &Target) -> Result<Option<Offer>> {
    let get = |args: &[&str]| -> Result<Value> {
        let out = kubectl(via, &[args, &["-o", "json", "--ignore-not-found"]].concat())?;
        if out.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&out).ctx("read what kubectl said")
    };
    // Only whether it's there: what's in it stays on the controllers.
    let signs = kubectl(
        via,
        &[
            "-n",
            signer::NAMESPACE,
            "get",
            "secret",
            signer::SECRET,
            "-o",
            "name",
            "--ignore-not-found",
        ],
    )?;
    if signs.is_empty() {
        return Ok(None);
    }
    let binding = get(&["get", "clusterrolebinding", ADMINS_BINDING])?;
    let machines = get(&[
        "-n",
        signer::NAMESPACE,
        "get",
        "secret",
        signer::MACHINES_SECRET,
    ])?;
    let namespace = get(&["get", "namespace", signer::NAMESPACE])?;
    read_offer(&binding, &machines, &namespace)
}

/// [`offer`], from what the cluster of a signer has.
fn read_offer(binding: &Value, secret: &Value, namespace: &Value) -> Result<Option<Offer>> {
    let admins: Vec<String> = binding["subjects"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["kind"] == "User")
        .filter_map(|s| s["name"].as_str()?.strip_prefix(ADMIN_PREFIX))
        .map(str::to_string)
        .collect();
    if admins.is_empty() || secret.is_null() {
        return Ok(None);
    }
    let place = format!("{}/{}", signer::NAMESPACE, signer::MACHINES_SECRET);
    let text = secret["data"][signer::MACHINES_KEY]
        .as_str()
        .ok_or_else(|| err!("{place} has no {}", signer::MACHINES_KEY))?;
    let text = STANDARD.decode(text).with_ctx(|| format!("read {place}"))?;
    let machines: Machines = serde_json::from_slice(&text).with_ctx(|| format!("read {place}"))?;
    machines.validate()?;
    let cluster = namespace["metadata"]["uid"]
        .as_str()
        .ok_or_else(|| err!("the cluster's {} has no uid", signer::NAMESPACE))?;
    Ok(Some(Offer {
        cluster: cluster.to_string(),
        admins,
        machines,
        version: secret["metadata"]["resourceVersion"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    }))
}

impl Offer {
    /// The machines with this one on the list, `None` when it's there
    /// already. It logs in `admin`, else whom it did before, else the
    /// cluster's only admin.
    fn with(&self, me: &Enrollment, admin: Option<&str>) -> Result<Option<Machines>> {
        let before = self.machines.machines.iter().find(|m| m.name == me.name);
        let known = before
            .map(|m| m.admin.as_str())
            .filter(|a| self.admins.iter().any(|b| b == a));
        let admin = match (admin, known, self.admins.as_slice()) {
            (Some(given), _, admins) if admins.iter().any(|a| a == given) => given,
            (Some(given), ..) => bail!("{given} isn't one of the cluster's admins"),
            (None, Some(known), _) => known,
            (None, None, [only]) => only,
            (None, None, admins) => bail!(
                "the cluster has more than one admin; name yours with `uz kube connect HOST \
                 --admin ID`: {}",
                admins.join(", ")
            ),
        };
        let machine = Machine {
            name: me.name.clone(),
            public_key: me.public_key.clone(),
            admin: admin.to_string(),
        };
        if before == Some(&machine) {
            return Ok(None);
        }
        let mut machines = self.machines.clone();
        machines.machines.retain(|m| m.name != me.name);
        machines.machines.push(machine);
        machines.validate()?;
        Ok(Some(machines))
    }

    /// Adds this machine to those that may log in, through the controller
    /// `via`; whether it was new.
    pub fn enroll(&self, via: &Target, me: &Enrollment, admin: Option<&str>) -> Result<bool> {
        let Some(machines) = self.with(me, admin)? else {
            return Ok(false);
        };
        let text = serde_json::to_vec(&machines).ctx("encode the machines")?;
        // Public keys only, so they may be seen among the arguments.
        let patch = json!({
            "metadata": {"resourceVersion": self.version},
            "data": {signer::MACHINES_KEY: STANDARD.encode(text)},
        });
        kubectl(
            via,
            &[
                "-n",
                signer::NAMESPACE,
                "patch",
                "secret",
                signer::MACHINES_SECRET,
                "--type",
                "merge",
                "-p",
                &patch.to_string(),
            ],
        )
        .ctx("add this machine to those that may log in")?;
        Ok(true)
    }
}

/// The cluster's CA, as a kubeconfig has it (PEM in base64), from the
/// controller `via`: no credential comes along.
pub fn ca(via: &Target) -> Result<String> {
    let ca = sh(
        via,
        &format!(
            "k3s kubectl --kubeconfig {KUBECONFIG_PATH} config view --raw \
             -o 'jsonpath={{.clusters[0].cluster.certificate-authority-data}}'"
        ),
    )?;
    if ca.is_empty() {
        bail!("{KUBECONFIG_PATH} on the controller names no CA");
    }
    Ok(ca)
}

/// The API the controller `via` is registered with, if it is. Its line
/// alone: the file holds the host's secret too.
pub fn endpoint(via: &Target) -> Result<Option<String>> {
    let line = sh(
        via,
        &format!(
            "grep -m1 '^endpoint *=' {} 2>/dev/null || true",
            callhome::STATE_PATH
        ),
    )?;
    read_endpoint(&line)
}

fn read_endpoint(line: &str) -> Result<Option<String>> {
    let read: toml::Table = toml::from_str(line).ctx("read the controller's registration")?;
    Ok(read
        .get("endpoint")
        .and_then(toml::Value::as_str)
        .map(|e| e.trim_end_matches('/').to_string())
        .filter(|e| !e.is_empty()))
}

/// The API a context of `kubeconfig` logs in to the cluster `cluster`
/// through already. This machine's key is kept by the API's name, so a
/// cluster stays with the one it has.
pub fn known_api(kubeconfig: &serde_yaml::Value, cluster: &str) -> Option<String> {
    let users = kubeconfig.get("users")?.as_sequence()?;
    users.iter().find_map(|user| {
        let args: Vec<&str> = user
            .get("user")?
            .get("exec")?
            .get("args")?
            .as_sequence()?
            .iter()
            .filter_map(serde_yaml::Value::as_str)
            .collect();
        let after = |flag: &str| {
            let at = args.iter().position(|a| *a == flag)?;
            args.get(at + 1).copied()
        };
        (args.starts_with(&["kube", "login"]) && after("--cluster") == Some(cluster))
            .then(|| after("--api").map(str::to_string))?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
        let key = p256::ecdsa::SigningKey::from_pkcs8_der(&signer::new_key().unwrap()).unwrap();
        let spki = key.verifying_key().to_public_key_der().unwrap();
        URL_SAFE_NO_PAD.encode(spki.as_bytes())
    }

    fn binding(admins: &[&str]) -> Value {
        let subjects: Vec<Value> = admins
            .iter()
            .map(|a| json!({"kind": "User", "name": a}))
            .collect();
        json!({"subjects": subjects})
    }

    fn secret(machines: &Machines) -> Value {
        json!({
            "metadata": {"resourceVersion": "7"},
            "data": {signer::MACHINES_KEY: STANDARD.encode(serde_json::to_vec(machines).unwrap())},
        })
    }

    fn machines(list: &[(&str, &str, &str)]) -> Machines {
        Machines {
            iam: "https://iam.example".into(),
            client_id: "uz-kube".into(),
            machines: list
                .iter()
                .map(|(name, key, admin)| Machine {
                    name: name.to_string(),
                    public_key: key.to_string(),
                    admin: admin.to_string(),
                })
                .collect(),
        }
    }

    fn namespace() -> Value {
        json!({"metadata": {"uid": "c-1"}})
    }

    #[test]
    fn a_cluster_offers_the_login_once_it_has_admins_and_an_iam() {
        let list = machines(&[]);
        let offer = read_offer(&binding(&["uzcode:ada"]), &secret(&list), &namespace())
            .unwrap()
            .unwrap();
        assert_eq!(offer.cluster, "c-1");
        assert_eq!(offer.admins, ["ada"]);
        assert_eq!(offer.machines, list);
        // A new cluster has neither.
        let none = |b: &Value, s: &Value| read_offer(b, s, &namespace()).unwrap().is_none();
        assert!(none(&Value::Null, &Value::Null));
        assert!(none(&binding(&["uzcode:ada"]), &Value::Null));
        assert!(none(&binding(&["someone"]), &secret(&list)));
        // One that can't be read is no "no".
        let broken = json!({"data": {signer::MACHINES_KEY: "bm8="}});
        assert!(read_offer(&binding(&["uzcode:ada"]), &broken, &namespace()).is_err());
        assert!(read_offer(&binding(&["uzcode:ada"]), &json!({}), &namespace()).is_err());
    }

    #[test]
    fn this_machine_is_added_once_and_the_others_stay() {
        let (one, two, new) = (key(), key(), key());
        let list = machines(&[("laptop", &one, "ada"), ("desk", &two, "bob")]);
        let offer = |admins: &[&str]| {
            read_offer(&binding(admins), &secret(&list), &namespace())
                .unwrap()
                .unwrap()
        };
        let me = |name: &str, key: &str| Enrollment {
            api: "https://api.example".into(),
            name: name.into(),
            public_key: key.into(),
        };
        let both = offer(&["uzcode:ada", "uzcode:bob"]);
        assert_eq!(both.with(&me("laptop", &one), None).unwrap(), None);
        // Set up anew, it logs in whom it did.
        let again = both.with(&me("desk", &new), None).unwrap().unwrap();
        assert_eq!(again.machines.len(), 2);
        assert_eq!(again.machines[0], list.machines[0]);
        assert_eq!(again.machines[1].public_key, new);
        assert_eq!(again.machines[1].admin, "bob");
        // A new one needs its admin named when there are a few.
        assert!(both.with(&me("box", &new), None).is_err());
        assert!(both.with(&me("box", &new), Some("eve")).is_err());
        let named = both.with(&me("box", &new), Some("ada")).unwrap().unwrap();
        assert_eq!(named.machines.len(), 3);
        let only = offer(&["uzcode:ada"]);
        let added = only.with(&me("box", &new), None).unwrap().unwrap();
        assert_eq!(added.machines[2].admin, "ada");
    }

    #[test]
    fn the_api_is_the_one_this_machine_or_the_controller_knows() {
        let config: serde_yaml::Value = serde_yaml::from_str(
            "users:\n- {name: a, user: {token: t}}\n- name: b\n  user:\n    exec:\n      \
             args: [kube, login, --api, 'https://api.example', --cluster, c-1]\n",
        )
        .unwrap();
        assert_eq!(
            known_api(&config, "c-1").as_deref(),
            Some("https://api.example")
        );
        assert_eq!(known_api(&config, "c-2"), None);
        assert_eq!(known_api(&serde_yaml::Value::Null, "c-1"), None);
        assert_eq!(
            read_endpoint("endpoint = \"https://api.example/\"")
                .unwrap()
                .as_deref(),
            Some("https://api.example")
        );
        assert_eq!(read_endpoint("").unwrap(), None);
    }
}
