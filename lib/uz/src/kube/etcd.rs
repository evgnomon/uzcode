// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What an etcd snapshot of k3s holds, read here, before anything is made
//! from it: which cluster it is, its nodes and its groups, for
//! `uz kube restore` ([`crate::kube::restore`], #126).
//!
//! A snapshot is etcd's database file, a bbolt B+tree, in a zip when k3s
//! compressed it. The bucket `key` in it maps each revision to the key and
//! value written then (`mvccpb.KeyValue`); the last revision of a key is
//! what it holds. The values are Kubernetes' objects in protobuf. The
//! Secrets among them are encrypted, and only counted here.

use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

const NAMESPACES: &str = "/registry/namespaces/";
const NODES: &str = "/registry/minions/";
const CONFIGMAPS: &str = "/registry/configmaps/";
const SECRETS: &str = "/registry/secrets/";

/// A node as the snapshot has it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    /// Its InternalIPs and ExternalIPs.
    pub addresses: Vec<String>,
    /// The k3s it ran, `v1.36.5+k3s1`.
    pub version: String,
}

impl Node {
    pub fn controller(&self) -> bool {
        self.labels
            .get(super::groups::CONTROL_PLANE_LABEL)
            .is_some_and(|v| v == "true")
    }
}

/// What a snapshot holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Contents {
    /// kube-system's UID, the cluster's id
    /// ([`super::groups::cluster_id`]).
    pub cluster_id: String,
    pub namespaces: Vec<String>,
    pub nodes: Vec<Node>,
    /// The ConfigMaps, `<namespace>/<name>`, with their data.
    pub configmaps: BTreeMap<String, BTreeMap<String, String>>,
    /// The Secrets, `<namespace>/<name>`.
    pub secrets: BTreeSet<String>,
}

/// Reads a snapshot as k3s stored it, zipped or not.
pub fn read(snapshot: &[u8]) -> Result<Contents> {
    let unzipped;
    let db = if snapshot.starts_with(b"PK\x03\x04") {
        unzipped = unzip(snapshot).context("unzipping the snapshot")?;
        &unzipped[..]
    } else {
        snapshot
    };
    contents(&latest(db)?)
}

/// The first file of a zip: k3s puts the one in.
fn unzip(zip: &[u8]) -> Result<Vec<u8>> {
    let method = u16_at(zip, 8)?;
    let name = u16_at(zip, 26)? as usize;
    let extra = u16_at(zip, 28)? as usize;
    let data = zip.get(30 + name + extra..).context("it's cut off")?;
    let mut out = Vec::new();
    match method {
        8 => {
            flate2::read::DeflateDecoder::new(data).read_to_end(&mut out)?;
        }
        0 => {
            let size = u32_at(zip, 18)? as usize;
            out.extend(data.get(..size).context("it's cut off")?);
        }
        other => bail!("compression method {other} isn't one k3s uses"),
    }
    Ok(out)
}

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    let bytes = b.get(at..at + 2).context("cut off")?;
    Ok(u16::from_le_bytes(bytes.try_into()?))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    let bytes = b.get(at..at + 4).context("cut off")?;
    Ok(u32::from_le_bytes(bytes.try_into()?))
}

fn u64_at(b: &[u8], at: usize) -> Result<u64> {
    let bytes = b.get(at..at + 8).context("cut off")?;
    Ok(u64::from_le_bytes(bytes.try_into()?))
}

// bbolt's file format: https://github.com/etcd-io/bbolt, internal/common.
const PAGE_HEADER: usize = 16;
const MAGIC: u32 = 0xED0C_DAED;
const BRANCH: u16 = 0x01;
const LEAF: u16 = 0x02;
const META: u16 = 0x04;
const BUCKET: u32 = 0x01;

struct Db<'a> {
    bytes: &'a [u8],
    page_size: usize,
}

/// A leaf's entry: whether it's a bucket, its key and its value.
type Entry<'a> = (bool, &'a [u8], &'a [u8]);

impl<'a> Db<'a> {
    fn page(&self, id: u64) -> Result<&'a [u8]> {
        usize::try_from(id)
            .ok()
            .and_then(|id| id.checked_mul(self.page_size))
            .and_then(|at| self.bytes.get(at..))
            .filter(|p| p.len() >= PAGE_HEADER)
            .with_context(|| format!("page {id} is outside the database"))
    }

    /// Calls `each` with every entry under the page `page`, in order.
    fn walk(
        &self,
        page: &'a [u8],
        depth: usize,
        each: &mut dyn FnMut(Entry<'a>) -> Result<()>,
    ) -> Result<()> {
        // A tree this deep is a loop in a broken file.
        if depth > 32 {
            bail!("the database's tree doesn't end");
        }
        let flags = u16_at(page, 8)?;
        let count = u16_at(page, 10)? as usize;
        for i in 0..count {
            let at = PAGE_HEADER + i * 16;
            if flags & LEAF != 0 {
                let kind = u32_at(page, at)?;
                let key = at + u32_at(page, at + 4)? as usize;
                let value = key + u32_at(page, at + 8)? as usize;
                let end = value + u32_at(page, at + 12)? as usize;
                each((
                    kind & BUCKET != 0,
                    page.get(key..value).context("a key is cut off")?,
                    page.get(value..end).context("a value is cut off")?,
                ))?;
            } else if flags & BRANCH != 0 {
                let child = self.page(u64_at(page, at + 8)?)?;
                self.walk(child, depth + 1, each)?;
            } else {
                bail!("a page of the tree is of kind {flags:#x}");
            }
        }
        Ok(())
    }
}

/// The live root of the database: the newer of its two meta pages.
fn root(bytes: &[u8]) -> Result<(usize, u64)> {
    let meta = |at: usize| -> Option<(u64, usize, u64)> {
        let page = bytes.get(at..)?;
        if u16_at(page, 8).ok()? & META == 0 {
            return None;
        }
        let m = page.get(PAGE_HEADER..PAGE_HEADER + 64)?;
        let sum = m[..56].iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
        });
        if u32_at(m, 0).ok()? != MAGIC || u64_at(m, 56).ok()? != sum {
            return None;
        }
        let size = u32_at(m, 8).ok()? as usize;
        Some((u64_at(m, 48).ok()?, size, u64_at(m, 16).ok()?))
    };
    // The second one is a page in; its size is the first one's to say, or
    // a usual one's when the first is broken.
    let first = meta(0);
    let sizes = match first {
        Some((_, size, _)) => vec![size],
        None => vec![4096, 8192, 16384, 65536],
    };
    first
        .into_iter()
        .chain(sizes.into_iter().filter_map(meta))
        .max()
        .map(|(_, size, root)| (size, root))
        .context("this isn't an etcd database, or it's damaged")
}

/// The value of each key this reads, as last written.
fn latest(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    let (page_size, root) = root(bytes)?;
    let db = Db { bytes, page_size };
    let mut keys: Option<&[u8]> = None;
    db.walk(db.page(root)?, 0, &mut |(bucket, key, value)| {
        if bucket && key == b"key" {
            keys = Some(value);
        }
        Ok(())
    })?;
    let bucket = keys.context("the database has no etcd keys")?;
    // A small bucket is in its parent's page, after its header.
    let page = match u64_at(bucket, 0)? {
        0 => bucket.get(PAGE_HEADER..).context("a bucket is cut off")?,
        id => db.page(id)?,
    };
    let mut found = BTreeMap::new();
    // Revisions are in order, so a key's last one stays.
    db.walk(page, 0, &mut |(_, revision, value)| {
        let mut key = "";
        let mut held: &[u8] = &[];
        fields(value, |n, v| {
            match (n, v) {
                (1, Wire::Bytes(b)) => key = std::str::from_utf8(b).unwrap_or_default(),
                (5, Wire::Bytes(b)) => held = b,
                _ => {}
            }
            Ok(())
        })?;
        let wanted = [NAMESPACES, NODES, CONFIGMAPS, SECRETS]
            .iter()
            .any(|p| key.starts_with(p));
        if !wanted {
            return Ok(());
        }
        // `<revision>_<sub>`, with a `t` after it for a deletion.
        if revision.len() > 17 && revision.last() == Some(&b't') {
            found.remove(key);
        } else if key.starts_with(SECRETS) {
            found.insert(key.to_string(), Vec::new());
        } else {
            found.insert(key.to_string(), held.to_vec());
        }
        Ok(())
    })?;
    Ok(found)
}

fn contents(objects: &BTreeMap<String, Vec<u8>>) -> Result<Contents> {
    let mut out = Contents::default();
    for (key, value) in objects {
        if let Some(name) = key.strip_prefix(SECRETS) {
            out.secrets.insert(name.to_string());
            continue;
        }
        let object = object(value).with_context(|| format!("reading {key}"))?;
        if let Some(name) = key.strip_prefix(NAMESPACES) {
            if name == "kube-system" {
                out.cluster_id = text(at(object, &[1, 5])?);
            }
            out.namespaces.push(name.to_string());
        } else if let Some(name) = key.strip_prefix(CONFIGMAPS) {
            out.configmaps.insert(name.to_string(), map(object, 2)?);
        } else if let Some(name) = key.strip_prefix(NODES) {
            out.nodes
                .push(node(name, object).with_context(|| format!("reading {key}"))?);
        }
    }
    if out.cluster_id.is_empty() {
        bail!("the snapshot has no kube-system namespace, so it's no cluster's");
    }
    Ok(out)
}

// Field numbers: k8s.io/api/core/v1/generated.proto.
fn node(name: &str, object: &[u8]) -> Result<Node> {
    let status = at(object, &[3])?;
    let mut addresses = Vec::new();
    fields(status, |n, v| {
        if let (5, Wire::Bytes(address)) = (n, v)
            && matches!(at(address, &[1])?, b"InternalIP" | b"ExternalIP")
        {
            addresses.push(text(at(address, &[2])?));
        }
        Ok(())
    })?;
    addresses.dedup();
    Ok(Node {
        name: name.to_string(),
        labels: map(at(object, &[1])?, 11)?,
        addresses,
        version: text(at(status, &[7, 7])?),
    })
}

/// The object in what Kubernetes stores: `k8s\0`, then a
/// `runtime.Unknown` with the object's bytes in field 2.
fn object(stored: &[u8]) -> Result<&[u8]> {
    let unknown = stored
        .strip_prefix(b"k8s\0")
        .context("it isn't stored as protobuf")?;
    at(unknown, &[2])
}

enum Wire<'a> {
    Bytes(&'a [u8]),
    Other,
}

fn varint(b: &mut &[u8]) -> Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (first, rest) = b.split_first().context("a number is cut off")?;
        *b = rest;
        value |= u64::from(first & 0x7f) << shift;
        if first & 0x80 == 0 {
            return Ok(value);
        }
    }
    bail!("a number doesn't end")
}

/// Calls `each` with every field of a protobuf message, by number.
fn fields<'a>(
    mut message: &'a [u8],
    mut each: impl FnMut(u64, Wire<'a>) -> Result<()>,
) -> Result<()> {
    while !message.is_empty() {
        let tag = varint(&mut message)?;
        let skip = match tag & 7 {
            0 => {
                varint(&mut message)?;
                each(tag >> 3, Wire::Other)?;
                continue;
            }
            1 => 8,
            2 => usize::try_from(varint(&mut message)?)?,
            5 => 4,
            other => bail!("a field of wire type {other}"),
        };
        if message.len() < skip {
            bail!("a field is cut off");
        }
        let (value, rest) = message.split_at(skip);
        message = rest;
        each(
            tag >> 3,
            if tag & 7 == 2 {
                Wire::Bytes(value)
            } else {
                Wire::Other
            },
        )?;
    }
    Ok(())
}

/// The bytes at a path of fields, empty when one isn't there.
fn at<'a>(message: &'a [u8], path: &[u64]) -> Result<&'a [u8]> {
    let mut here = message;
    for wanted in path {
        let mut found: &[u8] = &[];
        fields(here, |n, v| {
            if let Wire::Bytes(b) = v
                && n == *wanted
            {
                found = b;
            }
            Ok(())
        })?;
        here = found;
    }
    Ok(here)
}

/// A `map<string, string>` in field `number`.
fn map(message: &[u8], number: u64) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    fields(message, |n, v| {
        if let Wire::Bytes(entry) = v
            && n == number
        {
            out.insert(text(at(entry, &[1])?), text(at(entry, &[2])?));
        }
        Ok(())
    })?;
    Ok(out)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    const PAGE: usize = 4096;

    /// A protobuf field holding bytes.
    fn field(number: u64, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for mut n in [number << 3 | 2, value.len() as u64] {
            while n >= 0x80 {
                out.push(n as u8 | 0x80);
                n >>= 7;
            }
            out.push(n as u8);
        }
        out.extend(value);
        out
    }

    fn entry(number: u64, key: &str, value: &str) -> Vec<u8> {
        field(
            number,
            &[field(1, key.as_bytes()), field(2, value.as_bytes())].concat(),
        )
    }

    fn stored(object: &[u8]) -> Vec<u8> {
        [b"k8s\0".to_vec(), field(1, b"type"), field(2, object)].concat()
    }

    fn namespace(uid: &str) -> Vec<u8> {
        stored(&field(1, &field(5, uid.as_bytes())))
    }

    pub fn a_node(controller: bool, ip: &str, version: &str) -> Vec<u8> {
        let mut meta = entry(11, "uzcode.ai/provider", "hetzner");
        if controller {
            meta.extend(entry(11, "node-role.kubernetes.io/control-plane", "true"));
        }
        let status = [
            // A condition, which isn't read.
            field(4, b"\x0a\x05Ready"),
            field(
                5,
                &[field(1, b"InternalIP"), field(2, ip.as_bytes())].concat(),
            ),
            field(5, &[field(1, b"Hostname"), field(2, b"cp")].concat()),
            field(7, &field(7, version.as_bytes())),
        ]
        .concat();
        stored(&[field(1, &meta), field(3, &status)].concat())
    }

    /// A page of entries, each a kind, a key and a value.
    fn leaf(entries: &[(u32, Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut page = vec![0u8; 8];
        page.extend(LEAF.to_le_bytes());
        page.extend((entries.len() as u16).to_le_bytes());
        page.extend(0u32.to_le_bytes());
        let mut data: Vec<u8> = Vec::new();
        for (i, (kind, key, value)) in entries.iter().enumerate() {
            let pos = (entries.len() - i) * 16 + data.len();
            page.extend(kind.to_le_bytes());
            page.extend((pos as u32).to_le_bytes());
            page.extend((key.len() as u32).to_le_bytes());
            page.extend((value.len() as u32).to_le_bytes());
            data.extend(key);
            data.extend(value);
        }
        page.extend(data);
        page
    }

    fn meta(root: u64, txid: u64) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend(MAGIC.to_le_bytes());
        m.extend(2u32.to_le_bytes());
        m.extend((PAGE as u32).to_le_bytes());
        m.extend(0u32.to_le_bytes());
        m.extend(root.to_le_bytes());
        m.extend([0u8; 8 + 8 + 8]);
        m.extend(txid.to_le_bytes());
        let sum = m.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
        });
        m.extend(sum.to_le_bytes());
        let mut page = vec![0u8; 8];
        page.extend(META.to_le_bytes());
        page.extend([0u8; 6]);
        page.extend(m);
        page
    }

    /// etcd's database with `writes` in it, in order; no value is a
    /// deletion. The `key` bucket is two leaves under a branch.
    pub fn database(writes: &[(&str, Option<Vec<u8>>)]) -> Vec<u8> {
        let revisions: Vec<(u32, Vec<u8>, Vec<u8>)> = writes
            .iter()
            .enumerate()
            .map(|(i, (key, value))| {
                let mut revision = (i as u64 + 1).to_be_bytes().to_vec();
                revision.push(b'_');
                revision.extend(0u64.to_be_bytes());
                if value.is_none() {
                    revision.push(b't');
                }
                let mut kv = field(1, key.as_bytes());
                kv.extend([0x10, 0x01]);
                if let Some(value) = value {
                    kv.extend(field(5, value));
                }
                (0, revision, kv)
            })
            .collect();
        let (one, two) = revisions.split_at(revisions.len() / 2);
        let mut branch = vec![0u8; 8];
        branch.extend(BRANCH.to_le_bytes());
        branch.extend(2u16.to_le_bytes());
        branch.extend([0u8; 4]);
        for id in [4u64, 5] {
            branch.extend([0u8; 8]);
            branch.extend(id.to_le_bytes());
        }
        let mut bucket = 3u64.to_le_bytes().to_vec();
        bucket.extend([0u8; 8]);
        let pages = [
            // The older root is a page that isn't one.
            meta(0, 6),
            meta(2, 7),
            leaf(&[
                (0, b"auth".to_vec(), vec![]),
                (BUCKET, b"key".to_vec(), bucket),
            ]),
            branch,
            leaf(one),
            leaf(two),
        ];
        let mut db = Vec::new();
        for mut page in pages {
            assert!(page.len() <= PAGE, "too much for one page");
            page.resize(PAGE, 0);
            db.extend(page);
        }
        db
    }

    fn a_cluster() -> Vec<u8> {
        database(&[
            ("/registry/namespaces/kube-system", Some(namespace("uid-1"))),
            ("/registry/namespaces/gone", Some(namespace("uid-2"))),
            (
                "/registry/minions/cp-1",
                Some(a_node(true, "192.0.2.1", "v1.35.0+k3s1")),
            ),
            (
                "/registry/configmaps/uz-autoscaler/node-groups",
                Some(stored(&entry(2, "groups.json", "{}"))),
            ),
            (
                "/registry/secrets/mail/dkim",
                Some(b"k8s:enc:aescbc".to_vec()),
            ),
            (
                "/registry/minions/cp-1",
                Some(a_node(true, "192.0.2.1", "v1.36.5+k3s1")),
            ),
            (
                "/registry/minions/w-1",
                Some(a_node(false, "192.0.2.4", "v1.36.5+k3s1")),
            ),
            ("/registry/namespaces/gone", None),
            ("/registry/pods/mail/stalwart", Some(b"not read".to_vec())),
        ])
    }

    fn zipped(data: &[u8]) -> Vec<u8> {
        let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(data).unwrap();
        let mut out = b"PK\x03\x04\x14\0\x08\0\x08\0".to_vec();
        out.extend([0u8; 16]);
        out.extend([4, 0, 2, 0]);
        out.extend(b"snap\0\0");
        out.extend(z.finish().unwrap());
        out.extend(b"PK\x07\x08 and the directory");
        out
    }

    #[test]
    fn a_snapshot_says_which_cluster_it_is() {
        let c = read(&a_cluster()).unwrap();
        assert_eq!(c.cluster_id, "uid-1");
        // Deleted since, and written again since.
        assert_eq!(c.namespaces, ["kube-system"]);
        let names: Vec<(&str, bool, &str)> = c
            .nodes
            .iter()
            .map(|n| (n.name.as_str(), n.controller(), n.version.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("cp-1", true, "v1.36.5+k3s1"),
                ("w-1", false, "v1.36.5+k3s1")
            ]
        );
        assert_eq!(c.nodes[0].addresses, ["192.0.2.1"]);
        assert_eq!(c.nodes[0].labels["uzcode.ai/provider"], "hetzner");
        assert_eq!(
            c.configmaps["uz-autoscaler/node-groups"]["groups.json"],
            "{}"
        );
        assert!(c.secrets.contains("mail/dkim"));
    }

    #[test]
    fn a_zipped_snapshot_reads_the_same() {
        assert_eq!(
            read(&zipped(&a_cluster())).unwrap(),
            read(&a_cluster()).unwrap()
        );
    }

    #[test]
    fn what_isnt_a_whole_snapshot_is_refused() {
        assert!(read(b"").is_err());
        assert!(read(b"PK\x03\x04").is_err());
        assert!(read(&vec![0u8; 3 * PAGE]).is_err());
        let whole = a_cluster();
        assert!(read(&whole[..4 * PAGE]).is_err());
        // Another product's etcd, or an empty one.
        let other = database(&[("/a", Some(vec![1])), ("/b", Some(vec![2]))]);
        let e = read(&other).unwrap_err().to_string();
        assert!(e.contains("no kube-system"), "{e}");
    }
}
