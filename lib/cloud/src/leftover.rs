// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Volumes left behind (#18): a Hetzner Volume or UpCloud storage that is
//! attached to no server and that no PersistentVolume names any more.
//!
//! They come from a cluster or node gone before its claims, a server
//! deleted with a volume on it, or a test that didn't get to clean up, and
//! each one costs money until it's deleted. [`judge`] tells them from the
//! volumes that only look idle:
//!
//! - attached to a server: in use;
//! - named by a PersistentVolume (its `spec.csi.volumeHandle`, its name,
//!   or the `pv-name` label Hetzner's CSI driver puts on): a pod that's
//!   only moving detaches its volume for a moment, and a released volume
//!   kept with `Retain` is still someone's;
//! - protected: Hetzner's delete protection, or the label
//!   [`KEEP_LABEL`]`=true` on either provider (UpCloud has no protection
//!   of its own);
//! - not ready (being made, copied or backed up);
//! - younger than [`MIN_AGE_SECS`], or of no known age: a CSI driver makes
//!   the volume first and its PersistentVolume after.
//!
//! What's left is a leftover. `uz vm volumes` lists them and `uz vm
//! volumes clean` deletes them; the autoscaler deletes the ones it has seen
//! left over for [`MIN_AGE_SECS`] in a row.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::Volume;

/// A volume carrying this label with any value but `false` is never a
/// leftover.
pub const KEEP_LABEL: &str = "uzcode-keep";
/// How old a volume must be before it can be a leftover: an hour.
pub const MIN_AGE_SECS: i64 = 3600;
/// The label Hetzner's CSI driver names a volume's PersistentVolume in.
const PV_LABEL: &str = "pv-name";

/// Why a volume stays, or that it's left over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Attached,
    /// A PersistentVolume, by name, still names it.
    Named(String),
    /// Delete protection, or [`KEEP_LABEL`].
    Protected,
    /// The provider's state for it, when that's not ready.
    Busy(String),
    /// Made less than [`MIN_AGE_SECS`] ago, or when isn't known.
    Young,
    Leftover,
}

impl Verdict {
    pub fn is_leftover(&self) -> bool {
        *self == Verdict::Leftover
    }

    /// The verdict in a few words, for a table.
    pub fn says(&self) -> String {
        match self {
            Verdict::Attached => "attached".into(),
            Verdict::Named(pv) => format!("kept: PV {pv} names it"),
            Verdict::Protected => "kept: protected".into(),
            Verdict::Busy(state) => format!("kept: {state}"),
            Verdict::Young => "kept: under an hour old".into(),
            Verdict::Leftover => "leftover".into(),
        }
    }
}

/// What the PersistentVolumes of a `GET /api/v1/persistentvolumes` list
/// (or `kubectl get pv -o json`) name: each one's volume handle and its own
/// name, to the PV's name.
pub fn named_by(pvs: &Value) -> BTreeMap<String, String> {
    let mut named = BTreeMap::new();
    for pv in pvs["items"].as_array().into_iter().flatten() {
        let Some(name) = pv["metadata"]["name"].as_str() else {
            continue;
        };
        named.insert(name.to_string(), name.to_string());
        if let Some(handle) = pv["spec"]["csi"]["volumeHandle"].as_str() {
            named.insert(handle.to_string(), name.to_string());
        }
    }
    named
}

/// How many seconds ago `volume` was made, at `now` (seconds since the
/// epoch); `None` when the provider didn't say.
pub fn age_secs(volume: &Volume, now: i64) -> Option<i64> {
    let created = chrono::DateTime::parse_from_rfc3339(&volume.created).ok()?;
    Some(now - created.timestamp())
}

/// An age as the largest whole unit: `40d`, `5h`, `12m`, `30s`.
pub fn age_text(secs: i64) -> String {
    match secs.max(0) {
        s if s >= 86_400 => format!("{}d", s / 86_400),
        s if s >= 3_600 => format!("{}h", s / 3_600),
        s if s >= 60 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// Whether `volume` is left over, given what the cluster's PVs name
/// ([`named_by`]), at `now` (seconds since the epoch).
pub fn judge(volume: &Volume, named: &BTreeMap<String, String>, now: i64) -> Verdict {
    if !volume.servers.is_empty() {
        return Verdict::Attached;
    }
    let pv = [
        Some(&volume.id),
        Some(&volume.name),
        volume.labels.get(PV_LABEL),
    ]
    .into_iter()
    .flatten()
    .filter(|key| !key.is_empty())
    .find_map(|key| named.get(key));
    if let Some(pv) = pv {
        return Verdict::Named(pv.clone());
    }
    let keep = volume
        .labels
        .get(KEEP_LABEL)
        .is_some_and(|v| !v.eq_ignore_ascii_case("false"));
    if volume.protected || keep {
        return Verdict::Protected;
    }
    if !volume.is_ready() {
        return Verdict::Busy(if volume.state.is_empty() {
            "state unknown".into()
        } else {
            volume.state.clone()
        });
    }
    match age_secs(volume, now) {
        Some(age) if age >= MIN_AGE_SECS => Verdict::Leftover,
        _ => Verdict::Young,
    }
}

/// The labels worth showing: the provider's own (UpCloud's `_os_*`,
/// `_template_uuid`) left out, as `key=value` joined with commas.
pub fn labels_text(volume: &Volume) -> String {
    volume
        .labels
        .iter()
        .filter(|(k, _)| !k.starts_with('_'))
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_798_000_000;

    fn volume(id: &str, name: &str) -> Volume {
        let created = chrono::DateTime::from_timestamp(NOW - 2 * 86_400, 0).unwrap();
        Volume {
            provider: "hetzner".into(),
            id: id.into(),
            name: name.into(),
            size_gb: 10,
            location: "nbg1".into(),
            created: created.to_rfc3339(),
            state: "available".into(),
            ..Volume::default()
        }
    }

    fn pvs() -> BTreeMap<String, String> {
        named_by(&json!({"items": [
            {"metadata": {"name": "pvc-a"}, "spec": {"csi": {"driver": "csi.hetzner.cloud", "volumeHandle": "101"}}},
            {"metadata": {"name": "pvc-local"}, "spec": {"hostPath": {"path": "/x"}}},
            {"metadata": {"name": "pvc-up"}, "spec": {"csi": {"volumeHandle": "01-uuid"}}},
        ]}))
    }

    #[test]
    fn a_volume_a_pv_names_is_kept_however_it_names_it() {
        let named = pvs();
        assert_eq!(
            judge(&volume("101", "x"), &named, NOW),
            Verdict::Named("pvc-a".into())
        );
        assert_eq!(
            judge(&volume("01-uuid", ""), &named, NOW),
            Verdict::Named("pvc-up".into())
        );
        assert_eq!(
            judge(&volume("7", "pvc-a"), &named, NOW),
            Verdict::Named("pvc-a".into())
        );
        let mut labeled = volume("8", "y");
        labeled.labels.insert("pv-name".into(), "pvc-local".into());
        assert_eq!(
            judge(&labeled, &named, NOW),
            Verdict::Named("pvc-local".into())
        );
        assert_eq!(
            judge(&volume("9", "pvc-gone"), &named, NOW),
            Verdict::Leftover
        );
    }

    #[test]
    fn attached_protected_busy_and_young_volumes_stay() {
        let named = pvs();
        let mut attached = volume("9", "z");
        attached.servers = vec!["42".into()];
        assert_eq!(judge(&attached, &named, NOW), Verdict::Attached);
        let mut protected = volume("9", "z");
        protected.protected = true;
        assert_eq!(judge(&protected, &named, NOW), Verdict::Protected);
        let mut kept = volume("9", "z");
        kept.labels.insert(KEEP_LABEL.into(), "true".into());
        assert_eq!(judge(&kept, &named, NOW), Verdict::Protected);
        kept.labels.insert(KEEP_LABEL.into(), "false".into());
        assert_eq!(judge(&kept, &named, NOW), Verdict::Leftover);
        let mut busy = volume("9", "z");
        busy.state = "backuping".into();
        assert_eq!(judge(&busy, &named, NOW), Verdict::Busy("backuping".into()));
        let mut young = volume("9", "z");
        young.created = chrono::DateTime::from_timestamp(NOW - 600, 0)
            .unwrap()
            .to_rfc3339();
        assert_eq!(judge(&young, &named, NOW), Verdict::Young);
        young.created.clear();
        assert_eq!(judge(&young, &named, NOW), Verdict::Young);
    }

    #[test]
    fn ages_read_in_their_largest_unit() {
        assert_eq!(age_text(40 * 86_400 + 5), "40d");
        assert_eq!(age_text(5 * 3_600 + 59), "5h");
        assert_eq!(age_text(720), "12m");
        assert_eq!(age_text(-3), "0s");
        assert_eq!(age_secs(&volume("1", "a"), NOW), Some(2 * 86_400));
    }

    #[test]
    fn the_providers_own_labels_are_left_out() {
        let mut v = volume("1", "a");
        v.labels.insert("_os_type".into(), "debian".into());
        v.labels.insert("pvc-name".into(), "data".into());
        v.labels.insert("pvc-namespace".into(), "rustfs".into());
        assert_eq!(labels_text(&v), "pvc-name=data,pvc-namespace=rustfs");
    }
}
