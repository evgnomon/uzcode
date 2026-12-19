// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! How fresh etcd's snapshots outside the cluster are (#103): k3s keeps an
//! `ETCDSnapshotFile` for each snapshot in the bucket, and the newest one's
//! time goes on `/metrics` as `uz_etcd_snapshot_newest_timestamp_seconds`,
//! which obs alerts on when it's over two hours old. Both copies look, the
//! Lease holder or not: it's only reading.

use crate::metrics::Metrics;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

/// How often to look.
const EVERY: Duration = Duration::from_secs(300);

pub const METRIC: &str = "uz_etcd_snapshot_newest_timestamp_seconds";

/// When the newest snapshot in the bucket was taken, in seconds since the
/// epoch, from `GET /apis/k3s.cattle.io/v1/etcdsnapshotfiles`; `None` when
/// the bucket has none (snapshots outside the cluster not set up).
pub fn newest_in_bucket(list: &Value) -> Option<i64> {
    list["items"]
        .as_array()?
        .iter()
        .filter(|f| f["spec"]["s3"].is_object())
        .filter(|f| f["status"]["readyToUse"].as_bool() != Some(false))
        .filter_map(|f| {
            let at = f["status"]["creationTime"].as_str()?;
            chrono::DateTime::parse_from_rfc3339(at)
                .ok()
                .map(|t| t.timestamp())
        })
        .max()
}

/// Looks every [`EVERY`] for as long as the autoscaler runs.
pub async fn watch(client: kube::Client, metrics: Arc<Metrics>) {
    let mut said = String::new();
    loop {
        let read = async {
            let request =
                http::Request::get("/apis/k3s.cattle.io/v1/etcdsnapshotfiles").body(Vec::new())?;
            let list: Value = client.request(request).await?;
            anyhow::Ok(list)
        };
        match read.await {
            Ok(list) => {
                if let Some(at) = newest_in_bucket(&list) {
                    metrics.set(METRIC, &[], at as f64);
                }
                said.clear();
            }
            Err(e) => {
                let e = format!("{e:#}");
                if e != said {
                    eprintln!("uzcode-autoscaler: can't see etcd's snapshots ({e})");
                    said = e;
                }
            }
        }
        tokio::time::sleep(EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_newest_in_the_bucket_counts_not_the_local_ones() {
        let file = |s3: bool, at: &str, ready: bool| {
            let mut f = json!({
                "spec": {"nodeName": "cp-1"},
                "status": {"creationTime": at, "readyToUse": ready},
            });
            if s3 {
                f["spec"]["s3"] = json!({"bucket": "core-etcd"});
            }
            f
        };
        let list = json!({"items": [
            file(true, "2026-12-20T10:00:00Z", true),
            file(false, "2026-12-20T12:00:00Z", true),
            file(true, "2026-12-20T11:00:00Z", true),
            file(true, "2026-12-20T11:30:00Z", false),
        ]});
        let want = chrono::DateTime::parse_from_rfc3339("2026-12-20T11:00:00Z")
            .unwrap()
            .timestamp();
        assert_eq!(newest_in_bucket(&list), Some(want));
        assert_eq!(
            newest_in_bucket(&json!({"items": [file(false, "2026-12-20T12:00:00Z", true)]})),
            None
        );
    }
}
