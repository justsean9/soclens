//! Concurrent Queue synchronization and gated knowledge discovery for all 20 Top-25 connectors.

use crate::commands::connectors::record_sync_batch;
use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::{
    build_cloudflare_connector, build_cortex_xdr_connector, build_crowdstrike_connector,
    build_dfir_iris_connector, build_elastic_security_connector, build_github_security_connector,
    build_jira_cloud_connector, build_misp_connector, build_ms_defender_xdr_connector,
    build_ms_sentinel_connector, build_okta_connector, build_opencti_connector,
    build_opensearch_siem_connector, build_proofpoint_tap_connector, build_reqwest_transport,
    build_servicenow_connector, build_slack_connector, build_tenable_connector,
    build_wazuh_connector, build_wiz_connector, build_xmatters_connector, dfir_iris_has_creds,
    elastic_has_creds, misp_has_creds, ms_sentinel_has_arm, opensearch_has_creds,
    wazuh_has_indexer,
};
use soclens_connectors::ConnectorError;
use soclens_core::multi_instance::{
    resolve_integration_instances, stamp_alert_instance_provenance, ResolvedIntegrationInstance,
    DEFAULT_INSTANCE_ID,
};
use soclens_core::{AlertQueueItem, ConnectorSettings, ConnectorSyncSourceResult};
use soclens_storage::DbPool;
use std::collections::{HashMap, HashSet};

type SyncSlot = Option<Result<Vec<AlertQueueItem>, ConnectorError>>;

const TOP25_MULTI_INSTANCE_IDS: &[&str] = &[
    "servicenow",
    "xmatters",
    "wazuh",
    "elastic_security",
    "opensearch_siem",
    "misp",
    "opencti",
    "dfir_iris",
    "jira_cloud",
    "okta",
    "cloudflare",
    "github_security",
    "crowdstrike",
    "ms_defender_xdr",
    "ms_sentinel",
    "cortex_xdr",
    "wiz",
    "tenable_vm",
    "proofpoint_tap",
];

fn top25_tenant_meta(integ_id: &str) -> (Option<&'static str>, Option<&'static str>) {
    match integ_id {
        "servicenow" => (Some("company"), Some("servicenow")),
        "elastic_security" => (Some("space_id"), Some("elastic_security")),
        "misp" => (Some("orgc"), Some("misp")),
        "dfir_iris" => (Some("customer"), Some("dfir_iris")),
        "crowdstrike" => (Some("cid"), Some("crowdstrike")),
        "ms_defender_xdr" => (Some("tenant_id"), Some("ms_defender_xdr")),
        "ms_sentinel" => (Some("workspace"), Some("ms_sentinel")),
        "wiz" => (Some("project"), Some("wiz")),
        _ => (None, None),
    }
}

async fn fetch_top25_instance(integ_id: &str, inst: &ResolvedIntegrationInstance) -> SyncSlot {
    let s = &inst.settings;
    let sec = &inst.secrets;
    match integ_id {
        "servicenow" => {
            let c = build_servicenow_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        }
        "xmatters" => {
            let c = build_xmatters_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        }
        "wazuh" => {
            let c = build_wazuh_connector(s, sec);
            let tx = build_reqwest_transport(s, c.config.verify_ssl);
            if wazuh_has_indexer(&c) {
                Some(c.fetch_alerts_with_transport("ws_default", 50, &tx).await)
            } else {
                None
            }
        }
        "elastic_security" => {
            let c = build_elastic_security_connector(s, sec);
            let tx = build_reqwest_transport(s, c.config.verify_ssl);
            if elastic_has_creds(&c) {
                Some(c.fetch_alerts_with_transport("ws_default", 50, &tx).await)
            } else {
                None
            }
        }
        "opensearch_siem" => {
            let c = build_opensearch_siem_connector(s, sec);
            let tx = build_reqwest_transport(s, c.config.verify_ssl);
            if opensearch_has_creds(&c) {
                Some(
                    c.fetch_alerts_with_transport("ws_default", None, 50, &tx)
                        .await,
                )
            } else {
                None
            }
        }
        "misp" => {
            let c = build_misp_connector(s, sec);
            let tx = build_reqwest_transport(s, c.config.verify_ssl);
            if misp_has_creds(&c) {
                Some(
                    c.fetch_recent_events_with_transport("ws_default", 50, &tx)
                        .await,
                )
            } else {
                None
            }
        }
        "opencti" => {
            let c = build_opencti_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        }
        "dfir_iris" => {
            let c = build_dfir_iris_connector(s, sec);
            let tx = build_reqwest_transport(s, c.config.verify_ssl);
            if dfir_iris_has_creds(&c) {
                Some(c.fetch_alerts_with_transport("ws_default", 50, &tx).await)
            } else {
                None
            }
        }
        "jira_cloud" => {
            let c = build_jira_cloud_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_issues("ws_default", 50).await)
            } else {
                None
            }
        }
        "okta" => {
            let c = build_okta_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_security_logs("ws_default", 50).await)
            } else {
                None
            }
        }
        "cloudflare" => {
            let c = build_cloudflare_connector(s, sec);
            if c.config.has_credentials() && !c.config.zone_id.trim().is_empty() {
                Some(c.fetch_security_events("ws_default", 50).await)
            } else {
                None
            }
        }
        "github_security" => {
            let c = build_github_security_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_all_security_alerts("ws_default", 50).await)
            } else {
                None
            }
        }
        "crowdstrike" => {
            let c = build_crowdstrike_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_alerts("ws_default", 50).await)
            } else {
                None
            }
        }
        "ms_defender_xdr" => {
            let c = build_ms_defender_xdr_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        }
        "ms_sentinel" => {
            let c = build_ms_sentinel_connector(s, sec);
            if ms_sentinel_has_arm(&c) {
                Some(c.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        }
        "cortex_xdr" => {
            let c = build_cortex_xdr_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        }
        "wiz" => {
            let c = build_wiz_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_issues("ws_default", 50).await)
            } else {
                None
            }
        }
        "tenable_vm" => {
            let c = build_tenable_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_vulns("ws_default", 50).await)
            } else {
                None
            }
        }
        "proofpoint_tap" => {
            let c = build_proofpoint_tap_connector(s, sec);
            if c.config.has_credentials() {
                Some(c.fetch_siem_alerts("ws_default", 3600).await)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub async fn sync_top25_connectors(
    pool: &DbPool,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    total_synced: &mut usize,
    discovered_set: &mut HashSet<(String, String, String)>,
    sources: &mut Vec<ConnectorSyncSourceResult>,
) {
    let mut set = tokio::task::JoinSet::new();
    let mut order_idx = 0usize;

    for &integ_id in TOP25_MULTI_INSTANCE_IDS {
        for inst in resolve_integration_instances(integ_id, settings, secrets)
            .into_iter()
            .filter(|i| i.enabled)
        {
            let idx = order_idx;
            order_idx += 1;
            set.spawn(async move {
                let res = fetch_top25_instance(integ_id, &inst).await.map(|r| {
                    r.map(|mut items| {
                        for item in &mut items {
                            stamp_alert_instance_provenance(
                                item,
                                integ_id,
                                &inst.instance_id,
                                &inst.instance_name,
                            );
                        }
                        items
                    })
                });
                let src = if inst.instance_id == DEFAULT_INSTANCE_ID {
                    integ_id.to_string()
                } else {
                    format!("{integ_id}:{}", inst.instance_id)
                };
                (idx, integ_id, src, res)
            });
        }
    }

    if connector_not_disabled(settings, "slack_enabled") {
        let sl = build_slack_connector(settings, secrets);
        if sl.config.has_bot_token() && !sl.config.alert_channel_id.trim().is_empty() {
            let idx = order_idx;
            set.spawn(async move {
                let res = Some(sl.fetch_channel_alerts("ws_default", None, 50).await);
                (idx, "slack", "slack".to_string(), res)
            });
        }
    }

    let mut joined = Vec::with_capacity(set.len());
    while let Some(res) = set.join_next().await {
        if let Ok(row) = res {
            joined.push(row);
        }
    }
    joined.sort_by_key(|(idx, _, _, _)| *idx);

    for (_, integ_id, src, res_opt) in joined {
        if let Some(res) = res_opt {
            let (tf, ts) = top25_tenant_meta(integ_id);
            record_sync_batch(
                pool,
                &src,
                tf,
                ts,
                res,
                total_synced,
                discovered_set,
                sources,
            )
            .await;
        }
    }
}
