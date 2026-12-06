//! Concurrent Queue synchronization and gated knowledge discovery for all 20 Top-25 connectors.

use crate::commands::connectors::{record_discovery, record_sync_batch};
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
use soclens_ai::learning::can_run_background_env_scan;
use soclens_connectors::ConnectorError;
use soclens_core::{AIPolicyConfig, AlertQueueItem, ConnectorSettings, ConnectorSyncSourceResult};
use soclens_storage::DbPool;
use std::collections::{HashMap, HashSet};

type SyncSlot = Option<Result<Vec<AlertQueueItem>, ConnectorError>>;

pub async fn sync_top25_connectors(
    pool: &DbPool,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    total_synced: &mut usize,
    discovered_set: &mut HashSet<(String, String, String)>,
    sources: &mut Vec<ConnectorSyncSourceResult>,
) {
    let on = |k: &str| connector_not_disabled(settings, k);
    let snow = build_servicenow_connector(settings, secrets);
    let xm = build_xmatters_connector(settings, secrets);
    let sl = build_slack_connector(settings, secrets);
    let wz = build_wazuh_connector(settings, secrets);
    let el = build_elastic_security_connector(settings, secrets);
    let os = build_opensearch_siem_connector(settings, secrets);
    let misp = build_misp_connector(settings, secrets);
    let octi = build_opencti_connector(settings, secrets);
    let iris = build_dfir_iris_connector(settings, secrets);
    let jira = build_jira_cloud_connector(settings, secrets);
    let okta = build_okta_connector(settings, secrets);
    let cf = build_cloudflare_connector(settings, secrets);
    let gh = build_github_security_connector(settings, secrets);
    let cs = build_crowdstrike_connector(settings, secrets);
    let mde = build_ms_defender_xdr_connector(settings, secrets);
    let sen = build_ms_sentinel_connector(settings, secrets);
    let cx = build_cortex_xdr_connector(settings, secrets);
    let wiz = build_wiz_connector(settings, secrets);
    let ten = build_tenable_connector(settings, secrets);
    let pp = build_proofpoint_tap_connector(settings, secrets);

    let wz_tx = build_reqwest_transport(settings, wz.config.verify_ssl);
    let el_tx = build_reqwest_transport(settings, el.config.verify_ssl);
    let os_tx = build_reqwest_transport(settings, os.config.verify_ssl);
    let misp_tx = build_reqwest_transport(settings, misp.config.verify_ssl);
    let iris_tx = build_reqwest_transport(settings, iris.config.verify_ssl);

    let (r_snow, r_xm, r_sl, r_wz, r_el, r_os, r_misp, r_octi, r_iris, r_jira): (
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
    ) = tokio::join!(
        async {
            if snow.config.has_credentials() && on("servicenow_enabled") {
                Some(snow.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if xm.config.has_credentials() && on("xmatters_enabled") {
                Some(xm.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if sl.config.has_bot_token()
                && !sl.config.alert_channel_id.trim().is_empty()
                && on("slack_enabled")
            {
                Some(sl.fetch_channel_alerts("ws_default", None, 50).await)
            } else {
                None
            }
        },
        async {
            if wazuh_has_indexer(&wz) && on("wazuh_enabled") {
                Some(
                    wz.fetch_alerts_with_transport("ws_default", 50, &wz_tx)
                        .await,
                )
            } else {
                None
            }
        },
        async {
            if elastic_has_creds(&el) && on("elastic_enabled") {
                Some(
                    el.fetch_alerts_with_transport("ws_default", 50, &el_tx)
                        .await,
                )
            } else {
                None
            }
        },
        async {
            if opensearch_has_creds(&os) && on("opensearch_enabled") {
                Some(
                    os.fetch_alerts_with_transport("ws_default", None, 50, &os_tx)
                        .await,
                )
            } else {
                None
            }
        },
        async {
            if misp_has_creds(&misp) && on("misp_enabled") {
                Some(
                    misp.fetch_recent_events_with_transport("ws_default", 50, &misp_tx)
                        .await,
                )
            } else {
                None
            }
        },
        async {
            if octi.config.has_credentials() && on("opencti_enabled") {
                Some(octi.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if dfir_iris_has_creds(&iris) && on("dfir_iris_enabled") {
                Some(
                    iris.fetch_alerts_with_transport("ws_default", 50, &iris_tx)
                        .await,
                )
            } else {
                None
            }
        },
        async {
            if jira.config.has_credentials() && on("jira_enabled") {
                Some(jira.fetch_issues("ws_default", 50).await)
            } else {
                None
            }
        },
    );

    let (r_okta, r_cf, r_gh, r_cs, r_mde, r_sen, r_cx, r_wiz, r_ten, r_pp): (
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
        SyncSlot,
    ) = tokio::join!(
        async {
            if okta.config.has_credentials() && on("okta_enabled") {
                Some(okta.fetch_security_logs("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if cf.config.has_credentials()
                && !cf.config.zone_id.trim().is_empty()
                && on("cloudflare_enabled")
            {
                Some(cf.fetch_security_events("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if gh.config.has_credentials() && on("github_enabled") {
                Some(gh.fetch_all_security_alerts("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if cs.config.has_credentials() && on("crowdstrike_enabled") {
                Some(cs.fetch_alerts("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if mde.config.has_credentials() && on("ms_defender_enabled") {
                Some(mde.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if ms_sentinel_has_arm(&sen) && on("ms_sentinel_enabled") {
                Some(sen.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if cx.config.has_credentials() && on("cortex_xdr_enabled") {
                Some(cx.fetch_incidents("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if wiz.config.has_credentials() && on("wiz_enabled") {
                Some(wiz.fetch_issues("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if ten.config.has_credentials() && on("tenable_enabled") {
                Some(ten.fetch_vulns("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if pp.config.has_credentials() && on("proofpoint_tap_enabled") {
                Some(pp.fetch_siem_alerts("ws_default", 3600).await)
            } else {
                None
            }
        },
    );

    let batches: [(&str, Option<&str>, Option<&str>, SyncSlot); 20] = [
        ("servicenow", Some("company"), Some("servicenow"), r_snow),
        ("xmatters", None, None, r_xm),
        ("slack", None, None, r_sl),
        ("wazuh", None, None, r_wz),
        (
            "elastic_security",
            Some("space_id"),
            Some("elastic_security"),
            r_el,
        ),
        ("opensearch_siem", None, None, r_os),
        ("misp", Some("orgc"), Some("misp"), r_misp),
        ("opencti", None, None, r_octi),
        ("dfir_iris", Some("customer"), Some("dfir_iris"), r_iris),
        ("jira_cloud", None, None, r_jira),
        ("okta", None, None, r_okta),
        ("cloudflare", None, None, r_cf),
        ("github_security", None, None, r_gh),
        ("crowdstrike", Some("cid"), Some("crowdstrike"), r_cs),
        (
            "ms_defender_xdr",
            Some("tenant_id"),
            Some("ms_defender_xdr"),
            r_mde,
        ),
        ("ms_sentinel", Some("workspace"), Some("ms_sentinel"), r_sen),
        ("cortex_xdr", None, None, r_cx),
        ("wiz", Some("project"), Some("wiz"), r_wiz),
        ("tenable_vm", None, None, r_ten),
        ("proofpoint_tap", None, None, r_pp),
    ];
    for (src, tf, ts, res_opt) in batches {
        if let Some(res) = res_opt {
            record_sync_batch(
                pool,
                src,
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

pub async fn run_top25_knowledge_discovery(
    pool: &DbPool,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    policy: &AIPolicyConfig,
    tenants_discovered: &mut usize,
    sources: &mut Vec<ConnectorSyncSourceResult>,
) {
    if can_run_background_env_scan("servicenow", policy) {
        let snow = build_servicenow_connector(settings, secrets);
        if snow.config.has_credentials() && connector_not_disabled(settings, "servicenow_enabled") {
            let res = snow.fetch_incidents("ws_default", 25).await;
            record_discovery(
                pool,
                "servicenow",
                "company",
                "servicenow_scan",
                res,
                tenants_discovered,
                sources,
            )
            .await;
        }
    }
    if can_run_background_env_scan("xmatters", policy) {
        let xm = build_xmatters_connector(settings, secrets);
        if xm.config.has_credentials() && connector_not_disabled(settings, "xmatters_enabled") {
            let res = xm.fetch_incidents("ws_default", 25).await;
            record_discovery(
                pool,
                "xmatters",
                "tenant",
                "xmatters_scan",
                res,
                tenants_discovered,
                sources,
            )
            .await;
        }
    }
    if can_run_background_env_scan("slack", policy) {
        let sl = build_slack_connector(settings, secrets);
        if sl.config.has_bot_token()
            && !sl.config.alert_channel_id.trim().is_empty()
            && connector_not_disabled(settings, "slack_enabled")
        {
            let res = sl.fetch_channel_alerts("ws_default", None, 25).await;
            record_discovery(
                pool,
                "slack",
                "tenant",
                "slack_scan",
                res,
                tenants_discovered,
                sources,
            )
            .await;
        }
    }
}
