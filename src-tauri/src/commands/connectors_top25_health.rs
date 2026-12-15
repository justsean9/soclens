//! Top-25 configured provider detection and offline/live health card probing.

use crate::commands::connectors::{health_card, probe_res};
use crate::commands::connectors_extra::{connector_explicitly_enabled, connector_not_disabled};
use crate::commands::connectors_top25::{
    build_cloudflare_connector, build_cortex_xdr_connector, build_crowdstrike_connector,
    build_dfir_iris_connector, build_elastic_security_connector, build_github_security_connector,
    build_jira_cloud_connector, build_misp_connector, build_ms_defender_xdr_connector,
    build_ms_sentinel_connector, build_okta_connector, build_opencti_connector,
    build_opensearch_siem_connector, build_proofpoint_tap_connector, build_reqwest_transport,
    build_servicenow_connector, build_slack_connector, build_tenable_connector,
    build_wazuh_connector, build_wiz_connector, build_xmatters_connector, dfir_iris_has_creds,
    elastic_has_creds, misp_has_creds, ms_sentinel_has_arm, opensearch_has_creds,
    wazuh_has_indexer, wazuh_has_manager,
};
use serde_json::Value;
use soclens_connectors::ConnectorError;
use soclens_core::multi_instance::{
    integration_instance_secret_key, resolve_integration_instances, DEFAULT_INSTANCE_ID,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use std::collections::{HashMap, HashSet};
use std::future::Future;

fn src_of(
    secret_sources: &HashMap<String, String>,
    integ_id: &str,
    instance_id: &str,
    keys: &[&str],
) -> String {
    for k in keys {
        let inst_k = integration_instance_secret_key(integ_id, instance_id, k);
        if let Some(v) = secret_sources.get(&inst_k) {
            if !v.trim().is_empty() {
                return v.clone();
            }
        }
        if instance_id == DEFAULT_INSTANCE_ID {
            if let Some(v) = secret_sources.get(*k) {
                if !v.trim().is_empty() {
                    return v.clone();
                }
            }
        }
    }
    "unset".into()
}

fn instance_has_creds(
    integ_id: &str,
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
) -> bool {
    match integ_id {
        "servicenow" => build_servicenow_connector(s, sec).config.has_credentials(),
        "xmatters" => {
            let xm = build_xmatters_connector(s, sec);
            xm.config.has_credentials() || !xm.config.flow_trigger_url.trim().is_empty()
        }
        "wazuh" => {
            let wz = build_wazuh_connector(s, sec);
            wazuh_has_manager(&wz) || wazuh_has_indexer(&wz)
        }
        "elastic_security" => elastic_has_creds(&build_elastic_security_connector(s, sec)),
        "opensearch_siem" => opensearch_has_creds(&build_opensearch_siem_connector(s, sec)),
        "misp" => misp_has_creds(&build_misp_connector(s, sec)),
        "opencti" => build_opencti_connector(s, sec).config.has_credentials(),
        "dfir_iris" => dfir_iris_has_creds(&build_dfir_iris_connector(s, sec)),
        "jira_cloud" => build_jira_cloud_connector(s, sec).config.has_credentials(),
        "okta" => build_okta_connector(s, sec).config.has_credentials(),
        "cloudflare" => build_cloudflare_connector(s, sec).config.has_credentials(),
        "github_security" => build_github_security_connector(s, sec)
            .config
            .has_credentials(),
        "crowdstrike" => build_crowdstrike_connector(s, sec).config.has_credentials(),
        "ms_defender_xdr" => build_ms_defender_xdr_connector(s, sec)
            .config
            .has_credentials(),
        "ms_sentinel" => ms_sentinel_has_arm(&build_ms_sentinel_connector(s, sec)),
        "cortex_xdr" => build_cortex_xdr_connector(s, sec).config.has_credentials(),
        "wiz" => build_wiz_connector(s, sec).config.has_credentials(),
        "tenable_vm" => build_tenable_connector(s, sec).config.has_credentials(),
        "proofpoint_tap" => build_proofpoint_tap_connector(s, sec)
            .config
            .has_credentials(),
        _ => false,
    }
}

const TOP25_SPECS: &[(&str, &str, &str, &[&str])] = &[
    (
        "servicenow",
        "ServiceNow",
        "servicenow_enabled",
        &["servicenow_client_secret", "servicenow_password"],
    ),
    (
        "xmatters",
        "xMatters",
        "xmatters_enabled",
        &[
            "xmatters_api_secret",
            "xmatters_password",
            "xmatters_flow_trigger_url",
        ],
    ),
    (
        "wazuh",
        "Wazuh",
        "wazuh_enabled",
        &["wazuh_manager_password", "wazuh_indexer_password"],
    ),
    (
        "elastic_security",
        "Elastic Security",
        "elastic_enabled",
        &["elastic_api_key", "elastic_password"],
    ),
    (
        "opensearch_siem",
        "OpenSearch Security Analytics",
        "opensearch_enabled",
        &["opensearch_api_token", "opensearch_password"],
    ),
    ("misp", "MISP", "misp_enabled", &["misp_api_key"]),
    (
        "opencti",
        "OpenCTI",
        "opencti_enabled",
        &["opencti_api_token"],
    ),
    (
        "dfir_iris",
        "DFIR-IRIS",
        "dfir_iris_enabled",
        &["dfir_iris_api_key"],
    ),
    (
        "jira_cloud",
        "Jira Cloud",
        "jira_enabled",
        &["jira_api_token"],
    ),
    ("okta", "Okta", "okta_enabled", &["okta_api_token"]),
    (
        "cloudflare",
        "Cloudflare",
        "cloudflare_enabled",
        &["cloudflare_api_token"],
    ),
    (
        "github_security",
        "GitHub Security",
        "github_enabled",
        &["github_token"],
    ),
    (
        "crowdstrike",
        "CrowdStrike Falcon",
        "crowdstrike_enabled",
        &["crowdstrike_client_secret"],
    ),
    (
        "ms_defender_xdr",
        "Microsoft Defender XDR",
        "ms_defender_enabled",
        &["ms_defender_client_secret"],
    ),
    (
        "ms_sentinel",
        "Microsoft Sentinel",
        "ms_sentinel_enabled",
        &["ms_sentinel_client_secret"],
    ),
    (
        "cortex_xdr",
        "Cortex XDR",
        "cortex_xdr_enabled",
        &["cortex_xdr_api_key"],
    ),
    ("wiz", "Wiz", "wiz_enabled", &["wiz_client_secret"]),
    (
        "tenable_vm",
        "Tenable VM",
        "tenable_enabled",
        &["tenable_secret_key", "tenable_access_key"],
    ),
    (
        "proofpoint_tap",
        "Proofpoint TAP",
        "proofpoint_tap_enabled",
        &["proofpoint_tap_secret"],
    ),
];

pub fn configured_top25_provider_ids(
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
) -> HashSet<String> {
    let mut out = HashSet::new();
    for &(id, _, _, _) in TOP25_SPECS {
        if resolve_integration_instances(id, s, sec)
            .into_iter()
            .any(|inst| inst.enabled && instance_has_creds(id, &inst.settings, &inst.secrets))
        {
            out.insert(id.to_string());
        }
    }
    let sl = build_slack_connector(s, sec);
    if (sl.config.has_bot_token() || sl.config.has_webhook())
        && connector_not_disabled(s, "slack_enabled")
    {
        out.insert("slack".to_string());
    }
    out
}

fn instance_detail_and_probe(
    integ_id: &str,
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
) -> (String, impl Future<Output = Result<String, ConnectorError>>) {
    let snow = build_servicenow_connector(s, sec);
    let xm = build_xmatters_connector(s, sec);
    let wz = build_wazuh_connector(s, sec);
    let el = build_elastic_security_connector(s, sec);
    let os = build_opensearch_siem_connector(s, sec);
    let misp = build_misp_connector(s, sec);
    let octi = build_opencti_connector(s, sec);
    let iris = build_dfir_iris_connector(s, sec);
    let jira = build_jira_cloud_connector(s, sec);
    let okta = build_okta_connector(s, sec);
    let cf = build_cloudflare_connector(s, sec);
    let gh = build_github_security_connector(s, sec);
    let cs = build_crowdstrike_connector(s, sec);
    let mde = build_ms_defender_xdr_connector(s, sec);
    let sen = build_ms_sentinel_connector(s, sec);
    let cx = build_cortex_xdr_connector(s, sec);
    let wiz = build_wiz_connector(s, sec);
    let ten = build_tenable_connector(s, sec);
    let pp = build_proofpoint_tap_connector(s, sec);

    let detail = match integ_id {
        "servicenow" => snow.config.instance_url.clone(),
        "xmatters" => {
            if xm.config.has_credentials() {
                xm.config.base_url.clone()
            } else {
                "Flow Designer trigger configured".into()
            }
        }
        "wazuh" => {
            if wazuh_has_manager(&wz) {
                wz.config.manager_url.clone()
            } else {
                wz.config.indexer_url.clone()
            }
        }
        "elastic_security" => {
            if !el.config.kibana_url.is_empty() {
                el.config.kibana_url.clone()
            } else {
                el.config.es_url.clone()
            }
        }
        "opensearch_siem" => os.config.url.clone(),
        "misp" => misp.config.base_url.clone(),
        "opencti" => octi.config.base_url.clone(),
        "dfir_iris" => iris.config.base_url.clone(),
        "jira_cloud" => jira.config.base_url.clone(),
        "okta" => okta.config.domain_url.clone(),
        "cloudflare" => cf.config.api_base_url.clone(),
        "github_security" => format!("{}/{}", gh.config.owner, gh.config.repo),
        "crowdstrike" => cs.config.resolved_base_url(),
        "ms_defender_xdr" => mde.config.resolved_graph_base_url(),
        "ms_sentinel" => sen.config.workspace_name.clone(),
        "cortex_xdr" => cx.config.resolved_base_url(),
        "wiz" => wiz.config.api_url.clone(),
        "tenable_vm" => ten.config.resolved_base_url(),
        "proofpoint_tap" => pp.config.resolved_base_url(),
        _ => String::new(),
    };

    let s_clone = s.clone();
    let id_owned = integ_id.to_string();
    let fut = async move {
        match id_owned.as_str() {
            "servicenow" => snow.check_connection().await,
            "xmatters" => {
                if xm.config.has_credentials() {
                    xm.check_connection().await
                } else {
                    Ok("xMatters Flow trigger configured (write-only)".into())
                }
            }
            "wazuh" => {
                let tx = build_reqwest_transport(&s_clone, wz.config.verify_ssl);
                if wazuh_has_manager(&wz) {
                    wz.check_connection_with_transport(&tx).await
                } else {
                    let n = wz
                        .fetch_alerts_with_transport("ws_default", 1, &tx)
                        .await?
                        .len();
                    Ok(format!("Wazuh Indexer connected ({n} sample alert(s))"))
                }
            }
            "elastic_security" => {
                let tx = build_reqwest_transport(&s_clone, el.config.verify_ssl);
                el.check_connection_with_transport(&tx).await
            }
            "opensearch_siem" => {
                let tx = build_reqwest_transport(&s_clone, os.config.verify_ssl);
                os.check_connection_with_transport(&tx).await
            }
            "misp" => {
                let tx = build_reqwest_transport(&s_clone, misp.config.verify_ssl);
                misp.check_connection_with_transport(&tx).await
            }
            "opencti" => octi.check_connection().await,
            "dfir_iris" => {
                let tx = build_reqwest_transport(&s_clone, iris.config.verify_ssl);
                iris.check_connection_with_transport(&tx).await
            }
            "jira_cloud" => jira.check_connection().await,
            "okta" => okta.check_connection().await,
            "cloudflare" => cf.check_connection().await,
            "github_security" => gh.check_connection().await,
            "crowdstrike" => cs.check_connection().await,
            "ms_defender_xdr" => mde.check_connection().await,
            "ms_sentinel" => sen.check_connection().await,
            "cortex_xdr" => cx.check_connection().await,
            "wiz" => wiz.check_connection().await,
            "tenable_vm" => ten.check_connection().await,
            "proofpoint_tap" => pp.check_connection().await,
            _ => Err(ConnectorError::NotConfigured("Unknown integration".into())),
        }
    };
    (detail, fut)
}

pub async fn append_top25_health_cards(
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
    srcs: &HashMap<String, String>,
    live: bool,
    cards: &mut Vec<Value>,
) {
    for &(id, label, en_key, src_keys) in TOP25_SPECS {
        let instances = resolve_integration_instances(id, s, sec);
        if instances.is_empty() {
            if connector_explicitly_enabled(s, en_key) {
                cards.push(health_card(
                    id,
                    label,
                    false,
                    false,
                    "unconfigured",
                    format!("{label} credentials unset or disabled"),
                    String::new(),
                    src_of(srcs, id, DEFAULT_INSTANCE_ID, src_keys),
                ));
            }
            continue;
        }
        for inst in instances {
            let has_creds = instance_has_creds(id, &inst.settings, &inst.secrets);
            let is_cfg = has_creds && inst.enabled;
            let (detail, probe) = instance_detail_and_probe(id, &inst.settings, &inst.secrets);
            let (ok, st, dt, er) = if !is_cfg {
                (
                    false,
                    if inst.enabled {
                        "unconfigured"
                    } else {
                        "disabled"
                    },
                    format!("{label} credentials unset or disabled"),
                    String::new(),
                )
            } else if !live {
                (true, "configured", redact_secrets(&detail), String::new())
            } else {
                probe_res(probe.await)
            };
            let is_def = inst.instance_id == DEFAULT_INSTANCE_ID;
            let card_id = if is_def {
                id.to_string()
            } else {
                format!("{id}:{}", inst.instance_id)
            };
            let card_label = if is_def {
                label.to_string()
            } else {
                format!("{label} · {}", inst.instance_name)
            };
            let src = src_of(srcs, id, &inst.instance_id, src_keys);
            cards.push(health_card(
                &card_id,
                &card_label,
                is_cfg,
                ok,
                st,
                dt,
                er,
                src,
            ));
        }
    }

    let sl = build_slack_connector(s, sec);
    let (sl_b, sl_w) = (sl.config.has_bot_token(), sl.config.has_webhook());
    let sl_cfg = (sl_b || sl_w) && connector_not_disabled(s, "slack_enabled");
    if sl_b || sl_w || connector_explicitly_enabled(s, "slack_enabled") {
        let sl_mode = sl.config.effective_delivery_mode();
        let sl_dt = match sl_mode {
            soclens_connectors::slack::SlackDeliveryMode::BotApi if sl_b => {
                sl.config.api_base_url.clone()
            }
            _ if sl_w => "Incoming Webhook configured".into(),
            _ if sl_b => sl.config.api_base_url.clone(),
            _ => "Not configured".into(),
        };
        let (ok, st, dt, er) = if !sl_cfg {
            (
                false,
                "unconfigured",
                "Slack credentials unset or disabled".into(),
                String::new(),
            )
        } else if !live {
            (true, "configured", redact_secrets(&sl_dt), String::new())
        } else if sl_mode == soclens_connectors::slack::SlackDeliveryMode::BotApi && sl_b {
            probe_res(
                async {
                    let mut msg = sl.check_connection().await?;
                    if sl_w {
                        msg.push_str(" (Incoming Webhook fallback ready)");
                    }
                    Ok(msg)
                }
                .await,
            )
        } else if sl_w {
            let msg = if sl_b {
                "Slack Incoming Webhook configured (Bot API alternative ready)"
            } else {
                "Slack Incoming Webhook configured (one-way outbound)"
            };
            (true, "healthy", msg.into(), String::new())
        } else {
            probe_res(sl.check_connection().await)
        };
        let src = src_of(
            srcs,
            "slack",
            DEFAULT_INSTANCE_ID,
            &["slack_webhook_url", "slack_bot_token"],
        );
        cards.push(health_card("slack", "Slack", sl_cfg, ok, st, dt, er, src));
    }
}
