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
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use std::collections::{HashMap, HashSet};
use std::future::Future;

fn src_of(secret_sources: &HashMap<String, String>, keys: &[&str]) -> String {
    for k in keys {
        if let Some(v) = secret_sources.get(*k) {
            if !v.trim().is_empty() {
                return v.clone();
            }
        }
    }
    "unset".into()
}

pub fn configured_top25_provider_ids(
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut add = |id: &str, ready: bool, en: &str| {
        if ready && connector_not_disabled(s, en) {
            out.insert(id.to_string());
        }
    };
    let snow = build_servicenow_connector(s, sec);
    let xm = build_xmatters_connector(s, sec);
    let sl = build_slack_connector(s, sec);
    let wz = build_wazuh_connector(s, sec);
    let el = build_elastic_security_connector(s, sec);
    let os = build_opensearch_siem_connector(s, sec);
    let ms = build_misp_connector(s, sec);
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

    let xm_ok = xm.config.has_credentials() || !xm.config.flow_trigger_url.trim().is_empty();
    let sl_ok = sl.config.has_bot_token() || sl.config.has_webhook();
    let wz_ok = wazuh_has_manager(&wz) || wazuh_has_indexer(&wz);
    add(
        "servicenow",
        snow.config.has_credentials(),
        "servicenow_enabled",
    );
    add("xmatters", xm_ok, "xmatters_enabled");
    add("slack", sl_ok, "slack_enabled");
    add("wazuh", wz_ok, "wazuh_enabled");
    add(
        "elastic_security",
        elastic_has_creds(&el),
        "elastic_enabled",
    );
    add(
        "opensearch_siem",
        opensearch_has_creds(&os),
        "opensearch_enabled",
    );
    add("misp", misp_has_creds(&ms), "misp_enabled");
    add("opencti", octi.config.has_credentials(), "opencti_enabled");
    add("dfir_iris", dfir_iris_has_creds(&iris), "dfir_iris_enabled");
    add("jira_cloud", jira.config.has_credentials(), "jira_enabled");
    add("okta", okta.config.has_credentials(), "okta_enabled");
    add(
        "cloudflare",
        cf.config.has_credentials(),
        "cloudflare_enabled",
    );
    add(
        "github_security",
        gh.config.has_credentials(),
        "github_enabled",
    );
    add(
        "crowdstrike",
        cs.config.has_credentials(),
        "crowdstrike_enabled",
    );
    add(
        "ms_defender_xdr",
        mde.config.has_credentials(),
        "ms_defender_enabled",
    );
    add(
        "ms_sentinel",
        ms_sentinel_has_arm(&sen),
        "ms_sentinel_enabled",
    );
    add(
        "cortex_xdr",
        cx.config.has_credentials(),
        "cortex_xdr_enabled",
    );
    add("wiz", wiz.config.has_credentials(), "wiz_enabled");
    add(
        "tenable_vm",
        ten.config.has_credentials(),
        "tenable_enabled",
    );
    add(
        "proofpoint_tap",
        pp.config.has_credentials(),
        "proofpoint_tap_enabled",
    );
    out
}

struct HealthCtx<'a> {
    s: &'a ConnectorSettings,
    srcs: &'a HashMap<String, String>,
    live: bool,
    cards: &'a mut Vec<Value>,
}

impl HealthCtx<'_> {
    async fn eval<F>(
        &mut self,
        meta: (&str, &str, &str),
        has_creds: bool,
        detail: String,
        src_keys: &[&str],
        probe: F,
    ) where
        F: Future<Output = Result<String, ConnectorError>>,
    {
        let (id, label, en_key) = meta;
        let is_cfg = has_creds && connector_not_disabled(self.s, en_key);
        if !has_creds && !connector_explicitly_enabled(self.s, en_key) {
            return;
        }
        let (ok, st, dt, er) = if !is_cfg {
            let msg = format!("{label} credentials unset or disabled");
            (false, "unconfigured", msg, String::new())
        } else if !self.live {
            (true, "configured", redact_secrets(&detail), String::new())
        } else {
            probe_res(probe.await)
        };
        let src = src_of(self.srcs, src_keys);
        self.cards
            .push(health_card(id, label, is_cfg, ok, st, dt, er, src));
    }
}

pub async fn append_top25_health_cards(
    s: &ConnectorSettings,
    sec: &HashMap<String, String>,
    srcs: &HashMap<String, String>,
    live: bool,
    cards: &mut Vec<Value>,
) {
    let mut ctx = HealthCtx {
        s,
        srcs,
        live,
        cards,
    };

    let snow = build_servicenow_connector(s, sec);
    let snow_keys = ["servicenow_client_secret", "servicenow_password"];
    ctx.eval(
        ("servicenow", "ServiceNow", "servicenow_enabled"),
        snow.config.has_credentials(),
        snow.config.instance_url.clone(),
        &snow_keys,
        snow.check_connection(),
    )
    .await;

    let xm = build_xmatters_connector(s, sec);
    let (xm_r, xm_f) = (
        xm.config.has_credentials(),
        !xm.config.flow_trigger_url.trim().is_empty(),
    );
    let xm_dt = if xm_r {
        xm.config.base_url.clone()
    } else {
        "Flow Designer trigger configured".into()
    };
    let xm_keys = [
        "xmatters_api_secret",
        "xmatters_password",
        "xmatters_flow_trigger_url",
    ];
    ctx.eval(
        ("xmatters", "xMatters", "xmatters_enabled"),
        xm_r || xm_f,
        xm_dt,
        &xm_keys,
        async {
            if xm_r {
                xm.check_connection().await
            } else {
                Ok("xMatters Flow trigger configured (write-only)".into())
            }
        },
    )
    .await;

    let sl = build_slack_connector(s, sec);
    let (sl_b, sl_w) = (sl.config.has_bot_token(), sl.config.has_webhook());
    let sl_mode = sl.config.effective_delivery_mode();
    let sl_dt = match sl_mode {
        soclens_connectors::slack::SlackDeliveryMode::BotApi if sl_b => {
            sl.config.api_base_url.clone()
        }
        _ if sl_w => "Incoming Webhook configured".into(),
        _ if sl_b => sl.config.api_base_url.clone(),
        _ => "Not configured".into(),
    };
    ctx.eval(
        ("slack", "Slack", "slack_enabled"),
        sl_b || sl_w,
        sl_dt,
        &["slack_webhook_url", "slack_bot_token"],
        async {
            if sl_mode == soclens_connectors::slack::SlackDeliveryMode::BotApi && sl_b {
                let mut msg = sl.check_connection().await?;
                if sl_w {
                    msg.push_str(" (Incoming Webhook fallback ready)");
                }
                Ok(msg)
            } else if sl_w {
                let msg = if sl_b {
                    "Slack Incoming Webhook configured (Bot API alternative ready)"
                } else {
                    "Slack Incoming Webhook configured (one-way outbound)"
                };
                Ok(msg.into())
            } else {
                sl.check_connection().await
            }
        },
    )
    .await;

    let wz = build_wazuh_connector(s, sec);
    let wz_tx = build_reqwest_transport(s, wz.config.verify_ssl);
    let (wz_m, wz_i) = (wazuh_has_manager(&wz), wazuh_has_indexer(&wz));
    let wz_dt = if wz_m {
        wz.config.manager_url.clone()
    } else {
        wz.config.indexer_url.clone()
    };
    let wz_keys = ["wazuh_manager_password", "wazuh_indexer_password"];
    ctx.eval(
        ("wazuh", "Wazuh", "wazuh_enabled"),
        wz_m || wz_i,
        wz_dt,
        &wz_keys,
        async {
            if wz_m {
                wz.check_connection_with_transport(&wz_tx).await
            } else {
                let n = wz
                    .fetch_alerts_with_transport("ws_default", 1, &wz_tx)
                    .await?
                    .len();
                Ok(format!("Wazuh Indexer connected ({n} sample alert(s))"))
            }
        },
    )
    .await;

    let el = build_elastic_security_connector(s, sec);
    let el_tx = build_reqwest_transport(s, el.config.verify_ssl);
    let el_dt = if !el.config.kibana_url.is_empty() {
        el.config.kibana_url.clone()
    } else {
        el.config.es_url.clone()
    };
    ctx.eval(
        ("elastic_security", "Elastic Security", "elastic_enabled"),
        elastic_has_creds(&el),
        el_dt,
        &["elastic_api_key", "elastic_password"],
        el.check_connection_with_transport(&el_tx),
    )
    .await;

    let os = build_opensearch_siem_connector(s, sec);
    let os_tx = build_reqwest_transport(s, os.config.verify_ssl);
    ctx.eval(
        (
            "opensearch_siem",
            "OpenSearch Security Analytics",
            "opensearch_enabled",
        ),
        opensearch_has_creds(&os),
        os.config.url.clone(),
        &["opensearch_api_token", "opensearch_password"],
        os.check_connection_with_transport(&os_tx),
    )
    .await;

    let misp = build_misp_connector(s, sec);
    let misp_tx = build_reqwest_transport(s, misp.config.verify_ssl);
    ctx.eval(
        ("misp", "MISP", "misp_enabled"),
        misp_has_creds(&misp),
        misp.config.base_url.clone(),
        &["misp_api_key"],
        misp.check_connection_with_transport(&misp_tx),
    )
    .await;

    let octi = build_opencti_connector(s, sec);
    ctx.eval(
        ("opencti", "OpenCTI", "opencti_enabled"),
        octi.config.has_credentials(),
        octi.config.base_url.clone(),
        &["opencti_api_token"],
        octi.check_connection(),
    )
    .await;

    let iris = build_dfir_iris_connector(s, sec);
    let iris_tx = build_reqwest_transport(s, iris.config.verify_ssl);
    ctx.eval(
        ("dfir_iris", "DFIR-IRIS", "dfir_iris_enabled"),
        dfir_iris_has_creds(&iris),
        iris.config.base_url.clone(),
        &["dfir_iris_api_key"],
        iris.check_connection_with_transport(&iris_tx),
    )
    .await;

    let jira = build_jira_cloud_connector(s, sec);
    ctx.eval(
        ("jira_cloud", "Jira Cloud", "jira_enabled"),
        jira.config.has_credentials(),
        jira.config.base_url.clone(),
        &["jira_api_token"],
        jira.check_connection(),
    )
    .await;

    let okta = build_okta_connector(s, sec);
    ctx.eval(
        ("okta", "Okta", "okta_enabled"),
        okta.config.has_credentials(),
        okta.config.domain_url.clone(),
        &["okta_api_token"],
        okta.check_connection(),
    )
    .await;

    let cf = build_cloudflare_connector(s, sec);
    ctx.eval(
        ("cloudflare", "Cloudflare", "cloudflare_enabled"),
        cf.config.has_credentials(),
        cf.config.api_base_url.clone(),
        &["cloudflare_api_token"],
        cf.check_connection(),
    )
    .await;

    let gh = build_github_security_connector(s, sec);
    let gh_dt = format!("{}/{}", gh.config.owner, gh.config.repo);
    ctx.eval(
        ("github_security", "GitHub Security", "github_enabled"),
        gh.config.has_credentials(),
        gh_dt,
        &["github_token"],
        gh.check_connection(),
    )
    .await;

    let cs = build_crowdstrike_connector(s, sec);
    ctx.eval(
        ("crowdstrike", "CrowdStrike Falcon", "crowdstrike_enabled"),
        cs.config.has_credentials(),
        cs.config.resolved_base_url(),
        &["crowdstrike_client_secret"],
        cs.check_connection(),
    )
    .await;

    let mde = build_ms_defender_xdr_connector(s, sec);
    ctx.eval(
        (
            "ms_defender_xdr",
            "Microsoft Defender XDR",
            "ms_defender_enabled",
        ),
        mde.config.has_credentials(),
        mde.config.resolved_graph_base_url(),
        &["ms_defender_client_secret"],
        mde.check_connection(),
    )
    .await;

    let sen = build_ms_sentinel_connector(s, sec);
    ctx.eval(
        ("ms_sentinel", "Microsoft Sentinel", "ms_sentinel_enabled"),
        ms_sentinel_has_arm(&sen),
        sen.config.workspace_name.clone(),
        &["ms_sentinel_client_secret"],
        sen.check_connection(),
    )
    .await;

    let cx = build_cortex_xdr_connector(s, sec);
    ctx.eval(
        ("cortex_xdr", "Cortex XDR", "cortex_xdr_enabled"),
        cx.config.has_credentials(),
        cx.config.resolved_base_url(),
        &["cortex_xdr_api_key"],
        cx.check_connection(),
    )
    .await;

    let wiz = build_wiz_connector(s, sec);
    ctx.eval(
        ("wiz", "Wiz", "wiz_enabled"),
        wiz.config.has_credentials(),
        wiz.config.api_url.clone(),
        &["wiz_client_secret"],
        wiz.check_connection(),
    )
    .await;

    let ten = build_tenable_connector(s, sec);
    let ten_keys = ["tenable_secret_key", "tenable_access_key"];
    ctx.eval(
        ("tenable_vm", "Tenable VM", "tenable_enabled"),
        ten.config.has_credentials(),
        ten.config.resolved_base_url(),
        &ten_keys,
        ten.check_connection(),
    )
    .await;

    let pp = build_proofpoint_tap_connector(s, sec);
    ctx.eval(
        ("proofpoint_tap", "Proofpoint TAP", "proofpoint_tap_enabled"),
        pp.config.has_credentials(),
        pp.config.resolved_base_url(),
        &["proofpoint_tap_secret"],
        pp.check_connection(),
    )
    .await;
}
