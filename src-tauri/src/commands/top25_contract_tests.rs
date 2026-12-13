//! Contract & negative security tests for Top-25 hydration, health, reserved slugs, and closeout RBAC.

use crate::commands::closeout_top25::dispatch_top25_writeback;
use crate::commands::closeout_top25_ext::map_github_reason;
use crate::commands::connectors_top25::*;
use crate::commands::queue_v2_validate::validate_custom_provider_slug;
use crate::hydration::{apply_effective_to_runtime, SECRET_KEY_PAIRS};
use crate::state::AppState;
use serde_json::json;
use soclens_core::settings_specs::SETTING_SPECS;
use soclens_core::{
    AIPolicyConfig, AlertQueueItem, AlertSource, AppPreferences, ConnectorSettings,
};
use soclens_storage::audit_repo;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use uuid::Uuid;

pub(crate) struct TempDirGuard(pub(crate) PathBuf);
impl TempDirGuard {
    pub(crate) fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("soclens_{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn synthetic_openai_key() -> String {
    ["sk-proj-", "top25secret9876543210abcdef123456"].concat()
}

pub(crate) fn full_top25_profile() -> HashMap<String, String> {
    const KV: &str = "\
abusech_auth_key=mock-abusech-001;servicenow_instance_url=https://demo.service-now.example;servicenow_auth_mode=basic;servicenow_username=soc_svc;servicenow_password=mock-snow-pass-001;servicenow_table=sn_si_incident;auto_servicenow_learning_enabled=true;\
xmatters_base_url=https://demo.xmatters.example;xmatters_api_key=mock-xm-key-001;xmatters_api_secret=mock-xm-sec-001;xmatters_default_group=SOC-Tier2-OnCall;xmatters_flow_trigger_url=https://demo.xmatters.example/api/integration/1/triggers;auto_xmatters_learning_enabled=true;\
slack_bot_token=mock-slack-bot-placeholder-001;slack_default_escalation_channel_id=C01SOCALERT;auto_slack_learning_enabled=true;\
wazuh_manager_url=https://wazuh-mgr.example:55000;wazuh_manager_user=wazuh;wazuh_manager_password=mock-wazuh-m-001;wazuh_indexer_url=https://wazuh-idx.example:9200;wazuh_indexer_user=admin;wazuh_indexer_password=mock-wazuh-i-001;\
elastic_kibana_url=https://kibana.example:5601;elastic_api_key=mock-elastic-key-001;opensearch_url=https://opensearch.example:9200;opensearch_api_token=mock-os-tok-001;\
misp_base_url=https://misp.example;misp_api_key=mock-misp-key-001;opencti_base_url=https://opencti.example;opencti_api_token=mock-opencti-tok-001;dfir_iris_base_url=https://iris.example;dfir_iris_api_key=mock-iris-key-001;\
jira_base_url=https://demo.atlassian.example;jira_email=soc@acme.example;jira_api_token=mock-jira-tok-001;okta_domain_url=https://acme.okta.example;okta_api_token=mock-okta-tok-001;\
cloudflare_account_id=acc-001;cloudflare_api_token=mock-cf-tok-001;github_owner=acme-sec;github_repo=app-repo;github_token=mock-gh-placeholder-001;\
crowdstrike_base_url=https://api.crowdstrike.example;crowdstrike_client_id=cs-cid;crowdstrike_client_secret=mock-cs-sec-001;\
ms_defender_tenant_id=tid-001;ms_defender_client_id=cid-001;ms_defender_client_secret=mock-md-sec-001;\
ms_sentinel_tenant_id=tid-001;ms_sentinel_client_id=cid-001;ms_sentinel_client_secret=mock-ms-sec-001;ms_sentinel_subscription_id=sub-001;ms_sentinel_resource_group=rg-soc;ms_sentinel_workspace_name=ws-soc;\
cortex_xdr_base_url=https://api-acme.xdr.example;cortex_xdr_api_key_id=42;cortex_xdr_api_key=mock-xdr-key-001;\
wiz_api_url=https://api.wiz.example/graphql;wiz_auth_url=https://auth.wiz.example/oauth/token;wiz_client_id=wiz-cid;wiz_client_secret=mock-wiz-sec-001;\
tenable_base_url=https://cloud.tenable.example;tenable_access_key=mock-ten-acc-001;tenable_secret_key=mock-ten-sec-001;\
proofpoint_tap_principal=pp-principal;proofpoint_tap_secret=mock-pp-sec-001";
    KV.split(';')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.into(), v.into()))
        .collect()
}

pub(crate) fn hydrate_top25() -> (ConnectorSettings, HashMap<String, String>, AIPolicyConfig) {
    let profile = full_top25_profile();
    let (mut s, mut sec, mut src) = (ConnectorSettings::default(), HashMap::new(), HashMap::new());
    let (mut prefs, mut pol) = (AppPreferences::default(), AIPolicyConfig::default());
    apply_effective_to_runtime(
        &profile,
        &[],
        &[],
        &mut s,
        &mut sec,
        &mut src,
        &mut prefs,
        &mut pol,
    );
    (s, sec, pol)
}

#[test]
fn secrets_hydration_verify_ssl_and_reserved_top25_slugs() {
    let mapped: HashSet<&str> = SECRET_KEY_PAIRS.iter().map(|(spec, _)| *spec).collect();
    for spec in SETTING_SPECS
        .iter()
        .filter(|s| s.secret && s.key != "db_dsn")
    {
        assert!(
            mapped.contains(spec.key),
            "SECRET_KEY_PAIRS missing '{}'",
            spec.key
        );
    }
    let (s, sec, pol) = hydrate_top25();
    assert_eq!(
        sec.get("abusech_auth_key").map(String::as_str),
        Some("mock-abusech-001")
    );
    assert_eq!(
        sec.get("servicenow_password").map(String::as_str),
        Some("mock-snow-pass-001")
    );
    assert_eq!(
        sec.get("proofpoint_tap_secret").map(String::as_str),
        Some("mock-pp-sec-001")
    );
    assert_eq!(pol.learning_mode, "manual");
    assert_eq!(
        s.custom_fields
            .get("servicenow_instance_url")
            .map(String::as_str),
        Some("https://demo.service-now.example")
    );
    assert!(SETTING_SPECS
        .iter()
        .filter(|sp| sp.secret)
        .all(|sp| !s.custom_fields.contains_key(sp.key)));

    let mut tls = ConnectorSettings::default();
    assert!(resolve_verify_ssl(&tls, "servicenow_verify_ssl"));
    tls.custom_fields
        .insert("servicenow_verify_ssl".into(), "invalid".into());
    assert!(resolve_verify_ssl(&tls, "servicenow_verify_ssl"));
    for off in ["false", "0"] {
        tls.custom_fields
            .insert("servicenow_verify_ssl".into(), off.into());
        assert!(!resolve_verify_ssl(&tls, "servicenow_verify_ssl"));
    }
    let ssl_ok = [
        build_servicenow_connector(&s, &sec).config.verify_ssl,
        build_xmatters_connector(&s, &sec).config.verify_ssl,
        build_slack_connector(&s, &sec).config.verify_ssl,
        build_wazuh_connector(&s, &sec).config.verify_ssl,
        build_elastic_security_connector(&s, &sec).config.verify_ssl,
        build_opensearch_siem_connector(&s, &sec).config.verify_ssl,
        build_misp_connector(&s, &sec).config.verify_ssl,
        build_opencti_connector(&s, &sec).config.verify_ssl,
        build_dfir_iris_connector(&s, &sec).config.verify_ssl,
        build_jira_cloud_connector(&s, &sec).config.verify_ssl,
        build_okta_connector(&s, &sec).config.verify_ssl,
        build_cloudflare_connector(&s, &sec).config.verify_ssl,
        build_github_security_connector(&s, &sec).config.verify_ssl,
        build_crowdstrike_connector(&s, &sec).config.verify_ssl,
        build_ms_defender_xdr_connector(&s, &sec).config.verify_ssl,
        build_ms_sentinel_connector(&s, &sec).config.verify_ssl,
        build_cortex_xdr_connector(&s, &sec).config.verify_ssl,
        build_wiz_connector(&s, &sec).config.verify_ssl,
        build_tenable_connector(&s, &sec).config.verify_ssl,
        build_proofpoint_tap_connector(&s, &sec).config.verify_ssl,
    ];
    assert!(ssl_ok.into_iter().all(|v| v));

    // Built-in Top-25 slugs and aliases cannot be claimed by custom providers.
    for reserved in [
        "servicenow",
        "xmatters",
        "slack",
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
        "snow",
        "falcon",
        "defender",
    ] {
        assert!(
            validate_custom_provider_slug(reserved).is_err(),
            "expected reserved '{reserved}'"
        );
    }
    assert!(validate_custom_provider_slug("custom_siem_feed").is_ok());
}

#[tokio::test]
async fn configured_ids_toggles_offline_health_and_lib_registration() {
    let src = include_str!("../lib.rs");
    for cmd in [
        "commands::trio_actions::escalate_alert_to_servicenow",
        "commands::trio_actions::get_xmatters_on_call",
        "commands::trio_actions::page_on_call_xmatters",
        "commands::trio_actions::list_slack_channels",
        "commands::trio_actions::slack_escalate_or_war_room",
    ] {
        assert!(src.contains(cmd), "lib.rs missing '{cmd}'");
    }
    let (mut settings, secrets, _) = hydrate_top25();
    assert_eq!(configured_top25_provider_ids(&settings, &secrets).len(), 20);
    for key in [
        "servicenow_enabled",
        "elastic_enabled",
        "ms_defender_enabled",
    ] {
        settings.custom_fields.insert(key.into(), "false".into());
    }
    let toggled = configured_top25_provider_ids(&settings, &secrets);
    assert_eq!(toggled.len(), 17);
    assert!(
        !toggled.contains("servicenow")
            && !toggled.contains("elastic_security")
            && !toggled.contains("ms_defender_xdr")
    );

    let (mut cards, srcs) = (Vec::new(), HashMap::new());
    append_top25_health_cards(&settings, &secrets, &srcs, false, &mut cards).await;
    assert_eq!(cards.len(), 20);
    let snow = cards.iter().find(|c| c["id"] == "servicenow").unwrap();
    assert_eq!(snow["status"], "unconfigured");
    assert!(snow["detail"].as_str().unwrap_or("").contains("disabled"));
}

#[tokio::test]
async fn closeout_top25_enforces_rbac_misp_github_confirmations_and_redaction() {
    let dir = TempDirGuard::new("top25_closeout");
    let state = AppState::new_for_test(dir.0.clone()).await;
    let (settings, secrets, _) = hydrate_top25();
    let tok = synthetic_openai_key();
    let mk = |src: AlertSource, ext: &str| AlertQueueItem {
        id: format!("alert-{tok}"),
        source: src,
        external_id: ext.into(),
        title: "Security Alert".into(),
        severity: "critical".into(),
        ..AlertQueueItem::default()
    };

    let okta = mk(AlertSource::Okta, "okta-evt-1");
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("system".into());
        })
        .unwrap();
    let denied = dispatch_top25_writeback(
        &state,
        &settings,
        &secrets,
        &okta,
        "suspend_user",
        "in_progress",
        "",
        "n",
        None,
    )
    .await
    .unwrap();
    assert!(!denied.0 && denied.1.contains("Permission denied"));

    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("analyst.soc".into());
        })
        .unwrap();
    let unconf = dispatch_top25_writeback(
        &state,
        &settings,
        &secrets,
        &okta,
        "suspend_user",
        "in_progress",
        "",
        &format!("Note {tok}"),
        Some(&json!({"user_id": "00u1"})),
    )
    .await
    .unwrap();
    assert!(!unconf.0 && unconf.1.contains("explicit confirmation"));

    let misp = mk(AlertSource::Misp, "misp-attr-9");
    let misp_bypass = dispatch_top25_writeback(
        &state,
        &settings,
        &secrets,
        &misp,
        "add_sighting",
        "closed",
        "false_positive",
        "bulk fp",
        None,
    )
    .await
    .unwrap();
    assert!(!misp_bypass.0 && misp_bypass.1.contains("explicit confirmation"));

    assert_ne!(
        map_github_reason("dependabot", "bulk_close", "true_positive"),
        "tolerable_risk"
    );
    assert_eq!(
        map_github_reason("dependabot", "bulk_close", "true_positive"),
        "inaccurate"
    );
    let gh = mk(AlertSource::GitHubSecurity, "dependabot:42");
    let gh_unconf = dispatch_top25_writeback(
        &state,
        &settings,
        &secrets,
        &gh,
        "dismiss_tolerable_risk",
        "closed",
        "benign_positive",
        "accept",
        None,
    )
    .await
    .unwrap();
    assert!(!gh_unconf.0 && gh_unconf.1.contains("explicit confirmation"));

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "top25_upstream_writeback" && l.status == "denied"));
    assert!(logs
        .iter()
        .all(|l| !l.target.contains(&tok) && !l.detail.contains(&tok)));
}
