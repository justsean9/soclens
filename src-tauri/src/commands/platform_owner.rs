use crate::commands::connectors::{
    build_rf_connector, build_splunk_connector, is_connector_enabled,
    resolve_connector_http_options,
};
use crate::commands::connectors_top25::{
    build_dfir_iris_connector, build_elastic_security_connector, build_misp_connector,
    build_opencti_connector,
};
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::commands::splunk_owner::{validate_owner_value, SPLUNK_OWNER_REQUIRED_ERR};
use crate::state::AppState;
use serde_json::Value;
use soclens_connectors::recorded_future::is_rf_playbook_alert;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};
use soclens_storage::audit_repo;

fn non_empty_non_unassigned(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unassigned"))
}

fn first_custom_field(settings: &ConnectorSettings, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(raw) =
            non_empty_non_unassigned(settings.custom_fields.get(*key).map(String::as_str))
        {
            return Some(raw.to_string());
        }
    }
    None
}

async fn record_assign_error_audit(state: &AppState, actor: &str, alert_id: &str, msg: &str) {
    if let Err(err) = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(actor, "alert_assigned", alert_id, "error", msg),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
}

/// Ordered list of personal profile override keys checked for `source`,
/// covering explicit platform-specific keys and universal `profile_user_<id>` keys.
pub fn profile_user_keys_for_source(source: &AlertSource) -> &'static [&'static str] {
    match source {
        AlertSource::SplunkEs => &["splunk_es_user", "profile_user_splunk", "splunk_username"],
        AlertSource::SentinelOne => &["s1_user", "profile_user_sentinelone"],
        AlertSource::RecordedFuture => &["rf_user_account", "profile_user_recorded_future"],
        AlertSource::CheckpointHarmonyEmail => &["profile_user_checkpoint_email"],
        AlertSource::KnowBe4Phisher => &["profile_user_knowbe4"],
        AlertSource::ServiceNow => &["profile_user_servicenow"],
        AlertSource::XMatters => &["profile_user_xmatters"],
        AlertSource::Slack => &["profile_user_slack"],
        AlertSource::Wazuh => &["profile_user_wazuh"],
        AlertSource::ElasticSecurity => &[
            "elastic_user",
            "profile_user_elastic_security",
            "elastic_username",
        ],
        AlertSource::OpenSearchSiem => &["profile_user_opensearch_siem"],
        AlertSource::Misp => &["misp_user", "profile_user_misp"],
        AlertSource::OpenCti => &["opencti_user", "profile_user_opencti"],
        AlertSource::DfirIris => &["dfir_iris_user", "profile_user_dfir_iris"],
        AlertSource::JiraCloud => &["profile_user_jira_cloud"],
        AlertSource::Okta => &["profile_user_okta"],
        AlertSource::Cloudflare => &["profile_user_cloudflare"],
        AlertSource::GitHubSecurity => &["profile_user_github_security"],
        AlertSource::Grafana => &["grafana_user", "profile_user_grafana"],
        AlertSource::CrowdStrike => &["profile_user_crowdstrike"],
        AlertSource::MicrosoftDefenderXdr => &["profile_user_ms_defender_xdr"],
        AlertSource::MicrosoftSentinel => &["profile_user_ms_sentinel"],
        AlertSource::CortexXdr => &["profile_user_cortex_xdr"],
        AlertSource::Wiz => &["profile_user_wiz"],
        AlertSource::TenableVm => &["profile_user_tenable_vm"],
        AlertSource::ProofpointTap => &["profile_user_proofpoint_tap"],
        AlertSource::Demo | AlertSource::Custom(_) => &[],
    }
}

/// Resolve the validated self-owner username synchronously from profile overrides
/// or the verified analyst identity.
pub(crate) fn resolve_sync_self_owner(
    state: &AppState,
    source: &AlertSource,
) -> Result<String, String> {
    let settings = state.snapshot()?.settings.clone();
    if let Some(raw) = first_custom_field(&settings, profile_user_keys_for_source(source)) {
        return validate_owner_value(&raw);
    }
    if *source == AlertSource::SplunkEs {
        return Err(SPLUNK_OWNER_REQUIRED_ERR.to_string());
    }
    validate_owner_value(&resolve_verified_identity(state)?.analyst_id)
}

/// Resolve the upstream owner (including live `/me` or `list_users` lookup when no
/// explicit profile override is set) and dispatch the upstream assignment call.
/// Returns `(resolved_owner, upstream_synced)`.
pub(crate) async fn dispatch_assign_alert_owner(
    state: &AppState,
    item: &AlertQueueItem,
    sync_owner: &str,
    analyst_id: &str,
) -> Result<(String, bool), String> {
    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let (ca_bundle, https_proxy) = resolve_connector_http_options(&settings);
    let ext_id = item.external_id.trim();

    match &item.source {
        AlertSource::SplunkEs => {
            let conn = build_splunk_connector(&settings, &secrets);
            if is_connector_enabled("splunk", &settings, &secrets)
                && !conn.base_url.trim().is_empty()
                && conn.has_auth()
                && !ext_id.is_empty()
            {
                if let Err(err) = conn
                    .assign_notable_owner_with_ca_and_proxy(
                        ext_id,
                        sync_owner,
                        ca_bundle.as_deref(),
                        https_proxy.as_deref(),
                    )
                    .await
                {
                    let msg = format!(
                        "Splunk ES owner assignment failed for '{}': {}",
                        sync_owner,
                        redact_secrets(&err.to_string())
                    );
                    record_assign_error_audit(state, analyst_id, &item.id, &msg).await;
                    return Err(msg);
                }
                return Ok((sync_owner.to_string(), true));
            }
            Ok((sync_owner.to_string(), false))
        }
        AlertSource::RecordedFuture => {
            let conn = build_rf_connector(&settings, &secrets);
            if is_connector_enabled("recorded_future", &settings, &secrets)
                && !conn.api_token.trim().is_empty()
                && !ext_id.is_empty()
            {
                let is_pb = is_rf_playbook_alert(&item.id, ext_id, &item.raw_json);
                if let Err(err) = conn
                    .assign_alert_owner_with_http_options(
                        ext_id,
                        is_pb,
                        sync_owner,
                        ca_bundle.as_deref(),
                        https_proxy.as_deref(),
                    )
                    .await
                {
                    let msg = format!(
                        "Recorded Future assignee update failed for '{}': {}",
                        sync_owner,
                        redact_secrets(&err.to_string())
                    );
                    record_assign_error_audit(state, analyst_id, &item.id, &msg).await;
                    return Err(msg);
                }
                return Ok((sync_owner.to_string(), true));
            }
            Ok((sync_owner.to_string(), false))
        }
        AlertSource::DfirIris => {
            let conn = build_dfir_iris_connector(&settings, &secrets);
            if is_connector_enabled("dfir_iris", &settings, &secrets)
                && !conn.config.base_url.trim().is_empty()
                && !conn.config.api_key.trim().is_empty()
                && !ext_id.is_empty()
            {
                let has_override =
                    first_custom_field(&settings, profile_user_keys_for_source(&item.source))
                        .is_some();
                let analyst_email = settings
                    .custom_fields
                    .get("analyst_email")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let resolved_owner = if has_override {
                    sync_owner.to_string()
                } else {
                    let users = match conn.list_users().await {
                        Ok(u) => u,
                        Err(err) => {
                            let msg = format!(
                                "DFIR-IRIS user lookup failed (configure dfir_iris_user in User Settings): {}",
                                redact_secrets(&err.to_string())
                            );
                            record_assign_error_audit(state, analyst_id, &item.id, &msg).await;
                            return Err(msg);
                        }
                    };
                    let Some(matched) = users.iter().find(|u| {
                        u.user_login.eq_ignore_ascii_case(analyst_id)
                            || u.user_email.eq_ignore_ascii_case(analyst_id)
                            || u.user_name.eq_ignore_ascii_case(analyst_id)
                            || analyst_email.is_some_and(|em| {
                                u.user_email.eq_ignore_ascii_case(em)
                                    || u.user_login.eq_ignore_ascii_case(em)
                            })
                    }) else {
                        let msg = format!(
                            "DFIR-IRIS user '{}' not found in upstream users; configure dfir_iris_user in User Settings.",
                            redact_secrets(analyst_id)
                        );
                        record_assign_error_audit(state, analyst_id, &item.id, &msg).await;
                        return Err(msg);
                    };
                    validate_owner_value(&matched.user_login)?
                };
                if let Err(err) = conn.assign_alert_owner(ext_id, &resolved_owner).await {
                    let msg = format!(
                        "DFIR-IRIS owner assignment failed for '{}': {}",
                        resolved_owner,
                        redact_secrets(&err.to_string())
                    );
                    record_assign_error_audit(state, analyst_id, &item.id, &msg).await;
                    return Err(msg);
                }
                return Ok((resolved_owner, true));
            }
            Ok((sync_owner.to_string(), false))
        }
        AlertSource::OpenCti => {
            let conn = build_opencti_connector(&settings, &secrets);
            if is_connector_enabled("opencti", &settings, &secrets)
                && !conn.config.base_url.trim().is_empty()
                && !conn.config.api_token.trim().is_empty()
                && !ext_id.is_empty()
            {
                let has_override =
                    first_custom_field(&settings, profile_user_keys_for_source(&item.source))
                        .is_some();
                let analyst_email = settings
                    .custom_fields
                    .get("analyst_email")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let resolved_owner = if has_override {
                    sync_owner.to_string()
                } else {
                    let users = match conn.list_users().await {
                        Ok(u) => u,
                        Err(err) => {
                            let msg = format!(
                                "OpenCTI user lookup failed (configure opencti_user in User Settings): {}",
                                redact_secrets(&err.to_string())
                            );
                            record_assign_error_audit(state, analyst_id, &item.id, &msg).await;
                            return Err(msg);
                        }
                    };
                    let Some(matched) = users.iter().find(|u| {
                        u.name.eq_ignore_ascii_case(analyst_id)
                            || u.user_email.eq_ignore_ascii_case(analyst_id)
                            || u.id.eq_ignore_ascii_case(analyst_id)
                            || analyst_email.is_some_and(|em| {
                                u.user_email.eq_ignore_ascii_case(em)
                                    || u.name.eq_ignore_ascii_case(em)
                            })
                    }) else {
                        let msg = format!(
                            "OpenCTI user '{}' not found in upstream users; configure opencti_user in User Settings.",
                            redact_secrets(analyst_id)
                        );
                        record_assign_error_audit(state, analyst_id, &item.id, &msg).await;
                        return Err(msg);
                    };
                    let cand = if !matched.id.trim().is_empty() {
                        &matched.id
                    } else {
                        &matched.name
                    };
                    validate_owner_value(cand)?
                };
                if let Err(err) = conn.assign_object_owner(ext_id, &resolved_owner).await {
                    let msg = format!(
                        "OpenCTI owner assignment failed for '{}': {}",
                        resolved_owner,
                        redact_secrets(&err.to_string())
                    );
                    record_assign_error_audit(state, analyst_id, &item.id, &msg).await;
                    return Err(msg);
                }
                return Ok((resolved_owner, true));
            }
            Ok((sync_owner.to_string(), false))
        }
        AlertSource::ElasticSecurity => {
            let conn = build_elastic_security_connector(&settings, &secrets);
            let has_kibana = !conn.config.kibana_url.trim().is_empty();
            let has_auth = !conn.config.api_key.trim().is_empty()
                || (!conn.config.username.trim().is_empty()
                    && !conn.config.password.trim().is_empty());
            if is_connector_enabled("elastic_security", &settings, &secrets)
                && has_kibana
                && has_auth
                && !ext_id.is_empty()
            {
                let has_override =
                    first_custom_field(&settings, profile_user_keys_for_source(&item.source))
                        .is_some();
                let mut resolved_owner = sync_owner.to_string();
                if !has_override {
                    if let Ok(me) = conn.get_current_user().await {
                        if let Some(u) = non_empty_non_unassigned(Some(&me.username)) {
                            if let Ok(v) = validate_owner_value(u) {
                                resolved_owner = v;
                            }
                        }
                    }
                }
                let alert_index = item
                    .raw_json
                    .get("_index")
                    .or_else(|| item.raw_json.get("kibana.alert.index"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Err(err) = conn
                    .assign_alert_owner(ext_id, alert_index, &resolved_owner)
                    .await
                {
                    let msg = format!(
                        "Elastic Security owner assignment failed for '{}': {}",
                        resolved_owner,
                        redact_secrets(&err.to_string())
                    );
                    record_assign_error_audit(state, analyst_id, &item.id, &msg).await;
                    return Err(msg);
                }
                return Ok((resolved_owner, true));
            }
            Ok((sync_owner.to_string(), false))
        }
        AlertSource::Misp => {
            let conn = build_misp_connector(&settings, &secrets);
            if is_connector_enabled("misp", &settings, &secrets)
                && !conn.config.base_url.trim().is_empty()
                && !conn.config.api_key.trim().is_empty()
                && !ext_id.is_empty()
            {
                let has_override =
                    first_custom_field(&settings, profile_user_keys_for_source(&item.source))
                        .is_some();
                let mut resolved_owner = sync_owner.to_string();
                if !has_override {
                    if let Ok(me) = conn.get_current_user().await {
                        if let Some(email) = non_empty_non_unassigned(Some(&me.email)) {
                            if let Ok(v) = validate_owner_value(email) {
                                resolved_owner = v;
                            }
                        }
                    }
                }
                if let Err(err) = conn.assign_event_owner(ext_id, &resolved_owner).await {
                    let msg = format!(
                        "MISP event assignment failed for '{}': {}",
                        resolved_owner,
                        redact_secrets(&err.to_string())
                    );
                    record_assign_error_audit(state, analyst_id, &item.id, &msg).await;
                    return Err(msg);
                }
                return Ok((resolved_owner, true));
            }
            Ok((sync_owner.to_string(), false))
        }
        _ => Ok((sync_owner.to_string(), false)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    struct TempDirGuard(std::path::PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let p =
                std::env::temp_dir().join(format!("soclens_{prefix}_{}", Uuid::new_v4().simple()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn resolve_sync_self_owner_covers_all_platforms_and_rejects_bad_values() {
        let dir = TempDirGuard::new("platform_owner_res");
        let state = AppState::new_for_test(dir.0.clone()).await;
        state
            .update_snapshot(|snap| {
                snap.preferences.manual_analyst_id = Some("local.analyst".into());
            })
            .unwrap();

        // Fallback to verified analyst identity when no per-platform override is configured
        for src in [
            AlertSource::DfirIris,
            AlertSource::OpenCti,
            AlertSource::ElasticSecurity,
            AlertSource::Misp,
            AlertSource::SentinelOne,
            AlertSource::Grafana,
            AlertSource::Wazuh,
            AlertSource::OpenSearchSiem,
        ] {
            assert_eq!(
                resolve_sync_self_owner(&state, &src).unwrap(),
                "local.analyst"
            );
        }

        // Per-platform overrides take precedence
        state
            .update_snapshot(|snap| {
                let s = &mut snap.settings;
                s.custom_fields
                    .insert("dfir_iris_user".into(), "iris.analyst".into());
                s.custom_fields
                    .insert("opencti_user".into(), "octi.analyst".into());
                s.custom_fields
                    .insert("elastic_username".into(), "elastic.fallback".into());
                s.custom_fields
                    .insert("elastic_user".into(), "elastic.primary".into());
                s.custom_fields
                    .insert("misp_user".into(), "misp@example.com".into());
                s.custom_fields
                    .insert("s1_user".into(), "s1.analyst".into());
                s.custom_fields
                    .insert("grafana_user".into(), "graf.analyst".into());
            })
            .unwrap();
        assert_eq!(
            resolve_sync_self_owner(&state, &AlertSource::DfirIris).unwrap(),
            "iris.analyst"
        );
        assert_eq!(
            resolve_sync_self_owner(&state, &AlertSource::OpenCti).unwrap(),
            "octi.analyst"
        );
        assert_eq!(
            resolve_sync_self_owner(&state, &AlertSource::ElasticSecurity).unwrap(),
            "elastic.primary"
        );
        assert_eq!(
            resolve_sync_self_owner(&state, &AlertSource::Misp).unwrap(),
            "misp@example.com"
        );
        assert_eq!(
            resolve_sync_self_owner(&state, &AlertSource::SentinelOne).unwrap(),
            "s1.analyst"
        );
        assert_eq!(
            resolve_sync_self_owner(&state, &AlertSource::Grafana).unwrap(),
            "graf.analyst"
        );

        // "unassigned" is ignored and falls back to analyst_id; control chars fail closed
        state
            .update_snapshot(|snap| {
                let s = &mut snap.settings;
                s.custom_fields
                    .insert("misp_user".into(), "unassigned".into());
                s.custom_fields
                    .insert("dfir_iris_user".into(), "bad\r\nowner".into());
            })
            .unwrap();
        assert_eq!(
            resolve_sync_self_owner(&state, &AlertSource::Misp).unwrap(),
            "local.analyst"
        );
        assert!(resolve_sync_self_owner(&state, &AlertSource::DfirIris).is_err());

        // Universal profile_user_<id> keys work across all AlertSource variants and validate strictly.
        state
            .update_snapshot(|snap| {
                let s = &mut snap.settings;
                s.custom_fields
                    .insert("profile_user_wazuh".into(), "wazuh.analyst".into());
                s.custom_fields.insert(
                    "profile_user_crowdstrike".into(),
                    "cs.analyst@example.com".into(),
                );
                s.custom_fields
                    .insert("profile_user_servicenow".into(), "bad\u{200B}owner".into());
            })
            .unwrap();
        assert_eq!(
            resolve_sync_self_owner(&state, &AlertSource::Wazuh).unwrap(),
            "wazuh.analyst"
        );
        assert_eq!(
            resolve_sync_self_owner(&state, &AlertSource::CrowdStrike).unwrap(),
            "cs.analyst@example.com"
        );
        assert!(resolve_sync_self_owner(&state, &AlertSource::ServiceNow).is_err());
    }

    #[tokio::test]
    async fn dfir_iris_and_opencti_assign_fail_closed_when_unmatched_without_override() {
        let dir = TempDirGuard::new("platform_owner_fail_closed");
        let state = AppState::new_for_test(dir.0.clone()).await;
        state
            .update_snapshot(|snap| {
                snap.preferences.manual_analyst_id = Some("local.analyst".into());
            })
            .unwrap();

        state
            .update_snapshot(|snap| {
                let s = &mut snap.settings;
                s.custom_fields
                    .insert("dfir_iris_base_url".into(), "https://127.0.0.1:1".into());
                s.custom_fields
                    .insert("opencti_base_url".into(), "https://127.0.0.1:1".into());
                let sec = &mut snap.secrets;
                sec.insert(
                    "dfir_iris_api_key".into(),
                    zeroize::Zeroizing::new("iris-test-key".into()),
                );
                sec.insert(
                    "opencti_api_token".into(),
                    zeroize::Zeroizing::new("octi-test-token".into()),
                );
            })
            .unwrap();

        let iris_item = AlertQueueItem {
            id: "iris_fail_1".into(),
            source: AlertSource::DfirIris,
            external_id: "10".into(),
            ..AlertQueueItem::default()
        };
        let iris_err =
            dispatch_assign_alert_owner(&state, &iris_item, "local.analyst", "local.analyst")
                .await
                .unwrap_err();
        assert!(iris_err.contains("dfir_iris_user"));

        let octi_item = AlertQueueItem {
            id: "octi_fail_1".into(),
            source: AlertSource::OpenCti,
            external_id: "inc-10".into(),
            ..AlertQueueItem::default()
        };
        let octi_err =
            dispatch_assign_alert_owner(&state, &octi_item, "local.analyst", "local.analyst")
                .await
                .unwrap_err();
        assert!(octi_err.contains("opencti_user"));

        let audits = audit_repo::list_audit_logs(&state.storage.pool, 10)
            .await
            .unwrap();
        assert!(audits.iter().any(|a| a.action == "alert_assigned"
            && a.status == "error"
            && a.target == "iris_fail_1"));
        assert!(audits.iter().any(|a| a.action == "alert_assigned"
            && a.status == "error"
            && a.target == "octi_fail_1"));
    }
}
