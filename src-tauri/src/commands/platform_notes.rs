use crate::commands::connectors::{
    build_rf_connector, build_s1_connector, build_splunk_connector, is_connector_enabled,
    resolve_connector_http_options,
};
use crate::commands::connectors_top25::{
    build_dfir_iris_connector, build_elastic_security_connector, build_misp_connector,
    build_opencti_connector,
};
use crate::commands::grafana_ops::pick_grafana_instance_for_alert;
use crate::commands::personal_token_guard::VerifiedPersonalWritebackAuth;
use crate::state::AppState;
use chrono::Utc;
use serde_json::Value;
use soclens_connectors::grafana::GrafanaQueueWriteback;
use soclens_connectors::recorded_future::is_rf_playbook_alert;
use soclens_core::multi_instance::pick_integration_instance_for_alert;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertNote, AlertQueueItem, AlertSource};
use uuid::Uuid;

fn make_local_note(actor: &str, clean_note: &str, source: &str, kind: &str) -> AlertNote {
    AlertNote {
        id: format!("local_note_{}", Uuid::new_v4().simple()),
        text: clean_note.to_string(),
        title: String::new(),
        author: redact_secrets(actor),
        created_at: Utc::now().to_rfc3339(),
        source: source.to_string(),
        kind: kind.to_string(),
    }
}

fn finish_synced_note(
    mut created: AlertNote,
    actor: &str,
    platform_label: &str,
) -> (bool, String, AlertNote) {
    if created.author.trim().is_empty() {
        created.author = redact_secrets(actor);
    }
    (true, format!("Synced note to {platform_label}."), created)
}

fn local_fallback_failure(
    actor: &str,
    clean_note: &str,
    source: &str,
    kind: &str,
    platform_label: &str,
    err: impl std::fmt::Display,
) -> (bool, String, AlertNote) {
    (
        false,
        format!(
            "Saved note locally; {platform_label} note sync failed: {}",
            redact_secrets(&err.to_string())
        ),
        make_local_note(actor, clean_note, source, kind),
    )
}

fn local_only_platform_label(alert: &AlertQueueItem) -> String {
    match &alert.source {
        AlertSource::Wazuh => "Wazuh".into(),
        AlertSource::OpenSearchSiem => "OpenSearch SIEM".into(),
        AlertSource::Demo => "Demo".into(),
        _ => {
            let lbl = alert.source_label.trim();
            if lbl.is_empty() {
                alert.source.default_display_label().to_string()
            } else {
                lbl.to_string()
            }
        }
    }
}

pub(crate) async fn dispatch_fetch_alert_notes(
    state: &AppState,
    alert: &AlertQueueItem,
) -> Option<Vec<AlertNote>> {
    let settings = state.snapshot().ok()?.settings.clone();
    let secrets = state.effective_secrets_snapshot().ok()?;
    let ext_id = alert.external_id.trim();
    if ext_id.is_empty() {
        return None;
    }
    match &alert.source {
        AlertSource::SplunkEs => {
            let inst =
                pick_integration_instance_for_alert("splunk", &settings, &secrets, alert).ok()?;
            let conn = build_splunk_connector(&inst.settings, &inst.secrets);
            if conn.base_url.trim().is_empty() || !conn.has_auth() {
                return None;
            }
            let (ca, px) = resolve_connector_http_options(&inst.settings);
            conn.list_notes_for_notable_with_http_options(ext_id, ca.as_deref(), px.as_deref())
                .await
                .ok()
        }
        AlertSource::SentinelOne => {
            let inst =
                pick_integration_instance_for_alert("sentinelone", &settings, &secrets, alert)
                    .ok()?;
            let conn = build_s1_connector(&inst.settings, &inst.secrets);
            if conn.base_url.trim().is_empty() || conn.api_token.trim().is_empty() {
                return None;
            }
            let (ca, px) = resolve_connector_http_options(&inst.settings);
            conn.list_threat_notes_with_http_options(ext_id, ca.as_deref(), px.as_deref())
                .await
                .ok()
        }
        AlertSource::RecordedFuture => {
            let inst =
                pick_integration_instance_for_alert("recorded_future", &settings, &secrets, alert)
                    .ok()?;
            let conn = build_rf_connector(&inst.settings, &inst.secrets);
            if conn.api_token.trim().is_empty() {
                return None;
            }
            let (ca, px) = resolve_connector_http_options(&inst.settings);
            let is_pb = is_rf_playbook_alert(&alert.id, ext_id, &alert.raw_json);
            conn.fetch_alert_notes_with_http_options(ext_id, is_pb, ca.as_deref(), px.as_deref())
                .await
                .ok()
        }
        AlertSource::DfirIris => {
            let inst = pick_integration_instance_for_alert("dfir_iris", &settings, &secrets, alert)
                .ok()?;
            let conn = build_dfir_iris_connector(&inst.settings, &inst.secrets);
            if conn.config.base_url.trim().is_empty() || conn.config.api_key.trim().is_empty() {
                return None;
            }
            conn.list_alert_notes(ext_id).await.ok()
        }
        AlertSource::OpenCti => {
            let inst =
                pick_integration_instance_for_alert("opencti", &settings, &secrets, alert).ok()?;
            let conn = build_opencti_connector(&inst.settings, &inst.secrets);
            if conn.config.base_url.trim().is_empty() || conn.config.api_token.trim().is_empty() {
                return None;
            }
            conn.list_object_notes(ext_id).await.ok()
        }
        AlertSource::ElasticSecurity => {
            let inst =
                pick_integration_instance_for_alert("elastic_security", &settings, &secrets, alert)
                    .ok()?;
            let conn = build_elastic_security_connector(&inst.settings, &inst.secrets);
            let has_kibana = !conn.config.kibana_url.trim().is_empty();
            let has_auth = !conn.config.api_key.trim().is_empty()
                || (!conn.config.username.trim().is_empty()
                    && !conn.config.password.trim().is_empty());
            if !has_kibana || !has_auth {
                return None;
            }
            conn.list_alert_notes(ext_id).await.ok()
        }
        AlertSource::Misp => {
            let inst =
                pick_integration_instance_for_alert("misp", &settings, &secrets, alert).ok()?;
            let conn = build_misp_connector(&inst.settings, &inst.secrets);
            if conn.config.base_url.trim().is_empty() || conn.config.api_key.trim().is_empty() {
                return None;
            }
            conn.list_event_notes(ext_id).await.ok()
        }
        AlertSource::Grafana => {
            if !is_connector_enabled("grafana", &settings, &secrets) {
                return None;
            }
            let cfg = pick_grafana_instance_for_alert(&settings, &secrets, alert).ok()?;
            GrafanaQueueWriteback::new(cfg)
                .list_alert_notes(ext_id)
                .await
                .ok()
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) async fn dispatch_add_alert_note(
    state: &AppState,
    alert: &AlertQueueItem,
    actor: &str,
    clean_note: &str,
) -> (bool, String, AlertNote) {
    dispatch_add_alert_note_with_auth(state, alert, actor, clean_note, None).await
}

pub(crate) async fn dispatch_add_alert_note_with_auth(
    state: &AppState,
    alert: &AlertQueueItem,
    actor: &str,
    clean_note: &str,
    verified_auth: Option<&VerifiedPersonalWritebackAuth>,
) -> (bool, String, AlertNote) {
    let Ok(settings) = state.snapshot().map(|s| s.settings.clone()) else {
        return (
            false,
            "Saved note locally (settings lock unavailable).".into(),
            make_local_note(actor, clean_note, "local_soclens", "local_note"),
        );
    };
    let Ok(secrets) = state.effective_secrets_snapshot() else {
        return (
            false,
            "Saved note locally (secrets lock unavailable).".into(),
            make_local_note(actor, clean_note, "local_soclens", "local_note"),
        );
    };
    let ext_id = alert.external_id.trim();

    match &alert.source {
        AlertSource::SplunkEs => {
            let inst =
                match pick_integration_instance_for_alert("splunk", &settings, &secrets, alert) {
                    Ok(i) => i,
                    Err(msg) => {
                        return (
                            false,
                            format!("Saved note locally ({msg})"),
                            make_local_note(actor, clean_note, "local_soclens", "local_note"),
                        );
                    }
                };
            let mut conn = build_splunk_connector(&inst.settings, &inst.secrets);
            if let Some(verified_user) = verified_auth
                .and_then(|v| v.verified_splunk_username.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                conn.password = None;
                conn.username = Some(verified_user.to_string());
            }
            let note_author = verified_auth
                .and_then(|v| v.verified_splunk_username.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(actor);
            if conn.base_url.trim().is_empty() || !conn.has_auth() || ext_id.is_empty() {
                return (
                    false,
                    "Saved note locally (Splunk ES not configured).".into(),
                    make_local_note(note_author, clean_note, "local_soclens", "local_note"),
                );
            }
            let (ca, px) = resolve_connector_http_options(&inst.settings);
            match conn
                .add_note_only_with_http_options(
                    ext_id,
                    clean_note,
                    None,
                    ca.as_deref(),
                    px.as_deref(),
                )
                .await
            {
                Ok(created) => finish_synced_note(created, note_author, "Splunk ES"),
                Err(e) => local_fallback_failure(
                    note_author,
                    clean_note,
                    "local_soclens",
                    "local_note",
                    "Splunk ES",
                    e,
                ),
            }
        }
        AlertSource::SentinelOne => {
            let inst = match pick_integration_instance_for_alert(
                "sentinelone",
                &settings,
                &secrets,
                alert,
            ) {
                Ok(i) => i,
                Err(msg) => {
                    return (
                        false,
                        format!("Saved note locally ({msg})"),
                        make_local_note(actor, clean_note, "local_soclens", "local_note"),
                    );
                }
            };
            let conn = build_s1_connector(&inst.settings, &inst.secrets);
            if conn.base_url.trim().is_empty()
                || conn.api_token.trim().is_empty()
                || ext_id.is_empty()
            {
                return (
                    false,
                    "Saved note locally (SentinelOne not configured).".into(),
                    make_local_note(actor, clean_note, "local_soclens", "local_note"),
                );
            }
            let (ca, px) = resolve_connector_http_options(&inst.settings);
            match conn
                .add_threat_note_with_http_options(ext_id, clean_note, ca.as_deref(), px.as_deref())
                .await
            {
                Ok(created) => finish_synced_note(created, actor, "SentinelOne"),
                Err(e) => local_fallback_failure(
                    actor,
                    clean_note,
                    "local_soclens",
                    "local_note",
                    "SentinelOne",
                    e,
                ),
            }
        }
        AlertSource::RecordedFuture => {
            let inst = match pick_integration_instance_for_alert(
                "recorded_future",
                &settings,
                &secrets,
                alert,
            ) {
                Ok(i) => i,
                Err(msg) => {
                    return (
                        false,
                        format!("Saved note locally ({msg})"),
                        make_local_note(actor, clean_note, "local_soclens", "local_note"),
                    );
                }
            };
            let conn = build_rf_connector(&inst.settings, &inst.secrets);
            if conn.api_token.trim().is_empty() || ext_id.is_empty() {
                return (
                    false,
                    "Saved note locally (Recorded Future not configured).".into(),
                    make_local_note(actor, clean_note, "local_soclens", "local_note"),
                );
            }
            let (ca, px) = resolve_connector_http_options(&inst.settings);
            let is_pb = is_rf_playbook_alert(&alert.id, ext_id, &alert.raw_json);
            let prior_note = alert
                .raw_json
                .pointer("/review/note")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| alert.notes.first().map(|n| n.text.as_str()));
            match conn
                .add_note_only_with_http_options(
                    ext_id,
                    is_pb,
                    clean_note,
                    prior_note,
                    actor,
                    ca.as_deref(),
                    px.as_deref(),
                )
                .await
            {
                Ok(created) => finish_synced_note(created, actor, "Recorded Future"),
                Err(e) => local_fallback_failure(
                    actor,
                    clean_note,
                    "local_soclens",
                    "local_note",
                    "Recorded Future",
                    e,
                ),
            }
        }
        AlertSource::DfirIris => {
            let inst = match pick_integration_instance_for_alert(
                "dfir_iris",
                &settings,
                &secrets,
                alert,
            ) {
                Ok(i) => i,
                Err(msg) => {
                    return (
                        false,
                        format!("Saved note locally ({msg})"),
                        make_local_note(actor, clean_note, "local_soclens", "local_note"),
                    );
                }
            };
            let conn = build_dfir_iris_connector(&inst.settings, &inst.secrets);
            if conn.config.base_url.trim().is_empty()
                || conn.config.api_key.trim().is_empty()
                || ext_id.is_empty()
            {
                return (
                    false,
                    "Saved note locally (DFIR-IRIS not configured).".into(),
                    make_local_note(actor, clean_note, "local_soclens", "local_note"),
                );
            }
            match conn.add_alert_note(ext_id, clean_note).await {
                Ok(created) => finish_synced_note(created, actor, "DFIR-IRIS"),
                Err(e) => local_fallback_failure(
                    actor,
                    clean_note,
                    "local_soclens",
                    "local_note",
                    "DFIR-IRIS",
                    e,
                ),
            }
        }
        AlertSource::OpenCti => {
            let inst =
                match pick_integration_instance_for_alert("opencti", &settings, &secrets, alert) {
                    Ok(i) => i,
                    Err(msg) => {
                        return (
                            false,
                            format!("Saved note locally ({msg})"),
                            make_local_note(actor, clean_note, "local_soclens", "local_note"),
                        );
                    }
                };
            let conn = build_opencti_connector(&inst.settings, &inst.secrets);
            if conn.config.base_url.trim().is_empty()
                || conn.config.api_token.trim().is_empty()
                || ext_id.is_empty()
            {
                return (
                    false,
                    "Saved note locally (OpenCTI not configured).".into(),
                    make_local_note(actor, clean_note, "local_soclens", "local_note"),
                );
            }
            match conn.add_alert_note(ext_id, clean_note).await {
                Ok(created) => finish_synced_note(created, actor, "OpenCTI"),
                Err(e) => local_fallback_failure(
                    actor,
                    clean_note,
                    "local_soclens",
                    "local_note",
                    "OpenCTI",
                    e,
                ),
            }
        }
        AlertSource::ElasticSecurity => {
            let inst = match pick_integration_instance_for_alert(
                "elastic_security",
                &settings,
                &secrets,
                alert,
            ) {
                Ok(i) => i,
                Err(msg) => {
                    return (
                        false,
                        format!("Saved note locally ({msg})"),
                        make_local_note(actor, clean_note, "local_soclens", "local_note"),
                    );
                }
            };
            let conn = build_elastic_security_connector(&inst.settings, &inst.secrets);
            let has_kibana = !conn.config.kibana_url.trim().is_empty();
            let has_auth = !conn.config.api_key.trim().is_empty()
                || (!conn.config.username.trim().is_empty()
                    && !conn.config.password.trim().is_empty());
            if !has_kibana || !has_auth || ext_id.is_empty() {
                return (
                    false,
                    "Saved note locally (Elastic Security Kibana not configured).".into(),
                    make_local_note(actor, clean_note, "local_soclens", "local_note"),
                );
            }
            match conn.add_alert_note(ext_id, clean_note).await {
                Ok(created) => finish_synced_note(created, actor, "Elastic Security"),
                Err(e) => local_fallback_failure(
                    actor,
                    clean_note,
                    "local_soclens",
                    "local_note",
                    "Elastic Security",
                    e,
                ),
            }
        }
        AlertSource::Misp => {
            let inst = match pick_integration_instance_for_alert("misp", &settings, &secrets, alert)
            {
                Ok(i) => i,
                Err(msg) => {
                    return (
                        false,
                        format!("Saved note locally ({msg})"),
                        make_local_note(actor, clean_note, "local_soclens", "local_note"),
                    );
                }
            };
            let conn = build_misp_connector(&inst.settings, &inst.secrets);
            if conn.config.base_url.trim().is_empty()
                || conn.config.api_key.trim().is_empty()
                || ext_id.is_empty()
            {
                return (
                    false,
                    "Saved note locally (MISP not configured).".into(),
                    make_local_note(actor, clean_note, "local_soclens", "local_note"),
                );
            }
            match conn.add_event_note(ext_id, clean_note).await {
                Ok(created) => finish_synced_note(created, actor, "MISP"),
                Err(e) => local_fallback_failure(
                    actor,
                    clean_note,
                    "local_soclens",
                    "local_note",
                    "MISP",
                    e,
                ),
            }
        }
        AlertSource::Grafana => {
            if !is_connector_enabled("grafana", &settings, &secrets) {
                return (
                    false,
                    "Saved note locally (Grafana integration is disabled).".into(),
                    make_local_note(actor, clean_note, "local_soclens", "local_note"),
                );
            }
            if ext_id.is_empty() {
                return (
                    false,
                    "Saved note locally (Grafana alert external ID is missing).".into(),
                    make_local_note(actor, clean_note, "local_soclens", "local_note"),
                );
            }
            let cfg = match pick_grafana_instance_for_alert(&settings, &secrets, alert) {
                Ok(c) => c,
                Err(msg) => {
                    return (
                        false,
                        format!("Saved note locally ({msg})"),
                        make_local_note(actor, clean_note, "local_soclens", "local_note"),
                    );
                }
            };
            match GrafanaQueueWriteback::new(cfg)
                .add_alert_note(&alert.title, ext_id, clean_note)
                .await
            {
                Ok(created) => finish_synced_note(created, actor, "Grafana"),
                Err(e) => local_fallback_failure(
                    actor,
                    clean_note,
                    "local_soclens",
                    "local_note",
                    "Grafana",
                    e,
                ),
            }
        }
        _ => {
            let label = local_only_platform_label(alert);
            (
                false,
                format!("Saved note locally ({label} has no native alert notes API)."),
                make_local_note(actor, clean_note, "local_soclens", "local_note"),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    async fn local_only_platforms_return_explicit_local_note_and_message() {
        let dir = TempDirGuard::new("platform_notes_local");
        let state = AppState::new_for_test(dir.0.clone()).await;

        for (src, expected_label) in [
            (AlertSource::Wazuh, "Wazuh"),
            (AlertSource::OpenSearchSiem, "OpenSearch SIEM"),
            (AlertSource::Demo, "Demo"),
        ] {
            let alert = AlertQueueItem {
                id: format!("id_{expected_label}"),
                source: src,
                external_id: "EXT-1".into(),
                ..AlertQueueItem::default()
            };
            assert!(dispatch_fetch_alert_notes(&state, &alert).await.is_none());
            let (synced, msg, note) =
                dispatch_add_alert_note(&state, &alert, "analyst-one", "Investigated locally")
                    .await;
            assert!(!synced);
            assert!(msg.contains(expected_label));
            assert!(msg.contains("no native alert notes API"));
            assert_eq!(note.source, "local_soclens");
            assert_eq!(note.kind, "local_note");
        }
    }

    #[tokio::test]
    async fn t01_writeback_notes_rejects_disabled_or_missing_instance_without_fallback() {
        let dir = TempDirGuard::new("platform_notes_t01");
        let state = AppState::new_for_test(dir.0.clone()).await;
        state
            .update_snapshot(|snap| {
                snap.settings.s1_base_url = "https://s1-primary.example.test".into();
                snap.settings.splunk_base_url = "https://splunk-primary.example.test:8089".into();
                snap.settings.rf_base_url = "https://rf-primary.example.test".into();
                snap.settings.custom_fields.insert(
                    "sentinelone_instances_json".into(),
                    r#"[{"id":"mssp","name":"MSSP","enabled":false,"settings":{"s1_console_url":"https://s1-mssp.example.test"}}]"#.into(),
                );
                snap.settings.custom_fields.insert(
                    "dfir_iris_base_url".into(),
                    "https://iris-primary.example.test".into(),
                );
                snap.secrets
                    .insert("s1_token".into(), zeroize::Zeroizing::new("tok-default-s1".into()));
                snap.secrets
                    .insert("splunk_token".into(), zeroize::Zeroizing::new("tok-default-sp".into()));
                snap.secrets
                    .insert("rf_token".into(), zeroize::Zeroizing::new("tok-default-rf".into()));
                snap.secrets.insert(
                    "dfir_iris_api_key".into(),
                    zeroize::Zeroizing::new("tok-default-iris".into()),
                );
            })
            .unwrap();

        for (src, inst_id) in [
            (AlertSource::SentinelOne, "mssp"),
            (AlertSource::SplunkEs, "deleted-splunk"),
            (AlertSource::RecordedFuture, "missing-rf"),
            (AlertSource::DfirIris, "missing-iris"),
        ] {
            let alert = AlertQueueItem {
                id: format!("id_{inst_id}"),
                source: src,
                external_id: "EXT-99".into(),
                instance_id: inst_id.into(),
                ..AlertQueueItem::default()
            };
            assert!(
                dispatch_fetch_alert_notes(&state, &alert).await.is_none(),
                "fetch notes must fail closed for {inst_id}"
            );
            let (synced, msg, _) =
                dispatch_add_alert_note(&state, &alert, "analyst-one", "Note text").await;
            assert!(!synced, "add note must not sync for {inst_id}");
            assert!(
                msg.contains("refusing cross-instance writeback"),
                "expected fail-closed message for {inst_id}, got: {msg}"
            );
        }
    }
}
