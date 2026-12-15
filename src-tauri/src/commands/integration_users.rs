//! Unified read-only integration user directory listing command with 5-minute TTL caching,
//! strict `integration_id` allowlisting, and fail-closed secret redaction.

use crate::commands::auth::require_unlocked;
use crate::commands::connectors::{
    build_rf_connector, build_s1_connector, build_splunk_connector, is_connector_enabled,
    resolve_connector_http_options,
};
use crate::commands::connectors_top25::{
    build_dfir_iris_connector, build_elastic_security_connector, build_jira_cloud_connector,
    build_misp_connector, build_okta_connector, build_opencti_connector,
    build_servicenow_connector, build_slack_connector,
};
use crate::commands::rbac::authorize_analyst_or_admin;
use crate::ipc_error::IpcError;
use crate::state::AppState;
use soclens_connectors::grafana::{resolve_grafana_instances, GrafanaClient};
use soclens_connectors::salesforce::{resolve_salesforce_instances, SalesforceClient};
use soclens_connectors::user_directory::{
    is_directory_capable_integration, normalize_and_dedup_users, IntegrationUserOption,
    IntegrationUsersResponse,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use std::collections::HashMap;
use tauri::State;

const MAX_DIRECTORY_USERS: usize = 500;

fn mk_user(
    id: String,
    username: String,
    display_name: String,
    email: String,
    source: &str,
) -> IntegrationUserOption {
    IntegrationUserOption {
        id,
        username,
        display_name,
        email: (!email.trim().is_empty()).then_some(email),
        source: source.into(),
    }
}

fn not_configured_response(integration_id: &str) -> IntegrationUsersResponse {
    IntegrationUsersResponse {
        integration_id: integration_id.to_string(),
        users: Vec::new(),
        hydrated: false,
        source: "not_configured".into(),
        error: None,
    }
}

fn error_response(integration_id: &str, err: impl std::fmt::Display) -> IntegrationUsersResponse {
    IntegrationUsersResponse {
        integration_id: integration_id.to_string(),
        users: Vec::new(),
        hydrated: false,
        source: "error".into(),
        error: Some(redact_secrets(&err.to_string())),
    }
}

async fn fetch_users_for_connector(
    id: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Option<Result<Vec<IntegrationUserOption>, String>> {
    match id {
        "splunk" => {
            let conn = build_splunk_connector(settings, secrets);
            if conn.base_url.trim().is_empty() || !conn.has_auth() {
                return None;
            }
            let (ca, proxy) = resolve_connector_http_options(settings);
            let res = conn
                .fetch_es_users_with_http_options(ca.as_deref(), proxy.as_deref())
                .await;
            Some(
                res.map(|l| {
                    l.into_iter()
                        .map(|u| {
                            mk_user(
                                u.username.clone(),
                                u.username,
                                u.realname,
                                u.email,
                                "splunk",
                            )
                        })
                        .collect()
                })
                .map_err(|e| e.to_string()),
            )
        }
        "dfir_iris" => {
            let conn = build_dfir_iris_connector(settings, secrets);
            if conn.config.base_url.trim().is_empty() || conn.config.api_key.trim().is_empty() {
                return None;
            }
            let res = conn.list_users().await;
            Some(
                res.map(|l| {
                    l.into_iter()
                        .filter(|u| u.user_active)
                        .map(|u| {
                            mk_user(
                                u.user_id.to_string(),
                                u.user_login,
                                u.user_name,
                                u.user_email,
                                "dfir_iris",
                            )
                        })
                        .collect()
                })
                .map_err(|e| e.to_string()),
            )
        }
        "opencti" => {
            let conn = build_opencti_connector(settings, secrets);
            if conn.config.base_url.trim().is_empty() || conn.config.api_token.trim().is_empty() {
                return None;
            }
            let res = conn.list_users().await;
            Some(
                res.map(|l| {
                    l.into_iter()
                        .map(|u| {
                            let un = if u.user_email.trim().is_empty() {
                                u.name.clone()
                            } else {
                                u.user_email.clone()
                            };
                            mk_user(u.id, un, u.name, u.user_email, "opencti")
                        })
                        .collect()
                })
                .map_err(|e| e.to_string()),
            )
        }
        "salesforce" => {
            let cfg = resolve_salesforce_instances(settings, secrets)
                .into_iter()
                .find(|c| c.has_credentials())?;
            let client = SalesforceClient::new(cfg);
            let tx = client.transport();
            let res = client.list_active_users_with(&tx, 200).await;
            Some(
                res.map(|l| {
                    l.into_iter()
                        .filter(|u| u.is_active)
                        .map(|u| mk_user(u.id, u.username, u.name, u.email, "salesforce"))
                        .collect()
                })
                .map_err(|e| e.to_string()),
            )
        }
        "servicenow" => {
            let conn = build_servicenow_connector(settings, secrets);
            if !conn.config.has_credentials() {
                return None;
            }
            let tx = conn.transport();
            let res = conn.hydrate_options_with(&tx, None, None, None, 100).await;
            Some(
                res.map(|b| {
                    b.assignees
                        .into_iter()
                        .filter(|u| u.active)
                        .map(|u| mk_user(u.sys_id, u.user_name, u.name, u.email, "servicenow"))
                        .collect()
                })
                .map_err(|e| e.to_string()),
            )
        }
        "elastic_security" => {
            let conn = build_elastic_security_connector(settings, secrets);
            let has_url =
                !conn.config.es_url.trim().is_empty() || !conn.config.kibana_url.trim().is_empty();
            let has_auth = !conn.config.api_key.trim().is_empty()
                || (!conn.config.username.trim().is_empty()
                    && !conn.config.password.trim().is_empty());
            if !has_url || !has_auth {
                return None;
            }
            Some(conn.list_users().await.map_err(|e| e.to_string()))
        }
        "misp" => {
            let conn = build_misp_connector(settings, secrets);
            if conn.config.base_url.trim().is_empty() || conn.config.api_key.trim().is_empty() {
                return None;
            }
            Some(conn.list_users().await.map_err(|e| e.to_string()))
        }
        "slack" => {
            let conn = build_slack_connector(settings, secrets);
            if !conn.config.has_bot_token() {
                return None;
            }
            let tx = conn.transport();
            Some(conn.list_users_with(&tx).await.map_err(|e| e.to_string()))
        }
        "jira_cloud" => {
            let conn = build_jira_cloud_connector(settings, secrets);
            if conn.config.base_url.trim().is_empty()
                || conn.config.email.trim().is_empty()
                || conn.config.api_token.trim().is_empty()
            {
                return None;
            }
            Some(conn.list_users().await.map_err(|e| e.to_string()))
        }
        "okta" => {
            let conn = build_okta_connector(settings, secrets);
            if conn.config.domain_url.trim().is_empty() || conn.config.api_token.trim().is_empty() {
                return None;
            }
            Some(conn.list_users().await.map_err(|e| e.to_string()))
        }
        "sentinelone" => {
            let conn = build_s1_connector(settings, secrets);
            if conn.base_url.trim().is_empty() || conn.api_token.trim().is_empty() {
                return None;
            }
            Some(conn.list_users().await.map_err(|e| e.to_string()))
        }
        "recorded_future" => {
            let conn = build_rf_connector(settings, secrets);
            if conn.api_token.trim().is_empty() {
                return None;
            }
            let (ca, proxy) = resolve_connector_http_options(settings);
            Some(
                conn.list_users_with_http_options(ca.as_deref(), proxy.as_deref())
                    .await
                    .map_err(|e| e.to_string()),
            )
        }
        "grafana" => {
            let cfg = resolve_grafana_instances(settings, secrets)
                .into_iter()
                .find(|c| !c.base_url.trim().is_empty() && c.has_credentials())?;
            Some(
                GrafanaClient::new(cfg)
                    .list_org_users()
                    .await
                    .map_err(|e| e.to_string()),
            )
        }
        _ => None,
    }
}

pub async fn list_integration_users_inner(
    state: &AppState,
    integration_id: String,
    refresh: Option<bool>,
) -> Result<IntegrationUsersResponse, IpcError> {
    list_integration_users_for_instance_inner(state, integration_id, None, refresh).await
}

pub async fn list_integration_users_for_instance_inner(
    state: &AppState,
    integration_id: String,
    instance_id: Option<String>,
    refresh: Option<bool>,
) -> Result<IntegrationUsersResponse, IpcError> {
    require_unlocked(state).map_err(IpcError::from)?;
    let _actor = authorize_analyst_or_admin(state, "list_integration_users")
        .await
        .map_err(IpcError::from)?;

    let id = integration_id.trim().to_ascii_lowercase();
    if !is_directory_capable_integration(&id) {
        return Err(IpcError::validation(format!(
            "Validation error: unsupported or invalid integration_id '{}'.",
            redact_secrets(integration_id.trim())
        )));
    }

    let clean_inst = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let inst_cache_part = clean_inst.as_deref().unwrap_or("default");

    let active_profile = state
        .settings_store
        .lock()
        .map(|g| g.active_profile.trim().to_string())
        .unwrap_or_default();
    let cache_key = format!("{active_profile}:{id}:{inst_cache_part}");

    if !refresh.unwrap_or(false) {
        if let Some(cached) = state.get_cached_integration_users(&cache_key) {
            return Ok(cached);
        }
    }

    let snap = state.snapshot().map_err(IpcError::from)?;
    if !is_connector_enabled(&id, &snap.settings, &snap.effective_secrets) {
        return Ok(not_configured_response(&id));
    }

    let (eff_settings, eff_secrets) =
        if soclens_core::multi_instance::is_multi_instance_integration(&id) {
            let instances = soclens_core::multi_instance::resolve_integration_instances(
                &id,
                &snap.settings,
                &snap.effective_secrets,
            );
            if let Some(wanted) = clean_inst.as_deref() {
                let Some(found) = instances
                    .into_iter()
                    .find(|i| i.enabled && i.instance_id.eq_ignore_ascii_case(wanted))
                else {
                    return Err(IpcError::validation(format!(
                        "Integration '{id}' instance '{}' is not configured or disabled.",
                        redact_secrets(wanted)
                    )));
                };
                (found.settings, found.secrets)
            } else {
                let enabled: Vec<_> = instances.into_iter().filter(|i| i.enabled).collect();
                if let Some(primary) = enabled
                    .iter()
                    .find(|i| i.instance_id == soclens_core::multi_instance::DEFAULT_INSTANCE_ID)
                {
                    (primary.settings.clone(), primary.secrets.clone())
                } else if enabled.len() == 1 {
                    let only = enabled.into_iter().next().unwrap();
                    (only.settings, only.secrets)
                } else if enabled.is_empty() {
                    return Ok(not_configured_response(&id));
                } else {
                    return Err(IpcError::validation(format!(
                        "Integration '{id}' has multiple enabled instances; specify instance_id."
                    )));
                }
            }
        } else {
            (snap.settings.clone(), snap.effective_secrets.clone())
        };

    let Some(res) = fetch_users_for_connector(&id, &eff_settings, &eff_secrets).await else {
        return Ok(not_configured_response(&id));
    };

    let response = match res {
        Ok(raw_users) => {
            let users = normalize_and_dedup_users(raw_users, MAX_DIRECTORY_USERS);
            let out = IntegrationUsersResponse {
                integration_id: id.clone(),
                users,
                hydrated: true,
                source: id,
                error: None,
            };
            state.set_cached_integration_users(cache_key, out.clone());
            out
        }
        Err(err) => error_response(&id, err),
    };
    Ok(response)
}

#[tauri::command]
pub async fn list_integration_users(
    state: State<'_, AppState>,
    integration_id: String,
    refresh: Option<bool>,
    instance_id: Option<String>,
) -> Result<IntegrationUsersResponse, IpcError> {
    list_integration_users_for_instance_inner(&state, integration_id, instance_id, refresh).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_state::AuthPhase;
    use crate::commands::settings_validation::validate_ai_task_routing_in_map;
    use crate::commands::test_support::TestWorkspace;

    #[tokio::test]
    async fn t01_locked_vault_rejects_list_integration_users() {
        let ws = TestWorkspace::new("int_users_locked");
        let state = ws.state().await;
        state.auth.lock().unwrap().phase = AuthPhase::Locked;

        let err = list_integration_users_inner(&state, "splunk".into(), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "permission_denied");
    }

    #[tokio::test]
    async fn t02_invalid_and_traversal_integration_ids_rejected() {
        let ws = TestWorkspace::new("int_users_invalid");
        let state = ws.state().await;

        for bad in [
            "../splunk",
            "splunk/../../etc",
            "",
            "unknown_siem",
            "slack;id",
        ] {
            let err = list_integration_users_inner(&state, bad.into(), None)
                .await
                .unwrap_err();
            assert_eq!(
                err.code(),
                "validation",
                "expected validation error for {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn unconfigured_connector_returns_not_configured_without_network() {
        let ws = TestWorkspace::new("int_users_unconfigured");
        let state = ws.state().await;

        let resp = list_integration_users_inner(&state, "splunk".into(), None)
            .await
            .unwrap();
        assert!(!resp.hydrated);
        assert_eq!(resp.source, "not_configured");
        assert!(resp.users.is_empty());
        assert!(resp.error.is_none());
    }

    #[test]
    fn t06_settings_validation_rejects_embedding_model_in_ai_task_routing() {
        let mut map = HashMap::new();
        map.insert(
            "ai_task_routing".to_string(),
            r#"{"triage_fast_model":"text-embedding-3-small"}"#.to_string(),
        );
        let err = validate_ai_task_routing_in_map(&map).unwrap_err();
        assert!(err.contains("embedding"));

        let mut alias_map = HashMap::new();
        alias_map.insert(
            "ai_task_routing_json".to_string(),
            r#"{"naming_model":"nomic-embed-text"}"#.to_string(),
        );
        let err_alias = validate_ai_task_routing_in_map(&alias_map).unwrap_err();
        assert!(err_alias.contains("embedding"));

        let mut valid = HashMap::new();
        valid.insert(
            "ai_task_routing".to_string(),
            r#"{"triage_fast_model":"gpt-4o","embedding_model":"text-embedding-3-small"}"#
                .to_string(),
        );
        assert!(validate_ai_task_routing_in_map(&valid).is_ok());
    }
}
