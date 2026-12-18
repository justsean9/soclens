//! Sigma studio, Splunk dry-run, OSINT/TI lookup, memory-only PAM hydration,
//! Copilot OAuth, and AI model discovery commands.

pub use crate::commands::connectors::test_connector_health_inner;
pub use crate::commands::studios_entities::*;
pub use crate::commands::studios_knowledge::*;
pub use crate::commands::studios_static_context::*;

use crate::commands::connectors::{
    build_rf_connector, build_splunk_connector, resolve_connector_http_options,
    sync_connectors_detailed, test_connector_health_mode_inner,
};
use crate::commands::fs_guard::{validate_existing_dir_contained, validate_output_dir_contained};
use crate::commands::rbac::{
    is_caller_admin, redacted_audit_log, refresh_active_db_admin_rows, resolve_verified_identity,
    secret_key_aliases,
};
use crate::state::AppState;
use soclens_ai::copilot::{start_device_code_flow_with_tls_options, DeviceCodePrompt};
use soclens_ai::providers::{can_attach_provider_key, discover_ai_models};
use soclens_connectors::http_client::{
    is_loopback_host, is_public_ip, validate_external_ioc_target, validate_ollama_base_url,
    validate_scheme_tokens_in_text,
};
use soclens_connectors::osint::{
    build_osint_feed_catalog, build_recorded_future_hit, filter_osint_16_feed_secrets,
    filter_osint_secrets, lookup_ioc_across_16_feeds_with_tls_options,
    redact_indicator_for_display, OsintFeedCatalogResponse, OsintFeedHit, OsintLookupBundle,
};
use soclens_connectors::splunk::validate_readonly_spl;
use soclens_core::ioc::{extract_iocs, refang_text, IocKind};
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use soclens_secrets::pam::{
    fetch_pam_secrets_with_options, validate_pam_base_url, PamFetchRequest, PamHttpOptions,
    PamProviderKind,
};
use soclens_secrets::pam_akeyless::DEFAULT_AKEYLESS_BASE_URL;
use soclens_sigma::{
    convert_sigma_yaml, export_directory_to_splunk, list_starter_rules, scan_sigma_directory,
    BulkExportReport, SigmaConversionOutput, SigmaConversionProfile, SigmaLibraryEntry,
};
use soclens_storage::audit_repo;
use std::net::IpAddr;
use std::path::Path;
use tauri::{AppHandle, State};
use url::{Host, Url};
use zeroize::Zeroizing;

#[tauri::command]
pub async fn convert_sigma(
    state: State<'_, AppState>,
    yaml: String,
    profile: SigmaConversionProfile,
) -> Result<Vec<SigmaConversionOutput>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    convert_sigma_yaml(&yaml, &profile).map_err(|e| crate::ipc_error::IpcError::from(e.to_string()))
}

#[tauri::command]
pub async fn list_sigma_library(
    state: State<'_, AppState>,
) -> Result<Vec<SigmaLibraryEntry>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    Ok(list_starter_rules())
}

pub async fn scan_sigma_folder_inner(
    state: &AppState,
    folder_path: String,
) -> Result<Vec<SigmaLibraryEntry>, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let canonical_dir = validate_existing_dir_contained(state, &folder_path)?;
    let entries = tokio::task::spawn_blocking(move || scan_sigma_directory(&canonical_dir, 250))
        .await
        .map_err(|e| redact_secrets(&format!("Sigma scan task failed: {e}")))?;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    Ok(entries)
}

#[tauri::command]
pub async fn scan_sigma_folder(
    state: State<'_, AppState>,
    folder_path: String,
) -> Result<Vec<SigmaLibraryEntry>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    scan_sigma_folder_inner(&state, folder_path)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn export_sigma_bulk_inner(
    state: &AppState,
    input_dir: String,
    output_dir: String,
    profile: SigmaConversionProfile,
) -> Result<BulkExportReport, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let canonical_input = validate_existing_dir_contained(state, &input_dir)?;
    let canonical_output = validate_output_dir_contained(state, &output_dir)?;
    let report = tokio::task::spawn_blocking(move || {
        let report = export_directory_to_splunk(&canonical_input, &canonical_output, &profile)
            .map_err(|e| e.to_string())?;
        for generated in &report.generated_files {
            let gen_canon = dunce::canonicalize(Path::new(generated)).map_err(|_| {
                "Validation error: generated export file could not be verified.".to_string()
            })?;
            if !super::fs_guard::is_path_contained_in(&gen_canon, &canonical_output) {
                return Err(
                    "Permission denied: generated export file escaped output directory.".into(),
                );
            }
        }
        Ok::<_, String>(report)
    })
    .await
    .map_err(|e| redact_secrets(&format!("Sigma export task failed: {e}")))??;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    Ok(report)
}

#[tauri::command]
pub async fn export_sigma_bulk(
    state: State<'_, AppState>,
    input_dir: String,
    output_dir: String,
    profile: SigmaConversionProfile,
) -> Result<BulkExportReport, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    export_sigma_bulk_inner(&state, input_dir, output_dir, profile)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn dry_run_splunk_query_inner(
    state: &AppState,
    spl: String,
) -> Result<serde_json::Value, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let validated = match validate_readonly_spl(&spl) {
        Ok(q) => q,
        Err(e) => {
            let err_msg = redact_secrets(&e.to_string());
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "splunk_dry_run",
                    "splunk",
                    "blocked",
                    &format!("Blocked SPL dry-run: {err_msg}"),
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(err_msg);
        }
    };

    let settings = state.snapshot()?.settings.clone();
    let (_, https_proxy) = resolve_connector_http_options(&settings);
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_splunk_connector(&settings, &secrets);
    if conn.base_url.trim().is_empty() || !conn.has_auth() {
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(&actor, "splunk_dry_run", "splunk", "validated", &validated),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Ok(serde_json::json!({
            "validated_readonly_spl": validated,
            "note": "Read-only SPL guardrail passed. Configure Splunk URL & token in Settings to execute live."
        }));
    }
    if !crate::commands::connectors::is_connector_enabled("splunk", &settings, &secrets) {
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "splunk_dry_run",
                "splunk",
                "blocked",
                "Splunk integration is disabled",
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err("Splunk integration is disabled by admin policy.".into());
    }

    match conn
        .oneshot_search_with_http_options(
            &validated,
            "-5m",
            "now",
            10,
            None,
            30,
            https_proxy.as_deref(),
        )
        .await
    {
        Ok(res) => {
            let count = res.results.len();
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "splunk_dry_run",
                    "splunk",
                    "ok",
                    &format!(
                        "Executed readonly SPL (results={count}): {}",
                        res.executed_query
                    ),
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            Ok(serde_json::json!({
                "executed_query": res.executed_query,
                "count": count,
                "sample": res.results.into_iter().take(3).collect::<Vec<_>>(),
            }))
        }
        Err(e) => {
            let err_msg = redact_secrets(&e.to_string());
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "splunk_dry_run",
                    "splunk",
                    "error",
                    &format!("Dry-run failed: {err_msg}"),
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            Err(err_msg)
        }
    }
}

#[tauri::command]
pub async fn dry_run_splunk_query(
    state: State<'_, AppState>,
    spl: String,
) -> Result<serde_json::Value, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    dry_run_splunk_query_inner(&state, spl)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

fn check_host_public_for_external_lookup(host_raw: &str) -> Result<(), String> {
    let trimmed = host_raw.trim().trim_matches(['[', ']']);
    if trimmed.is_empty() {
        return Ok(());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return Err("Blocked outbound OSINT/TI lookup for local or internal host.".into());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err("Blocked outbound OSINT/TI lookup for non-public IP address.".into());
        }
        return Ok(());
    }
    // `url::Host::parse` parses alternate/obfuscated IPv4/IPv6 forms (octal 010.0.0.1,
    // leading zeros 127.00.00.01, hex 0x7f000001, integer 2130706433, shorthand 127.1).
    // Any host parsed as an IP here failed Rust's strict canonical `IpAddr` parser above,
    // so fail closed to eliminate parser differentials across resolvers and feeds.
    if let Ok(parsed_host) = Host::parse(trimmed) {
        match parsed_host {
            Host::Ipv4(_) | Host::Ipv6(_) => {
                return Err(
                    "Blocked outbound OSINT/TI lookup for non-canonical or obfuscated IP address."
                        .into(),
                );
            }
            Host::Domain(_) => {}
        }
    }
    Ok(())
}

pub(crate) fn validate_indicator_for_external_lookup(raw_indicator: &str) -> Result<(), String> {
    let trimmed = raw_indicator.trim();
    if trimmed.is_empty() {
        return Err("Validation error: indicator cannot be empty.".into());
    }
    let refanged = refang_text(trimmed);
    let candidate = refanged.trim();
    validate_scheme_tokens_in_text(candidate).map_err(|e| e.to_string())?;
    let extracted = extract_iocs(candidate);

    if !candidate.contains(char::is_whitespace) {
        let single_kind = extracted
            .first()
            .filter(|i| i.value.eq_ignore_ascii_case(candidate))
            .map(|i| format!("{:?}", i.kind).to_lowercase());
        validate_external_ioc_target(candidate, single_kind.as_deref())
            .map_err(|e| e.to_string())?;
        if let Ok(parsed_url) = Url::parse(candidate) {
            if let Some(host) = parsed_url.host_str() {
                check_host_public_for_external_lookup(host)?;
            }
        } else {
            check_host_public_for_external_lookup(candidate)?;
        }
    } else if extracted.is_empty() {
        return Err(
            "Blocked outbound OSINT/TI lookup: no valid public IOC indicator detected in input."
                .into(),
        );
    }

    for ioc in extracted {
        let kind_str = format!("{:?}", ioc.kind).to_lowercase();
        validate_external_ioc_target(&ioc.value, Some(kind_str.as_str()))
            .map_err(|e| e.to_string())?;
        match ioc.kind {
            IocKind::Ipv4 => {
                // Fail closed if an extracted IPv4 indicator cannot be canonically parsed
                // (e.g., octal/leading-zero notation) or resolves to a non-public IP.
                match ioc.value.trim().parse::<IpAddr>() {
                    Ok(ip) if is_public_ip(ip) => {}
                    _ => {
                        return Err(
                            "Blocked outbound OSINT/TI lookup for non-public or non-canonical IP address."
                                .into(),
                        );
                    }
                }
            }
            IocKind::Url => {
                let parsed = Url::parse(ioc.value.trim()).map_err(|_| {
                    "Blocked outbound OSINT/TI lookup for malformed URL indicator.".to_string()
                })?;
                let host = parsed.host_str().ok_or_else(|| {
                    "Blocked outbound OSINT/TI lookup for URL missing host.".to_string()
                })?;
                check_host_public_for_external_lookup(host)?;
            }
            IocKind::Domain => {
                check_host_public_for_external_lookup(&ioc.value)?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub async fn lookup_ioc_intel_inner(
    state: &AppState,
    indicator: String,
) -> Result<OsintLookupBundle, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    if let Err(reason) = validate_indicator_for_external_lookup(&indicator) {
        let safe_indicator = redact_indicator_for_display(&indicator);
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "osint_lookup_blocked",
                &safe_indicator,
                "blocked",
                &reason,
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Ok(OsintLookupBundle {
            indicator: safe_indicator,
            kind: "blocked".into(),
            feeds: vec![OsintFeedHit {
                feed: "security_guard".into(),
                status: "blocked".into(),
                verdict: "private_ip".into(),
                summary: reason,
                display_name: "Security Guard".into(),
                tier: "guard".into(),
                latency_ms: 0,
                score: None,
                metrics: Vec::new(),
                tags: Vec::new(),
                raw_data: None,
                external_url: None,
            }],
            queried_at: chrono::Utc::now().to_rfc3339(),
            duration_ms: 0,
        });
    }

    let secrets = state.effective_secrets_snapshot()?;
    let settings = state.snapshot()?.settings.clone();
    if !crate::commands::connectors::is_connector_enabled("osint", &settings, &secrets) {
        return Err(
            "OSINT Enrichment integration is disabled. Enable it in Settings -> Integrations Hub."
                .into(),
        );
    }
    let (ca_bundle, https_proxy) = resolve_connector_http_options(&settings);
    let osint_16_secrets = filter_osint_16_feed_secrets(&secrets);
    let osint_secrets = filter_osint_secrets(&secrets);
    let mut bundle = lookup_ioc_across_16_feeds_with_tls_options(
        &indicator,
        &osint_16_secrets,
        settings.effective_verify_ssl(),
        ca_bundle.as_deref(),
        https_proxy.as_deref(),
    )
    .await;

    let rf_enabled =
        crate::commands::connectors::is_connector_enabled("recorded_future", &settings, &secrets);
    let rf = build_rf_connector(&settings, &osint_secrets);
    if rf_enabled && !rf.api_token.trim().is_empty() {
        let extracted = extract_iocs(&indicator);
        if let Some(first) = extracted.first() {
            let (etype, lookup_val) = match first.kind {
                IocKind::Ipv4 => ("ip", first.value.as_str()),
                IocKind::Domain => ("domain", first.value.as_str()),
                IocKind::Url => ("url", first.value.as_str()),
                IocKind::Cve => ("vulnerability", first.value.as_str()),
                IocKind::Email => (
                    "domain",
                    first
                        .value
                        .rsplit_once('@')
                        .map(|(_, dom)| dom)
                        .unwrap_or(first.value.as_str()),
                ),
                _ => ("hash", first.value.as_str()),
            };
            if validate_indicator_for_external_lookup(lookup_val).is_ok() {
                let rf_started = std::time::Instant::now();
                if let Ok(hit) = rf
                    .lookup_entity_with_http_options(
                        etype,
                        lookup_val,
                        ca_bundle.as_deref(),
                        https_proxy.as_deref(),
                    )
                    .await
                {
                    let rf_latency = rf_started.elapsed().as_millis() as u64;
                    bundle.feeds.insert(
                        0,
                        build_recorded_future_hit(
                            hit.risk_score,
                            &hit.criticality,
                            &hit.summary,
                            etype,
                            rf_latency,
                            &rf.api_token,
                        ),
                    );
                }
            }
        }
    }
    Ok(bundle)
}

#[tauri::command]
pub async fn lookup_ioc_intel(
    state: State<'_, AppState>,
    indicator: String,
) -> Result<OsintLookupBundle, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    lookup_ioc_intel_inner(&state, indicator)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn get_osint_feed_catalog_inner(
    state: &AppState,
) -> Result<OsintFeedCatalogResponse, String> {
    crate::commands::auth::require_unlocked(state)?;
    let _ = resolve_verified_identity(state)?;
    let secrets = state.effective_secrets_snapshot()?;
    let settings = state.snapshot()?.settings.clone();
    let osint_enabled =
        crate::commands::connectors::is_connector_enabled("osint", &settings, &secrets);
    let rf_enabled =
        crate::commands::connectors::is_connector_enabled("recorded_future", &settings, &secrets);
    let osint_secrets = filter_osint_secrets(&secrets);
    Ok(build_osint_feed_catalog(
        osint_enabled,
        rf_enabled,
        &osint_secrets,
    ))
}

#[tauri::command]
pub async fn get_osint_feed_catalog(
    state: State<'_, AppState>,
) -> Result<OsintFeedCatalogResponse, crate::ipc_error::IpcError> {
    get_osint_feed_catalog_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub(crate) fn pam_saved_secret_key(provider: &PamProviderKind) -> &'static str {
    match provider {
        PamProviderKind::HashicorpVault => "vault_token",
        PamProviderKind::OnePasswordConnect => "onepassword_token",
        PamProviderKind::Bitwarden => "bitwarden_token",
        PamProviderKind::DelineaSecretServer => "tss_access_token",
        PamProviderKind::Akeyless => "akeyless_token",
    }
}

pub(crate) fn pam_saved_url_key(provider: &PamProviderKind) -> &'static str {
    match provider {
        PamProviderKind::HashicorpVault => "vault_url",
        PamProviderKind::OnePasswordConnect => "onepassword_url",
        PamProviderKind::Bitwarden => "bitwarden_url",
        PamProviderKind::DelineaSecretServer => "tss_url",
        PamProviderKind::Akeyless => "akeyless_url",
    }
}

pub(crate) fn scrub_pam_credential_error(raw: &str, cred: &str) -> String {
    let mut msg = raw.to_string();
    if !cred.is_empty() {
        msg = msg.replace(cred, "[REDACTED]");
        if let Some((_, key)) = cred.split_once(':') {
            if !key.is_empty() {
                msg = msg.replace(key, "[REDACTED]");
            }
        }
    }
    redact_secrets(&msg)
}

fn pam_provider_matches_strict(configured: &str, provider: &PamProviderKind) -> bool {
    match configured.trim().to_ascii_lowercase().as_str() {
        "hashicorp_vault" => matches!(provider, PamProviderKind::HashicorpVault),
        "onepassword_connect" | "one_password_connect" => {
            matches!(provider, PamProviderKind::OnePasswordConnect)
        }
        "bitwarden" => matches!(provider, PamProviderKind::Bitwarden),
        "secret_server" | "delinea_secret_server" => {
            matches!(provider, PamProviderKind::DelineaSecretServer)
        }
        "akeyless" => matches!(provider, PamProviderKind::Akeyless),
        _ => false,
    }
}

/// Resolve the single authoritative PAM base URL authorized to receive a saved token for `provider`,
/// enforcing `db_admin` lock precedence and `secret_sources` origin isolation (no cross-provider bleed).
pub(crate) fn resolve_authorized_pam_base_url(
    state: &AppState,
    provider: &PamProviderKind,
) -> Result<Option<String>, String> {
    let url_key = pam_saved_url_key(provider);
    let secret_key = pam_saved_secret_key(provider);

    let mut locked_db_url: Option<String> = None;
    let mut unlocked_db_url: Option<String> = None;
    let mut has_db_url_row = false;
    let snap = state
        .snapshot()
        .map_err(|_| "Admin settings state unavailable.".to_string())?;
    let mut secret_from_db_admin =
        crate::state_persistence::lookup_ci(&snap.secret_sources, secret_key)
            .is_some_and(|s| s == "db_admin");

    {
        for row in snap.db_admin_rows.iter() {
            let k = row.key.trim();
            if k.eq_ignore_ascii_case(secret_key)
                && (row.locked_for_analysts || !row.value_text.trim().is_empty())
            {
                secret_from_db_admin = true;
            }
            if k.eq_ignore_ascii_case(url_key) {
                has_db_url_row = true;
                let val = row.value_text.trim().to_string();
                if row.locked_for_analysts {
                    locked_db_url = Some(val);
                } else if !val.is_empty() {
                    unlocked_db_url = Some(val);
                }
            }
        }
    }

    if let Some(locked_val) = locked_db_url {
        return Ok((!locked_val.is_empty()).then_some(locked_val));
    }

    if secret_from_db_admin {
        if let Some(db_url) = unlocked_db_url {
            return Ok(Some(db_url));
        }
        if !has_db_url_row && matches!(provider, PamProviderKind::Akeyless) {
            return Ok(Some(DEFAULT_AKEYLESS_BASE_URL.to_string()));
        }
        return Ok(None);
    }

    {
        let store = state
            .settings_store
            .lock()
            .map_err(|_| "Settings store unavailable.".to_string())?;
        if let Some(prof) = store.profiles.get(&store.active_profile) {
            if let Some(val) = crate::state_persistence::lookup_ci(prof, url_key) {
                return Ok(Some(val.to_string()));
            }
        }
    }
    if let Some(db_url) = unlocked_db_url {
        return Ok(Some(db_url));
    }
    {
        let settings = &snap.settings;
        if !settings.pam_url.trim().is_empty()
            && pam_provider_matches_strict(&settings.pam_provider, provider)
        {
            return Ok(Some(settings.pam_url.trim().to_string()));
        }
    }
    if matches!(provider, PamProviderKind::Akeyless) {
        return Ok(Some(DEFAULT_AKEYLESS_BASE_URL.to_string()));
    }
    Ok(None)
}

/// Origin-bind saved PAM credentials so stored tokens cannot be sent to arbitrary untrusted URLs.
pub(crate) fn validate_saved_pam_origin(
    state: &AppState,
    provider: &PamProviderKind,
    base_url: &str,
) -> Result<(), String> {
    let target = validate_pam_base_url(base_url).map_err(|e| redact_secrets(&e.to_string()))?;
    let target_origin = target.origin();
    let url_key = pam_saved_url_key(provider);

    let authorized = resolve_authorized_pam_base_url(state, provider)?;
    let origin_allowed = authorized
        .and_then(|candidate| validate_pam_base_url(&candidate).ok())
        .map(|u| u.origin() == target_origin)
        .unwrap_or(false);
    if !origin_allowed {
        return Err(format!(
            "Saved PAM token cannot be sent to an unconfigured origin; save '{url_key}' in Settings first or provide an explicit Auth Token."
        ));
    }
    Ok(())
}

fn lookup_saved_pam_token(
    state: &AppState,
    secret_key: &str,
) -> Result<Option<Zeroizing<String>>, String> {
    let snap = state.snapshot()?;
    let from_pam = crate::state_persistence::lookup_ci_zeroizing(&snap.pam_secrets, secret_key)
        .filter(|s| !crate::pam_auto::has_pam_ref_prefix(s))
        .map(|s| Zeroizing::new(s.to_string()));
    if from_pam.is_some() {
        return Ok(from_pam);
    }
    Ok(
        crate::state_persistence::lookup_ci_zeroizing(&snap.secrets, secret_key)
            .filter(|s| !crate::pam_auto::has_pam_ref_prefix(s))
            .map(|s| Zeroizing::new(s.to_string())),
    )
}

fn is_pam_token_admin_controlled(state: &AppState, secret_key: &str) -> Result<bool, String> {
    let key_lc = secret_key.trim().to_ascii_lowercase();
    let aliases: Vec<String> = std::iter::once(key_lc.clone())
        .chain(
            secret_key_aliases(&key_lc)
                .into_iter()
                .map(|a| a.to_ascii_lowercase()),
        )
        .collect();
    let snap = state
        .snapshot()
        .map_err(|_| "Permission denied: administrator policy state unavailable.".to_string())?;
    let db_controlled = snap.db_admin_rows.iter().any(|r| {
        let rk = r.key.trim().to_ascii_lowercase();
        aliases.contains(&rk) && (r.locked_for_analysts || !r.value_text.trim().is_empty())
    });
    if db_controlled {
        return Ok(true);
    }
    let src_controlled = snap.secret_sources.iter().any(|(k, v)| {
        aliases.contains(&k.trim().to_ascii_lowercase())
            && matches!(v.as_str(), "db_admin" | "pam_ref")
    });
    Ok(src_controlled)
}

/// Fetch PAM credentials via the hardened PAM HTTP client and overlay them strictly
/// into process memory (`AppState::pam_secrets`). Never writes PAM secrets to disk.
pub async fn hydrate_pam_secrets_inner(
    state: &AppState,
    provider: PamProviderKind,
    base_url: String,
    auth_token: String,
    secret_path: String,
    verify_ssl: Option<bool>,
) -> Result<usize, String> {
    let input_token = Zeroizing::new(auth_token);
    let actor = resolve_verified_identity(state)?.analyst_id;
    let effective_verify_ssl = state.snapshot()?.settings.effective_verify_ssl();
    if verify_ssl == Some(false) && effective_verify_ssl {
        let err = "Permission denied: disabling TLS verification requires administrator global setting `allow_insecure_certs`.".to_string();
        if let Err(audit_err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "pam_secrets_hydrate_denied",
                &format!("{provider:?}"),
                "denied",
                &err,
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {audit_err}");
        }
        return Err(err);
    }
    refresh_active_db_admin_rows(state).await?;
    let is_admin = is_caller_admin(state)?;
    let resolved_token = if !input_token.trim().is_empty() {
        input_token
    } else {
        let secret_key = pam_saved_secret_key(&provider);
        let has_saved = lookup_saved_pam_token(state, secret_key)?.is_some();
        if !has_saved {
            return Err(format!(
                "PAM auth token is required: provide a token or save '{secret_key}' in Settings first."
            ));
        }
        if let Err(err) = validate_saved_pam_origin(state, &provider, &base_url) {
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "pam_secrets_hydrate_denied",
                    &format!("{provider:?}"),
                    "denied",
                    &err,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(err);
        }
        if !is_admin && is_pam_token_admin_controlled(state, secret_key)? {
            let err = format!(
                "Permission denied: administrator-controlled PAM token `{secret_key}` cannot be used directly."
            );
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "pam_secrets_hydrate_denied",
                    secret_key,
                    "denied",
                    &err,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(err);
        }
        lookup_saved_pam_token(state, secret_key)?.ok_or_else(|| {
            format!(
                "PAM auth token is required: provide a token or save '{secret_key}' in Settings first."
            )
        })?
    };
    let (http_opts, default_verify_ssl) = {
        let snap = state.snapshot()?;
        let (ca_bundle, https_proxy) = resolve_connector_http_options(&snap.settings);
        (
            PamHttpOptions {
                ca_bundle,
                https_proxy,
            },
            snap.settings.effective_verify_ssl(),
        )
    };

    let req = PamFetchRequest {
        provider: provider.clone(),
        base_url,
        auth_token: resolved_token.as_str().to_string(),
        secret_path,
        verify_ssl: default_verify_ssl,
    };
    let fetched = fetch_pam_secrets_with_options(&req, &http_opts)
        .await
        .map_err(|e| scrub_pam_credential_error(&e.to_string(), resolved_token.as_str()))?;

    if !is_admin {
        let locked_keys: std::collections::HashSet<String> = state
            .snapshot()
            .map_err(|_| "Permission denied: administrator policy state unavailable.".to_string())?
            .db_admin_rows
            .iter()
            .filter(|r| r.locked_for_analysts)
            .flat_map(|r| {
                let k = r.key.trim().to_ascii_lowercase();
                std::iter::once(k.clone()).chain(
                    secret_key_aliases(&k)
                        .into_iter()
                        .map(|a| a.to_ascii_lowercase()),
                )
            })
            .filter(|k| !k.is_empty())
            .collect();
        for (raw_k, raw_v) in &fetched {
            let k_lc = raw_k.trim().to_ascii_lowercase();
            let v_trim = raw_v.trim();
            if k_lc.is_empty() || v_trim.is_empty() || crate::pam_auto::has_pam_ref_prefix(v_trim) {
                continue;
            }
            let collides = locked_keys.contains(&k_lc)
                || secret_key_aliases(&k_lc)
                    .into_iter()
                    .any(|a| locked_keys.contains(&a.to_ascii_lowercase()));
            if collides {
                if let Err(err) = audit_repo::append_audit_log(
                    &state.pool(),
                    &redacted_audit_log(
                        &actor,
                        "hydrate_pam_secrets",
                        &k_lc,
                        "denied",
                        &format!("Non-admin attempted to overwrite locked setting `{k_lc}` via PAM hydration"),
                    ),
                ).await {
                    eprintln!("[soclens] Forensic audit write failed: {err}");
                }
                return Err(format!(
                    "Permission denied: setting `{k_lc}` is locked by administrator policy."
                ));
            }
        }
    }

    let count = state.apply_pam_secrets_in_memory_scoped(fetched, is_admin)?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "pam_secrets_hydrated",
            &format!("{provider:?}"),
            "ok",
            &format!("Hydrated {count} secret(s) into process memory only (zero disk persistence)"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(count)
}

#[tauri::command]
pub async fn hydrate_pam_secrets(
    state: State<'_, AppState>,
    provider: PamProviderKind,
    base_url: String,
    auth_token: String,
    secret_path: String,
    verify_ssl: Option<bool>,
) -> Result<usize, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    hydrate_pam_secrets_inner(
        &state,
        provider,
        base_url,
        auth_token,
        secret_path,
        verify_ssl,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn start_copilot_oauth_inner(
    state: &AppState,
    tenant_id: String,
    client_id: String,
) -> Result<DeviceCodePrompt, String> {
    let (ca_bundle, https_proxy, verify_ssl) = {
        let snap = state.snapshot()?;
        let (ca, proxy) = resolve_connector_http_options(&snap.settings);
        (ca, proxy, snap.settings.effective_verify_ssl())
    };
    start_device_code_flow_with_tls_options(
        &tenant_id,
        &client_id,
        "https://graph.microsoft.com/.default offline_access",
        verify_ssl,
        ca_bundle.as_deref(),
        https_proxy.as_deref(),
    )
    .await
    .map_err(|e| redact_secrets(&e.to_string()))
}

#[tauri::command]
pub async fn start_copilot_oauth(
    state: State<'_, AppState>,
    tenant_id: String,
    client_id: String,
) -> Result<DeviceCodePrompt, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    start_copilot_oauth_inner(&state, tenant_id, client_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

fn validate_model_discovery_base_url(
    provider: Option<&str>,
    raw_base_url: &str,
    settings: &ConnectorSettings,
) -> Result<(), String> {
    let trimmed = raw_base_url.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| "Validation error: invalid base_url for AI model discovery.".to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Validation error: base_url must not include embedded credentials.".into());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("Validation error: base_url must not contain query or fragment.".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Validation error: base_url is missing a valid host.".to_string())?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let eff_provider = soclens_ai::providers::normalize_ai_provider_id(
        provider
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if settings.llm_provider.trim().is_empty() {
                    "ollama"
                } else {
                    settings.llm_provider.trim()
                }
            }),
    );

    if eff_provider == "ollama" {
        validate_ollama_base_url(trimmed).map_err(|e| format!("Validation error: {e}"))?;
        if is_loopback_host(host) || can_attach_provider_key("ollama", trimmed, settings) {
            return Ok(());
        }
        return Err(
            "Validation error: Ollama base_url must be loopback or match the saved HTTP/HTTPS LLM origin."
                .into(),
        );
    }

    if scheme != "https" && !(scheme == "http" && is_loopback_host(host)) {
        return Err(
            "Validation error: AI model discovery base_url must use https:// for remote hosts."
                .into(),
        );
    }

    if !can_attach_provider_key(&eff_provider, trimmed, settings) {
        return Err(
            "Validation error: base_url origin must match a built-in provider HTTPS origin or the saved LLM base URL."
                .into(),
        );
    }
    Ok(())
}

pub async fn list_ai_models_inner(
    state: &AppState,
    provider: Option<String>,
    base_url: Option<String>,
    probe: Option<bool>,
) -> Result<serde_json::Value, String> {
    let (settings, sensitive_keys) = {
        let snap = state.snapshot()?;
        (
            snap.settings.clone(),
            crate::hydration::sensitive_keys_from_db_rows(&snap.db_admin_rows),
        )
    };
    let phase = state
        .auth
        .lock()
        .map_err(|_| "Auth state unavailable.".to_string())?
        .phase;
    if phase == crate::auth_state::AuthPhase::Locked {
        return Err("Permission denied: workspace is locked.".to_string());
    }
    if let Some(ref custom_url) = base_url {
        if phase == crate::auth_state::AuthPhase::Unlocked {
            let is_admin = crate::commands::rbac::is_caller_admin(state)?;
            crate::commands::connectors_extra::authorize_model_discovery_custom_url(
                provider.as_deref(),
                custom_url,
                &settings,
                &sensitive_keys,
                is_admin,
            )?;
        }
        validate_model_discovery_base_url(provider.as_deref(), custom_url, &settings)?;
    }
    let secrets = state.effective_secrets_snapshot()?;
    let mut cat = discover_ai_models(
        &settings,
        &secrets,
        provider.as_deref(),
        base_url.as_deref(),
        probe.unwrap_or(false),
    )
    .await;
    crate::commands::connectors_extra::redact_sensitive_ai_catalog(&mut cat, &sensitive_keys);
    Ok(cat)
}

#[tauri::command]
pub async fn list_ai_models(
    state: State<'_, AppState>,
    provider: Option<String>,
    base_url: Option<String>,
    probe: Option<bool>,
) -> Result<serde_json::Value, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    list_ai_models_inner(&state, provider, base_url, probe)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn sync_connectors_now<R: tauri::Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    crate::commands::auth::require_unlocked(&state)?;
    let report = sync_connectors_detailed(app, state).await?;
    Ok(report.total_synced)
}

#[tauri::command]
pub async fn test_connector_health(
    state: State<'_, AppState>,
    live: Option<bool>,
) -> Result<Vec<serde_json::Value>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    test_connector_health_mode_inner(&state, live.unwrap_or(true))
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
