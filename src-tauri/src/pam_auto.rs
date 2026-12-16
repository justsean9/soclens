//! Best-effort, memory-only auto-hydration of `pam://<secret_path>[#<field_key>]` references
//! from `state.db_admin_rows` via the hardened PAM HTTP client (deduped, capped, origin-bound).

use crate::commands::connectors::resolve_connector_http_options;
use crate::commands::studios::{
    pam_saved_secret_key, resolve_authorized_pam_base_url, scrub_pam_credential_error,
};
use crate::state::AppState;
use soclens_core::redaction::redact_secrets;
use soclens_secrets::pam::{
    fetch_pam_secrets_with_options, validate_and_encode_secret_path, validate_pam_base_url,
    PamFetchRequest, PamHttpOptions, PamProviderKind,
};
use soclens_storage::admin_crypto::is_pam_reference;
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use std::collections::{BTreeMap, HashMap};
use zeroize::Zeroizing;

pub const MAX_AUTO_PAM_PATHS: usize = 16;
const MAX_FIELD_KEY_LEN: usize = 128;

/// Returns `true` for any trimmed value starting with `pam://` (case-insensitive),
/// preventing malformed or uppercase `PAM://` pointers from ever entering runtime secrets.
pub fn has_pam_ref_prefix(value: &str) -> bool {
    value
        .trim()
        .get(..6)
        .map(|p| p.eq_ignore_ascii_case("pam://"))
        .unwrap_or(false)
}

/// Parse `pam://<secret_path>` or `pam://<secret_path>#<field_key>`, failing closed on
/// whitespace, control characters, traversal paths, or invalid `[A-Za-z0-9_.-]{1,128}` keys.
pub fn parse_pam_reference_uri(raw: &str) -> Option<(String, Option<String>)> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let rest = raw.strip_prefix("pam://")?;
    if rest.is_empty() {
        return None;
    }
    let (path_part, field_key) = match rest.split_once('#') {
        Some((path, field)) => {
            if field.is_empty()
                || field.len() > MAX_FIELD_KEY_LEN
                || !field
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            {
                return None;
            }
            (path, Some(field.to_string()))
        }
        None => (rest, None),
    };
    validate_and_encode_secret_path(path_part).ok()?;
    Some((path_part.to_string(), field_key))
}

/// Group valid `pam://` admin rows by unique `<secret_path>`, capped at `MAX_AUTO_PAM_PATHS`.
pub fn collect_deduped_pam_refs(
    rows: &[AdminControlledSettingRow],
) -> BTreeMap<String, Vec<(String, Option<String>)>> {
    let mut grouped: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
    for row in rows {
        let raw_val = row.value_text.trim();
        let setting_key = row.key.trim();
        if setting_key.is_empty() || !is_pam_reference(raw_val) {
            continue;
        }
        let Some((secret_path, field_key)) = parse_pam_reference_uri(raw_val) else {
            continue;
        };
        if !grouped.contains_key(&secret_path) && grouped.len() >= MAX_AUTO_PAM_PATHS {
            continue;
        }
        grouped
            .entry(secret_path)
            .or_default()
            .push((setting_key.to_string(), field_key));
    }
    grouped
}

/// Resolve a `(setting_key, field_key)` target from a PAM fetch result map.
pub fn extract_secret_for_ref(
    fetched: &HashMap<String, String>,
    setting_key: &str,
    secret_path: &str,
    field_key: Option<&str>,
) -> Option<String> {
    let clean = |s: &str| {
        let t = s.trim();
        (!t.is_empty() && !has_pam_ref_prefix(t)).then(|| t.to_string())
    };
    let pick = |key: &str| crate::state_persistence::lookup_ci(fetched, key).and_then(clean);
    if let Some(fk) = field_key {
        return pick(fk);
    }
    pick(setting_key)
        .or_else(|| pick(secret_path))
        .or_else(|| {
            secret_path
                .rsplit('/')
                .next()
                .filter(|l| !l.is_empty())
                .and_then(pick)
        })
        .or_else(|| {
            (fetched.len() == 1)
                .then(|| fetched.values().next().and_then(|v| clean(v)))
                .flatten()
        })
}

fn parse_pam_provider(raw: &str) -> Option<PamProviderKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "hashicorp_vault" => Some(PamProviderKind::HashicorpVault),
        "onepassword_connect" | "one_password_connect" => Some(PamProviderKind::OnePasswordConnect),
        "bitwarden" => Some(PamProviderKind::Bitwarden),
        "secret_server" | "delinea_secret_server" => Some(PamProviderKind::DelineaSecretServer),
        "akeyless" => Some(PamProviderKind::Akeyless),
        _ => None,
    }
}

/// Best-effort in-memory hydration of `pam://` rows in `state.db_admin_rows`.
/// Enforces `db_admin` lock & `secret_sources` origin-binding; returns `0` with zero network
/// I/O when no refs, PAM credentials, or authorized base URL exist.
pub async fn resolve_pam_references_in_memory(state: &AppState) -> usize {
    let entry_epoch = state.current_auth_epoch();
    if !state.is_unlocked_at_epoch(entry_epoch) {
        return 0;
    }
    let Ok(snap) = state.snapshot() else {
        return 0;
    };
    let grouped = collect_deduped_pam_refs(&snap.db_admin_rows);
    if grouped.is_empty() {
        return 0;
    }

    let Some(prov) = parse_pam_provider(&snap.settings.pam_provider) else {
        return 0;
    };
    let (ca_bundle, https_proxy) = resolve_connector_http_options(&snap.settings);
    let verify_ssl = snap.settings.effective_verify_ssl();
    let provider = prov;
    let http_opts = PamHttpOptions {
        ca_bundle,
        https_proxy,
    };

    let base_url = match resolve_authorized_pam_base_url(state, &provider) {
        Ok(Some(url)) => url,
        Ok(None) => return 0,
        Err(err) => {
            eprintln!(
                "[soclens] PAM auto-hydration skipped: {}",
                redact_secrets(&err)
            );
            return 0;
        }
    };
    let Some(auth_token) = crate::state_persistence::lookup_ci_zeroizing(
        &snap.secrets,
        pam_saved_secret_key(&provider),
    )
    .filter(|s| !has_pam_ref_prefix(s))
    .map(|tok| Zeroizing::new(tok.to_string())) else {
        return 0;
    };

    if let Err(err) = validate_pam_base_url(&base_url) {
        eprintln!(
            "[soclens] PAM auto-hydration skipped: {}",
            redact_secrets(&err.to_string())
        );
        return 0;
    }

    if !state.is_unlocked_at_epoch(entry_epoch) {
        return 0;
    }
    let mut resolved = HashMap::new();
    let entries: Vec<_> = grouped.into_iter().collect();
    for chunk in entries.chunks(4) {
        let mut set = tokio::task::JoinSet::new();
        for (secret_path, targets) in chunk {
            let req = PamFetchRequest {
                provider: provider.clone(),
                base_url: base_url.clone(),
                auth_token: auth_token.as_str().to_string(),
                secret_path: secret_path.clone(),
                verify_ssl,
            };
            let opts = http_opts.clone();
            let sp = secret_path.clone();
            let tgts = targets.clone();
            set.spawn(async move {
                let res = fetch_pam_secrets_with_options(&req, &opts).await;
                (sp, tgts, res)
            });
        }
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((secret_path, targets, Ok(fetched))) => {
                    for (setting_key, field_key) in targets {
                        if let Some(val) = extract_secret_for_ref(
                            &fetched,
                            &setting_key,
                            &secret_path,
                            field_key.as_deref(),
                        ) {
                            resolved.insert(setting_key, val);
                        }
                    }
                }
                Ok((secret_path, _, Err(err))) => {
                    let scrubbed =
                        scrub_pam_credential_error(&err.to_string(), auth_token.as_str());
                    eprintln!(
                        "[soclens] PAM auto-hydration failed for '{secret_path}': {scrubbed}"
                    );
                }
                Err(err) => {
                    eprintln!("[soclens] PAM auto-hydration task join error: {err}");
                }
            }
        }
    }

    if resolved.is_empty() {
        0
    } else {
        let _commit_guard = state.runtime_commit_gate.lock().await;
        let applied = state
            .apply_pam_secrets_in_memory_guarded(resolved, true, Some(entry_epoch))
            .unwrap_or(0);
        if applied > 0 {
            state
                .storage()
                .emit_sync("pam_hydrated", "settings", "pam", "default");
        }
        applied
    }
}
