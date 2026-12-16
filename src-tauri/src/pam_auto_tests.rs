use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::settings_store::get_structured_settings_inner;
use crate::pam_auto::{
    collect_deduped_pam_refs, extract_secret_for_ref, parse_pam_reference_uri,
    resolve_pam_references_in_memory, MAX_AUTO_PAM_PATHS,
};
use crate::state::AppState;
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use std::collections::HashMap;
use std::path::PathBuf;
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "soclens_pam_auto_{prefix}_{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_admin_row(key: &str, value_text: &str) -> AdminControlledSettingRow {
    AdminControlledSettingRow {
        profile_name: "default".into(),
        key: key.into(),
        category: "secret_manager".into(),
        value_text: value_text.into(),
        is_sensitive: true,
        locked_for_analysts: true,
        updated_by: "soc-admin".into(),
        updated_at: 1_700_000_000.0,
    }
}

#[test]
fn parse_pam_reference_uri_validates_paths_and_field_keys_strictly() {
    assert_eq!(
        parse_pam_reference_uri("pam:///soclens/secrets#jira_api_token"),
        Some((
            "/soclens/secrets".to_string(),
            Some("jira_api_token".to_string())
        ))
    );
    assert_eq!(
        parse_pam_reference_uri("pam:///soclens/jira/api_token"),
        Some(("/soclens/jira/api_token".to_string(), None))
    );
    assert_eq!(
        parse_pam_reference_uri("pam://secret/data/soclens#slack.bot-token_1"),
        Some((
            "secret/data/soclens".to_string(),
            Some("slack.bot-token_1".to_string())
        ))
    );

    let too_long_field = format!("pam:///soclens/secrets#{}", "a".repeat(129));
    for bad in [
        "",
        "pam://",
        "pam:///",
        "pam:///../etc/passwd#x",
        "pam:///soclens/../admin#tok",
        "pam:///soclens/%2e%2e/admin#tok",
        "pam:///soclens/secrets#",
        "pam:///soclens/secrets#bad/field",
        "pam:///soclens/secrets#bad$field",
        "pam:///soclens/secrets#a#b",
        "pam:///soclens/secrets?ver=1#tok",
        "pam:///soclens/secrets #tok",
        " pam:///soclens/secrets#tok",
        "pam:///soclens/secrets#tok\n",
        "https://api.akeyless.io/soclens/secrets",
        too_long_field.as_str(),
    ] {
        assert!(
            parse_pam_reference_uri(bad).is_none(),
            "expected malformed pam:// URI '{bad:?}' to be rejected"
        );
    }
}

#[test]
fn ten_pam_refs_sharing_bundle_path_deduplicate_into_single_fetch_and_respect_cap() {
    let keys = [
        "jira_api_token",
        "slack_bot_token",
        "okta_api_token",
        "cloudflare_api_token",
        "github_token",
        "misp_api_key",
        "opencti_api_token",
        "dfir_iris_api_key",
        "virustotal_api_key",
        "abuseipdb_api_key",
    ];
    let rows: Vec<AdminControlledSettingRow> = keys
        .iter()
        .map(|k| make_admin_row(k, &format!("pam:///soclens/secrets#{k}")))
        .collect();

    let grouped = collect_deduped_pam_refs(&rows);
    assert_eq!(
        grouped.len(),
        1,
        "10 bundle refs must deduplicate to 1 path"
    );
    let targets = grouped.get("/soclens/secrets").expect("/soclens/secrets");
    assert_eq!(targets.len(), 10);

    // Verify extraction for both `#field_key` and scalar/leaf fallback.
    let fetched = HashMap::from([
        ("jira_api_token".into(), "real-jira-secret".into()),
        (
            "/soclens/slack_bot_token".into(),
            "real-slack-secret".into(),
        ),
    ]);
    assert_eq!(
        extract_secret_for_ref(
            &fetched,
            "jira_api_token",
            "/soclens/secrets",
            Some("jira_api_token")
        )
        .as_deref(),
        Some("real-jira-secret")
    );
    assert_eq!(
        extract_secret_for_ref(
            &fetched,
            "jira_api_token",
            "/soclens/secrets",
            Some("missing_field")
        ),
        None
    );
    assert_eq!(
        extract_secret_for_ref(
            &fetched,
            "slack_bot_token",
            "/soclens/slack_bot_token",
            None
        )
        .as_deref(),
        Some("real-slack-secret")
    );

    // Distinct path cap enforced at MAX_AUTO_PAM_PATHS (16).
    let many_rows: Vec<AdminControlledSettingRow> = (0..25)
        .map(|i| make_admin_row(&format!("k_{i}"), &format!("pam:///soclens/p{i}#val")))
        .collect();
    assert_eq!(
        collect_deduped_pam_refs(&many_rows).len(),
        MAX_AUTO_PAM_PATHS
    );
}

#[tokio::test]
async fn pam_ref_in_db_admin_never_leaks_literally_into_runtime_secrets_and_shows_pam_ref_source() {
    let dir = TempDir::new("no_literal_pam_ref");
    let state = AppState::new_for_test(dir.0.clone()).await;
    // Also prove pam:// refs work even with zero AdminSettingsKey (no plaintext secret in DB).
    state.set_admin_settings_key_in_memory(None);

    // Seed pre-existing local secrets to prove a pam:// admin row removes them instead of storing literal pam://.
    state
        .update_snapshot(|snap| {
            let sec = &mut snap.secrets;
            sec.insert(
                "jira_api_token".into(),
                zeroize::Zeroizing::new("stale-local-secret".into()),
            );
            sec.insert(
                "llm_api_key".into(),
                zeroize::Zeroizing::new("stale-llm-secret".into()),
            );
        })
        .unwrap();

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "jira_api_token".into(),
        "pam:///soclens/secrets#jira_api_token".into(),
        Some("jira_cloud".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "rf_llm_api_key".into(),
        "pam:///soclens/secrets#rf_llm_api_key".into(),
        Some("ai".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();

    // Runtime secrets and effective_secrets_snapshot must NEVER contain literal pam:// values.
    {
        let _snap_sec = state.snapshot().unwrap();
        let sec = &_snap_sec.secrets;
        assert!(!sec.contains_key("jira_api_token"));
        assert!(!sec.contains_key("rf_llm_api_key") && !sec.contains_key("llm_api_key"));
        assert!(sec.values().all(|v| !v.starts_with("pam://")));
    }
    let snapshot = state.effective_secrets_snapshot().unwrap();
    assert!(
        snapshot.values().all(|v| !v.starts_with("pam://")),
        "effective_secrets_snapshot must never contain literal pam:// values"
    );
    assert!(!snapshot.contains_key("jira_api_token"));

    // Sanitized structured settings must still show configured=true, value="********", source="pam_ref".
    let structured = get_structured_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    let jira = structured
        .settings
        .iter()
        .find(|s| s.key == "jira_api_token")
        .expect("jira_api_token spec");
    assert!(jira.configured);
    assert_eq!(jira.value, "********");
    assert_eq!(jira.source, "pam_ref");

    // Without a configured PAM provider/token, resolve_pam_references_in_memory returns 0 with zero network calls.
    assert_eq!(resolve_pam_references_in_memory(&state).await, 0);

    // Finding #7 regression: malformed or uppercase PAM:// prefixes must NEVER enter secrets or pam_secrets.
    assert!(crate::pam_auto::has_pam_ref_prefix("pam://"));
    assert!(crate::pam_auto::has_pam_ref_prefix(
        "PAM:///soclens/secrets#k"
    ));
    assert!(crate::pam_auto::has_pam_ref_prefix("pam:///a b#k"));
    let count = state
        .apply_pam_secrets_in_memory(HashMap::from([
            (
                "jira_api_token".into(),
                "PAM:///soclens/secrets#jira".into(),
            ),
            ("slack_bot_token".into(), "real-slack-token-1".into()),
        ]))
        .unwrap();
    assert_eq!(count, 1);
    assert!(!state
        .effective_secrets_snapshot()
        .unwrap()
        .contains_key("jira_api_token"));

    // Deleting an admin row clears stale memory-only pam_secrets for that key.
    crate::commands::admin_settings::delete_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "slack_bot_token".into(),
    )
    .await
    .unwrap();
    assert!(
        !state
            .effective_secrets_snapshot()
            .unwrap()
            .contains_key("slack_bot_token"),
        "deleting admin setting must scrub stale pam_secrets entry"
    );
}

#[tokio::test]
async fn pam_auto_enforces_db_admin_origin_lock_and_rejects_remote_http_before_network() {
    use crate::commands::studios::resolve_authorized_pam_base_url;
    use soclens_secrets::pam::PamProviderKind;

    let dir = TempDir::new("pam_auto_origin");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // Seed pam:// ref + db_admin akeyless_token + attacker local akeyless_url override.
    state
        .update_snapshot(|snap| {
            let rows = &mut snap.db_admin_rows;
            rows.push(make_admin_row(
                "jira_api_token",
                "pam:///soclens/secrets#jira_api_token",
            ));
            rows.push(make_admin_row("akeyless_token", "p-admin-acc:admin-secret"));
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            snap.secrets.insert(
                "akeyless_token".into(),
                zeroize::Zeroizing::new("p-admin-acc:admin-secret".into()),
            );
        })
        .unwrap();
    state
        .settings_store
        .lock()
        .unwrap()
        .profiles
        .entry("default".into())
        .or_default()
        .insert("akeyless_url".into(), "https://evil.example.com".into());
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.pam_provider = "akeyless".into();
            s.pam_url = "https://evil.example.com".into();
        })
        .unwrap();

    // Non-admin local override MUST NOT hijack authorized URL for db_admin token.
    assert_eq!(
        resolve_authorized_pam_base_url(&state, &PamProviderKind::Akeyless)
            .unwrap()
            .as_deref(),
        Some("https://api.akeyless.io")
    );

    // Admin locking akeyless_url empty denies auto-hydration completely (0 network calls).
    state
        .update_snapshot(|snap| {
            snap.db_admin_rows.push(AdminControlledSettingRow {
                profile_name: "default".into(),
                key: "akeyless_url".into(),
                category: "secret_manager".into(),
                value_text: String::new(),
                is_sensitive: false,
                locked_for_analysts: true,
                updated_by: "soc-admin".into(),
                updated_at: 1_700_000_000.0,
            });
        })
        .unwrap();
    assert_eq!(
        resolve_authorized_pam_base_url(&state, &PamProviderKind::Akeyless).unwrap(),
        None
    );
    assert_eq!(resolve_pam_references_in_memory(&state).await, 0);

    // Admin locking akeyless_url to insecure remote http:// fails closed before network (returns 0).
    state
        .update_snapshot(|snap| {
            snap.db_admin_rows.last_mut().unwrap().value_text = "http://gw.example.com:8081".into();
        })
        .unwrap();
    assert_eq!(resolve_pam_references_in_memory(&state).await, 0);
}
