use chrono::Utc;
use soclens_core::{Channel, ChannelKind, ChatToolConfig, ForensicAuditLog, ShareScope};
use soclens_storage::{
    admin_crypto::{ADMIN_ENC_PREFIX, PAM_REF_PREFIX},
    admin_settings_repo, audit_repo, build_hardened_pg_connect_options,
    build_hardened_pg_connect_options_with_insecure, channels_repo, test_postgres_connection,
    test_postgres_connection_with_options, AdminSettingsKey, DbPool, StorageEngine, StorageError,
};
use sqlx::postgres::PgSslMode;
use sqlx::Row;
use tempfile::TempDir;

fn make_system_channel(id: &str) -> Channel {
    let now = Utc::now();
    Channel {
        id: id.to_string(),
        workspace_id: "ws_default".into(),
        slug: id.to_string(),
        name: id.to_string(),
        kind: ChannelKind::HuntChannel,
        is_shared: true,
        share_scope: ShareScope::Team,
        shared_with: Vec::new(),
        group_id: None,
        sort_order: 0,
        is_pinned: false,
        auto_named: false,
        title_locked: true,
        tool_config: ChatToolConfig::default(),
        owner: "system".into(),
        topic: "System broadcast channel".into(),
        persona_id: None,
        unread_count: 0,
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn admin_settings_encrypts_sensitive_values_and_fails_closed_on_tamper_or_wrong_key() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("admin_crypto.db"))
        .await
        .unwrap();

    let key = AdminSettingsKey::generate();
    let wrong_key = AdminSettingsKey::generate();
    let canary_secret = ["canary", "org", "secret", "00001111"].join("-");

    // 1. Fail closed when writing a sensitive plaintext secret without an encryption key.
    let no_key_err = admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "splunk_token",
        &canary_secret,
        Some("splunk"),
        Some(true),
        Some(true),
        "admin-alice",
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(no_key_err, StorageError::Crypto(_)),
        "Expected Crypto error when saving sensitive setting without key, got: {no_key_err:?}"
    );

    // 2. Saving with an AdminSettingsKey succeeds and returns masked display item.
    let items = admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "splunk_token",
        &canary_secret,
        Some("splunk"),
        Some(true),
        Some(true),
        "admin-alice",
        Some(&key),
    )
    .await
    .unwrap();
    let item = items.iter().find(|i| i.key == "splunk_token").unwrap();
    assert_eq!(item.value_display, "********");
    assert!(item.configured);

    // 3. Raw DB row MUST store enc:v1: ciphertext, NEVER plaintext secret.
    let raw_stored: String = match &engine.pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT value_text FROM admin_controlled_settings WHERE profile_name = 'default' AND setting_key = 'splunk_token'",
        )
        .fetch_one(sq)
        .await
        .unwrap()
        .try_get("value_text")
        .unwrap(),
        DbPool::Postgres(_) => unreachable!(),
    };
    assert!(
        raw_stored.starts_with(ADMIN_ENC_PREFIX),
        "Expected encrypted envelope prefix, got: {raw_stored}"
    );
    assert!(
        !raw_stored.contains(&canary_secret),
        "Plaintext secret must never appear in database value_text"
    );

    // 4. Correct key decrypts the exact value.
    let rows = admin_settings_repo::load_effective_admin_rows_with_key(
        &engine.pool,
        Some("default"),
        Some(&key),
    )
    .await
    .unwrap();
    let decrypted = rows.iter().find(|r| r.key == "splunk_token").unwrap();
    assert_eq!(decrypted.value_text, canary_secret);

    // 5. Missing key fails closed on read.
    let missing_key_err = admin_settings_repo::load_effective_admin_rows_with_key(
        &engine.pool,
        Some("default"),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(missing_key_err, StorageError::Crypto(_)));

    // 6. Wrong key fails closed on read.
    let wrong_key_err = admin_settings_repo::load_effective_admin_rows_with_key(
        &engine.pool,
        Some("default"),
        Some(&wrong_key),
    )
    .await
    .unwrap_err();
    assert!(matches!(wrong_key_err, StorageError::Crypto(_)));

    // 7. Masked placeholder update preserves secret and rotates ciphertext nonce.
    let _ = admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "splunk_token",
        "********",
        Some("splunk"),
        Some(true),
        Some(false),
        "admin-alice",
        Some(&key),
    )
    .await
    .unwrap();
    let rotated_raw: String = match &engine.pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT value_text FROM admin_controlled_settings WHERE profile_name = 'default' AND setting_key = 'splunk_token'",
        )
        .fetch_one(sq)
        .await
        .unwrap()
        .try_get("value_text")
        .unwrap(),
        DbPool::Postgres(_) => unreachable!(),
    };
    assert_ne!(
        rotated_raw, raw_stored,
        "Nonce/salt should rotate on re-seal"
    );
    let after_mask_rows = admin_settings_repo::load_effective_admin_rows_with_key(
        &engine.pool,
        Some("default"),
        Some(&key),
    )
    .await
    .unwrap();
    assert_eq!(
        after_mask_rows
            .iter()
            .find(|r| r.key == "splunk_token")
            .unwrap()
            .value_text,
        canary_secret
    );

    // 8. Cross-key AAD transplantation fails closed even with the same master key.
    if let DbPool::Sqlite(sq) = &engine.pool {
        sqlx::query(
            "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
             VALUES ('default', 'gemini_api_key', 'ai', ?1, 1, 1, 'attacker', 0.0)",
        )
        .bind(&rotated_raw)
        .execute(sq)
        .await
        .unwrap();
    }
    let aad_err = admin_settings_repo::load_effective_admin_rows_with_key(
        &engine.pool,
        Some("default"),
        Some(&key),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(aad_err, StorageError::Crypto(_)),
        "Ciphertext copied across setting keys must fail AAD check"
    );
    admin_settings_repo::delete_admin_controlled_setting(
        &engine.pool,
        Some("default"),
        "gemini_api_key",
    )
    .await
    .unwrap();

    // 9. Ciphertext bit tampering fails closed.
    let mut tampered = rotated_raw.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    if let DbPool::Sqlite(sq) = &engine.pool {
        sqlx::query(
            "UPDATE admin_controlled_settings SET value_text = ?1 WHERE profile_name = 'default' AND setting_key = 'splunk_token'",
        )
        .bind(&tampered)
        .execute(sq)
        .await
        .unwrap();
    }
    let tamper_err = admin_settings_repo::load_effective_admin_rows_with_key(
        &engine.pool,
        Some("default"),
        Some(&key),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(tamper_err, StorageError::Crypto(_)),
        "Tampered ciphertext must fail authentication"
    );
}

#[tokio::test]
async fn admin_settings_supports_pam_references_and_rejects_plaintext_sensitive_rows() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("admin_pam_fail_closed.db"))
        .await
        .unwrap();

    // PAM reference pointer does not require a local encryption key.
    let pam_ref = format!("{PAM_REF_PREFIX}vault/soc/splunk#token");
    let items = admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "splunk_token",
        &pam_ref,
        Some("splunk"),
        Some(true),
        Some(true),
        "admin-bob",
        None,
    )
    .await
    .unwrap();
    assert_eq!(items[0].value_display, "********");
    let rows = admin_settings_repo::load_effective_admin_rows_with_key(
        &engine.pool,
        Some("default"),
        None,
    )
    .await
    .unwrap();
    assert_eq!(rows[0].value_text, pam_ref);

    // Unencrypted sensitive row in DB fails closed instead of returning plaintext.
    let raw_secret = format!("{}_{}", "UNENCRYPTED_TOK", "abc123456789");
    if let DbPool::Sqlite(sq) = &engine.pool {
        sqlx::query(
            "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
             VALUES ('default', 'rf_api_token', 'recorded_future', ?1, 1, 1, 'seed', 0.0)",
        )
        .bind(&raw_secret)
        .execute(sq)
        .await
        .unwrap();
    }
    let key = AdminSettingsKey::generate();
    let err = admin_settings_repo::load_effective_admin_rows_with_key(
        &engine.pool,
        Some("default"),
        Some(&key),
    )
    .await
    .expect_err("unencrypted sensitive admin row must fail closed");
    assert!(err.to_string().contains("unencrypted"));
    assert!(!err.to_string().contains(&raw_secret));
}

#[tokio::test]
async fn non_admin_cannot_delete_or_modify_sharing_of_system_channel() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("sys_rbac.db"))
        .await
        .unwrap();

    let sys_ch = make_system_channel("ch_sys_protected");
    channels_repo::upsert_channel(&engine.pool, &sys_ch)
        .await
        .unwrap();

    // Non-admin analyst cannot change sharing or delete system channel.
    let share_err = channels_repo::update_channel_sharing(
        &engine.pool,
        "ch_sys_protected",
        "alice",
        ShareScope::Private,
        vec![],
    )
    .await
    .unwrap_err();
    assert!(matches!(share_err, StorageError::Forbidden(_)));

    let toggle_err =
        channels_repo::set_channel_shared(&engine.pool, "ch_sys_protected", "alice", false)
            .await
            .unwrap_err();
    assert!(matches!(toggle_err, StorageError::Forbidden(_)));

    let del_err = channels_repo::delete_channel(&engine.pool, "ch_sys_protected", "alice")
        .await
        .unwrap_err();
    assert!(matches!(del_err, StorageError::Forbidden(_)));

    // Spoofing actor_id = "system" without admin role must ALSO fail closed.
    let spoof_share = channels_repo::update_channel_sharing(
        &engine.pool,
        "ch_sys_protected",
        "system",
        ShareScope::Private,
        vec![],
    )
    .await
    .unwrap_err();
    assert!(matches!(spoof_share, StorageError::Forbidden(_)));

    let spoof_del = channels_repo::delete_channel(&engine.pool, "ch_sys_protected", "system")
        .await
        .unwrap_err();
    assert!(matches!(spoof_del, StorageError::Forbidden(_)));

    // Channel must still exist with Team scope intact.
    let still_there = channels_repo::get_channel(&engine.pool, "ch_sys_protected")
        .await
        .unwrap()
        .expect("system channel must remain intact");
    assert_eq!(still_there.share_scope, ShareScope::Team);

    // Explicit admin role succeeds for sharing update and deletion.
    let updated = channels_repo::update_channel_sharing_as(
        &engine.pool,
        "ch_sys_protected",
        "admin-alice",
        true,
        ShareScope::Private,
        vec![],
    )
    .await
    .unwrap();
    assert_eq!(updated.share_scope, ShareScope::Private);

    channels_repo::delete_channel_as(&engine.pool, "ch_sys_protected", "admin-alice", true)
        .await
        .unwrap();
    assert!(channels_repo::get_channel(&engine.pool, "ch_sys_protected")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn audit_repo_redacts_secrets_in_actor_target_and_detail() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("audit_redact.db"))
        .await
        .unwrap();

    let actor_canary = format!("{}_{}", "ACTOR_SECRET_CANARY", "99887766554433");
    let target_canary = format!("{}_{}", "TARGET_PASS_CANARY", "112233445566");
    let detail_canary = format!("{}_{}", "DETAIL_VAULT_CANARY", "77665544332211");

    let log = ForensicAuditLog {
        id: "aud_redact_1".into(),
        actor: format!("alice Bearer {actor_canary}"),
        action: "connector.sync".into(),
        target: format!("postgres://svc:{target_canary}@db.example.com:5432/soclens"),
        status: "ok".into(),
        detail: format!("X-Vault-Token: {detail_canary}"),
        created_at: Utc::now(),
    };
    audit_repo::append_audit_log(&engine.pool, &log)
        .await
        .unwrap();

    let rows = audit_repo::list_audit_logs(&engine.pool, 10).await.unwrap();
    let saved = rows.iter().find(|r| r.id == "aud_redact_1").unwrap();
    assert!(
        !saved.actor.contains(&actor_canary),
        "actor canary leaked: {}",
        saved.actor
    );
    assert!(
        !saved.target.contains(&target_canary),
        "target canary leaked: {}",
        saved.target
    );
    assert!(
        !saved.detail.contains(&detail_canary),
        "detail canary leaked: {}",
        saved.detail
    );
    assert!(saved.actor.contains("[REDACTED]"));
    assert!(saved.target.contains("[REDACTED]"));
    assert!(saved.detail.contains("[REDACTED]"));
}

#[cfg(unix)]
#[tokio::test]
async fn sqlite_database_and_parent_dir_enforce_0600_and_0700_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let nested = dir.path().join("private_workspace");
    let db_path = nested.join("soclens.db");

    // Pre-create with overly permissive modes to verify tightening on existing paths.
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(&db_path, b"").unwrap();
    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let _engine = StorageEngine::connect_sqlite(&db_path).await.unwrap();

    let dir_mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
    let file_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "SQLite parent dir must be 0700");
    assert_eq!(file_mode, 0o600, "SQLite DB file must be 0600");

    for suffix in ["-wal", "-shm"] {
        let mut p = db_path.as_os_str().to_os_string();
        p.push(suffix);
        let sidecar = std::path::PathBuf::from(p);
        if sidecar.exists() {
            let mode = std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "SQLite sidecar {suffix} must be 0600");
        }
    }
}

#[test]
fn remote_postgres_urls_enforce_tls_and_reject_downgrades() {
    // Reject explicit disable / prefer / allow on remote hosts.
    for bad_url in [
        "postgres://u:p@db.example.com:5432/soclens?sslmode=disable",
        "postgres://u:p@db.example.com:5432/soclens?ssl-mode=disable",
        "postgres://u:p@db.example.com:5432/soclens?sslmode=prefer",
        "postgres://u:p@db.example.com:5432/soclens?sslmode=allow",
        "postgresql://u:p@198.51.100.10:5432/soclens?sslmode=DISABLE",
        "postgres://u:p@db.example.com:5432/soclens?sslmode=verify-full&sslmode=disable",
        "postgres://u:p@localhost:5432/soclens?host=db.example.com&sslmode=disable",
        "postgres://u:p@localhost.evil.example:5432/soclens?sslmode=disable",
        "http://db.example.com:5432/soclens",
    ] {
        let err = build_hardened_pg_connect_options(bad_url).unwrap_err();
        assert!(
            matches!(err, StorageError::Validation(_)),
            "Expected Validation rejection for '{bad_url}', got: {err:?}"
        );
    }

    // Remote URL omitting sslmode MUST default to VerifyFull (never Prefer).
    let default_remote =
        build_hardened_pg_connect_options("postgres://u:p@db.example.com:5432/soclens").unwrap();
    assert!(matches!(
        default_remote.get_ssl_mode(),
        PgSslMode::VerifyFull
    ));

    // Remote URL with require / verify-ca / verify-full (including ssl-mode alias and sslrootcert) is permitted.
    let req = build_hardened_pg_connect_options(
        "postgres://u:p@db.example.com:5432/soclens?sslmode=require",
    )
    .unwrap();
    assert!(matches!(req.get_ssl_mode(), PgSslMode::Require));

    let req_alias = build_hardened_pg_connect_options(
        "postgres://u:p@db.example.com:5432/soclens?ssl-mode=require",
    )
    .unwrap();
    assert!(matches!(req_alias.get_ssl_mode(), PgSslMode::Require));

    let custom_ca = build_hardened_pg_connect_options(
        "postgresql://u:p@db.example.com:5432/soclens?sslmode=verify-full&sslrootcert=/tmp/ca.crt",
    )
    .unwrap();
    assert!(matches!(custom_ca.get_ssl_mode(), PgSslMode::VerifyFull));

    // Explicit loopback hosts allow disable/prefer for local dev.
    for loopback_url in [
        "postgres://u:p@localhost:5432/soclens?sslmode=disable",
        "postgres://u:p@127.0.0.1:5432/soclens?sslmode=prefer",
        "postgres://u:p@[::1]:5432/soclens?sslmode=disable",
    ] {
        assert!(
            build_hardened_pg_connect_options(loopback_url).is_ok(),
            "Loopback URL should be allowed: {loopback_url}"
        );
    }
}

#[tokio::test]
async fn test_postgres_connection_rejects_bad_and_unreachable_urls_cleanly() {
    // TLS downgrade rejected before any socket connect.
    let tls_err =
        test_postgres_connection("postgres://u:p@db.example.com:5432/soclens?sslmode=disable")
            .await
            .unwrap_err();
    assert!(matches!(tls_err, StorageError::Validation(_)));

    // Invalid scheme rejected cleanly.
    let scheme_err = test_postgres_connection("https://db.example.com/soclens")
        .await
        .unwrap_err();
    assert!(matches!(scheme_err, StorageError::Validation(_)));

    // Unreachable loopback port fails promptly with Sqlx error and leaves no leaked listener.
    let unreachable_err =
        test_postgres_connection("postgres://u:p@127.0.0.1:1/soclens?sslmode=disable")
            .await
            .unwrap_err();
    assert!(
        matches!(unreachable_err, StorageError::Sqlx(_)),
        "Expected Sqlx connection failure on unreachable port, got: {unreachable_err:?}"
    );
}

#[tokio::test]
async fn pg_tls_with_insecure_downgrades_to_require_and_still_rejects_disable() {
    let omitted = build_hardened_pg_connect_options_with_insecure(
        "postgres://u:p@db.example.com:5432/soclens",
        true,
    )
    .unwrap();
    assert!(matches!(omitted.get_ssl_mode(), PgSslMode::Require));

    let downgraded = build_hardened_pg_connect_options_with_insecure(
        "postgres://u:p@db.example.com:5432/soclens?sslmode=verify-full",
        true,
    )
    .unwrap();
    assert!(matches!(downgraded.get_ssl_mode(), PgSslMode::Require));

    let err = test_postgres_connection_with_options(
        "postgres://u:p@db.example.com:5432/soclens?sslmode=disable",
        true,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StorageError::Validation(_)));
}

#[tokio::test]
async fn admin_settings_canonicalize_case_preserve_locks_and_reencrypt_uppercase() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("canon_admin.db"))
        .await
        .unwrap();
    let key = AdminSettingsKey::generate();

    // 1. Mixed-case upsert canonicalizes to lowercase without duplicate rows.
    admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "SPLUNK_HOST",
        "https://one.example.test:8089",
        None,
        Some(false),
        Some(true),
        "admin-alice",
        Some(&key),
    )
    .await
    .unwrap();
    let items = admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "Splunk_Host",
        "https://two.example.test:8089",
        None,
        Some(false),
        Some(true),
        "admin-alice",
        Some(&key),
    )
    .await
    .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].key, "splunk_host");
    assert_eq!(items[0].value_display, "https://two.example.test:8089");

    // 2. Masked "********" retains secret across case changes.
    admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "SPLUNK_TOKEN",
        "canary-splunk-secret-case",
        None,
        Some(true),
        Some(true),
        "admin-alice",
        Some(&key),
    )
    .await
    .unwrap();
    admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "splunk_token",
        "********",
        None,
        Some(true),
        Some(false),
        "admin-alice",
        Some(&key),
    )
    .await
    .unwrap();
    let rows = admin_settings_repo::load_effective_admin_rows_with_key(
        &engine.pool,
        Some("default"),
        Some(&key),
    )
    .await
    .unwrap();
    let tok = rows.iter().find(|r| r.key == "splunk_token").unwrap();
    assert_eq!(tok.value_text, "canary-splunk-secret-case");
    assert!(!tok.locked_for_analysts);

    // 3. Directly-inserted uppercase encrypted row (AAD bound to uppercase key)
    // can be retained via "********" on lowercase key, re-encrypted with lowercase AAD,
    // and the uppercase duplicate row removed.
    let upper_enc = soclens_storage::admin_crypto::encrypt_admin_value(
        &key,
        "default",
        "GEMINI_API_KEY",
        "upper-gemini-val",
    )
    .unwrap();
    if let DbPool::Sqlite(sq) = &engine.pool {
        sqlx::query(
            "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
             VALUES ('default', 'GEMINI_API_KEY', 'ai', ?1, 1, 1, 'seed', 1.0)",
        )
        .bind(&upper_enc)
        .execute(sq)
        .await
        .unwrap();
        // Also seed duplicate mixed-case non-secret rows with conflicting lock flags to verify lock never downgrades.
        sqlx::query(
            "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
             VALUES ('default', 'HTTPS_PROXY', 'network', 'https://locked.example.test:8080', 0, 1, 'admin', 1.0),
                    ('default', 'https_proxy', 'network', '', 0, 0, 'seed', 2.0)",
        )
        .execute(sq)
        .await
        .unwrap();
    }
    let after_reseal = admin_settings_repo::upsert_admin_controlled_setting_with_key(
        &engine.pool,
        Some("default"),
        "gemini_api_key",
        "********",
        None,
        Some(true),
        Some(true),
        "admin-alice",
        Some(&key),
    )
    .await
    .unwrap();
    assert_eq!(
        after_reseal
            .iter()
            .filter(|i| i.key.eq_ignore_ascii_case("gemini_api_key"))
            .count(),
        1
    );
    let eff = admin_settings_repo::load_effective_admin_rows_for_policy(
        &engine.pool,
        Some("default"),
        Some(&key),
    )
    .await
    .unwrap();
    assert_eq!(
        eff.iter()
            .find(|r| r.key == "gemini_api_key")
            .unwrap()
            .value_text,
        "upper-gemini-val"
    );
    let proxy = eff.iter().find(|r| r.key == "https_proxy").unwrap();
    assert!(proxy.locked_for_analysts);
    assert_eq!(proxy.value_text, "https://locked.example.test:8080");

    // 4. Case-insensitive delete removes canonical lowercase row.
    assert!(admin_settings_repo::delete_admin_controlled_setting(
        &engine.pool,
        Some("default"),
        "SPLUNK_TOKEN"
    )
    .await
    .unwrap());
    let after_del = admin_settings_repo::list_admin_controlled_items(&engine.pool, Some("default"))
        .await
        .unwrap();
    assert!(!after_del.iter().any(|i| i.key == "splunk_token"));

    // 5. Rejects both db_dsn and postgres_url (case-insensitively) from DB-controlled storage.
    for forbidden in ["postgres_url", " POSTGRES_URL ", "db_dsn", " DB_DSN "] {
        let err = admin_settings_repo::upsert_admin_controlled_setting_with_key(
            &engine.pool,
            Some("default"),
            forbidden,
            "postgres://u:p@db.example.com:5432/soclens",
            None,
            Some(true),
            Some(true),
            "admin-alice",
            Some(&key),
        )
        .await
        .expect_err("DB DSN/postgres_url must be forbidden in admin_controlled_settings");
        assert!(
            err.to_string().contains("is forbidden"),
            "unexpected err: {err}"
        );
    }

    // 6. Known secret row with is_sensitive=0 still masks value and reports is_sensitive=true.
    let DbPool::Sqlite(pool) = &engine.pool else {
        panic!("expected sqlite test pool");
    };
    sqlx::query(
        "INSERT INTO admin_controlled_settings
         (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
         VALUES ('default', 'SPLUNK_TOKEN', 'splunk', 'plaintext-seed-splunk', 0, 1, 'seed', 1700000000.0)",
    )
    .execute(pool)
    .await
    .unwrap();
    let sanitized = admin_settings_repo::list_admin_controlled_items(&engine.pool, Some("default"))
        .await
        .unwrap();
    let splunk_row = sanitized
        .iter()
        .find(|i| i.key == "splunk_token")
        .expect("expected sanitized splunk_token row");
    assert!(splunk_row.is_sensitive);
    assert_eq!(splunk_row.value_display, "********");
    assert!(!splunk_row.value_display.contains("plaintext-seed-splunk"));
}
