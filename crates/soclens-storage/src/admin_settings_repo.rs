use crate::admin_crypto::{
    decrypt_admin_value, encrypt_admin_value, is_encrypted_envelope, is_pam_reference,
    seal_admin_setting_value, unseal_admin_setting_value, AdminSettingsKey,
};
use crate::{DbPool, StorageError};
use chrono::Utc;
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::{
    is_secret_setting_key, redact_url_userinfo, setting_category_for_key, SETTING_SPECS,
};
use soclens_core::AdminControlledSettingItem;
use sqlx::Row;
use std::collections::HashMap;

pub use crate::admin_pg_meta::{list_user_credential_summaries, load_s1_site_tenant_map};

pub const FORBIDDEN_DB_CONTROLLED_KEYS: &[&str] = &[
    "db_backend",
    "db_dsn",
    "postgres_url",
    "db_host",
    "db_port",
    "db_name",
    "db_user",
    "db_password",
    "vault_secret_map",
    "secret_store_password",
    "secret_store_token",
];

#[derive(Debug, Clone)]
pub struct AdminControlledSettingRow {
    pub profile_name: String,
    pub key: String,
    pub category: String,
    pub value_text: String,
    pub is_sensitive: bool,
    pub locked_for_analysts: bool,
    pub updated_by: String,
    pub updated_at: f64,
}

fn is_url_like_setting(key: &str, value: &str) -> bool {
    if value.contains("://") {
        return true;
    }
    let clean = key.trim();
    if SETTING_SPECS.iter().any(|s| {
        s.key.eq_ignore_ascii_case(clean) && (s.value_type == "url" || s.key == "https_proxy")
    }) {
        return true;
    }
    let low = clean.to_ascii_lowercase();
    low.contains("url")
        || low.contains("proxy")
        || low.contains("endpoint")
        || low.ends_with("_host")
}

impl AdminControlledSettingRow {
    pub fn to_sanitized(&self) -> AdminControlledSettingItem {
        let configured = !self.value_text.trim().is_empty();
        let mask = self.is_sensitive || is_encrypted_envelope(&self.value_text);
        let value_display = if mask && configured {
            "********".to_string()
        } else if is_url_like_setting(&self.key, &self.value_text) {
            redact_secrets(&redact_url_userinfo(&self.value_text))
        } else {
            redact_secrets(&self.value_text)
        };
        AdminControlledSettingItem {
            key: self.key.clone(),
            category: self.category.clone(),
            value_display,
            is_sensitive: self.is_sensitive,
            locked_for_analysts: self.locked_for_analysts,
            configured,
            updated_by: self.updated_by.clone(),
            updated_at: self.updated_at,
        }
    }
}

pub fn normalize_profile(profile: Option<&str>) -> String {
    profile
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string()
}

pub async fn ensure_admin_settings_table(pool: &DbPool) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS admin_controlled_settings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    profile_name TEXT NOT NULL,
                    setting_key TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'workspace',
                    value_text TEXT NOT NULL DEFAULT '',
                    is_sensitive INTEGER NOT NULL DEFAULT 0,
                    locked_for_analysts INTEGER NOT NULL DEFAULT 1,
                    updated_by TEXT NOT NULL DEFAULT '',
                    updated_at REAL NOT NULL DEFAULT 0,
                    UNIQUE (profile_name, setting_key)
                )",
            )
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS public.admin_controlled_settings (
                    id SERIAL PRIMARY KEY,
                    profile_name VARCHAR(128) NOT NULL,
                    setting_key VARCHAR(128) NOT NULL,
                    category VARCHAR(64) NOT NULL DEFAULT 'workspace',
                    value_text TEXT NOT NULL DEFAULT '',
                    is_sensitive BOOLEAN NOT NULL DEFAULT FALSE,
                    locked_for_analysts BOOLEAN NOT NULL DEFAULT TRUE,
                    updated_by VARCHAR(128) NOT NULL DEFAULT '',
                    updated_at DOUBLE PRECISION NOT NULL DEFAULT 0,
                    CONSTRAINT uq_admin_ctrl_setting_prof_key UNIQUE (profile_name, setting_key)
                )",
            )
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

async fn fetch_raw_admin_rows(
    pool: &DbPool,
    prof: &str,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    ensure_admin_settings_table(pool).await?;
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query(
                "SELECT profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at
                 FROM admin_controlled_settings
                 WHERE profile_name = ?1
                 ORDER BY category ASC, setting_key ASC",
            )
            .bind(prof)
            .fetch_all(sq)
            .await?;
            rows.iter()
                .map(|r| {
                    let sens: i32 = r.try_get("is_sensitive")?;
                    let locked: i32 = r.try_get("locked_for_analysts")?;
                    Ok(AdminControlledSettingRow {
                        profile_name: r.try_get("profile_name")?,
                        key: r.try_get("setting_key")?,
                        category: r.try_get("category")?,
                        value_text: r.try_get("value_text")?,
                        is_sensitive: sens != 0,
                        locked_for_analysts: locked != 0,
                        updated_by: r.try_get("updated_by")?,
                        updated_at: r.try_get("updated_at")?,
                    })
                })
                .collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query(
                "SELECT profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at
                 FROM public.admin_controlled_settings
                 WHERE profile_name = $1
                 ORDER BY category ASC, setting_key ASC",
            )
            .bind(prof)
            .fetch_all(pg)
            .await?;
            rows.iter()
                .map(|r| {
                    Ok(AdminControlledSettingRow {
                        profile_name: r.try_get("profile_name")?,
                        key: r.try_get("setting_key")?,
                        category: r.try_get("category")?,
                        value_text: r.try_get("value_text")?,
                        is_sensitive: r.try_get("is_sensitive")?,
                        locked_for_analysts: r.try_get("locked_for_analysts")?,
                        updated_by: r.try_get("updated_by")?,
                        updated_at: r.try_get("updated_at")?,
                    })
                })
                .collect()
        }
    }
}

pub async fn list_admin_controlled_rows_with_key(
    pool: &DbPool,
    profile_name: Option<&str>,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let prof = normalize_profile(profile_name);
    let raw_rows = fetch_raw_admin_rows(pool, &prof).await?;
    let mut out = Vec::with_capacity(raw_rows.len());
    for mut row in raw_rows {
        row.value_text = unseal_admin_setting_value(
            &row.profile_name,
            &row.key,
            &row.value_text,
            row.is_sensitive,
            encryption_key,
        )?;
        out.push(row);
    }
    Ok(out)
}

pub async fn list_admin_controlled_rows(
    pool: &DbPool,
    profile_name: Option<&str>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let env_key = AdminSettingsKey::from_env()?;
    list_admin_controlled_rows_with_key(pool, profile_name, env_key.as_ref()).await
}

/// Load effective admin-controlled rows for hydration using an explicit encryption key.
/// When `profile_name` is not `"default"`, loads `"default"` as org baseline
/// and overlays any profile-specific rows.
pub async fn load_effective_admin_rows_with_key(
    pool: &DbPool,
    profile_name: Option<&str>,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let prof = normalize_profile(profile_name);
    let mut by_key: HashMap<String, AdminControlledSettingRow> = HashMap::new();
    if prof != "default" {
        for row in
            list_admin_controlled_rows_with_key(pool, Some("default"), encryption_key).await?
        {
            by_key.insert(row.key.clone(), row);
        }
    }
    for row in list_admin_controlled_rows_with_key(pool, Some(&prof), encryption_key).await? {
        by_key.insert(row.key.clone(), row);
    }
    let mut out: Vec<AdminControlledSettingRow> = by_key.into_values().collect();
    out.sort_by(|a, b| a.category.cmp(&b.category).then(a.key.cmp(&b.key)));
    Ok(out)
}

/// Load effective admin-controlled rows using `SOCLENS_ADMIN_SETTINGS_KEY` if set.
pub async fn load_effective_admin_rows(
    pool: &DbPool,
    profile_name: Option<&str>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let env_key = AdminSettingsKey::from_env()?;
    load_effective_admin_rows_with_key(pool, profile_name, env_key.as_ref()).await
}

async fn list_admin_controlled_policy_rows_with_key(
    pool: &DbPool,
    profile_name: Option<&str>,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let prof = normalize_profile(profile_name);
    let raw_rows = fetch_raw_admin_rows(pool, &prof).await?;
    let mut out = Vec::with_capacity(raw_rows.len());
    for mut row in raw_rows {
        match unseal_admin_setting_value(
            &row.profile_name,
            &row.key,
            &row.value_text,
            row.is_sensitive,
            encryption_key,
        ) {
            Ok(plain) => row.value_text = plain,
            Err(StorageError::Crypto(_))
                if row.is_sensitive
                    && !row
                        .key
                        .trim()
                        .eq_ignore_ascii_case("soclens_admin_analysts") =>
            {
                tracing::warn!(
                    setting_key = %row.key,
                    profile = %row.profile_name,
                    "Preserving locked/sensitive policy metadata for undecryptable admin row"
                );
                row.value_text = String::new();
            }
            Err(err) => return Err(err),
        }
        out.push(row);
    }
    Ok(out)
}

/// Fail-closed policy loader for RBAC and lock enforcement:
/// - Propagates all DB errors and any decryption failures on non-sensitive or allowlist rows.
/// - Preserves lock/sensitivity metadata for unsealable `is_sensitive` secret rows so locks are never dropped.
pub async fn load_effective_admin_policy_rows_with_key(
    pool: &DbPool,
    profile_name: Option<&str>,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let prof = normalize_profile(profile_name);
    let mut by_key: HashMap<String, AdminControlledSettingRow> = HashMap::new();
    if prof != "default" {
        for row in list_admin_controlled_policy_rows_with_key(pool, Some("default"), encryption_key)
            .await?
        {
            by_key.insert(row.key.trim().to_ascii_lowercase(), row);
        }
    }
    for row in list_admin_controlled_policy_rows_with_key(pool, Some(&prof), encryption_key).await?
    {
        by_key.insert(row.key.trim().to_ascii_lowercase(), row);
    }
    let mut out: Vec<AdminControlledSettingRow> = by_key.into_values().collect();
    out.sort_by(|a, b| a.category.cmp(&b.category).then(a.key.cmp(&b.key)));
    Ok(out)
}

pub async fn list_admin_controlled_items(
    pool: &DbPool,
    profile_name: Option<&str>,
) -> Result<Vec<AdminControlledSettingItem>, StorageError> {
    let prof = normalize_profile(profile_name);
    let rows = fetch_raw_admin_rows(pool, &prof).await?;
    Ok(rows
        .iter()
        .map(AdminControlledSettingRow::to_sanitized)
        .collect())
}

#[allow(clippy::too_many_arguments)]
pub async fn upsert_admin_controlled_setting_with_key(
    pool: &DbPool,
    profile_name: Option<&str>,
    key: &str,
    value: &str,
    category: Option<&str>,
    is_sensitive: Option<bool>,
    locked_for_analysts: Option<bool>,
    updated_by: &str,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<Vec<AdminControlledSettingItem>, StorageError> {
    ensure_admin_settings_table(pool).await?;
    let clean_key = key.trim();
    if clean_key.is_empty() {
        return Err(StorageError::Validation(
            "Setting key cannot be empty.".into(),
        ));
    }
    let clean_key_lower = clean_key.to_ascii_lowercase();
    if FORBIDDEN_DB_CONTROLLED_KEYS.contains(&clean_key_lower.as_str()) {
        return Err(StorageError::Validation(format!(
            "Setting '{clean_key}' is forbidden in the database controlled store."
        )));
    }
    let prof = normalize_profile(profile_name);
    let eff_cat = category
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| setting_category_for_key(clean_key))
        .to_string();
    let eff_sens = is_sensitive.unwrap_or(false) || is_secret_setting_key(clean_key);
    let eff_locked = locked_for_analysts.unwrap_or(true);
    let actor = updated_by.trim().chars().take(128).collect::<String>();
    let now = Utc::now().timestamp_millis() as f64 / 1000.0;

    // Preserve existing stored value when masked placeholder "********" is submitted.
    let stored_val = if value.trim() == "********" {
        let existing_raw = fetch_raw_admin_rows(pool, &prof)
            .await?
            .into_iter()
            .find(|r| r.key == clean_key)
            .map(|r| r.value_text)
            .unwrap_or_default();
        if existing_raw.trim().is_empty() || is_pam_reference(&existing_raw) {
            existing_raw
        } else if is_encrypted_envelope(&existing_raw) {
            let k = encryption_key.ok_or_else(|| {
                StorageError::Crypto(format!(
                    "AdminSettingsKey required to verify and retain encrypted setting '{clean_key}'."
                ))
            })?;
            let plain = decrypt_admin_value(k, &prof, clean_key, &existing_raw)?;
            encrypt_admin_value(k, &prof, clean_key, &plain)?
        } else {
            seal_admin_setting_value(&prof, clean_key, &existing_raw, eff_sens, encryption_key)?
        }
    } else {
        seal_admin_setting_value(&prof, clean_key, value, eff_sens, encryption_key)?
    };

    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO admin_controlled_settings
                    (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(profile_name, setting_key) DO UPDATE SET
                    category = excluded.category,
                    value_text = excluded.value_text,
                    is_sensitive = excluded.is_sensitive,
                    locked_for_analysts = excluded.locked_for_analysts,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at",
            )
            .bind(&prof)
            .bind(clean_key)
            .bind(&eff_cat)
            .bind(&stored_val)
            .bind(i32::from(eff_sens))
            .bind(i32::from(eff_locked))
            .bind(&actor)
            .bind(now)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO public.admin_controlled_settings
                    (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (profile_name, setting_key) DO UPDATE SET
                    category = EXCLUDED.category,
                    value_text = EXCLUDED.value_text,
                    is_sensitive = EXCLUDED.is_sensitive,
                    locked_for_analysts = EXCLUDED.locked_for_analysts,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = EXCLUDED.updated_at",
            )
            .bind(&prof)
            .bind(clean_key)
            .bind(&eff_cat)
            .bind(&stored_val)
            .bind(eff_sens)
            .bind(eff_locked)
            .bind(&actor)
            .bind(now)
            .execute(pg)
            .await?;
        }
    }

    list_admin_controlled_items(pool, Some(&prof)).await
}

#[allow(clippy::too_many_arguments)]
pub async fn upsert_admin_controlled_setting(
    pool: &DbPool,
    profile_name: Option<&str>,
    key: &str,
    value: &str,
    category: Option<&str>,
    is_sensitive: Option<bool>,
    locked_for_analysts: Option<bool>,
    updated_by: &str,
) -> Result<Vec<AdminControlledSettingItem>, StorageError> {
    let env_key = AdminSettingsKey::from_env()?;
    upsert_admin_controlled_setting_with_key(
        pool,
        profile_name,
        key,
        value,
        category,
        is_sensitive,
        locked_for_analysts,
        updated_by,
        env_key.as_ref(),
    )
    .await
}

/// Re-encrypt any legacy unencrypted sensitive rows for `profile_name` using `encryption_key`.
pub async fn migrate_plaintext_admin_settings(
    pool: &DbPool,
    profile_name: Option<&str>,
    encryption_key: &AdminSettingsKey,
) -> Result<usize, StorageError> {
    let prof = normalize_profile(profile_name);
    let raw_rows = fetch_raw_admin_rows(pool, &prof).await?;
    let mut migrated = 0usize;
    for row in raw_rows {
        let trimmed = row.value_text.trim();
        if !row.is_sensitive
            || trimmed.is_empty()
            || is_pam_reference(trimmed)
            || is_encrypted_envelope(trimmed)
        {
            continue;
        }
        let sealed = encrypt_admin_value(encryption_key, &row.profile_name, &row.key, trimmed)?;
        match pool {
            DbPool::Sqlite(sq) => {
                sqlx::query(
                    "UPDATE admin_controlled_settings SET value_text = ?1 WHERE profile_name = ?2 AND setting_key = ?3",
                )
                .bind(&sealed)
                .bind(&row.profile_name)
                .bind(&row.key)
                .execute(sq)
                .await?;
            }
            DbPool::Postgres(pg) => {
                sqlx::query(
                    "UPDATE public.admin_controlled_settings SET value_text = $1 WHERE profile_name = $2 AND setting_key = $3",
                )
                .bind(&sealed)
                .bind(&row.profile_name)
                .bind(&row.key)
                .execute(pg)
                .await?;
            }
        }
        migrated += 1;
    }
    Ok(migrated)
}

pub async fn delete_admin_controlled_setting(
    pool: &DbPool,
    profile_name: Option<&str>,
    key: &str,
) -> Result<bool, StorageError> {
    ensure_admin_settings_table(pool).await?;
    let clean_key = key.trim();
    if clean_key.is_empty() {
        return Ok(false);
    }
    let prof = normalize_profile(profile_name);
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "DELETE FROM admin_controlled_settings WHERE profile_name = ?1 AND setting_key = ?2",
        )
        .bind(&prof)
        .bind(clean_key)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "DELETE FROM public.admin_controlled_settings WHERE profile_name = $1 AND setting_key = $2",
        )
        .bind(&prof)
        .bind(clean_key)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    Ok(affected > 0)
}
