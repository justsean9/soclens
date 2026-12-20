use crate::admin_crypto::{
    decrypt_admin_value, encrypt_admin_value, is_encrypted_envelope, is_pam_reference,
    seal_admin_setting_value, unseal_admin_setting_value, AdminSettingsKey,
};
use crate::{DbPool, StorageError};
use chrono::Utc;
use soclens_core::settings_specs::{is_secret_setting_key, setting_category_for_key};
use soclens_core::AdminControlledSettingItem;
use sqlx::Row;
use std::collections::HashMap;

pub use crate::admin_pg_meta::{
    ensure_admin_settings_table, list_user_credential_summaries, load_s1_site_tenant_map,
};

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

pub fn normalize_profile(profile: Option<&str>) -> String {
    profile
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string()
}

pub(crate) async fn fetch_raw_admin_rows(
    pool: &DbPool,
    prof: &str,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            ensure_admin_settings_table(pool).await?;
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
            let exists: Option<String> =
                sqlx::query_scalar("SELECT to_regclass('public.admin_controlled_settings')::text")
                    .fetch_one(pg)
                    .await?;
            if exists.is_none() {
                return Ok(Vec::new());
            }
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

async fn list_admin_rows_inner(
    pool: &DbPool,
    prof: &str,
    encryption_key: Option<&AdminSettingsKey>,
    strict_decrypt: bool,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let raw_rows = fetch_raw_admin_rows(pool, prof).await?;
    let mut out = Vec::with_capacity(raw_rows.len());
    for mut row in raw_rows {
        let is_rbac_key = row
            .key
            .trim()
            .eq_ignore_ascii_case("soclens_admin_analysts");
        let row_sensitive = row.is_sensitive || is_secret_setting_key(&row.key);
        match unseal_admin_setting_value(
            &row.profile_name,
            &row.key,
            &row.value_text,
            row_sensitive,
            encryption_key,
        ) {
            Ok(plain) => row.value_text = plain,
            Err(err) if strict_decrypt || is_rbac_key || !row.is_sensitive => return Err(err),
            Err(_) => row.value_text = String::new(),
        }
        row.key = row.key.trim().to_ascii_lowercase();
        out.push(row);
    }
    Ok(out)
}

fn merge_profile_rows(
    into: &mut HashMap<String, AdminControlledSettingRow>,
    rows: Vec<AdminControlledSettingRow>,
    skip_rbac_key: bool,
) {
    let mut per_profile: HashMap<String, AdminControlledSettingRow> = HashMap::new();
    for mut row in rows {
        let key_lc = row.key.trim().to_ascii_lowercase();
        if key_lc.is_empty() || (skip_rbac_key && key_lc == "soclens_admin_analysts") {
            continue;
        }
        row.key = key_lc.clone();
        match per_profile.get_mut(&key_lc) {
            Some(existing) => {
                let locked = existing.locked_for_analysts || row.locked_for_analysts;
                let sensitive = existing.is_sensitive || row.is_sensitive;
                let take_incoming = if row.locked_for_analysts != existing.locked_for_analysts {
                    row.locked_for_analysts
                } else {
                    row.updated_at >= existing.updated_at
                };
                if take_incoming {
                    *existing = row;
                }
                existing.locked_for_analysts = locked;
                existing.is_sensitive = sensitive;
            }
            None => {
                per_profile.insert(key_lc, row);
            }
        }
    }
    for (k, row) in per_profile {
        into.insert(k, row);
    }
}

async fn load_effective_admin_rows_inner(
    pool: &DbPool,
    profile_name: Option<&str>,
    encryption_key: Option<&AdminSettingsKey>,
    strict_decrypt: bool,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let prof = normalize_profile(profile_name);
    let mut by_key: HashMap<String, AdminControlledSettingRow> = HashMap::new();
    if let DbPool::Postgres(pg) = pool {
        let raw_rows = crate::perf::pg_fast::fetch_effective_raw_admin_rows_pg(pg, &prof).await?;
        let mut def_rows = Vec::new();
        let mut prof_rows = Vec::new();
        for mut row in raw_rows {
            let is_rbac_key = row
                .key
                .trim()
                .eq_ignore_ascii_case("soclens_admin_analysts");
            let row_sensitive = row.is_sensitive || is_secret_setting_key(&row.key);
            match unseal_admin_setting_value(
                &row.profile_name,
                &row.key,
                &row.value_text,
                row_sensitive,
                encryption_key,
            ) {
                Ok(plain) => row.value_text = plain,
                Err(err) if strict_decrypt || is_rbac_key || !row.is_sensitive => return Err(err),
                Err(_) => row.value_text = String::new(),
            }
            let is_default = row.profile_name == "default";
            row.key = row.key.trim().to_ascii_lowercase();
            if is_default {
                def_rows.push(row);
            } else {
                prof_rows.push(row);
            }
        }
        merge_profile_rows(&mut by_key, def_rows, false);
        if prof != "default" {
            merge_profile_rows(&mut by_key, prof_rows, true);
        }
    } else {
        if prof != "default" {
            let def_rows =
                list_admin_rows_inner(pool, "default", encryption_key, strict_decrypt).await?;
            merge_profile_rows(&mut by_key, def_rows, false);
        }
        let prof_rows = list_admin_rows_inner(pool, &prof, encryption_key, strict_decrypt).await?;
        merge_profile_rows(&mut by_key, prof_rows, prof != "default");
    }
    let mut out: Vec<AdminControlledSettingRow> = by_key.into_values().collect();
    out.sort_by(|a, b| a.category.cmp(&b.category).then(a.key.cmp(&b.key)));
    Ok(out)
}

pub async fn list_admin_controlled_rows_with_key(
    pool: &DbPool,
    profile_name: Option<&str>,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let prof = normalize_profile(profile_name);
    list_admin_rows_inner(pool, &prof, encryption_key, true).await
}

pub async fn list_admin_controlled_rows(
    pool: &DbPool,
    profile_name: Option<&str>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let env_key = AdminSettingsKey::from_env()?;
    list_admin_controlled_rows_with_key(pool, profile_name, env_key.as_ref()).await
}

/// Strictly validate an `AdminSettingsKey` against every row across all profiles in
/// `admin_controlled_settings`, failing closed on wrong keys, tampered envelopes, or
/// unencrypted sensitive rows.
pub async fn validate_admin_settings_key_all_profiles(
    pool: &DbPool,
    key: &AdminSettingsKey,
) -> Result<(), StorageError> {
    let rows: Vec<(String, String, String, bool)> = match pool {
        DbPool::Sqlite(sq) => {
            ensure_admin_settings_table(pool).await?;
            let fetched = sqlx::query(
                "SELECT profile_name, setting_key, value_text, is_sensitive FROM admin_controlled_settings",
            )
            .fetch_all(sq)
            .await?;
            fetched
                .iter()
                .map(|r| {
                    let sens: i32 = r.try_get("is_sensitive")?;
                    Ok((
                        r.try_get("profile_name")?,
                        r.try_get("setting_key")?,
                        r.try_get("value_text")?,
                        sens != 0,
                    ))
                })
                .collect::<Result<Vec<_>, StorageError>>()?
        }
        DbPool::Postgres(pg) => {
            let exists: Option<String> =
                sqlx::query_scalar("SELECT to_regclass('public.admin_controlled_settings')::text")
                    .fetch_one(pg)
                    .await?;
            if exists.is_none() {
                return Ok(());
            }
            let fetched = sqlx::query(
                "SELECT profile_name, setting_key, value_text, is_sensitive FROM public.admin_controlled_settings",
            )
            .fetch_all(pg)
            .await?;
            fetched
                .iter()
                .map(|r| {
                    Ok((
                        r.try_get("profile_name")?,
                        r.try_get("setting_key")?,
                        r.try_get("value_text")?,
                        r.try_get("is_sensitive")?,
                    ))
                })
                .collect::<Result<Vec<_>, StorageError>>()?
        }
    };
    for (profile_name, setting_key, value_text, is_sensitive) in rows {
        let row_sensitive = is_sensitive || is_secret_setting_key(&setting_key);
        unseal_admin_setting_value(
            &profile_name,
            &setting_key,
            &value_text,
            row_sensitive,
            Some(key),
        )?;
    }
    Ok(())
}

/// Load effective admin-controlled rows for hydration using an explicit encryption key.
/// When `profile_name` is not `"default"`, loads `"default"` as org baseline
/// and overlays any profile-specific rows.
pub async fn load_effective_admin_rows_with_key(
    pool: &DbPool,
    profile_name: Option<&str>,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    load_effective_admin_rows_inner(pool, profile_name, encryption_key, true).await
}

/// Load effective admin-controlled rows for RBAC/lock enforcement and sanitized display.
/// Propagates DB/storage errors and RBAC-key crypto errors fail-closed while preserving locked
/// metadata (with empty value, never ciphertext) on undecryptable sensitive rows.
pub async fn load_effective_admin_rows_for_policy(
    pool: &DbPool,
    profile_name: Option<&str>,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    load_effective_admin_rows_inner(pool, profile_name, encryption_key, false).await
}

/// Load effective admin-controlled rows using `SOCLENS_ADMIN_SETTINGS_KEY` if set.
pub async fn load_effective_admin_rows(
    pool: &DbPool,
    profile_name: Option<&str>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    let env_key = AdminSettingsKey::from_env()?;
    load_effective_admin_rows_with_key(pool, profile_name, env_key.as_ref()).await
}

/// Fail-closed policy loader for RBAC and lock enforcement:
/// - Propagates all DB errors and any decryption failures on non-sensitive or allowlist rows.
/// - Preserves lock/sensitivity metadata for unsealable `is_sensitive` secret rows so locks are never dropped.
pub async fn load_effective_admin_policy_rows_with_key(
    pool: &DbPool,
    profile_name: Option<&str>,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<Vec<AdminControlledSettingRow>, StorageError> {
    load_effective_admin_rows_for_policy(pool, profile_name, encryption_key).await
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

#[derive(Debug, Clone)]
pub struct AdminSettingUpsertInput<'a> {
    pub key: &'a str,
    pub value: &'a str,
    pub category: Option<&'a str>,
    pub is_sensitive: Option<bool>,
    pub locked_for_analysts: Option<bool>,
}

struct PreparedAdminUpsert {
    clean_key: String,
    eff_cat: String,
    stored_val: String,
    eff_sens: bool,
    eff_locked: bool,
}

async fn prepare_admin_upsert(
    pool: &DbPool,
    prof: &str,
    input: &AdminSettingUpsertInput<'_>,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<PreparedAdminUpsert, StorageError> {
    let clean_key = input.key.trim().to_ascii_lowercase();
    if clean_key.is_empty() {
        return Err(StorageError::Validation(
            "Setting key cannot be empty.".into(),
        ));
    }
    if FORBIDDEN_DB_CONTROLLED_KEYS.contains(&clean_key.as_str()) {
        return Err(StorageError::Validation(format!(
            "Setting '{clean_key}' is forbidden in the database controlled store."
        )));
    }
    if clean_key == "soclens_admin_analysts" && prof != "default" {
        return Err(StorageError::Validation(
            "Setting 'soclens_admin_analysts' may only be configured in the 'default' profile."
                .into(),
        ));
    }
    let eff_cat = input
        .category
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| setting_category_for_key(&clean_key))
        .to_string();
    let eff_sens = input.is_sensitive.unwrap_or(false) || is_secret_setting_key(&clean_key);
    let eff_locked = input.locked_for_analysts.unwrap_or(true);

    // Preserve existing stored value when masked placeholder "********" is submitted.
    let stored_val = if input.value.trim() == "********" {
        let existing_rows = fetch_raw_admin_rows(pool, prof).await?;
        let existing_row = existing_rows
            .iter()
            .find(|r| r.key == clean_key && !r.value_text.trim().is_empty())
            .or_else(|| {
                existing_rows.iter().find(|r| {
                    r.key.trim().eq_ignore_ascii_case(&clean_key) && !r.value_text.trim().is_empty()
                })
            })
            .or_else(|| existing_rows.iter().find(|r| r.key == clean_key))
            .or_else(|| {
                existing_rows
                    .iter()
                    .find(|r| r.key.trim().eq_ignore_ascii_case(&clean_key))
            });
        let existing_raw = existing_row
            .map(|r| r.value_text.as_str())
            .unwrap_or_default();
        if existing_raw.trim().is_empty() || is_pam_reference(existing_raw) {
            existing_raw.trim().to_string()
        } else if is_encrypted_envelope(existing_raw) {
            let k = encryption_key.ok_or_else(|| {
                StorageError::Crypto(format!(
                    "AdminSettingsKey required to verify and retain encrypted setting '{clean_key}'."
                ))
            })?;
            let raw_row_key = existing_row.map(|r| r.key.as_str()).unwrap_or(&clean_key);
            let plain = decrypt_admin_value(k, prof, raw_row_key, existing_raw)?;
            encrypt_admin_value(k, prof, &clean_key, &plain)?
        } else {
            seal_admin_setting_value(prof, &clean_key, existing_raw, eff_sens, encryption_key)?
        }
    } else {
        seal_admin_setting_value(prof, &clean_key, input.value, eff_sens, encryption_key)?
    };

    Ok(PreparedAdminUpsert {
        clean_key,
        eff_cat,
        stored_val,
        eff_sens,
        eff_locked,
    })
}

/// Atomically validate, seal, and upsert multiple `admin_controlled_settings` rows inside a
/// single database transaction so a validation or crypto failure never leaves partial writes.
pub async fn upsert_admin_controlled_settings_batch_with_key(
    pool: &DbPool,
    profile_name: Option<&str>,
    inputs: &[AdminSettingUpsertInput<'_>],
    updated_by: &str,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<Vec<AdminControlledSettingItem>, StorageError> {
    ensure_admin_settings_table(pool).await?;
    let prof = normalize_profile(profile_name);
    if inputs.is_empty() {
        return list_admin_controlled_items(pool, Some(&prof)).await;
    }

    let mut prepared = Vec::with_capacity(inputs.len());
    for inp in inputs {
        prepared.push(prepare_admin_upsert(pool, &prof, inp, encryption_key).await?);
    }

    let actor = updated_by.trim().chars().take(128).collect::<String>();
    let now = Utc::now().timestamp_millis() as f64 / 1000.0;

    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            for item in &prepared {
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
                .bind(&item.clean_key)
                .bind(&item.eff_cat)
                .bind(&item.stored_val)
                .bind(i32::from(item.eff_sens))
                .bind(i32::from(item.eff_locked))
                .bind(&actor)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    "DELETE FROM admin_controlled_settings
                     WHERE profile_name = ?1 AND LOWER(TRIM(setting_key)) = ?2 AND setting_key <> ?2",
                )
                .bind(&prof)
                .bind(&item.clean_key)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            for item in &prepared {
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
                .bind(&item.clean_key)
                .bind(&item.eff_cat)
                .bind(&item.stored_val)
                .bind(item.eff_sens)
                .bind(item.eff_locked)
                .bind(&actor)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    "DELETE FROM public.admin_controlled_settings
                     WHERE profile_name = $1 AND LOWER(TRIM(setting_key)) = $2 AND setting_key <> $2",
                )
                .bind(&prof)
                .bind(&item.clean_key)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
    }

    list_admin_controlled_items(pool, Some(&prof)).await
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
    upsert_admin_controlled_settings_batch_with_key(
        pool,
        profile_name,
        &[AdminSettingUpsertInput {
            key,
            value,
            category,
            is_sensitive,
            locked_for_analysts,
        }],
        updated_by,
        encryption_key,
    )
    .await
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

pub async fn delete_admin_controlled_setting(
    pool: &DbPool,
    profile_name: Option<&str>,
    key: &str,
) -> Result<bool, StorageError> {
    ensure_admin_settings_table(pool).await?;
    let clean_key = key.trim().to_ascii_lowercase();
    if clean_key.is_empty() {
        return Ok(false);
    }
    let prof = normalize_profile(profile_name);
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "DELETE FROM admin_controlled_settings WHERE profile_name = ?1 AND LOWER(TRIM(setting_key)) = ?2",
        )
        .bind(&prof)
        .bind(&clean_key)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "DELETE FROM public.admin_controlled_settings WHERE profile_name = $1 AND LOWER(TRIM(setting_key)) = $2",
        )
        .bind(&prof)
        .bind(&clean_key)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    Ok(affected > 0)
}
