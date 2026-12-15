//! Fail-closed PostgreSQL TLS policy validation and connection option builder.

use crate::StorageError;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::str::FromStr;
use url::Url;

/// Returns `true` strictly for explicit loopback hostnames/addresses
/// (`localhost`, `127.0.0.1`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let normalized = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    matches!(normalized.as_str(), "localhost" | "127.0.0.1" | "::1")
}

/// Parse a PostgreSQL DSN and enforce TLS for all non-loopback hosts.
///
/// Policy:
/// - Scheme must be `postgres://` or `postgresql://`.
/// - Non-loopback hosts MUST use TLS (`verify-full`, `verify-ca`, or `require`).
/// - Explicit `sslmode=disable`, `allow`, or `prefer` on non-loopback hosts is rejected fail-closed.
/// - Non-loopback URLs omitting `sslmode` are upgraded to `PgSslMode::VerifyFull`.
/// - Explicit loopback hosts (`localhost`, `127.0.0.1`, `::1`) may use `disable`/`prefer`.
pub fn build_hardened_pg_connect_options(
    postgres_url: &str,
) -> Result<PgConnectOptions, StorageError> {
    build_hardened_pg_connect_options_with_insecure(postgres_url, false)
}

/// Parse a PostgreSQL DSN and enforce TLS for all non-loopback hosts.
///
/// When `allow_insecure_certs` is `true`, non-loopback connections still reject
/// `sslmode=disable`/`allow`/`prefer` fail-closed, but downgrade `VerifyFull`/`VerifyCa`
/// (or omitted `sslmode`) to `PgSslMode::Require` (TLS encryption without CA/hostname verification).
pub fn build_hardened_pg_connect_options_with_insecure(
    postgres_url: &str,
    allow_insecure_certs: bool,
) -> Result<PgConnectOptions, StorageError> {
    let trimmed = postgres_url.trim();
    if trimmed.is_empty() {
        return Err(StorageError::Validation(
            "PostgreSQL connection URL cannot be empty.".into(),
        ));
    }

    let parsed = Url::parse(trimmed).map_err(|_| {
        StorageError::Validation(
            "Invalid PostgreSQL URL format (expected postgres:// or postgresql://).".into(),
        )
    })?;
    if !matches!(parsed.scheme(), "postgres" | "postgresql") {
        return Err(StorageError::Validation(format!(
            "Unsupported database URL scheme '{}'; expected postgres or postgresql.",
            parsed.scheme()
        )));
    }

    let mut opts = PgConnectOptions::from_str(trimmed).map_err(|_| {
        StorageError::Validation("Invalid PostgreSQL connection options in URL.".into())
    })?;

    let mut hosts: Vec<String> = Vec::new();
    if let Some(h) = parsed.host_str() {
        if !h.trim().is_empty() {
            hosts.push(h.to_string());
        }
    }
    let mut explicit_sslmodes: Vec<String> = Vec::new();
    for (k, v) in parsed.query_pairs() {
        let key_lower = k.to_ascii_lowercase();
        if key_lower == "host" || key_lower == "hostaddr" {
            for part in v.split(',') {
                let p = part.trim();
                if !p.is_empty() {
                    hosts.push(p.to_string());
                }
            }
        } else if key_lower == "sslmode" || key_lower == "ssl-mode" {
            explicit_sslmodes.push(v.trim().to_ascii_lowercase());
        }
    }
    let opts_host = opts.get_host().trim();
    if !opts_host.is_empty() {
        hosts.push(opts_host.to_string());
    }

    let is_loopback = !hosts.is_empty() && hosts.iter().all(|h| is_loopback_host(h));

    if !is_loopback {
        for mode in &explicit_sslmodes {
            if !matches!(mode.as_str(), "require" | "verify-ca" | "verify-full") {
                return Err(StorageError::Validation(format!(
                    "Remote PostgreSQL connections require TLS (sslmode=verify-full, verify-ca, or require); '{}' is only permitted for loopback hosts.",
                    mode
                )));
            }
        }
        if allow_insecure_certs {
            if explicit_sslmodes.is_empty()
                || matches!(
                    opts.get_ssl_mode(),
                    PgSslMode::VerifyFull | PgSslMode::VerifyCa
                )
            {
                opts = opts.ssl_mode(PgSslMode::Require);
            }
        } else if explicit_sslmodes.is_empty() {
            opts = opts.ssl_mode(PgSslMode::VerifyFull);
        }

        if !matches!(
            opts.get_ssl_mode(),
            PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull
        ) {
            return Err(StorageError::Validation(
                "Remote PostgreSQL connections require TLS (sslmode=verify-full, verify-ca, or require)."
                    .into(),
            ));
        }
    }

    Ok(opts)
}
