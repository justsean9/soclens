//! Configuration loading and hard safety ceilings for `soclens-mcp`.

use crate::error::McpError;
use crate::redact::SecretScrubber;
use serde::Deserialize;
use std::fmt;
use std::path::Path;
use zeroize::Zeroizing;

pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
pub const MAX_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_MAX_ROWS: usize = 500;
pub const HARD_MAX_ROWS: usize = 1_000;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 512 * 1024;
pub const MIN_RESPONSE_BYTES: usize = 1024;
pub const HARD_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_JSONRPC_FRAME_BYTES: usize = 1024 * 1024;
pub const TLS_VERIFICATION_REQUIRED_MSG: &str = "Disabling TLS certificate verification (`verify_ssl = false`) is not permitted. Keep TLS verification enabled and configure a custom PEM CA bundle (`ca_bundle`) for internal or self-signed PKI.";

/// Global safety ceilings enforced across all MCP datasource adapters.
#[derive(Debug, Clone)]
pub struct SafetyLimits {
    pub timeout_secs: u64,
    pub max_rows: usize,
    pub max_response_bytes: usize,
    pub max_frame_bytes: usize,
}

impl Default for SafetyLimits {
    fn default() -> Self {
        Self {
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_rows: DEFAULT_MAX_ROWS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_frame_bytes: MAX_JSONRPC_FRAME_BYTES,
        }
    }
}

impl SafetyLimits {
    pub fn clamp(&mut self) {
        self.timeout_secs = self.timeout_secs.clamp(1, MAX_TIMEOUT_SECS);
        self.max_rows = self.max_rows.clamp(1, HARD_MAX_ROWS);
        self.max_response_bytes = self
            .max_response_bytes
            .clamp(MIN_RESPONSE_BYTES, HARD_MAX_RESPONSE_BYTES);
        self.max_frame_bytes = self.max_frame_bytes.clamp(4096, MAX_JSONRPC_FRAME_BYTES);
    }
}

/// Read-only Splunk adapter configuration (credentials stored in `Zeroizing`).
#[derive(Clone)]
pub struct SplunkConfig {
    pub base_url: String,
    pub token: Option<Zeroizing<String>>,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub app: Option<String>,
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    pub timeout_secs: u64,
    pub max_rows: usize,
    pub max_response_bytes: usize,
}

impl fmt::Debug for SplunkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SplunkConfig")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("app", &self.app)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_rows", &self.max_rows)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl SplunkConfig {
    pub fn has_auth(&self) -> bool {
        self.token.as_deref().is_some_and(|t| !t.trim().is_empty())
            || (self
                .username
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
                && self
                    .password
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty()))
    }
}

/// Read-only Loki or Prometheus/Mimir adapter configuration.
#[derive(Clone)]
pub struct HttpDatasourceConfig {
    pub base_url: String,
    pub token: Option<Zeroizing<String>>,
    pub api_key: Option<Zeroizing<String>>,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub tenant_id: Option<String>,
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    pub timeout_secs: u64,
    pub max_rows: usize,
    pub max_response_bytes: usize,
}

impl fmt::Debug for HttpDatasourceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpDatasourceConfig")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("tenant_id", &self.tenant_id)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_rows", &self.max_rows)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

/// Top-level runtime configuration for `soclens-mcp`.
#[derive(Debug, Clone, Default)]
pub struct McpConfig {
    pub limits: SafetyLimits,
    pub splunk: Option<SplunkConfig>,
    pub loki: Option<HttpDatasourceConfig>,
    pub prometheus: Option<HttpDatasourceConfig>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    timeout_secs: Option<u64>,
    max_rows: Option<usize>,
    max_response_bytes: Option<usize>,
    ca_bundle: Option<String>,
    https_proxy: Option<String>,
    verify_ssl: Option<bool>,
    splunk: Option<FileSplunkConfig>,
    loki: Option<FileHttpDatasourceConfig>,
    prometheus: Option<FileHttpDatasourceConfig>,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct FileSplunkConfig {
    url: Option<String>,
    token: Option<String>,
    username: Option<String>,
    password: Option<String>,
    app: Option<String>,
    verify_ssl: Option<bool>,
    ca_bundle: Option<String>,
    https_proxy: Option<String>,
    timeout_secs: Option<u64>,
    max_rows: Option<usize>,
    max_response_bytes: Option<usize>,
}

impl fmt::Debug for FileSplunkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSplunkConfig")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("app", &self.app)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field(
                "https_proxy",
                &self.https_proxy.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_secs", &self.timeout_secs)
            .field("max_rows", &self.max_rows)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct FileHttpDatasourceConfig {
    url: Option<String>,
    token: Option<String>,
    api_key: Option<String>,
    username: Option<String>,
    password: Option<String>,
    tenant_id: Option<String>,
    verify_ssl: Option<bool>,
    ca_bundle: Option<String>,
    https_proxy: Option<String>,
    timeout_secs: Option<u64>,
    max_rows: Option<usize>,
    max_response_bytes: Option<usize>,
}

impl fmt::Debug for FileHttpDatasourceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileHttpDatasourceConfig")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("tenant_id", &self.tenant_id)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field(
                "https_proxy",
                &self.https_proxy.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_secs", &self.timeout_secs)
            .field("max_rows", &self.max_rows)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

struct GlobalEnvOverrides {
    timeout_secs: Option<u64>,
    max_rows: Option<usize>,
    max_response_bytes: Option<usize>,
    ca_bundle: Option<String>,
    https_proxy: Option<String>,
}

fn env_first(keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn parse_bool_env(keys: &[&str]) -> Result<Option<bool>, McpError> {
    let Some(raw) = env_first(keys) else {
        return Ok(None);
    };
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(Some(true)),
        "0" | "false" | "no" => Ok(Some(false)),
        _ => Err(McpError::Config(format!(
            "Invalid boolean value for {}",
            keys[0]
        ))),
    }
}

fn parse_u64_env(keys: &[&str]) -> Result<Option<u64>, McpError> {
    let Some(raw) = env_first(keys) else {
        return Ok(None);
    };
    raw.parse::<u64>()
        .map(Some)
        .map_err(|_| McpError::Config(format!("Invalid integer value for {}", keys[0])))
}

fn parse_usize_env(keys: &[&str]) -> Result<Option<usize>, McpError> {
    let Some(raw) = env_first(keys) else {
        return Ok(None);
    };
    raw.parse::<usize>()
        .map(Some)
        .map_err(|_| McpError::Config(format!("Invalid integer value for {}", keys[0])))
}

fn clean_opt(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn to_secret(opt: Option<String>) -> Option<Zeroizing<String>> {
    clean_opt(opt).map(Zeroizing::new)
}

fn ensure_tls_verified(verify_ssl: bool) -> Result<(), McpError> {
    if !verify_ssl {
        return Err(McpError::Config(TLS_VERIFICATION_REQUIRED_MSG.into()));
    }
    Ok(())
}

impl McpConfig {
    /// Load configuration from environment variables (and `SOCLENS_MCP_CONFIG` if set).
    pub fn from_env() -> Result<Self, McpError> {
        let path_str = env_first(&["SOCLENS_MCP_CONFIG"]);
        Self::from_file_and_env(path_str.as_deref().map(Path::new))
    }

    /// Load configuration from an optional JSON file, overlaid by environment variables.
    pub fn from_file_and_env(config_path: Option<&Path>) -> Result<Self, McpError> {
        let file_cfg = match config_path {
            Some(path) => {
                let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
                    McpError::Config(format!(
                        "Failed to read config file '{}': {e}",
                        path.display()
                    ))
                })?);
                serde_json::from_str::<FileConfig>(&raw).map_err(|e| {
                    McpError::Config(format!(
                        "Invalid JSON in config file '{}': {e}",
                        path.display()
                    ))
                })?
            }
            None => FileConfig::default(),
        };

        let global_verify = parse_bool_env(&["SOCLENS_MCP_VERIFY_SSL"])?
            .or(file_cfg.verify_ssl)
            .unwrap_or(true);
        ensure_tls_verified(global_verify)?;

        let env_overrides = GlobalEnvOverrides {
            timeout_secs: parse_u64_env(&["SOCLENS_MCP_TIMEOUT_SECS"])?,
            max_rows: parse_usize_env(&["SOCLENS_MCP_MAX_ROWS"])?,
            max_response_bytes: parse_usize_env(&["SOCLENS_MCP_MAX_RESPONSE_BYTES"])?,
            ca_bundle: env_first(&["SOCLENS_MCP_CA_BUNDLE"]),
            https_proxy: env_first(&["SOCLENS_MCP_HTTPS_PROXY", "HTTPS_PROXY"]),
        };

        let mut limits = SafetyLimits {
            timeout_secs: env_overrides
                .timeout_secs
                .or(file_cfg.timeout_secs)
                .unwrap_or(DEFAULT_TIMEOUT_SECS),
            max_rows: env_overrides
                .max_rows
                .or(file_cfg.max_rows)
                .unwrap_or(DEFAULT_MAX_ROWS),
            max_response_bytes: env_overrides
                .max_response_bytes
                .or(file_cfg.max_response_bytes)
                .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES),
            max_frame_bytes: MAX_JSONRPC_FRAME_BYTES,
        };
        limits.clamp();

        let file_ca = clean_opt(file_cfg.ca_bundle);
        let file_proxy = clean_opt(file_cfg.https_proxy);

        let splunk = build_splunk_config(
            file_cfg.splunk,
            &limits,
            &env_overrides,
            &file_ca,
            &file_proxy,
        )?;
        let loki = build_http_ds_config(
            file_cfg.loki,
            &limits,
            &env_overrides,
            &file_ca,
            &file_proxy,
            "LOKI",
        )?;
        let prometheus = build_http_ds_config(
            file_cfg.prometheus,
            &limits,
            &env_overrides,
            &file_ca,
            &file_proxy,
            "PROMETHEUS",
        )?;

        Ok(Self {
            limits,
            splunk,
            loki,
            prometheus,
        })
    }

    /// Build a `SecretScrubber` pre-loaded with all configured credentials.
    pub fn build_scrubber(&self) -> SecretScrubber {
        let mut scrubber = SecretScrubber::new();
        if let Some(sp) = &self.splunk {
            if let Some(t) = &sp.token {
                scrubber.register_secret(t);
            }
            if let Some(p) = &sp.password {
                scrubber.register_secret(p);
            }
            register_basic_auth(&mut scrubber, sp.username.as_deref(), sp.password.as_ref());
        }
        for ds in [self.loki.as_ref(), self.prometheus.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Some(t) = &ds.token {
                scrubber.register_secret(t);
            }
            if let Some(k) = &ds.api_key {
                scrubber.register_secret(k);
            }
            if let Some(p) = &ds.password {
                scrubber.register_secret(p);
            }
            register_basic_auth(&mut scrubber, ds.username.as_deref(), ds.password.as_ref());
        }
        scrubber
    }
}

fn register_basic_auth(
    scrubber: &mut SecretScrubber,
    username: Option<&str>,
    password: Option<&Zeroizing<String>>,
) {
    if let (Some(u), Some(p)) = (
        username.map(str::trim).filter(|s| !s.is_empty()),
        password.map(|s| s.trim()).filter(|s| !s.is_empty()),
    ) {
        let b64 = crate::adapters::base64_basic::encode_basic_auth_token(u, p);
        scrubber.register_secret(&b64);
    }
}

fn build_splunk_config(
    file: Option<FileSplunkConfig>,
    limits: &SafetyLimits,
    env_overrides: &GlobalEnvOverrides,
    file_ca: &Option<String>,
    file_proxy: &Option<String>,
) -> Result<Option<SplunkConfig>, McpError> {
    let f = file.unwrap_or_default();
    let url = env_first(&["SOCLENS_SPLUNK_URL", "SPLUNK_URL"]).or_else(|| clean_opt(f.url));
    let Some(base_url) = url else {
        return Ok(None);
    };
    let verify_ssl = parse_bool_env(&["SOCLENS_SPLUNK_VERIFY_SSL", "SPLUNK_VERIFY_SSL"])?
        .or(f.verify_ssl)
        .unwrap_or(true);
    ensure_tls_verified(verify_ssl)?;
    let timeout_secs = parse_u64_env(&["SOCLENS_SPLUNK_TIMEOUT_SECS", "SPLUNK_TIMEOUT_SECS"])?
        .or(env_overrides.timeout_secs)
        .or(f.timeout_secs)
        .unwrap_or(limits.timeout_secs)
        .clamp(1, MAX_TIMEOUT_SECS);
    let max_rows = env_overrides
        .max_rows
        .or(f.max_rows)
        .unwrap_or(limits.max_rows)
        .clamp(1, HARD_MAX_ROWS);
    let max_response_bytes = env_overrides
        .max_response_bytes
        .or(f.max_response_bytes)
        .unwrap_or(limits.max_response_bytes)
        .clamp(MIN_RESPONSE_BYTES, HARD_MAX_RESPONSE_BYTES);
    Ok(Some(SplunkConfig {
        base_url,
        token: to_secret(env_first(&["SOCLENS_SPLUNK_TOKEN", "SPLUNK_TOKEN"]).or(f.token)),
        username: env_first(&["SOCLENS_SPLUNK_USERNAME", "SPLUNK_USERNAME"])
            .or_else(|| clean_opt(f.username)),
        password: to_secret(
            env_first(&["SOCLENS_SPLUNK_PASSWORD", "SPLUNK_PASSWORD"]).or(f.password),
        ),
        app: env_first(&["SOCLENS_SPLUNK_APP", "SPLUNK_APP"]).or_else(|| clean_opt(f.app)),
        verify_ssl,
        ca_bundle: env_first(&["SOCLENS_SPLUNK_CA_BUNDLE", "SPLUNK_CA_BUNDLE"])
            .or_else(|| env_overrides.ca_bundle.clone())
            .or_else(|| clean_opt(f.ca_bundle))
            .or_else(|| file_ca.clone()),
        https_proxy: env_overrides
            .https_proxy
            .clone()
            .or_else(|| clean_opt(f.https_proxy))
            .or_else(|| file_proxy.clone()),
        timeout_secs,
        max_rows,
        max_response_bytes,
    }))
}

fn build_http_ds_config(
    file: Option<FileHttpDatasourceConfig>,
    limits: &SafetyLimits,
    env_overrides: &GlobalEnvOverrides,
    file_ca: &Option<String>,
    file_proxy: &Option<String>,
    prefix: &str,
) -> Result<Option<HttpDatasourceConfig>, McpError> {
    let f = file.unwrap_or_default();
    let k_url_a = format!("SOCLENS_{prefix}_URL");
    let k_url_b = format!("{prefix}_URL");
    let url = env_first(&[&k_url_a, &k_url_b]).or_else(|| clean_opt(f.url));
    let Some(base_url) = url else {
        return Ok(None);
    };
    let k_tls_a = format!("SOCLENS_{prefix}_VERIFY_SSL");
    let k_tls_b = format!("{prefix}_VERIFY_SSL");
    let verify_ssl = parse_bool_env(&[&k_tls_a, &k_tls_b])?
        .or(f.verify_ssl)
        .unwrap_or(true);
    ensure_tls_verified(verify_ssl)?;
    let k_to_a = format!("SOCLENS_{prefix}_TIMEOUT_SECS");
    let k_to_b = format!("{prefix}_TIMEOUT_SECS");
    let timeout_secs = parse_u64_env(&[&k_to_a, &k_to_b])?
        .or(env_overrides.timeout_secs)
        .or(f.timeout_secs)
        .unwrap_or(limits.timeout_secs)
        .clamp(1, MAX_TIMEOUT_SECS);
    let k_tok_a = format!("SOCLENS_{prefix}_TOKEN");
    let k_tok_b = format!("{prefix}_TOKEN");
    let k_key_a = format!("SOCLENS_{prefix}_API_KEY");
    let k_key_b = format!("{prefix}_API_KEY");
    let k_usr_a = format!("SOCLENS_{prefix}_USERNAME");
    let k_usr_b = format!("{prefix}_USERNAME");
    let k_pwd_a = format!("SOCLENS_{prefix}_PASSWORD");
    let k_pwd_b = format!("{prefix}_PASSWORD");
    let k_ten_a = format!("SOCLENS_{prefix}_TENANT_ID");
    let k_ten_b = format!("{prefix}_TENANT_ID");
    let k_ca_a = format!("SOCLENS_{prefix}_CA_BUNDLE");
    let k_ca_b = format!("{prefix}_CA_BUNDLE");
    let max_rows = env_overrides
        .max_rows
        .or(f.max_rows)
        .unwrap_or(limits.max_rows)
        .clamp(1, HARD_MAX_ROWS);
    let max_response_bytes = env_overrides
        .max_response_bytes
        .or(f.max_response_bytes)
        .unwrap_or(limits.max_response_bytes)
        .clamp(MIN_RESPONSE_BYTES, HARD_MAX_RESPONSE_BYTES);
    Ok(Some(HttpDatasourceConfig {
        base_url,
        token: to_secret(env_first(&[&k_tok_a, &k_tok_b]).or(f.token)),
        api_key: to_secret(env_first(&[&k_key_a, &k_key_b]).or(f.api_key)),
        username: env_first(&[&k_usr_a, &k_usr_b]).or_else(|| clean_opt(f.username)),
        password: to_secret(env_first(&[&k_pwd_a, &k_pwd_b]).or(f.password)),
        tenant_id: env_first(&[&k_ten_a, &k_ten_b]).or_else(|| clean_opt(f.tenant_id)),
        verify_ssl,
        ca_bundle: env_first(&[&k_ca_a, &k_ca_b])
            .or_else(|| env_overrides.ca_bundle.clone())
            .or_else(|| clean_opt(f.ca_bundle))
            .or_else(|| file_ca.clone()),
        https_proxy: env_overrides
            .https_proxy
            .clone()
            .or_else(|| clean_opt(f.https_proxy))
            .or_else(|| file_proxy.clone()),
        timeout_secs,
        max_rows,
        max_response_bytes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn config_file_loads_and_redacts_debug() {
        let mut tmp = tempfile::NamedTempFile::new().expect("temp config");
        let sample_tok = ["tok", "-test-12345"].concat();
        let body = serde_json::json!({
            "timeout_secs": 999,
            "max_rows": 5000,
            "splunk": {
                "url": "https://splunk.example.com:8089",
                "token": sample_tok
            }
        });
        writeln!(tmp, "{body}").unwrap();
        let cfg = McpConfig::from_file_and_env(Some(tmp.path())).expect("load config");
        assert_eq!(cfg.limits.timeout_secs, MAX_TIMEOUT_SECS);
        assert_eq!(cfg.limits.max_rows, HARD_MAX_ROWS);
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(&sample_tok));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn verify_ssl_false_is_rejected_fail_closed() {
        let mut tmp = tempfile::NamedTempFile::new().expect("temp config");
        writeln!(
            tmp,
            r#"{{"splunk":{{"url":"https://splunk.example.com:8089","verify_ssl":false}}}}"#
        )
        .unwrap();
        let err = McpConfig::from_file_and_env(Some(tmp.path())).unwrap_err();
        assert!(err.to_string().contains("verify_ssl"));
    }

    #[test]
    fn unknown_config_fields_rejected_fail_closed() {
        let mut tmp = tempfile::NamedTempFile::new().expect("temp config");
        writeln!(
            tmp,
            r#"{{"splunk":{{"url":"https://splunk.example.com:8089","verifySsl":false}}}}"#
        )
        .unwrap();
        let err = McpConfig::from_file_and_env(Some(tmp.path())).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn basic_auth_base64_credentials_registered_in_scrubber() {
        use rand::{rngs::OsRng, Rng};

        let runtime_pass = format!("ephemeral-{:016x}", OsRng.gen::<u64>());
        let cfg = McpConfig {
            splunk: Some(SplunkConfig {
                base_url: "https://splunk.example.com:8089".into(),
                token: None,
                username: Some("svc_user".into()),
                password: Some(Zeroizing::new(runtime_pass.clone())),
                app: None,
                verify_ssl: true,
                ca_bundle: None,
                https_proxy: None,
                timeout_secs: 30,
                max_rows: 100,
                max_response_bytes: 65_536,
            }),
            ..McpConfig::default()
        };
        let scrubber = cfg.build_scrubber();
        let raw_b64 =
            crate::adapters::base64_basic::encode_basic_auth_token("svc_user", &runtime_pass);
        let clean = scrubber.scrub(&format!("upstream rejected Basic {}", raw_b64.as_str()));
        assert!(!clean.contains(raw_b64.as_str()));
        assert!(!clean.contains(&runtime_pass));
        assert!(clean.contains("[REDACTED]"));
    }

    #[test]
    fn file_configs_redact_secrets_in_debug() {
        let sp = FileSplunkConfig {
            url: Some("https://splunk.example.com".into()),
            token: Some("secret-splunk-tok".into()),
            password: Some("secret-splunk-pw".into()),
            https_proxy: Some("https://u:p@proxy.example.com".into()),
            ..Default::default()
        };
        let sp_dbg = format!("{sp:?}");
        assert!(!sp_dbg.contains("secret-splunk-tok"));
        assert!(!sp_dbg.contains("secret-splunk-pw"));
        assert!(!sp_dbg.contains("u:p@"));

        let ds = FileHttpDatasourceConfig {
            url: Some("https://loki.example.com".into()),
            token: Some("secret-ds-tok".into()),
            api_key: Some("secret-ds-key".into()),
            password: Some("secret-ds-pw".into()),
            ..Default::default()
        };
        let ds_dbg = format!("{ds:?}");
        assert!(!ds_dbg.contains("secret-ds-tok"));
        assert!(!ds_dbg.contains("secret-ds-key"));
        assert!(!ds_dbg.contains("secret-ds-pw"));
    }
}
