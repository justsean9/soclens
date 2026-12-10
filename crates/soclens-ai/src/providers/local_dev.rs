use super::{normalize_openai_compat_base_url, validate_openai_compat_base_url};
use crate::AiError;
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use std::collections::HashMap;
use std::fmt;
use zeroize::Zeroizing;

pub const HERMES_PROXY_DEFAULT_BASE_URL: &str = "http://127.0.0.1:8645/v1";
pub const HERMES_PROXY_DEFAULT_DEV_MODEL: &str = "gemini-3.5-flash-lite";
pub const HERMES_PROXY_DEFAULT_REASONING_EFFORT: &str = "low";
pub const HERMES_PROXY_ADVERTISED_MODELS: &[&str] = &[
    "gemini-4-hydrogen",
    "gemini-4-neon",
    "gemini-4-carbon",
    "gemini-3.5-flash-lite",
    "gemini-flash-lite-latest",
];

/// Opt-in local development BYO-LLM configuration (e.g. loopback `hermes proxy`).
/// Production defaults remain untouched; callers construct this explicitly from local env vars.
#[derive(Clone)]
pub struct LocalByoLlmDevConfig {
    pub base_url: String,
    api_key: Zeroizing<String>,
    pub model: String,
    pub reasoning_effort: Option<String>,
}

impl fmt::Debug for LocalByoLlmDevConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalByoLlmDevConfig")
            .field("base_url", &redact_secrets(&self.base_url))
            .field("api_key", &"[REDACTED]")
            .field("model", &self.model)
            .field("reasoning_effort", &self.reasoning_effort)
            .finish()
    }
}

impl LocalByoLlmDevConfig {
    /// Load opt-in local BYO-LLM dev configuration from process environment variables.
    /// Returns `None` (fail closed) unless an API key is explicitly provided.
    pub fn from_env() -> Option<Self> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Deterministic lookup-based constructor for unit testing without mutating process env.
    pub fn from_lookup<F: Fn(&str) -> Option<String>>(lookup: F) -> Option<Self> {
        let pick_non_empty = |keys: &[&str]| -> Option<String> {
            for key in keys {
                if let Some(val) = lookup(key) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
            None
        };

        let mut api_key: Option<Zeroizing<String>> = None;
        for key in [
            "SOCLENS_E2E_LLM_API_KEY",
            "OPENAI_API_KEY",
            "HERMES_PROXY_API_KEY",
        ] {
            if let Some(raw) = lookup(key) {
                let raw_zero = Zeroizing::new(raw);
                let trimmed = raw_zero.trim();
                if !trimmed.is_empty() {
                    api_key = Some(Zeroizing::new(trimmed.to_string()));
                    break;
                }
            }
        }
        let api_key = api_key?;

        let raw_base_url = pick_non_empty(&["SOCLENS_E2E_LLM_BASE_URL", "OPENAI_BASE_URL"])
            .unwrap_or_else(|| HERMES_PROXY_DEFAULT_BASE_URL.to_string());
        let base_url = normalize_openai_compat_base_url(&raw_base_url);

        let model = pick_non_empty(&["SOCLENS_E2E_LLM_MODEL"])
            .unwrap_or_else(|| HERMES_PROXY_DEFAULT_DEV_MODEL.to_string());

        let reasoning_effort = match lookup("SOCLENS_E2E_LLM_REASONING_EFFORT") {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => Some(HERMES_PROXY_DEFAULT_REASONING_EFFORT.to_string()),
        };

        Some(Self {
            base_url,
            api_key,
            model,
            reasoning_effort,
        })
    }

    pub fn api_key(&self) -> &str {
        self.api_key.as_str()
    }

    /// Validate fail-closed security invariants: non-empty API key and model, valid HTTPS or
    /// loopback HTTP outbound URL, and no embedded URL credentials, query, fragment, backslash,
    /// or control characters.
    pub fn validate(&self) -> Result<(), AiError> {
        if self.api_key.trim().is_empty() {
            return Err(AiError::Provider(
                "Local BYO-LLM API key cannot be empty.".into(),
            ));
        }
        if self.model.trim().is_empty() {
            return Err(AiError::Provider(
                "Local BYO-LLM model cannot be empty.".into(),
            ));
        }
        validate_openai_compat_base_url(&self.base_url)?;
        Ok(())
    }

    pub fn to_connector_settings(&self) -> ConnectorSettings {
        let mut settings = ConnectorSettings {
            llm_provider: "openai".to_string(),
            llm_base_url: self.base_url.clone(),
            llm_model: self.model.clone(),
            ..ConnectorSettings::default()
        };
        if let Some(ref eff) = self.reasoning_effort {
            let trimmed = eff.trim();
            if !trimmed.is_empty() {
                settings
                    .custom_fields
                    .insert("rf_llm_reasoning_effort".to_string(), trimmed.to_string());
            }
        }
        settings
    }

    pub fn to_secrets_map(&self) -> HashMap<String, String> {
        HashMap::from([
            (
                "rf_llm_api_key".to_string(),
                self.api_key.as_str().to_string(),
            ),
            ("llm_api_key".to_string(), self.api_key.as_str().to_string()),
        ])
    }

    pub fn to_profile_map(&self) -> HashMap<String, String> {
        let mut map = HashMap::from([
            ("rf_llm_provider".to_string(), "openai".to_string()),
            ("rf_llm_base_url".to_string(), self.base_url.clone()),
            ("rf_llm_model".to_string(), self.model.clone()),
            (
                "rf_llm_api_key".to_string(),
                self.api_key.as_str().to_string(),
            ),
        ]);
        if let Some(ref eff) = self.reasoning_effort {
            let trimmed = eff.trim();
            if !trimmed.is_empty() {
                map.insert("rf_llm_reasoning_effort".to_string(), trimmed.to_string());
            }
        }
        map
    }
}
