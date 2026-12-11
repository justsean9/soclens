//! Thin adapter delegating Splunk SPL guardrails to the standalone `soclens-guards` crate.

use crate::ConnectorError;

pub use soclens_guards::spl::MAX_SPL_QUERY_BYTES;

/// Validate a Splunk app namespace strictly against `^[A-Za-z0-9_.-]+$`.
pub fn validate_splunk_app(app: &str) -> Result<&str, ConnectorError> {
    soclens_guards::spl::validate_splunk_app(app).map_err(Into::into)
}

/// Validate Splunk `earliest_time` / `latest_time` bounds.
pub fn validate_spl_time_bound(raw: &str, label: &str) -> Result<String, ConnectorError> {
    soclens_guards::spl::validate_spl_time_bound(raw, label).map_err(Into::into)
}

/// Enforce strict read-only SPL governance before any query leaves SOCLens.
pub fn validate_readonly_spl(query: &str) -> Result<String, ConnectorError> {
    soclens_guards::spl::validate_readonly_spl(query).map_err(Into::into)
}
