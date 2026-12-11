//! Error types for the standalone `soclens-mcp` server.

use crate::redact::SecretScrubber;
use soclens_guards::GuardError;
use thiserror::Error;

/// Structured error type for MCP protocol, configuration, guard, and adapter failures.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("{0}")]
    Guard(#[from] GuardError),

    #[error("Datasource not configured: {0}")]
    NotConfigured(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Invalid parameters: {0}")]
    InvalidParams(String),

    #[error("HTTP request failed: {0}")]
    Http(String),

    #[error("Upstream datasource returned HTTP {status}: {detail}")]
    Upstream { status: u16, detail: String },

    #[error("I/O error: {0}")]
    Io(String),
}

impl McpError {
    /// Machine-readable error code for structured MCP tool error payloads.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Guard(GuardError::UnknownTool(_)) => "unknown_tool",
            Self::Guard(GuardError::ForbiddenMutatingTool(_)) => "forbidden_tool",
            Self::Guard(GuardError::InvalidArguments { .. }) => "invalid_arguments",
            Self::Guard(GuardError::QueryBlocked(_)) => "query_blocked",
            Self::NotConfigured(_) => "datasource_not_configured",
            Self::Config(_) => "configuration_error",
            Self::InvalidParams(_) => "invalid_params",
            Self::Http(_) => "http_error",
            Self::Upstream { .. } => "upstream_error",
            Self::Io(_) => "io_error",
        }
    }

    /// Render a redacted, client-safe error message that never leaks credentials.
    pub fn redacted_message(&self, scrubber: &SecretScrubber) -> String {
        scrubber.scrub(&self.to_string())
    }
}
