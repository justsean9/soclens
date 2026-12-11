use thiserror::Error;

/// Deterministic fail-closed error returned by `ReadOnlyToolRegistry` and
/// SPL / LogQL / PromQL query guards.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GuardError {
    #[error("Read-only guardrail blocked query: {0}")]
    QueryBlocked(String),
    #[error("Forbidden mutating tool '{0}' is blocked.")]
    ForbiddenMutatingTool(String),
    #[error("Unknown or unregistered tool '{0}' is rejected (fail-closed).")]
    UnknownTool(String),
    #[error("Invalid tool arguments for '{tool}': {reason}")]
    InvalidArguments { tool: String, reason: String },
}
