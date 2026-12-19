//! Multi-provider streaming AI orchestrator, Microsoft Enterprise Copilot
//! transports, Global AI Kill Switch, Dual-Chat Parity, and SOC Knowledge learning.

pub mod compaction;
pub mod copilot;
pub mod embeddings;
pub mod learn_skill;
pub mod learning;
pub mod naming;
pub mod orchestrator;
pub mod prompt_safety;
pub mod provider_helpers;
pub mod providers;
pub mod skills;
mod skills_compact;
mod skills_decode;
pub mod swarm;
pub mod tool_exec;
pub mod triage;
pub mod triage_rules;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AiError {
    #[error("AI Kill Switch is engaged — autonomous completions and tool calls are halted.")]
    KillSwitchEngaged,
    #[error("Run cancelled")]
    Cancelled,
    #[error("Credentials unavailable: {0}")]
    CredentialsUnavailable(String),
    #[error("Permission denied: {0}")]
    PermissionDenied(String),
    #[error("Provider error: {0}")]
    Provider(String),
    #[error("Storage error: {0}")]
    Storage(#[from] soclens_storage::StorageError),
}
