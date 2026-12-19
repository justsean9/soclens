pub mod compaction;
pub mod dag;
pub mod evidence;
pub mod models;
pub mod orchestrator;
pub mod planner;
pub mod roles;
pub mod scheduler;
pub mod seeder;
pub mod synthesis;
pub mod verifier_pass;
pub mod worker_runner;

pub use compaction::{
    compact_worker_messages_if_needed, execute_read_swarm_artifact_tool,
    is_valid_swarm_artifact_id, persist_and_summarize_tool_output,
    read_swarm_artifact_tool_declaration, PersistedToolOutput, SwarmArtifactContext,
    SWARM_ARTIFACT_FILTER_MAX_LEN, SWARM_ARTIFACT_ID_MAX_LEN, SWARM_ARTIFACT_INLINE_MAX_BYTES,
    SWARM_ARTIFACT_READ_DEFAULT_MAX_CHARS, SWARM_ARTIFACT_READ_MAX_CHARS,
    SWARM_COMPACTION_TRIGGER_PERCENT,
};
pub use dag::{
    is_budget_exhausted, mark_blocked_descendants, ready_tasks_for_wave,
    validate_and_merge_dag_step, BudgetExhaustionReason, DagStepContext, MergedDagState,
    VALID_HYPOTHESIS_KINDS, VALID_HYPOTHESIS_STATUSES, VALID_TASK_STATUSES,
};
pub use evidence::{
    apply_evidence_metadata, extract_evidence_entities, EvidenceLedger, SwarmEvidenceMetadata,
    EVIDENCE_COMPACTION_THRESHOLD_BYTES,
};
pub use models::{
    clamp_worker_assignments_to_accessible, discover_accessible_swarm_models,
    is_swarm_provider_configured, pick_accessible_model_for_role, resolve_swarm_ca_bundle,
    resolve_swarm_provider_api_key, swarm_models_cache_fingerprint, validate_swarm_assignments,
    SWARM_STREAMING_PROVIDERS,
};
pub use orchestrator::{
    run_or_resume_swarm_mission, run_swarm_mission, SwarmExecutionOptions, SwarmRunConfig,
    DEFAULT_MAX_CONCURRENT_WORKERS,
};
pub use planner::plan_swarm_conversation;
pub use roles::{
    filter_tools_for_swarm_role, resolve_role_model, select_worker_roles_for_objective,
    spec_for_role, SwarmAgentSpec, SKEPTIC_VERIFIER_ALLOWED_TOOLS,
};
pub use scheduler::{
    create_cron_schedule, create_watch_schedule, validate_cron_expression, validate_watch_ttl,
    MAX_WATCH_TTL_SECS,
};
pub use seeder::{
    sanitize_seed_text, seed_swarm_mission_context, validate_tool_call_against_allowlist,
    SeedChatMessage, SeedEntityEdge, SeedLearning, SeedStaticContext, SwarmSeedContext,
    SwarmSeedRequest, MAX_SEED_APPROVED_LEARNINGS, MAX_SEED_CHANNEL_MESSAGES,
    MAX_SEED_ENTITY_EDGES, MAX_SEED_STATIC_CONTEXT, MAX_SWARM_SEED_CONTEXT_BYTES,
    READ_SWARM_ARTIFACT_TOOL,
};
pub use synthesis::{StaticCredentialResolver, SwarmCredentialResolver};
