pub mod evidence;
pub mod models;
pub mod orchestrator;
pub mod planner;
pub mod roles;
pub mod scheduler;

pub use evidence::{
    extract_evidence_entities, EvidenceLedger, EVIDENCE_COMPACTION_THRESHOLD_BYTES,
};
pub use models::{
    clamp_worker_assignments_to_accessible, discover_accessible_swarm_models,
    is_swarm_provider_configured, pick_accessible_model_for_role, resolve_swarm_ca_bundle,
    resolve_swarm_provider_api_key, swarm_models_cache_fingerprint, validate_swarm_assignments,
    SWARM_STREAMING_PROVIDERS,
};
pub use orchestrator::{run_swarm_mission, SwarmRunConfig, DEFAULT_MAX_CONCURRENT_WORKERS};
pub use planner::plan_swarm_conversation;
pub use roles::{
    filter_tools_for_swarm_role, resolve_role_model, select_worker_roles_for_objective,
    spec_for_role, SwarmAgentSpec,
};
pub use scheduler::{
    create_cron_schedule, create_watch_schedule, validate_cron_expression, validate_watch_ttl,
    MAX_WATCH_TTL_SECS,
};
