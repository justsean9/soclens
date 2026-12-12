//! Purple-Team synthetic attack-telemetry replay harness & scenario schema.

pub mod harness;
pub mod schema;
pub mod sinks;

pub use harness::{
    dry_run_scenario, execute_replay, generate_replay_run_id, health_check_from_env,
    rebase_timestamp_ms, DryRunEventRender, ReplayError, ReplayOptions, ReplayPacing,
    ReplayRunReport,
};
pub use schema::{
    load_scenario_file, parse_scenario_json, parse_scenario_str, parse_scenario_yaml,
    scenario_json_schema, ExpectedEntity, ExpectedSeverity, ExpectedVerdict, GroundTruth,
    ReplayScenario, ReplaySchemaError, ScenarioCategory, ScenarioEvent, SinkTarget,
    LAB_ISOLATION_LABEL_KEY, LAB_ISOLATION_LABEL_VALUE, MAX_OFFSET_MS, MAX_SCENARIO_BYTES,
    MAX_SCENARIO_EVENTS, SCENARIO_SCHEMA_VERSION,
};
pub use sinks::{
    build_loki_payload, build_splunk_payload, LokiPushConfig, LokiPushEmitter, LokiPushPayload,
    LokiStream, SplunkHecConfig, SplunkHecEmitter, SplunkHecPayload, SplunkRestEmitter,
    SplunkRestReceiverConfig,
};
