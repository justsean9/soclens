mod prompts;
mod runner;
mod sanitize;

pub use crate::triage_rules::analyze_alert_deterministic;
pub use prompts::{
    build_llm_request, build_queue_alert_context_block, build_refine_note_prompts,
    build_triage_llm_prompts, build_triage_llm_prompts_with_static,
};
pub use runner::{
    refine_closeout_note, refine_closeout_note_with_kill_switch, run_alert_triage,
    run_alert_triage_with_kill_switch, TriageLlmConfig,
};
pub use sanitize::{sanitize_llm_triage_assessment, sanitize_untrusted_delimiters};

#[cfg(test)]
mod tests;
