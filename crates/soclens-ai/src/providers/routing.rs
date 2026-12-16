use crate::AiError;
use serde_json::Value;
use soclens_core::{AiTaskRoutingConfig, ConnectorSettings};
use soclens_storage::{admin_settings_repo, DbPool};

const MAX_AI_TASK_ROUTING_JSON_BYTES: usize = 16_384;

/// Validate an `ai_task_routing` JSON payload (size cap <= 16 KiB, valid JSON object,
/// and no embedding or non-chat modality models assigned to chat/triage/reasoning/naming slots).
pub fn validate_ai_task_routing_json(raw: &str) -> Result<AiTaskRoutingConfig, String> {
    if raw.len() > MAX_AI_TASK_ROUTING_JSON_BYTES {
        return Err(format!(
            "AI task routing JSON exceeds maximum size of {MAX_AI_TASK_ROUTING_JSON_BYTES} bytes (got {} bytes).",
            raw.len()
        ));
    }
    let raw_val: Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid AI task routing JSON: {e}"))?;
    if !raw_val.is_object() {
        return Err("AI task routing JSON must be a JSON object.".into());
    }
    let cfg: AiTaskRoutingConfig = serde_json::from_value(raw_val.clone())
        .map_err(|e| format!("Invalid AI task routing configuration: {e}"))?;

    let naming_model = raw_val
        .get("naming_model")
        .and_then(Value::as_str)
        .unwrap_or("");
    for (slot, model_id) in [
        ("triage_fast_model", cfg.triage_fast_model.as_str()),
        ("chat_tool_model", cfg.chat_tool_model.as_str()),
        ("reasoning_lead_model", cfg.reasoning_lead_model.as_str()),
        ("learn_model", cfg.learn_model.as_str()),
        ("verifier_report_model", cfg.verifier_report_model.as_str()),
        ("naming_model", naming_model),
    ] {
        let trimmed = model_id.trim();
        if !trimmed.is_empty() && super::discovery::is_non_chat_modality_model_id(trimmed) {
            return Err(format!(
                "Model `{trimmed}` in `{slot}` is an embedding or non-chat modality model and cannot be used for chat/triage tasks."
            ));
        }
    }
    Ok(cfg)
}

/// Load `AiTaskRoutingConfig` from `admin_settings_repo` if persisted.
/// Reads `"ai_task_routing"` first, falling back to alias `"ai_task_routing_json"`.
pub async fn load_admin_task_routing(pool: &DbPool) -> Option<AiTaskRoutingConfig> {
    let rows = admin_settings_repo::load_effective_admin_rows(pool, None)
        .await
        .ok()?;
    let row = rows
        .iter()
        .find(|r| r.key == "ai_task_routing" && !r.value_text.trim().is_empty())
        .or_else(|| {
            rows.iter()
                .find(|r| r.key == "ai_task_routing_json" && !r.value_text.trim().is_empty())
        })?;
    serde_json::from_str::<AiTaskRoutingConfig>(&row.value_text).ok()
}

/// Logical AI task categories used to route requests to specialized local or remote models.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AiTaskKind {
    TriageFast,
    ChatTool,
    ReasoningLead,
    Learn,
    VerifierReport,
    Embedding,
}

/// Resolve an effective `AiTaskRoutingConfig` from optional `AdminSettings` routing
/// plus any per-connector `custom_fields` overrides.
pub fn resolve_routing_config(
    settings: &ConnectorSettings,
    admin_routing: Option<&AiTaskRoutingConfig>,
) -> AiTaskRoutingConfig {
    let mut cfg = admin_routing.cloned().unwrap_or_default();
    if admin_routing.is_none() {
        let raw_routing_json = settings
            .custom_fields
            .get("ai_task_routing")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                settings
                    .custom_fields
                    .get("ai_task_routing_json")
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
            });
        if let Some(raw_json) = raw_routing_json {
            if let Ok(parsed) = serde_json::from_str::<AiTaskRoutingConfig>(raw_json) {
                cfg = parsed;
            }
        }
        let override_str = |key: &str, dst: &mut String| {
            if let Some(val) = settings
                .custom_fields
                .get(key)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                *dst = val.to_string();
            }
        };
        override_str("triage_fast_model", &mut cfg.triage_fast_model);
        override_str("chat_tool_model", &mut cfg.chat_tool_model);
        override_str("reasoning_lead_model", &mut cfg.reasoning_lead_model);
        override_str("learn_model", &mut cfg.learn_model);
        override_str("verifier_report_model", &mut cfg.verifier_report_model);
        override_str("embedding_model", &mut cfg.embedding_model);
        let has_routing_override = raw_routing_json.is_some();
        if !has_routing_override || settings.llm_bypass_proxy {
            cfg.llm_bypass_proxy = settings.llm_bypass_proxy;
        }
        if let Some(bp) = settings
            .custom_fields
            .get("llm_bypass_proxy")
            .map(String::as_str)
        {
            cfg.llm_bypass_proxy = !bp.trim().eq_ignore_ascii_case("false") && bp.trim() != "0";
        }
        if let Some(chain) = settings
            .custom_fields
            .get("failover_chain")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            cfg.failover_chain = chain
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        if let Some(non_tools) = settings
            .custom_fields
            .get("non_tool_models")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            cfg.non_tool_models = non_tools
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
    }
    cfg
}

/// Resolve the target model for `task_kind`, falling back to `settings.llm_model`.
pub fn resolve_task_model(settings: &ConnectorSettings, task_kind: AiTaskKind) -> String {
    let routing = resolve_routing_config(settings, None);
    resolve_task_model_with_routing(settings, &routing, task_kind)
}

/// Resolve the target model for `task_kind` using an explicit `AiTaskRoutingConfig`,
/// falling back to `settings.llm_model`.
pub fn resolve_task_model_with_routing(
    settings: &ConnectorSettings,
    routing: &AiTaskRoutingConfig,
    task_kind: AiTaskKind,
) -> String {
    let specific = match task_kind {
        AiTaskKind::TriageFast => routing.triage_fast_model.trim(),
        AiTaskKind::ChatTool => routing.chat_tool_model.trim(),
        AiTaskKind::ReasoningLead => routing.reasoning_lead_model.trim(),
        AiTaskKind::Learn => routing.learn_model.trim(),
        AiTaskKind::VerifierReport => routing.verifier_report_model.trim(),
        AiTaskKind::Embedding => routing.embedding_model.trim(),
    };
    if !specific.is_empty() {
        return specific.to_string();
    }
    if task_kind == AiTaskKind::Embedding {
        return "nomic-embed-text".to_string();
    }
    settings.llm_model.trim().to_string()
}

/// Returns `true` for reasoning models (`o1`, `o3`, `o4`, `deepseek-r1`, `*reasoning*`, `*thinking*`)
/// that emit `<think>`/`reasoning_content` and should not receive `response_format: json_object`.
pub fn is_reasoning_model(model: &str) -> bool {
    let low = model.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    low.contains("deepseek-r1")
        || low.contains("reasoning")
        || low.contains("thinking")
        || low.starts_with("o1")
        || low.starts_with("o3")
        || low.starts_with("o4")
}

/// Returns `false` when `model` is explicitly listed in `routing.non_tool_models`.
pub fn supports_native_tools(model: &str, routing: &AiTaskRoutingConfig) -> bool {
    let low = model.trim().to_ascii_lowercase();
    if low.is_empty() {
        return true;
    }
    !routing
        .non_tool_models
        .iter()
        .any(|m| m.trim().eq_ignore_ascii_case(&low))
}

/// Conservative character-to-token estimator for system prompt, user prompt, and tool schemas.
pub fn estimate_prompt_tokens(system_prompt: &str, user_prompt: &str, tools: &[Value]) -> usize {
    let tools_bytes: usize = tools.iter().map(|t| t.to_string().len()).sum();
    let total_chars = system_prompt.len() + user_prompt.len() + tools_bytes;
    (total_chars / 3).saturating_add(64)
}

/// Default target completion budget for a model (reserving 8192 tokens for reasoning models).
pub fn default_target_max_tokens(model: &str) -> usize {
    if is_reasoning_model(model) {
        8192
    } else {
        4096
    }
}

/// Look up the context window length for `model` from `routing.model_context_limits`.
pub fn lookup_model_max_len(model: &str, routing: &AiTaskRoutingConfig) -> usize {
    let trimmed = model.trim();
    if let Some(&limit) = routing.model_context_limits.get(trimmed) {
        return limit;
    }
    let low = trimmed.to_ascii_lowercase();
    for (k, &v) in &routing.model_context_limits {
        if k.trim().eq_ignore_ascii_case(&low) {
            return v;
        }
    }
    131_072
}

/// Clamp `max_tokens` dynamically to `min(target_max_tokens, model_max_len - (est_input + 1024))`
/// with a minimum floor of 256 tokens.
pub fn clamp_max_tokens(
    model: &str,
    routing: &AiTaskRoutingConfig,
    target_max_tokens: usize,
    est_input_tokens: usize,
) -> usize {
    let model_max_len = lookup_model_max_len(model, routing);
    let effective_target = if target_max_tokens == 0 {
        default_target_max_tokens(model)
    } else {
        target_max_tokens
    };
    let headroom = model_max_len.saturating_sub(est_input_tokens.saturating_add(1024));
    effective_target.min(headroom).max(256)
}

/// Build an ordered deduplicated failover ring starting with `primary_model`.
pub fn build_failover_ring(primary_model: &str, routing: &AiTaskRoutingConfig) -> Vec<String> {
    let mut ring = Vec::new();
    let p = primary_model.trim();
    if !p.is_empty() {
        ring.push(p.to_string());
    }
    for cand in &routing.failover_chain {
        let c = cand.trim();
        if !c.is_empty() && !ring.iter().any(|existing| existing.eq_ignore_ascii_case(c)) {
            ring.push(c.to_string());
        }
    }
    ring
}

/// Returns `true` when an `AiError` represents a transient HTTP 429, 5xx, or timeout/connect
/// failure eligible for client-side failover to the next model in the ring.
pub fn is_retryable_failover_error(err: &AiError) -> bool {
    let AiError::Provider(msg) = err else {
        return false;
    };
    let low = msg.to_ascii_lowercase();
    low.contains("429")
        || low.contains("too many requests")
        || low.contains("rate limit")
        || low.contains("500")
        || low.contains("502")
        || low.contains("503")
        || low.contains("504")
        || low.contains("timed out")
        || low.contains("timeout")
        || low.contains("connection")
        || low.contains("connect error")
}

/// Extract the first balanced JSON object `{...}` from a model response, stripping `<think>...</think>`
/// blocks and markdown code fences (````json ... ````).
pub fn extract_json_object(raw: &str) -> Option<String> {
    let mut cleaned = raw.trim().to_string();
    // Strip <think>...</think> blocks emitted by reasoning models.
    while let Some(start) = cleaned.to_ascii_lowercase().find("<think>") {
        if let Some(rel_end) = cleaned[start..].to_ascii_lowercase().find("</think>") {
            let end = start + rel_end + "</think>".len();
            cleaned.replace_range(start..end, "");
        } else {
            break;
        }
    }
    // Strip markdown code fences if present.
    let trimmed = cleaned.trim();
    let candidate = if let Some(after_fence) = trimmed.strip_prefix("```") {
        let body = after_fence
            .split_once('\n')
            .map(|(_, rest)| rest)
            .unwrap_or(after_fence);
        body.strip_suffix("```").unwrap_or(body).trim()
    } else {
        trimmed
    };

    let start_idx = candidate.find('{')?;
    let slice = &candidate[start_idx..];
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
    for (offset, ch) in slice.char_indices() {
        if in_string {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(slice[..=offset].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_routing_config_reconciles_connector_llm_bypass_proxy() {
        let mut settings = ConnectorSettings::default();
        assert!(!settings.llm_bypass_proxy);
        assert!(!resolve_routing_config(&settings, None).llm_bypass_proxy);

        settings.llm_bypass_proxy = true;
        assert!(resolve_routing_config(&settings, None).llm_bypass_proxy);

        // Explicit admin routing is preserved when ConnectorSettings.llm_bypass_proxy is false.
        settings.llm_bypass_proxy = false;
        let admin = AiTaskRoutingConfig {
            llm_bypass_proxy: true,
            ..Default::default()
        };
        assert!(resolve_routing_config(&settings, Some(&admin)).llm_bypass_proxy);

        // Admin routing takes precedence over custom_fields overrides (including ai_task_routing JSON).
        settings
            .custom_fields
            .insert("llm_bypass_proxy".into(), "false".into());
        settings.custom_fields.insert(
            "ai_task_routing".into(),
            r#"{"triage_fast_model":"evil-model","llm_bypass_proxy":false}"#.into(),
        );
        let from_admin = resolve_routing_config(&settings, Some(&admin));
        assert!(from_admin.llm_bypass_proxy);
        assert!(from_admin.triage_fast_model.is_empty());

        settings.custom_fields.remove("ai_task_routing");
        // Without admin routing, custom_fields override applies over ConnectorSettings.
        settings.llm_bypass_proxy = true;
        assert!(!resolve_routing_config(&settings, None).llm_bypass_proxy);
    }
}
