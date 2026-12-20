mod turn_runner;

use crate::providers::{resolve_llm_api_key, LlmStreamRequest};
use crate::tool_exec::{
    build_native_tool_declarations_with_rf_capabilities, is_rf_tool_permitted_by_capabilities,
    load_rf_capabilities_from_settings,
};
use crate::AiError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use soclens_connectors::recorded_future::RfCapabilitiesReport;
use soclens_core::redaction::redact_secrets;
use soclens_core::tools::READONLY_TOOL_CATALOG;
use soclens_core::{AIPolicyConfig, ChatMessage, ChatToolConfig, ConnectorSettings, LiveChatState};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{channels_repo, presence_repo, queue_repo, StorageEngine, StorageError};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveRunInfo {
    pub run_id: String,
    pub scope_type: String,
    pub scope_id: String,
    pub sub_id: String,
    pub analyst: String,
}

#[derive(Clone)]
pub struct KillSwitchController {
    engaged: Arc<AtomicBool>,
    runs: Arc<Mutex<HashMap<String, (ActiveRunInfo, CancellationToken)>>>,
    engaged_tx: Arc<tokio::sync::watch::Sender<bool>>,
}

impl Default for KillSwitchController {
    fn default() -> Self {
        let (engaged_tx, _) = tokio::sync::watch::channel(false);
        Self {
            engaged: Arc::new(AtomicBool::new(false)),
            runs: Arc::new(Mutex::new(HashMap::new())),
            engaged_tx: Arc::new(engaged_tx),
        }
    }
}

impl KillSwitchController {
    pub fn is_engaged(&self) -> bool {
        self.engaged.load(Ordering::SeqCst)
    }

    /// Wait until the kill switch is engaged (returns immediately if already engaged).
    pub async fn wait_engaged(&self) {
        let mut rx = self.engaged_tx.subscribe();
        loop {
            if self.is_engaged() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    pub fn set_engaged(&self, val: bool) {
        self.engaged.store(val, Ordering::SeqCst);
        let _ = self.engaged_tx.send_replace(val);
        if val {
            if let Ok(guard) = self.runs.lock() {
                for (_, tok) in guard.values() {
                    tok.cancel();
                }
            }
        }
    }

    pub fn register_run(&self, info: ActiveRunInfo) -> CancellationToken {
        let token = CancellationToken::new();
        if let Ok(mut guard) = self.runs.lock() {
            if self.engaged.load(Ordering::SeqCst) {
                token.cancel();
                return token;
            }
            guard.insert(info.run_id.clone(), (info, token.clone()));
        }
        token
    }

    pub fn try_register_run(&self, info: ActiveRunInfo) -> Result<CancellationToken, AiError> {
        let token = CancellationToken::new();
        if let Ok(mut guard) = self.runs.lock() {
            if self.engaged.load(Ordering::SeqCst) {
                return Err(AiError::KillSwitchEngaged);
            }
            guard.insert(info.run_id.clone(), (info, token.clone()));
        }
        Ok(token)
    }

    pub fn unregister_run(&self, run_id: &str) {
        if let Ok(mut guard) = self.runs.lock() {
            guard.remove(run_id);
        }
    }

    pub fn cancel_run(&self, run_id: &str) -> bool {
        if let Ok(guard) = self.runs.lock() {
            if let Some((_, tok)) = guard.get(run_id) {
                tok.cancel();
                return true;
            }
        }
        false
    }

    pub fn cancel_all_runs(&self) {
        if let Ok(guard) = self.runs.lock() {
            for (_, tok) in guard.values() {
                tok.cancel();
            }
        }
    }

    pub fn cancel_runs_except_scope(&self, excluded_scope_type: &str) {
        if let Ok(guard) = self.runs.lock() {
            for (info, tok) in guard.values() {
                if !info.scope_type.eq_ignore_ascii_case(excluded_scope_type) {
                    tok.cancel();
                }
            }
        }
    }

    pub fn list_active_runs(&self) -> Vec<ActiveRunInfo> {
        self.runs
            .lock()
            .map(|g| g.values().map(|(i, _)| i.clone()).collect())
            .unwrap_or_default()
    }
}

struct ActiveRunGuard<'a> {
    kill_switch: &'a KillSwitchController,
    run_id: String,
}

impl Drop for ActiveRunGuard<'_> {
    fn drop(&mut self) {
        self.kill_switch.unregister_run(&self.run_id);
    }
}

#[derive(Clone, Default)]
pub struct ChatTurnParams {
    pub scope_type: String,
    pub scope_id: String,
    pub sub_id: String,
    pub analyst: String,
    pub tenant_id: String,
    pub prompt: String,
    pub persona_system_prompt: String,
    pub settings: ConnectorSettings,
    pub secrets: HashMap<String, String>,
    pub policy: AIPolicyConfig,
    pub sigma_profile: SigmaConversionProfile,
    pub provider_override: Option<String>,
    pub model_override: Option<String>,
    pub reasoning_effort: Option<String>,
    pub enable_tools: bool,
    /// True only for autonomous swarm worker turns (enables swarm-tier adaptive search budgets).
    pub is_swarm_worker: bool,
    /// Verified server-side RBAC capability (`CallerRole >= Tier2Analyst`). Defaults to `false` (fail-closed).
    pub caller_can_operate_swarm: bool,
    /// Verified server-side caller identity for forensic audit attribution.
    pub caller_id: String,
    /// Optional pre-registered `(run_id, cancel_token)` bound to the caller's auth epoch before async setup.
    pub pre_registered_run: Option<(String, CancellationToken)>,
}

/// Fail-closed tenant scope binding for Dual-Chat turns:
/// restricts `scope_type` strictly to `"channel"` or `"queue"`; when `"queue"`, loads the alert
/// from storage, fails closed if missing or lacking a non-empty non-`"global"` `tenant_id`, and
/// unconditionally overrides `tenant_id` with the alert's authoritative `tenant_id`.
pub async fn bind_queue_tenant_scope(
    storage: &StorageEngine,
    params: &ChatTurnParams,
) -> Result<ChatTurnParams, AiError> {
    let mut bound = params.clone();
    let norm_scope = bound.scope_type.trim().to_ascii_lowercase();
    bound.scope_id = bound.scope_id.trim().to_string();
    match norm_scope.as_str() {
        "queue" => {
            bound.scope_type = "queue".to_string();
            let alert = queue_repo::get_queue_item(&storage.pool, &bound.scope_id)
                .await?
                .ok_or_else(|| {
                    StorageError::NotFound(format!("Queue alert `{}` not found.", bound.scope_id))
                })?;
            let alert_tenant = alert.tenant_id.trim();
            if alert_tenant.is_empty()
                || alert_tenant.eq_ignore_ascii_case("global")
                || alert_tenant.eq_ignore_ascii_case("unscoped_hunt")
            {
                return Err(AiError::PermissionDenied(format!(
                    "Queue alert `{}` requires an explicit non-global tenant_id; failing closed.",
                    bound.scope_id
                )));
            }
            bound.tenant_id = alert_tenant.to_string();
        }
        "channel" => {
            bound.scope_type = "channel".to_string();
        }
        other => {
            return Err(AiError::PermissionDenied(format!(
                "Unsupported chat scope_type `{}`.",
                redact_secrets(other)
            )));
        }
    }
    Ok(bound)
}

pub use crate::providers::StreamDelta;
pub type StreamDeltaCallback = std::sync::Arc<dyn Fn(StreamDelta) + Send + Sync>;

/// Unified Dual-Chat execution engine used identically by both Hunt Channels/DMs
/// (`scope_type = "channel"`) and Queue Alert Triage Threads (`scope_type = "queue"`).
pub async fn execute_dual_chat_turn(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    params: ChatTurnParams,
) -> Result<ChatMessage, AiError> {
    execute_dual_chat_turn_with_stream(storage, kill_switch, params, None, None).await
}

pub async fn execute_dual_chat_turn_with_tools(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    params: ChatTurnParams,
    tool_config_override: Option<ChatToolConfig>,
) -> Result<ChatMessage, AiError> {
    execute_dual_chat_turn_with_stream(storage, kill_switch, params, tool_config_override, None)
        .await
}

pub async fn execute_dual_chat_turn_with_stream(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    params: ChatTurnParams,
    tool_config_override: Option<ChatToolConfig>,
    on_delta: Option<StreamDeltaCallback>,
) -> Result<ChatMessage, AiError> {
    if kill_switch.is_engaged() || params.policy.kill_switch_engaged {
        if let Some((ref pre_id, _)) = params.pre_registered_run {
            kill_switch.unregister_run(pre_id);
        }
        return Err(AiError::KillSwitchEngaged);
    }

    let (run_id, cancel_token) = match params.pre_registered_run.clone() {
        Some((id, tok)) => (id, tok),
        None => {
            let id = format!("run_{}", Uuid::new_v4().simple());
            let tok = kill_switch.try_register_run(ActiveRunInfo {
                run_id: id.clone(),
                scope_type: params.scope_type.clone(),
                scope_id: params.scope_id.clone(),
                sub_id: params.sub_id.clone(),
                analyst: params.analyst.clone(),
            })?;
            (id, tok)
        }
    };
    let _run_guard = ActiveRunGuard {
        kill_switch,
        run_id: run_id.clone(),
    };
    if cancel_token.is_cancelled() {
        return Err(AiError::Cancelled);
    }

    let params = bind_queue_tenant_scope(storage, &params).await?;

    let effective_cfg = match tool_config_override {
        Some(cfg) => cfg,
        None => channels_repo::get_chat_tool_config(
            &storage.pool,
            &params.scope_type,
            &params.scope_id,
            &params.sub_id,
        )
        .await
        .unwrap_or_default(),
    };

    let is_first_user_message = !channels_repo::has_any_chat_message(
        &storage.pool,
        &params.scope_type,
        &params.scope_id,
        &params.sub_id,
    )
    .await?;

    if cancel_token.is_cancelled() || kill_switch.is_engaged() {
        return Err(if kill_switch.is_engaged() {
            AiError::KillSwitchEngaged
        } else {
            AiError::Cancelled
        });
    }

    let redacted_prompt = redact_secrets(&params.prompt);
    let user_msg = ChatMessage {
        id: format!("msg_{}", Uuid::new_v4().simple()),
        scope_type: params.scope_type.clone(),
        scope_id: params.scope_id.clone(),
        sub_id: params.sub_id.clone(),
        tenant_id: soclens_core::normalize_chat_tenant_id(&params.tenant_id),
        role: "user".into(),
        author: params.analyst.clone(),
        content: redacted_prompt.clone(),
        thinking_steps: vec![],
        tool_calls: vec![],
        matched_findings: vec![],
        sigma_card: None,
        learning_proposal: None,
        created_at: Utc::now(),
    };
    channels_repo::append_chat_message(&storage.pool, &user_msg).await?;
    if cancel_token.is_cancelled() || kill_switch.is_engaged() {
        return Err(if kill_switch.is_engaged() {
            AiError::KillSwitchEngaged
        } else {
            AiError::Cancelled
        });
    }
    storage.emit_sync(
        "chat_message_created",
        &params.scope_type,
        &params.scope_id,
        &params.sub_id,
    );

    if is_first_user_message && !cancel_token.is_cancelled() {
        turn_runner::maybe_auto_name_chat(storage, &params, &user_msg.content).await;
    }
    if cancel_token.is_cancelled() || kill_switch.is_engaged() {
        return Err(if kill_switch.is_engaged() {
            AiError::KillSwitchEngaged
        } else {
            AiError::Cancelled
        });
    }

    let _ = presence_repo::clear_live_chat_state(
        &storage.pool,
        &params.scope_type,
        &params.scope_id,
        &params.sub_id,
        &params.analyst,
        "typing",
    )
    .await;

    let mut live = LiveChatState {
        scope_type: params.scope_type.clone(),
        scope_id: params.scope_id.clone(),
        sub_id: params.sub_id.clone(),
        kind: "stream".into(),
        status: "running".into(),
        analyst: params.analyst.clone(),
        question: user_msg.content.clone(),
        thinking: vec![],
        content: String::new(),
        tool_events: vec![],
        run_id: Some(run_id.clone()),
        updated_at: Utc::now(),
    };
    let _ = presence_repo::upsert_live_chat_state(&storage.pool, &live).await;
    storage.emit_sync(
        "chat_live_state",
        &params.scope_type,
        &params.scope_id,
        &params.sub_id,
    );

    let result = turn_runner::run_inner_turn(
        storage,
        &params,
        &effective_cfg,
        &redacted_prompt,
        Some(&user_msg.id),
        &mut live,
        &cancel_token,
        kill_switch,
        on_delta.as_ref(),
    )
    .await;
    drop(_run_guard);

    // Always clear live state in cleanup AFTER final message persistence.
    let _ = presence_repo::clear_live_chat_state(
        &storage.pool,
        &params.scope_type,
        &params.scope_id,
        &params.sub_id,
        &params.analyst,
        "stream",
    )
    .await;
    storage.emit_sync(
        "chat_live_state",
        &params.scope_type,
        &params.scope_id,
        &params.sub_id,
    );

    result
}

pub fn is_tool_enabled_by_registry_and_integrations(
    tool_name: &str,
    settings: &ConnectorSettings,
    secrets: Option<&HashMap<String, String>>,
) -> Result<(), String> {
    let registry = soclens_core::tools::ReadOnlyToolRegistry::new();
    if registry.get(tool_name).is_none() {
        return Err(format!(
            "Tool `{tool_name}` is not in the canonical ReadOnlyToolRegistry."
        ));
    }
    if let Some(integ_id) = soclens_core::tools::tool_integration(tool_name) {
        let enabled = soclens_core::integrations::list_enabled_integration_ids(settings, secrets);
        if !enabled.contains(&integ_id) {
            return Err(format!(
                "Integration `{integ_id}` for tool `{tool_name}` is disabled (not turned on in Settings)."
            ));
        }
    }
    Ok(())
}

pub fn check_tool_allowed(
    tool_name: &str,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
) -> Result<(), String> {
    if params.policy.kill_switch_engaged {
        return Err("AI Kill Switch is engaged: tool execution halted.".into());
    }
    if soclens_core::tools::is_forbidden_mutating_method(tool_name) {
        return Err(format!("Mutating method `{tool_name}` is forbidden."));
    }
    if !soclens_core::tools::is_known_readonly_tool(tool_name) {
        return Err(format!(
            "Tool `{tool_name}` is not in the read-only SOC tool allowlist."
        ));
    }
    is_tool_enabled_by_registry_and_integrations(
        tool_name,
        &params.settings,
        Some(&params.secrets),
    )?;
    soclens_core::integrations::is_tool_integration_enabled(
        tool_name,
        &params.settings,
        Some(&params.secrets),
        &params.policy,
    )?;
    if !params.enable_tools || !effective_cfg.tools_enabled {
        return Err(format!(
            "Ask-Only mode is enabled: tool `{tool_name}` execution was skipped."
        ));
    }
    if params
        .policy
        .disabled_tools
        .iter()
        .any(|t| t.trim().eq_ignore_ascii_case(tool_name))
    {
        return Err(format!(
            "Tool `{tool_name}` is disabled by the current AI Policy."
        ));
    }
    match effective_cfg.mode.trim().to_ascii_lowercase().as_str() {
        "custom" => {
            if !effective_cfg
                .enabled_tools
                .iter()
                .any(|t| t.trim().eq_ignore_ascii_case(tool_name))
            {
                return Err(format!(
                    "Tool `{tool_name}` is not enabled in this chat's custom tool configuration."
                ));
            }
        }
        "all" => {
            if effective_cfg
                .disabled_tools
                .iter()
                .any(|t| t.trim().eq_ignore_ascii_case(tool_name))
            {
                return Err(format!(
                    "Tool `{tool_name}` is disabled in this chat's tool configuration."
                ));
            }
        }
        _ => {
            return Err(format!(
                "Tool `{tool_name}` blocked: unrecognized per-chat tool mode."
            ));
        }
    }
    Ok(())
}

pub fn resolve_effective_llm_request(params: &ChatTurnParams) -> LlmStreamRequest {
    resolve_effective_llm_request_with_tools(params, &ChatToolConfig::default())
}

pub fn resolve_effective_llm_request_with_tools(
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
) -> LlmStreamRequest {
    let rf_caps = load_rf_capabilities_from_settings(&params.settings);
    resolve_effective_llm_request_with_tools_and_rf_caps(params, effective_cfg, rf_caps.as_ref())
}

pub(super) fn resolve_effective_llm_request_with_tools_and_rf_caps(
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    rf_caps: Option<&RfCapabilitiesReport>,
) -> LlmStreamRequest {
    let configured_provider =
        crate::providers::normalize_ai_provider_id(&params.settings.llm_provider);
    let eff_provider = crate::providers::resolve_effective_provider(
        &params.settings,
        params.provider_override.as_deref(),
    );
    let same_provider = (configured_provider.is_empty() && eff_provider == "ollama")
        || (!configured_provider.is_empty()
            && eff_provider.eq_ignore_ascii_case(&configured_provider));
    let eff_model = params
        .model_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if same_provider {
                params.settings.llm_model.clone()
            } else {
                String::new()
            }
        });
    let eff_base_url = if eff_provider.is_empty() {
        String::new()
    } else if eff_provider == "ollama"
        || eff_provider == "copilot_directline"
        || same_provider
        || params
            .settings
            .custom_fields
            .get(&format!("{eff_provider}_base_url"))
            .is_some_and(|s| !s.trim().is_empty())
    {
        crate::providers::resolve_provider_base_url(&eff_provider, &params.settings)
    } else {
        String::new()
    };
    let directline_token_endpoint = if eff_provider.eq_ignore_ascii_case("copilot_directline") {
        crate::providers::resolve_directline_token_endpoint(&params.secrets)
    } else {
        None
    };
    let session_key = if !params.scope_id.trim().is_empty() {
        Some(format!(
            "{}\0{}\0{}\0{}",
            params.tenant_id.trim(),
            params.scope_type.trim(),
            params.scope_id.trim(),
            params.sub_id.trim()
        ))
    } else {
        None
    };
    let eff_reasoning = params
        .reasoning_effort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            params
                .settings
                .custom_fields
                .get("rf_llm_reasoning_effort")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let llm_key = if same_provider {
        resolve_llm_api_key(&eff_provider, &params.secrets)
    } else {
        crate::providers::resolve_dedicated_llm_api_key(&eff_provider, &params.secrets)
    };

    let verify_ssl = params.settings.effective_verify_ssl();
    let ca_bundle = params
        .settings
        .custom_fields
        .get("ca_bundle")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            (!params.settings.splunk_ca_bundle.trim().is_empty())
                .then(|| params.settings.splunk_ca_bundle.clone())
        });
    let routing = crate::providers::routing::resolve_routing_config(&params.settings, None);
    let https_proxy = if routing.llm_bypass_proxy {
        None
    } else {
        params
            .settings
            .custom_fields
            .get("https_proxy")
            .cloned()
            .filter(|s| !s.trim().is_empty())
    };

    let tools = if matches!(
        eff_provider.as_str(),
        "gemini" | "openai" | "ollama" | "copilot_directline"
    ) {
        let mut decls =
            build_native_tool_declarations_with_rf_capabilities(params, effective_cfg, rf_caps);
        let model_max_len = crate::providers::routing::lookup_model_max_len(&eff_model, &routing);
        if model_max_len < 65_536 && decls.len() > 28 {
            decls = crate::tool_exec::scope_compact_model_tools(decls, &params.prompt, 28);
        }
        decls
    } else {
        Vec::new()
    };

    let tool_suffix = if !params.enable_tools || !effective_cfg.tools_enabled {
        "[Per-Chat Tool Mode: Ask-Only — tool execution is disabled for this turn. Do not emit function calls; respond in plain Markdown text.]".to_string()
    } else {
        let available_tools_count = READONLY_TOOL_CATALOG
            .iter()
            .filter(|t| {
                soclens_core::integrations::is_tool_integration_enabled(
                    t.name,
                    &params.settings,
                    Some(&params.secrets),
                    &params.policy,
                )
                .is_ok()
                    && !params
                        .policy
                        .disabled_tools
                        .iter()
                        .any(|d| d.trim().eq_ignore_ascii_case(t.name))
                    && rf_caps.is_none_or(|r| is_rf_tool_permitted_by_capabilities(t.name, r))
            })
            .count();
        let active_tools: Vec<&str> = READONLY_TOOL_CATALOG
            .iter()
            .filter(|t| {
                check_tool_allowed(t.name, params, effective_cfg).is_ok()
                    && rf_caps.is_none_or(|r| is_rf_tool_permitted_by_capabilities(t.name, r))
            })
            .map(|t| t.name)
            .collect();
        if active_tools.is_empty() {
            "[Per-Chat Tool Mode: 0 tools enabled for this chat. Do not emit function calls; respond in plain Markdown text.]".to_string()
        } else if tools.is_empty() {
            format!(
                "[Active Per-Chat Tools ({}/{}): {} — No native function declarations are attached; respond in plain Markdown text without emitting function calls.]",
                active_tools.len(),
                available_tools_count,
                active_tools.join(", ")
            )
        } else {
            format!(
                "[Active Per-Chat Tools ({}/{}): {} — Use ONLY the attached function declarations when live tool data is needed.]",
                active_tools.len(),
                available_tools_count,
                active_tools.join(", ")
            )
        }
    };
    let clean_persona = redact_secrets(params.persona_system_prompt.trim());
    let system_prompt = if clean_persona.is_empty() {
        tool_suffix
    } else {
        format!("{clean_persona}\n\n{tool_suffix}")
    };

    LlmStreamRequest {
        provider: eff_provider,
        base_url: eff_base_url,
        api_key: llm_key,
        model: eff_model,
        system_prompt: redact_secrets(&system_prompt),
        user_prompt: redact_secrets(&params.prompt),
        history: Vec::new(),
        reasoning_effort: eff_reasoning,
        response_format: None,
        verify_ssl,
        ca_bundle,
        https_proxy,
        tools,
        session_key,
        directline_token_endpoint,
    }
}
