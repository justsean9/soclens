use super::models::{resolve_swarm_ca_bundle, resolve_swarm_provider_api_key};
use super::orchestrator::SwarmExecutionOptions;
use super::roles::{resolve_role_model, SwarmRunConfig};
use super::seeder::{seed_swarm_mission_context, SwarmSeedRequest};
use crate::providers::{
    is_keyless_loopback_openai, normalize_ai_provider_id, resolve_effective_provider,
    resolve_provider_base_url, LlmHistoryMessage, LlmStreamRequest,
};
use crate::AiError;
use chrono::Utc;
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    normalize_chat_tenant_id, AiTaskRoutingConfig, ConnectorSettings, SwarmBudgetConfig,
    SwarmHypothesis, SwarmMission, SwarmRole, SwarmTaskNode, SwarmWorkerState,
};
use soclens_storage::{swarm_repo, swarm_v2_repo, StorageEngine};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::RwLock;
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

/// Async, lease-scoped credential resolver for long-running Swarm missions (`T-05`).
pub trait SwarmCredentialResolver: Send + Sync {
    /// Resolve `key` (e.g. `"openai_api_key"` or `"splunk_token"`), returning
    /// `Err(AiError::CredentialsUnavailable(_))` when missing, expired, or revoked.
    fn resolve<'a>(
        &'a self,
        key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, AiError>> + Send + 'a>>;
}

/// Revocable, `Zeroizing`-backed in-memory [`SwarmCredentialResolver`].
pub struct StaticCredentialResolver {
    secrets: RwLock<Option<HashMap<String, Zeroizing<String>>>>,
}

impl Default for StaticCredentialResolver {
    fn default() -> Self {
        Self::new(HashMap::new())
    }
}

impl fmt::Debug for StaticCredentialResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (revoked, key_count) = self.secrets.read().map_or((true, 0), |g| {
            g.as_ref().map_or((true, 0), |m| (false, m.len()))
        });
        f.debug_struct("StaticCredentialResolver")
            .field("revoked", &revoked)
            .field("key_count", &key_count)
            .finish()
    }
}

impl StaticCredentialResolver {
    pub fn new(secrets: HashMap<String, Zeroizing<String>>) -> Self {
        Self {
            secrets: RwLock::new(Some(secrets)),
        }
    }

    pub fn from_map(secrets: &HashMap<String, String>) -> Self {
        Self::new(
            secrets
                .iter()
                .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
                .collect(),
        )
    }

    pub fn insert(&self, key: impl Into<String>, value: Zeroizing<String>) {
        if let Ok(mut g) = self.secrets.write() {
            if let Some(m) = g.as_mut() {
                m.insert(key.into(), value);
            }
        }
    }

    pub fn clear(&self) {
        let taken = match self.secrets.write() {
            Ok(mut g) => g.take(),
            Err(mut p) => p.get_mut().take(),
        };
        if let Some(mut map) = taken {
            for (_, mut v) in map.drain() {
                v.zeroize();
            }
        }
    }

    pub fn is_revoked(&self) -> bool {
        self.secrets.read().map_or(true, |g| g.is_none())
    }
}

impl Drop for StaticCredentialResolver {
    fn drop(&mut self) {
        self.clear();
    }
}

impl SwarmCredentialResolver for StaticCredentialResolver {
    fn resolve<'a>(
        &'a self,
        key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, AiError>> + Send + 'a>> {
        let res = match self.secrets.read() {
            Ok(g) => match g.as_ref() {
                None => Err(AiError::CredentialsUnavailable(
                    "Swarm credential lease revoked.".into(),
                )),
                Some(m) => m.get(key).cloned().ok_or_else(|| {
                    AiError::CredentialsUnavailable(format!(
                        "Credential `{}` is unavailable.",
                        redact_secrets(key)
                    ))
                }),
            },
            Err(_) => Err(AiError::CredentialsUnavailable(
                "Swarm credential lease unavailable.".into(),
            )),
        };
        Box::pin(async move { res })
    }
}

pub(crate) struct MissionRuntime {
    pub mission: SwarmMission,
    pub hyps: Vec<SwarmHypothesis>,
    pub tasks: Vec<SwarmTaskNode>,
    pub workers: Vec<SwarmWorkerState>,
    pub board: Vec<String>,
    pub verified: HashSet<usize>,
    pub seed_wrapped: String,
    pub seed_ents: Vec<String>,
    pub clean_obj: String,
    pub budget: SwarmBudgetConfig,
    pub base_elapsed: u64,
    pub t0: Instant,
    pub started_before: bool,
}

impl MissionRuntime {
    pub fn sync(&mut self, tools: &AtomicUsize) {
        self.mission.usage.tool_calls_used = tools.load(Ordering::SeqCst);
        self.mission.usage.elapsed_secs = self
            .base_elapsed
            .saturating_add(self.t0.elapsed().as_secs());
    }
}

pub(crate) async fn reset_in_progress(st: &StorageEngine, tasks: &mut [SwarmTaskNode]) {
    let now = Utc::now();
    for t in tasks.iter_mut().filter(|t| t.status == "in_progress") {
        (t.status, t.assigned_worker_id, t.updated_at) = ("pending".into(), None, now);
        let _ = swarm_v2_repo::upsert_task(&st.pool, t).await;
    }
}

pub(crate) async fn init_or_load_mission(
    st: &StorageEngine,
    cfg: &SwarmRunConfig,
    routing: &AiTaskRoutingConfig,
    opts: &SwarmExecutionOptions,
) -> Result<MissionRuntime, AiError> {
    let ws = Some(cfg.workspace_id.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("ws_default");
    let scope = cfg.scope_type.trim().to_ascii_lowercase();
    let sreq = SwarmSeedRequest {
        workspace_id: ws.into(),
        caller_tenant_id: cfg.tenant_id.clone(),
        scope_type: cfg.scope_type.clone(),
        scope_id: cfg.scope_id.clone(),
        sub_id: cfg.sub_id.clone(),
        objective: cfg.objective.clone(),
    };
    let seed = match seed_swarm_mission_context(st, &sreq).await {
        Ok(s) => Some(s),
        Err(AiError::PermissionDenied(m))
            if scope == "channel" && m == "Channel does not belong to workspace." =>
        {
            None
        }
        Err(e) => return Err(e),
    };
    let tenant = seed.as_ref().map_or_else(
        || normalize_chat_tenant_id(&cfg.tenant_id),
        |s| s.resolved_tenant_id.clone(),
    );
    let (sw, se, sj) = seed.map_or_else(
        || (String::new(), Vec::new(), json!({})),
        |s| (s.wrapped_context, s.extracted_entities, s.seed_json),
    );
    let (_, cmodel, _, _) = resolve_worker_target(cfg, routing, SwarmRole::Coordinator);
    let now = Utc::now();
    let req_id = opts
        .existing_mission_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            opts.precreated_mission
                .as_ref()
                .map(|m| m.id.trim())
                .filter(|s| !s.is_empty())
        });
    let mut m = if let Some(eid) = req_id {
        match swarm_repo::get_mission(&st.pool, eid, ws, &tenant).await? {
            Some(row) => row,
            None => {
                let mut pre = opts.precreated_mission.clone().ok_or_else(|| {
                    AiError::PermissionDenied("Swarm mission not found in scope.".into())
                })?;
                (pre.id, pre.workspace_id, pre.tenant_id) = (eid.into(), ws.into(), tenant.clone());
                pre
            }
        }
    } else {
        SwarmMission {
            id: cfg.mission_id.clone(),
            workspace_id: ws.into(),
            tenant_id: tenant.clone(),
            scope_type: scope,
            scope_id: cfg.scope_id.trim().into(),
            sub_id: cfg.sub_id.trim().into(),
            title: redact_secrets(&cfg.title),
            objective: redact_secrets(&cfg.objective),
            status: "running".into(),
            coordinator_model: cmodel.clone(),
            created_by: redact_secrets(&cfg.created_by),
            created_at: now,
            updated_at: now,
            ..Default::default()
        }
    };
    let budget = opts.budget.unwrap_or(m.budget).clamped();
    (
        m.status,
        m.completed_at,
        m.updated_at,
        m.budget,
        m.max_phases,
    ) = ("running".into(), None, now, budget, budget.max_phases);
    if m.coordinator_model.trim().is_empty() {
        m.coordinator_model = cmodel;
    }
    if m.seed_context.as_object().is_none_or(|o| o.is_empty()) && !sw.is_empty() {
        m.seed_context = sj;
    }
    if let Some(seq) = opts.initial_seq_id {
        m.last_seq_id = m.last_seq_id.max(seq);
    }
    swarm_repo::upsert_mission(&st.pool, &m).await?;

    let hyps = swarm_v2_repo::list_hypotheses(&st.pool, &m.id, ws, &tenant).await?;
    let mut tasks = swarm_v2_repo::list_tasks(&st.pool, &m.id, ws, &tenant).await?;
    reset_in_progress(st, &mut tasks).await;
    let workers = swarm_repo::list_mission_workers(&st.pool, &m.id, &tenant).await?;
    let evs = swarm_repo::list_board_events(&st.pool, &m.id, &tenant, 100).await?;
    let board = evs
        .iter()
        .filter(|e| matches!(e.event_kind.as_str(), "finding" | "verification"))
        .map(|e| format!("[{}]: {}", e.author, e.content))
        .collect();
    let verified = workers
        .iter()
        .filter(|w| w.role == SwarmRole::SkepticVerifier && w.status == "completed")
        .map(|w| w.phase_index)
        .collect();
    let (clean_obj, base_elapsed, started_before) = (
        m.objective.clone(),
        m.usage.elapsed_secs,
        !evs.is_empty() || !tasks.is_empty(),
    );
    Ok(MissionRuntime {
        mission: m,
        hyps,
        tasks,
        workers,
        board,
        verified,
        seed_wrapped: sw,
        seed_ents: se,
        clean_obj,
        budget,
        base_elapsed,
        t0: Instant::now(),
        started_before,
    })
}

pub(crate) fn resolve_worker_target(
    cfg: &SwarmRunConfig,
    rt: &AiTaskRoutingConfig,
    role: SwarmRole,
) -> (String, String, String, Option<String>) {
    let ov = cfg.worker_overrides.iter().find(|w| w.role == role);
    let prov = ov
        .and_then(|w| w.provider.as_deref())
        .map(normalize_ai_provider_id)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| resolve_effective_provider(&cfg.settings, None));
    let model = ov
        .and_then(|w| w.model_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let rm = resolve_role_model(role, rt);
            if !rm.is_empty() {
                rm
            } else {
                cfg.settings.llm_model.trim().into()
            }
        });
    let instr = ov
        .and_then(|w| w.instruction.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (
        prov.clone(),
        model,
        resolve_provider_base_url(&prov, &cfg.settings),
        instr,
    )
}

pub(crate) fn provider_secret_slot(provider: &str) -> Option<&'static str> {
    match normalize_ai_provider_id(provider).as_str() {
        "ollama" => Some("ollama_api_key"),
        "openai" => Some("openai_api_key"),
        "gemini" => Some("gemini_api_key"),
        "anthropic" => Some("anthropic_api_key"),
        "copilot_directline" => Some("ms_copilot_directline_secret"),
        "m365_copilot" | "copilot_studio" | "security_copilot" => Some("ms_copilot_bearer_token"),
        _ => None,
    }
}

pub(crate) async fn resolve_provider_api_key(
    provider: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    resolver: Option<&dyn SwarmCredentialResolver>,
) -> Result<Zeroizing<String>, AiError> {
    let norm = normalize_ai_provider_id(provider);
    if norm.is_empty() {
        return Ok(Zeroizing::new(String::new()));
    }
    let Some(res) = resolver else {
        return Ok(Zeroizing::new(resolve_swarm_provider_api_key(
            &norm, settings, secrets,
        )));
    };
    let mut keys: Vec<&'static str> = match norm.as_str() {
        "copilot_directline" => vec!["ms_copilot_directline_secret", "ms_copilot_bearer_token"],
        "m365_copilot" | "copilot_studio" | "security_copilot" => {
            vec!["ms_copilot_bearer_token", "ms_copilot_client_secret"]
        }
        _ => provider_secret_slot(&norm).into_iter().collect(),
    };
    let saved = settings.llm_provider.trim();
    if !saved.is_empty()
        && norm.eq_ignore_ascii_case(saved)
        && matches!(norm.as_str(), "openai" | "gemini" | "anthropic")
    {
        keys.extend(["rf_llm_api_key", "llm_api_key"]);
    }
    let mut last_err = None;
    for key in &keys {
        match res.resolve(key).await {
            Ok(v) if !v.trim().is_empty() || norm == "ollama" => return Ok(v),
            Ok(_) => {}
            Err(AiError::CredentialsUnavailable(m)) => last_err = Some(m),
            Err(e) => return Err(e),
        }
    }
    if keys.is_empty() {
        Ok(Zeroizing::new(String::new()))
    } else {
        Err(AiError::CredentialsUnavailable(last_err.unwrap_or_else(
            || format!("Credentials unavailable for provider `{norm}`."),
        )))
    }
}

pub(crate) fn has_worker_llm(prov: &str, url: &str, key: &str) -> bool {
    !prov.is_empty()
        && (!key.trim().is_empty() || prov == "ollama" || is_keyless_loopback_openai(prov, url))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_llm_request(
    settings: &ConnectorSettings,
    rt: &AiTaskRoutingConfig,
    provider: String,
    base_url: String,
    api_key: String,
    model: String,
    system_prompt: String,
    user_prompt: String,
    history: Vec<LlmHistoryMessage>,
    tools: Vec<Value>,
) -> LlmStreamRequest {
    let https_proxy = (!rt.llm_bypass_proxy)
        .then(|| settings.custom_fields.get("https_proxy").cloned())
        .flatten()
        .filter(|s| !s.trim().is_empty());
    LlmStreamRequest {
        provider,
        base_url,
        api_key,
        model,
        system_prompt,
        user_prompt,
        history,
        reasoning_effort: None,
        response_format: None,
        verify_ssl: settings.effective_verify_ssl(),
        ca_bundle: resolve_swarm_ca_bundle(settings),
        https_proxy,
        tools,
        session_key: None,
        directline_token_endpoint: None,
    }
}

pub(crate) fn build_final_report_md(
    m: &SwarmMission,
    hyps: &[SwarmHypothesis],
    tasks: &[SwarmTaskNode],
    sum: &str,
) -> String {
    let mut out = vec![
        format!("# Swarm Report: {}", redact_secrets(&m.title)),
        String::new(),
        format!(
            "- **Status:** `{}` | **Phases:** `{}/{}` | **Tool Calls:** `{}`",
            m.status, m.usage.phases_completed, m.max_phases, m.usage.tool_calls_used
        ),
        format!("- **Objective:** {}", redact_secrets(&m.objective)),
    ];
    if !sum.trim().is_empty() {
        out.extend([
            String::new(),
            "## Summary".into(),
            redact_secrets(sum.trim()),
        ]);
    }
    if !hyps.is_empty() {
        out.extend([String::new(), "## Hypotheses".into()]);
        for h in hyps {
            let note = if h.verifier_note.trim().is_empty() {
                String::new()
            } else {
                format!(" — {}", redact_secrets(h.verifier_note.trim()))
            };
            out.push(format!(
                "- `{}` [{} | {} | {:.0}%]: {}{note}",
                h.id,
                h.kind,
                h.status,
                h.confidence * 100.0,
                redact_secrets(&h.statement)
            ));
        }
    }
    if !tasks.is_empty() {
        out.extend([String::new(), "## Tasks".into()]);
        for t in tasks {
            out.push(format!(
                "- `{}` (Phase {}, {}, `{}`): {}",
                t.id,
                t.phase_index,
                t.worker_name,
                t.status,
                redact_secrets(&t.title)
            ));
        }
    }
    redact_secrets(&out.join("\n"))
}
