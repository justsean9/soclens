//! Cycle-safe hypothesis/task DAG validation, wave readiness, blocked-descendant
//! propagation, clamped budget exhaustion, and tool allowlist checks (`T-02`, `T-04`).

use super::roles::{filter_tools_for_swarm_role, spec_for_role};
use crate::AiError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::tools::{
    is_forbidden_mutating_method, ReadOnlyToolRegistry, MAX_TOOL_ARGS_BYTES,
};
use soclens_core::{
    normalize_chat_tenant_id, CoordinatorStepDecision, SwarmBudgetConfig, SwarmHypothesis,
    SwarmRole, SwarmTaskNode, SwarmUsageStats,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use uuid::Uuid;

/// Allowed `SwarmHypothesis.kind` values.
pub const VALID_HYPOTHESIS_KINDS: &[&str] = &["attack", "benign_alternative"];
/// Allowed `SwarmHypothesis.status` values.
pub const VALID_HYPOTHESIS_STATUSES: &[&str] = &["open", "confirmed", "refuted", "inconclusive"];
/// Allowed `SwarmTaskNode.status` values.
pub const VALID_TASK_STATUSES: &[&str] = &[
    "pending",
    "blocked",
    "in_progress",
    "completed",
    "failed",
    "cancelled",
];
/// Virtual mission-scoped read-only tool name for reading offloaded swarm artifacts.
pub const READ_SWARM_ARTIFACT_TOOL: &str = "read_swarm_artifact";

/// First clamped budget ceiling reached or exceeded by a swarm mission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetExhaustionReason {
    MaxPhases { used: usize, limit: usize },
    MaxTotalToolCalls { used: usize, limit: usize },
    MaxWallClockSecs { used: u64, limit: u64 },
    MaxTotalTokens { used: usize, limit: usize },
}

impl fmt::Display for BudgetExhaustionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use BudgetExhaustionReason::*;
        match *self {
            MaxPhases { used, limit } => write!(f, "phase budget exhausted ({used}/{limit})"),
            MaxTotalToolCalls { used, limit } => {
                write!(f, "tool budget exhausted ({used}/{limit})")
            }
            MaxWallClockSecs { used, limit } => {
                write!(f, "wall budget exhausted ({used}/{limit}s)")
            }
            MaxTotalTokens { used, limit } => write!(f, "token budget exhausted ({used}/{limit})"),
        }
    }
}

/// Scoping metadata for validating and merging one coordinator DAG step.
#[derive(Debug, Clone)]
pub struct DagStepContext<'a> {
    pub mission_id: &'a str,
    pub workspace_id: &'a str,
    pub tenant_id: &'a str,
    pub phase_index: usize,
    pub require_competing_hypotheses: bool,
    pub now: DateTime<Utc>,
}

/// Validated, cycle-free merge output produced by [`validate_and_merge_dag_step`].
#[derive(Debug, Clone, PartialEq)]
pub struct MergedDagState {
    pub hypotheses: Vec<SwarmHypothesis>,
    pub tasks: Vec<SwarmTaskNode>,
    pub new_task_ids: Vec<String>,
    pub topological_order: Vec<String>,
}

fn bad(msg: impl Into<String>) -> AiError {
    AiError::Provider(msg.into())
}

fn check_scope(
    sc: (&str, &str, &str),
    kind: &str,
    id: &str,
    got: (&str, &str, &str),
) -> Result<(), AiError> {
    if got.0.trim() != sc.0
        || got.1.trim() != sc.1
        || !normalize_chat_tenant_id(got.2).eq_ignore_ascii_case(sc.2)
    {
        return Err(AiError::PermissionDenied(format!(
            "Existing {kind} `{id}` scope mismatch."
        )));
    }
    Ok(())
}

fn resolve_id(
    raw: &Option<String>,
    pfx: &str,
    taken: impl Fn(&str) -> bool,
) -> Result<String, AiError> {
    if let Some(v) = raw {
        let t = v.trim();
        if t.is_empty() || taken(t) {
            return Err(bad(format!("Invalid or duplicate `{pfx}` ID `{t}`.")));
        }
        return Ok(t.to_string());
    }
    loop {
        let cand = format!("{pfx}_{}", Uuid::new_v4().simple());
        if !taken(&cand) {
            return Ok(cand);
        }
    }
}

fn dedup(items: &[String], reject_empty: bool, lbl: &str) -> Result<Vec<String>, AiError> {
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for raw in items {
        let t = raw.trim();
        if t.is_empty() {
            if reject_empty {
                return Err(bad(format!("{lbl} contains an empty identifier.")));
            }
            continue;
        }
        if seen.insert(t) {
            out.push(t.to_string());
        }
    }
    Ok(out)
}

fn check_hyp(
    id: &str,
    k: &str,
    s: &str,
    conf: f64,
    stmt: &str,
) -> Result<(String, String, f64), AiError> {
    let (k, s) = (k.trim(), s.trim());
    if !VALID_HYPOTHESIS_KINDS.contains(&k) || !VALID_HYPOTHESIS_STATUSES.contains(&s) {
        return Err(bad(format!("Hypothesis `{id}` has invalid kind/status.")));
    }
    if !conf.is_finite() || stmt.trim().is_empty() {
        return Err(bad(format!(
            "Hypothesis `{id}` has invalid confidence or empty statement."
        )));
    }
    Ok((k.into(), s.into(), conf.clamp(0.0, 1.0)))
}

fn merge_hypotheses(
    ctx: &DagStepContext<'_>,
    sc: (&str, &str, &str),
    existing: &[SwarmHypothesis],
    dec: &CoordinatorStepDecision,
) -> Result<Vec<SwarmHypothesis>, AiError> {
    let mut merged = Vec::with_capacity(existing.len() + dec.hypotheses.len());
    let mut by_id = HashMap::new();
    for h in existing {
        let id = h.id.trim();
        if id.is_empty() {
            return Err(bad("Existing hypothesis has an empty ID."));
        }
        check_scope(
            sc,
            "hypothesis",
            id,
            (&h.mission_id, &h.workspace_id, &h.tenant_id),
        )?;
        check_hyp(id, &h.kind, &h.status, h.confidence, &h.statement)?;
        if by_id.insert(id.to_string(), merged.len()).is_some() {
            return Err(bad(format!("Duplicate existing hypothesis ID `{id}`.")));
        }
        merged.push(h.clone());
    }
    let mut seen = HashSet::new();
    for d in &dec.hypotheses {
        let id = resolve_id(&d.id, "hyp", |c| {
            seen.contains(c) || (d.id.is_none() && by_id.contains_key(c))
        })?;
        seen.insert(id.clone());
        let (kind, status, confidence) =
            check_hyp(&id, &d.kind, &d.status, d.confidence, &d.statement)?;
        let sup = dedup(&d.supporting_evidence_ids, false, "supporting_evidence_ids")?;
        let refu = dedup(&d.refuting_evidence_ids, false, "refuting_evidence_ids")?;
        let rec = SwarmHypothesis {
            id: id.clone(),
            mission_id: sc.0.into(),
            workspace_id: sc.1.into(),
            tenant_id: sc.2.into(),
            statement: redact_secrets(d.statement.trim()),
            kind,
            status,
            confidence,
            supporting_evidence_ids: sup,
            refuting_evidence_ids: refu,
            verifier_note: redact_secrets(d.verifier_note.trim()),
            updated_at: ctx.now,
        };
        if let Some(&idx) = by_id.get(&id) {
            merged[idx] = rec;
        } else {
            by_id.insert(id, merged.len());
            merged.push(rec);
        }
    }
    let ok = merged.iter().any(|h| h.kind == "attack")
        && merged.iter().any(|h| h.kind == "benign_alternative");
    if (ctx.require_competing_hypotheses || !merged.is_empty()) && !ok {
        return Err(bad(
            "Require at least one `attack` and one `benign_alternative` hypothesis.",
        ));
    }
    Ok(merged)
}

fn kahn_sort(tasks: &[SwarmTaskNode]) -> Result<Vec<String>, AiError> {
    let mut deg: BTreeMap<String, usize> = tasks.iter().map(|t| (t.id.clone(), 0)).collect();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for t in tasks {
        for dep in &t.depends_on {
            if dep == &t.id {
                return Err(bad(format!("Task `{}` self-loop.", t.id)));
            }
            if !deg.contains_key(dep) {
                return Err(bad(format!("Task `{}` unknown dependency `{dep}`.", t.id)));
            }
            adj.entry(dep.clone()).or_default().push(t.id.clone());
            *deg.get_mut(&t.id).unwrap() += 1;
        }
    }
    adj.values_mut().for_each(|v| v.sort());
    let mut q: VecDeque<String> = deg
        .iter()
        .filter(|(_, &d)| d == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut order = Vec::with_capacity(tasks.len());
    while let Some(u) = q.pop_front() {
        order.push(u.clone());
        for v in adj.get(&u).into_iter().flatten() {
            let d = deg.get_mut(v).unwrap();
            *d -= 1;
            if *d == 0 {
                q.push_back(v.clone());
            }
        }
    }
    if order.len() != tasks.len() {
        let cyc: Vec<&str> = deg
            .iter()
            .filter(|(_, &d)| d > 0)
            .map(|(k, _)| k.as_str())
            .collect();
        return Err(bad(format!("Task DAG cycle: {}.", cyc.join(", "))));
    }
    Ok(order)
}

/// Validate and merge a coordinator step's proposed hypotheses and task nodes onto the
/// existing mission DAG without mutating caller inputs (fail-closed).
pub fn validate_and_merge_dag_step(
    ctx: &DagStepContext<'_>,
    existing_hypotheses: &[SwarmHypothesis],
    existing_tasks: &[SwarmTaskNode],
    decision: &CoordinatorStepDecision,
) -> Result<MergedDagState, AiError> {
    let (m, w) = (ctx.mission_id.trim(), ctx.workspace_id.trim());
    if m.is_empty() || w.is_empty() {
        return Err(AiError::PermissionDenied(
            "Mission and workspace IDs are required.".into(),
        ));
    }
    let tenant = normalize_chat_tenant_id(ctx.tenant_id);
    let sc = (m, w, tenant.as_str());
    let hypotheses = merge_hypotheses(ctx, sc, existing_hypotheses, decision)?;

    let mut tasks = Vec::with_capacity(existing_tasks.len() + decision.tasks.len());
    let (mut ids, mut counts) = (BTreeSet::new(), HashMap::<SwarmRole, usize>::new());
    for t in existing_tasks {
        let (id, st) = (t.id.trim(), t.status.trim());
        if id.is_empty() || !VALID_TASK_STATUSES.contains(&st) {
            return Err(bad(format!("Existing task `{id}` invalid ID or status.")));
        }
        check_scope(
            sc,
            "task",
            id,
            (&t.mission_id, &t.workspace_id, &t.tenant_id),
        )?;
        if !ids.insert(id.to_string()) {
            return Err(bad(format!("Duplicate existing task ID `{id}`.")));
        }
        let mut norm = t.clone();
        norm.id = id.into();
        norm.status = st.into();
        norm.depends_on = dedup(&t.depends_on, true, "depends_on")?;
        *counts.entry(norm.role).or_insert(0) += 1;
        tasks.push(norm);
    }

    let mut new_task_ids = Vec::with_capacity(decision.tasks.len());
    for d in &decision.tasks {
        let (title, instr) = (d.title.trim(), d.instruction.trim());
        if d.role == SwarmRole::Coordinator || title.is_empty() || instr.is_empty() {
            return Err(bad("Invalid task role, empty title, or empty instruction."));
        }
        let id = resolve_id(&d.id, "task", |c| ids.contains(c))?;
        ids.insert(id.clone());
        let n = counts.entry(d.role).or_insert(0);
        *n += 1;
        let wname = d
            .worker_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let worker_name = wname
            .map(redact_secrets)
            .unwrap_or_else(|| format!("{}#{n}", spec_for_role(d.role).handle));
        let ents = dedup(&d.target_entities, false, "target_entities")?;
        new_task_ids.push(id.clone());
        tasks.push(SwarmTaskNode {
            id,
            mission_id: m.into(),
            workspace_id: w.into(),
            tenant_id: tenant.clone(),
            phase_index: ctx.phase_index,
            role: d.role,
            worker_name,
            title: redact_secrets(title),
            instruction: redact_secrets(instr),
            target_entities: ents.into_iter().map(|e| redact_secrets(&e)).collect(),
            depends_on: dedup(&d.depends_on, true, "depends_on")?,
            status: "pending".into(),
            assigned_worker_id: None,
            result_summary: String::new(),
            retry_count: 0,
            created_at: ctx.now,
            updated_at: ctx.now,
        });
    }
    let topological_order = kahn_sort(&tasks)?;
    Ok(MergedDagState {
        hypotheses,
        tasks,
        new_task_ids,
        topological_order,
    })
}

/// Return `"pending"` tasks whose `depends_on` are ALL `"completed"`, sorted deterministically.
pub fn ready_tasks_for_wave(tasks: &[SwarmTaskNode]) -> Vec<&SwarmTaskNode> {
    let st: HashMap<&str, &str> = tasks
        .iter()
        .map(|t| (t.id.as_str(), t.status.as_str()))
        .collect();
    let is_done = |d: &String| st.get(d.as_str()) == Some(&"completed");
    let mut ready: Vec<_> = tasks
        .iter()
        .filter(|t| t.status == "pending" && t.depends_on.iter().all(is_done))
        .collect();
    ready.sort_by_key(|t| (t.phase_index, t.created_at, t.id.as_str()));
    ready
}

/// Transition `"pending"` tasks depending (transitively) on a `"failed"`, `"cancelled"`,
/// `"blocked"`, or missing task to `"blocked"`. Returns sorted transitioned IDs.
pub fn mark_blocked_descendants(tasks: &mut [SwarmTaskNode], now: DateTime<Utc>) -> Vec<String> {
    let mut out = Vec::new();
    loop {
        let st: HashMap<String, String> = tasks
            .iter()
            .map(|t| (t.id.clone(), t.status.clone()))
            .collect();
        let is_blk = |d: &String| {
            matches!(
                st.get(d).map(String::as_str),
                None | Some("failed" | "cancelled" | "blocked")
            )
        };
        let mut changed = false;
        for t in tasks.iter_mut().filter(|t| t.status == "pending") {
            if t.depends_on.iter().any(is_blk) {
                t.status = "blocked".into();
                t.updated_at = now;
                out.push(t.id.clone());
                changed = true;
            }
        }
        if !changed {
            out.sort();
            return out;
        }
    }
}

/// Compare `usage` against `budget.clamped()` and return the first exhausted dimension.
pub fn is_budget_exhausted(
    budget: &SwarmBudgetConfig,
    u: &SwarmUsageStats,
) -> Option<BudgetExhaustionReason> {
    use BudgetExhaustionReason::*;
    let c = budget.clamped();
    if u.phases_completed >= c.max_phases {
        return Some(MaxPhases {
            used: u.phases_completed,
            limit: c.max_phases,
        });
    }
    if u.tool_calls_used >= c.max_total_tool_calls {
        return Some(MaxTotalToolCalls {
            used: u.tool_calls_used,
            limit: c.max_total_tool_calls,
        });
    }
    if u.elapsed_secs >= c.max_wall_clock_secs {
        return Some(MaxWallClockSecs {
            used: u.elapsed_secs,
            limit: c.max_wall_clock_secs,
        });
    }
    if u.estimated_tokens_used >= c.max_total_tokens {
        return Some(MaxTotalTokens {
            used: u.estimated_tokens_used,
            limit: c.max_total_tokens,
        });
    }
    None
}

/// Fail-closed validation for a proposed swarm worker tool call against canonical
/// `ReadOnlyToolRegistry`, forbidden mutating checks, role policy, and `declared_tools`.
pub fn validate_tool_call_against_allowlist(
    role: SwarmRole,
    tool_name: &str,
    declared_tools: &[Value],
    args: &Value,
) -> Result<(), AiError> {
    if tool_name.is_empty() || tool_name.trim() != tool_name || role == SwarmRole::Coordinator {
        return Err(AiError::PermissionDenied(
            "Invalid tool name or disallowed role.".into(),
        ));
    }
    if is_forbidden_mutating_method(tool_name) {
        return Err(AiError::PermissionDenied(format!(
            "Mutating tool `{}` forbidden.",
            redact_secrets(tool_name)
        )));
    }
    if tool_name == READ_SWARM_ARTIFACT_TOOL {
        let len = serde_json::to_vec(args)
            .map(|b| b.len())
            .map_err(|e| AiError::PermissionDenied(e.to_string()))?;
        if !args.is_object() || len > MAX_TOOL_ARGS_BYTES {
            return Err(AiError::PermissionDenied(
                "Tool args must be a bounded JSON object.".into(),
            ));
        }
    } else {
        ReadOnlyToolRegistry::new()
            .validate_call(tool_name, args)
            .map_err(|e| AiError::PermissionDenied(e.to_string()))?;
    }
    let allowed = filter_tools_for_swarm_role(role, declared_tools.to_vec());
    if !allowed
        .iter()
        .any(|d| d.get("name").and_then(Value::as_str) == Some(tool_name))
    {
        return Err(AiError::PermissionDenied(format!(
            "Tool `{}` disallowed for `{}`.",
            redact_secrets(tool_name),
            role
        )));
    }
    Ok(())
}
