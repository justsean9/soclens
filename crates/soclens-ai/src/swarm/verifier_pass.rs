use super::compaction::compact_worker_messages_if_needed;
use super::dag::VALID_HYPOTHESIS_STATUSES;
use super::evidence::{apply_evidence_metadata, EvidenceLedger, SwarmEvidenceMetadata};
use super::roles::{spec_for_role, SwarmRunConfig};
use super::seeder::sanitize_seed_text;
use super::synthesis::SwarmCredentialResolver;
use super::worker_runner::{execute_swarm_worker, WorkerTaskInput};
use crate::orchestrator::KillSwitchController;
use crate::prompt_safety::wrap_untrusted_data;
use crate::providers::routing::extract_json_object;
use crate::providers::{redact_json_value, LlmHistoryMessage, MessageCompactor};
use crate::tool_exec::ToolExecutionOutput;
use crate::AiError;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AiTaskRoutingConfig, SwarmBoardEvent, SwarmEvidenceItem, SwarmEvidenceVerdict, SwarmHypothesis,
    SwarmRole, SwarmStreamEvent, SwarmTaskNode, SwarmWorkerState,
};
use soclens_storage::{swarm_repo, swarm_v2_repo, StorageEngine};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct WorkerExecContext {
    pub storage: StorageEngine,
    pub kill_switch: KillSwitchController,
    pub cancel_token: CancellationToken,
    pub cfg: SwarmRunConfig,
    pub routing: AiTaskRoutingConfig,
    pub workspace_id: String,
    pub tenant_id: String,
    pub mission_id: String,
    pub seed_wrapped: String,
    pub ledger: Arc<Mutex<EvidenceLedger>>,
    pub resolver: Option<Arc<dyn SwarmCredentialResolver>>,
    pub event_sink: Option<mpsc::UnboundedSender<SwarmStreamEvent>>,
    pub tool_calls_used: Arc<AtomicUsize>,
    pub max_total_tool_calls: usize,
}

impl WorkerExecContext {
    pub async fn emit(&self, ev: SwarmStreamEvent) -> i64 {
        let p = &self.storage.pool;
        let res = swarm_v2_repo::append_sequenced_event(
            p,
            &self.mission_id,
            &self.workspace_id,
            &self.tenant_id,
            &ev,
        )
        .await;
        let (seq, out) = res.map_or((0, ev), |s| (s.seq_id, s.event));
        if let Some(tx) = &self.event_sink {
            let _ = tx.send(out);
        }
        seq
    }

    pub async fn emit_task(&self, t: &SwarmTaskNode) {
        self.emit(SwarmStreamEvent::TaskUpdated {
            mission_id: self.mission_id.clone(),
            task: t.clone(),
        })
        .await;
    }

    pub async fn emit_hyp(&self, h: &SwarmHypothesis) {
        self.emit(SwarmStreamEvent::HypothesisUpdated {
            mission_id: self.mission_id.clone(),
            hypothesis: h.clone(),
        })
        .await;
    }

    pub async fn emit_progress(&self, w: &SwarmWorkerState, st: &str, sum: &str, ms: Option<u64>) {
        let ev = SwarmStreamEvent::WorkerProgress {
            mission_id: self.mission_id.clone(),
            worker_id: w.id.clone(),
            status: st.into(),
            summary: redact_secrets(sum),
            provider: w.provider.clone(),
            model_id: Some(w.model_id.clone()),
            thinking_delta: w.thinking_text.clone(),
            latency_ms: ms,
        };
        self.emit(ev).await;
    }

    pub async fn post_board(
        &self,
        author: &str,
        role: Option<SwarmRole>,
        kind: &str,
        content: &str,
        evs: Vec<SwarmEvidenceItem>,
    ) -> Result<(), AiError> {
        let evt = SwarmBoardEvent {
            id: format!("brd_{}", Uuid::new_v4().simple()),
            mission_id: self.mission_id.clone(),
            workspace_id: self.workspace_id.clone(),
            tenant_id: self.tenant_id.clone(),
            author: author.into(),
            role,
            event_kind: kind.into(),
            content: redact_secrets(content),
            evidence: evs,
            created_at: Utc::now(),
        };
        swarm_repo::append_board_event(&self.storage.pool, &evt).await?;
        self.emit(SwarmStreamEvent::BoardPosted {
            mission_id: self.mission_id.clone(),
            event: evt,
        })
        .await;
        Ok(())
    }

    pub fn halt_err(&self) -> AiError {
        if self.kill_switch.is_engaged() {
            AiError::KillSwitchEngaged
        } else {
            AiError::Cancelled
        }
    }
}

pub(crate) fn push_cap(buf: &mut String, trunc: &mut bool, s: &str) {
    const MAX_BUF: usize = 2 * 1024 * 1024;
    if !*trunc && !s.is_empty() {
        if buf.len().saturating_add(s.len()) <= MAX_BUF {
            buf.push_str(s);
        } else {
            *trunc = true;
        }
    }
}

pub(crate) fn status_out(status: &str, msg: &str) -> ToolExecutionOutput {
    let clean = redact_secrets(msg);
    ToolExecutionOutput {
        summary: clean.clone(),
        result_json: json!({ "error": clean }),
        status: status.into(),
        matched_findings: Vec::new(),
        sigma_card: None,
        bisection_window: None,
    }
}

pub(crate) async fn drain_steer(
    ctx: &WorkerExecContext,
    role: SwarmRole,
    cur: &mut Option<DateTime<Utc>>,
) -> Option<String> {
    let rows = swarm_v2_repo::list_unread_steer_events(
        &ctx.storage.pool,
        &ctx.mission_id,
        &ctx.workspace_id,
        &ctx.tenant_id,
        *cur,
        16,
    )
    .await
    .ok()?;
    let mut parts = Vec::new();
    for ev in rows {
        *cur = Some(ev.created_at);
        if ev.role.is_some_and(|r| r != role) {
            continue;
        }
        let body = sanitize_seed_text(&redact_secrets(&ev.content));
        if body.trim().is_empty() {
            continue;
        }
        let author = sanitize_seed_text(&redact_secrets(&ev.author));
        let wrapped = wrap_untrusted_data("analyst_steer", &format!("[{author}]: {body}"));
        parts.push(format!("<analyst_steer>\n{wrapped}\n</analyst_steer>"));
    }
    (!parts.is_empty()).then(|| parts.join("\n"))
}

pub(crate) fn build_compactor(
    prov: &str,
    tools: &[Value],
    cp: Arc<Mutex<String>>,
) -> MessageCompactor {
    let (pc, tc) = (prov.to_string(), tools.to_vec());
    Arc::new(move |msgs, _, max_len| {
        let (pi, ti, slot) = (pc.clone(), tc.clone(), Arc::clone(&cp));
        Box::pin(async move {
            let (mut out, did) = compact_worker_messages_if_needed(&msgs, &ti, max_len, Utc::now());
            if pi == "anthropic" {
                out = merge_adjacent_anthropic_user_messages(out);
            }
            if did {
                let red: Vec<Value> = out.iter().map(redact_json_value).collect();
                if let Ok(s) = serde_json::to_string(&red) {
                    *slot.lock().await = s;
                }
            }
            out
        })
    })
}

pub(crate) fn merge_adjacent_anthropic_user_messages(messages: Vec<Value>) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::with_capacity(messages.len());
    for msg in messages {
        let is_u = msg.get("role").and_then(Value::as_str) == Some("user");
        let prev_u = out
            .last()
            .and_then(|m| m.get("role"))
            .and_then(Value::as_str)
            == Some("user");
        if is_u && prev_u {
            if let Some(prev) = out.last_mut() {
                let merged = match (prev.get("content"), msg.get("content")) {
                    (Some(Value::String(a)), Some(Value::String(b))) => {
                        Some(Value::String(format!("{a}\n\n{b}")))
                    }
                    (Some(Value::Array(a)), Some(Value::Array(b))) => {
                        Some(Value::Array([a.as_slice(), b.as_slice()].concat()))
                    }
                    (Some(Value::String(a)), Some(Value::Array(b))) => Some(Value::Array(
                        [&[json!({"type":"text","text":a})][..], b].concat(),
                    )),
                    (Some(Value::Array(a)), Some(Value::String(b))) => Some(Value::Array(
                        [a.as_slice(), &[json!({"type":"text","text":b})][..]].concat(),
                    )),
                    _ => None,
                };
                if let Some(c) = merged {
                    prev["content"] = c;
                    continue;
                }
            }
        }
        out.push(msg);
    }
    out
}

pub(crate) fn checkpoint_to_history(raw_json: Option<&str>) -> Vec<LlmHistoryMessage> {
    let Some(raw) = raw_json
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "[]")
    else {
        return Vec::new();
    };
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|item| {
            let role = item
                .get("role")
                .and_then(Value::as_str)
                .filter(|r| matches!(*r, "user" | "assistant" | "model"))?;
            let text = item
                .get("content")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    item.get("parts").and_then(Value::as_array).map(|a| {
                        a.iter()
                            .filter_map(|p| p.get("text").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                })?;
            let clean = redact_secrets(text.trim());
            (!clean.is_empty()).then(|| LlmHistoryMessage::new(role, clean))
        })
        .collect()
}

#[derive(Deserialize)]
struct VerdictDraft {
    evidence_id: String,
    verdict: SwarmEvidenceVerdict,
}

#[derive(Deserialize)]
struct HypUpdateDraft {
    hypothesis_id: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    confidence: Option<f64>,
    #[serde(default)]
    supporting_evidence_ids: Vec<String>,
    #[serde(default)]
    refuting_evidence_ids: Vec<String>,
    #[serde(default)]
    verifier_note: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct VerifierReport {
    summary: String,
    evidence_verdicts: Vec<VerdictDraft>,
    hypothesis_updates: Vec<HypUpdateDraft>,
}

pub(crate) struct VerifierPassOutcome {
    pub worker: SwarmWorkerState,
    pub summary: String,
    pub estimated_tokens: usize,
}

fn build_verifier_instruction(
    phase: usize,
    hyps: &[SwarmHypothesis],
    workers: &[SwarmWorkerState],
) -> String {
    let s = sanitize_seed_text;
    let hl: Vec<String> = hyps
        .iter()
        .map(|h| {
            let (id, k, st, stm) = (s(&h.id), s(&h.kind), s(&h.status), s(&h.statement));
            format!("- [{id}] ({k} | {st} | {:.2}): {stm}", h.confidence)
        })
        .collect();
    let (mut seen, mut el) = (HashSet::new(), Vec::new());
    for w in workers
        .iter()
        .filter(|w| w.role != SwarmRole::SkepticVerifier)
    {
        for ev in &w.evidence {
            if !seen.insert(ev.id.as_str()) {
                continue;
            }
            let snip: String = s(&ev.summary).chars().take(360).collect();
            let art = ev
                .artifact_id
                .as_deref()
                .map_or_else(String::new, |a| format!(" artifact={}", s(a)));
            let ce = ev
                .entities
                .iter()
                .map(|e| s(e))
                .collect::<Vec<_>>()
                .join(", ");
            let mut ents = String::new();
            if !ce.is_empty() {
                ents = format!(" entities=[{ce}]");
            }
            let (eid, esrc) = (s(&ev.id), s(&ev.source));
            el.push(format!("- [{eid}] ({esrc}{ents}{art}): {snip}"));
            if el.len() >= 40 {
                break;
            }
        }
        if el.len() >= 40 {
            break;
        }
    }
    format!(
        "Verify Phase {phase} claims using read-only tools (`local_lookup_static_context`, `local_search_soc_knowledge`, `read_swarm_artifact`) when counter-checks are warranted. \
         Return ONLY JSON: {{\"summary\":\"...\",\"evidence_verdicts\":[{{\"evidence_id\":\"ev_...\",\"verdict\":\"confirmed|disputed|inconclusive\"}}],\
         \"hypothesis_updates\":[{{\"hypothesis_id\":\"hyp_...\",\"status\":\"open|confirmed|refuted|inconclusive\",\"confidence\":0.5,\
         \"supporting_evidence_ids\":[],\"refuting_evidence_ids\":[],\"verifier_note\":\"...\"}}]}}.\n\nHypotheses:\n{}\n\nEvidence:\n{}",
        if hl.is_empty() { "(none)".into() } else { hl.join("\n") },
        if el.is_empty() { "(none)".into() } else { el.join("\n") },
    )
}

const MAX_HYP_EVIDENCE_IDS: usize = 64;

fn dedup_merge(dst: &mut Vec<String>, src: &[String], known: &HashSet<&str>) {
    dst.truncate(MAX_HYP_EVIDENCE_IDS);
    let mut seen: HashSet<String> = dst.iter().cloned().collect();
    let keep = src
        .iter()
        .map(|r| r.trim())
        .filter(|t| !t.is_empty() && known.contains(t) && seen.insert((*t).into()));
    dst.extend(
        keep.take(MAX_HYP_EVIDENCE_IDS - dst.len())
            .map(str::to_string),
    );
}

pub(crate) async fn run_skeptic_verifier_pass(
    ctx: &WorkerExecContext,
    phase: usize,
    board: &str,
    hyps: &mut [SwarmHypothesis],
    workers: &mut [SwarmWorkerState],
) -> Result<VerifierPassOutcome, AiError> {
    let spec = spec_for_role(SwarmRole::SkepticVerifier);
    let inp = WorkerTaskInput {
        worker_id: format!(
            "wrk_{}_{}",
            SwarmRole::SkepticVerifier.as_str(),
            Uuid::new_v4().simple()
        ),
        worker_name: spec.handle.into(),
        task_id: format!("verify_p{phase}"),
        phase_index: phase,
        role: SwarmRole::SkepticVerifier,
        task_summary: format!("Verify Phase {phase} evidence and hypotheses"),
        board_context: board.into(),
        instruction: Some(build_verifier_instruction(phase, hyps, workers)),
        prior_checkpoint_json: None,
    };
    let out = execute_swarm_worker(ctx, inp).await?;
    let mut stamped: Vec<SwarmEvidenceItem> = Vec::new();
    let mut sum = out.summary.clone();
    if let Some(rep) = extract_json_object(&out.raw_output)
        .and_then(|s| serde_json::from_str::<VerifierReport>(&s).ok())
    {
        if !rep.summary.trim().is_empty() {
            sum = redact_secrets(rep.summary.trim());
        }
        let vmap: HashMap<&str, SwarmEvidenceVerdict> = rep
            .evidence_verdicts
            .iter()
            .filter_map(|v| {
                (!v.evidence_id.trim().is_empty()).then_some((v.evidence_id.trim(), v.verdict))
            })
            .collect();
        if !vmap.is_empty() {
            for w in workers.iter_mut() {
                let mut chg = false;
                for ev in &mut w.evidence {
                    if let Some(&v) = vmap.get(ev.id.as_str()) {
                        let m = SwarmEvidenceMetadata {
                            verdict: Some(v),
                            ..Default::default()
                        };
                        apply_evidence_metadata(ev, m);
                        stamped.push(ev.clone());
                        chg = true;
                    }
                }
                if chg {
                    w.updated_at = Utc::now();
                    swarm_repo::upsert_worker(&ctx.storage.pool, w).await?;
                }
            }
        }
        let known: HashSet<&str> = workers
            .iter()
            .flat_map(|w| &w.evidence)
            .chain(&out.worker.evidence)
            .map(|e| e.id.as_str())
            .collect();
        let now = Utc::now();
        for u in &rep.hypothesis_updates {
            let Some(h) = hyps.iter_mut().find(|h| h.id == u.hypothesis_id.trim()) else {
                continue;
            };
            if let Some(st) = u
                .status
                .as_deref()
                .map(str::trim)
                .filter(|s| VALID_HYPOTHESIS_STATUSES.contains(s))
            {
                h.status = st.into();
            }
            if let Some(c) = u.confidence.filter(|c| c.is_finite()) {
                h.confidence = c.clamp(0.0, 1.0);
            }
            let (ds, dr) = (&mut h.supporting_evidence_ids, &mut h.refuting_evidence_ids);
            dedup_merge(ds, &u.supporting_evidence_ids, &known);
            dedup_merge(dr, &u.refuting_evidence_ids, &known);
            if let Some(n) = u
                .verifier_note
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                h.verifier_note = redact_secrets(n);
            }
            h.updated_at = now;
            swarm_v2_repo::upsert_hypothesis(&ctx.storage.pool, h).await?;
            ctx.emit_hyp(h).await;
        }
    }
    let mut bev = out.worker.evidence.clone();
    bev.extend(stamped);
    let vn = &out.worker.name;
    let role = Some(SwarmRole::SkepticVerifier);
    ctx.post_board(vn, role, "verification", &sum, bev).await?;
    Ok(VerifierPassOutcome {
        worker: out.worker,
        summary: sum,
        estimated_tokens: out.estimated_tokens,
    })
}
