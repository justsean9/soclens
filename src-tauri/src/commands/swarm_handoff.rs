//! Swarm v2 SOC closeout, dual-chat summary, and manual `/learn` handoff IPC commands.

use crate::commands::auth::{ensure_still_unlocked_at_epoch, require_unlocked_epoch};
use crate::commands::chat_core::ensure_scope_access;
use crate::commands::rbac::{
    authorize_analyst_or_admin, redacted_audit_log, require_swarm_operator,
};
use crate::commands::swarm_ops::collect_mission_evidence;
use crate::state::AppState;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use soclens_core::ioc::extract_iocs;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    normalize_chat_tenant_id, ChatMessage, LearningProposalCard, ProposedLearningItem,
    SwarmEvidenceItem, SwarmEvidenceVerdict, SwarmHypothesis, SwarmMission, SwarmRole,
};
use soclens_storage::{
    audit_repo, channels_repo, queue_repo as qr, swarm_repo as sr, swarm_v2_repo as sr2,
};
use std::collections::HashSet;
use tauri::State;
use uuid::Uuid;

const MAX_PROPOSALS: usize = 12;

/// Formatted closeout bundle returned for Alert Closeout Notes and Sigma Studio.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwarmCloseoutHandoff {
    pub closeout_markdown: String,
    pub sigma_rules: Vec<String>,
    pub confirmed_entities: Vec<String>,
}

struct MissionBundle {
    m: SwarmMission,
    scope: String,
    ev: Vec<SwarmEvidenceItem>,
    hyps: Vec<SwarmHypothesis>,
    sigma_src: Vec<String>,
    fallback: Vec<String>,
}

fn ok_r<T, E: std::fmt::Display>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| redact_secrets(&e.to_string()))
}

/// Strip invisible/BiDi format characters before redacting secrets.
pub(crate) fn sanitize_handoff_text(raw: &str) -> String {
    let keep = |c: &char| !matches!(c, '\u{200B}'..='\u{200D}' | '\u{202A}'..='\u{202E}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}');
    redact_secrets(&raw.chars().filter(keep).collect::<String>())
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b)
}
fn is_conf(ev: &SwarmEvidenceItem) -> bool {
    ev.verdict == Some(SwarmEvidenceVerdict::Confirmed)
}
fn pct(v: f64) -> u64 {
    (v.clamp(0.0, 1.0) * 100.0).round() as u64
}

pub(crate) fn derive_mission_verdict(hyps: &[SwarmHypothesis], has_ev: bool) -> &'static str {
    let (mut atk, mut ben, mut any_c, mut all_ref) = (false, false, false, !hyps.is_empty());
    for h in hyps {
        let c = eq_ci(&h.status, "confirmed");
        any_c |= c;
        atk |= c && eq_ci(&h.kind, "attack");
        ben |= c && eq_ci(&h.kind, "benign_alternative");
        all_ref &= eq_ci(&h.status, "refuted");
    }
    match (atk, ben, any_c, all_ref, has_ev) {
        (true, ..) => "confirmed_attack",
        (_, true, ..) => "confirmed_benign",
        (_, _, true, ..) => "confirmed",
        (_, _, _, true, _) => "refuted",
        (_, _, _, _, true) => "evidence_confirmed",
        _ => "inconclusive",
    }
}

fn is_sigma(role: Option<SwarmRole>, name: &str) -> bool {
    role == Some(SwarmRole::SigmaEngineer) || name.to_ascii_lowercase().contains("sigma-engineer")
}

fn extract_yaml_fences(text: &str, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    let mut fence: Option<(usize, bool, Vec<&str>)> = None;
    for line in text.lines() {
        let t = line.trim_start();
        let n = t.bytes().take_while(|&b| b == b'`').count();
        if let Some((len, cap, ref mut buf)) = fence {
            if n >= len && t[n..].trim().is_empty() {
                let c = sanitize_handoff_text(buf.join("\n").trim());
                let c = c.trim().to_string();
                if cap && !c.is_empty() && seen.insert(c.clone()) {
                    out.push(c);
                }
                fence = None;
            } else if cap {
                buf.push(line);
            }
        } else if n >= 3 {
            let lang = t[n..].split_whitespace().next().unwrap_or("");
            fence = Some((n, eq_ci(lang, "yaml") || eq_ci(lang, "yml"), Vec::new()));
        }
    }
}

fn confirmed_entities(ev: &[SwarmEvidenceItem]) -> Vec<String> {
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    let mut add = |raw: &str| {
        let c = sanitize_handoff_text(raw);
        let c = c.trim();
        if !c.is_empty() && seen.insert(c.to_ascii_lowercase()) {
            out.push(c.to_string());
        }
    };
    for e in ev.iter().filter(|e| is_conf(e)) {
        e.entities.iter().for_each(|x| add(x));
        let sum = sanitize_handoff_text(&e.summary);
        extract_iocs(&sum).iter().for_each(|i| add(&i.value));
    }
    out
}

fn build_closeout(b: &MissionBundle) -> SwarmCloseoutHandoff {
    let s = sanitize_handoff_text;
    let (mut seen, mut sigma_rules) = (HashSet::new(), Vec::new());
    for txt in &b.sigma_src {
        extract_yaml_fences(txt, &mut seen, &mut sigma_rules);
    }
    let ents = confirmed_entities(&b.ev);
    let cev: Vec<_> = b.ev.iter().filter(|e| is_conf(e)).collect();
    let v = derive_mission_verdict(&b.hyps, !cev.is_empty());
    let m = &b.m;
    let mut md = format!(
        "### BLUF — Swarm Mission `{}`: {}\n- **Status:** `{}` | **Verdict:** `{v}` | **Scope:** `{}:{}` | **Tenant:** `{}` | **Phase:** {}/{}\n- **Objective:** {}",
        m.id, s(&m.title), s(&m.status), b.scope, s(&m.scope_id), s(&m.tenant_id), m.phase_index, m.max_phases, s(&m.objective)
    );
    let report = s(m.final_report_md.trim());
    if !report.is_empty() {
        md.push_str(&format!("\n\n#### Final Report\n{report}"));
    }
    if !b.hyps.is_empty() {
        md.push_str("\n\n#### Hypotheses");
        for h in &b.hyps {
            let note = s(h.verifier_note.trim());
            let (hs, hk, body, c) = (s(&h.status), s(&h.kind), s(&h.statement), pct(h.confidence));
            md.push_str(&format!("\n- **[{hs}]** ({hk}, {c}%): {body}"));
            if !note.is_empty() {
                md.push_str(&format!(" — {note}"));
            }
        }
    }
    if !cev.is_empty() {
        md.push_str("\n\n#### Confirmed Evidence");
        for e in &cev {
            let (src, c, body) = (s(&e.source), pct(e.confidence), s(&e.summary));
            md.push_str(&format!("\n- **{src}** ({c}%): {body}"));
            if let Some(w) = e.bisection_window.as_deref().map(str::trim) {
                if !w.is_empty() {
                    md.push_str(&format!(" [window: {}]", s(w)));
                }
            }
        }
    } else if report.is_empty() && !b.fallback.is_empty() {
        let fb = b.fallback.join("\n");
        md.push_str(&format!("\n\n#### Board Summary\n{fb}"));
    }
    if !ents.is_empty() {
        let csv: Vec<_> = ents.iter().map(|e| format!("`{e}`")).collect();
        let line = csv.join(", ");
        md.push_str(&format!("\n\n#### Confirmed Entities\n\n{line}"));
    }
    if !sigma_rules.is_empty() {
        let n = sigma_rules.len();
        md.push_str(&format!("\n\n#### Sigma Rules\n\n- {n} rule(s) ready."));
    }
    SwarmCloseoutHandoff {
        closeout_markdown: s(&md),
        sigma_rules,
        confirmed_entities: ents,
    }
}

fn category_for(kind: Option<&str>, text: &str) -> String {
    let low = text.to_ascii_lowercase();
    let fp = kind.is_some_and(|k| eq_ci(k, "benign_alternative"));
    if fp || low.contains("benign") || low.contains("false positive") {
        "false_positive"
    } else if low.contains("sigma") || low.contains("spl") || low.contains("s1ql") {
        "detection_tuning"
    } else if low.contains("scanner") || low.contains("nessus") || low.contains("qualys") {
        "scanner"
    } else {
        "environment_fact"
    }
    .into()
}

fn build_proposals(b: &MissionBundle) -> LearningProposalCard {
    let s = sanitize_handoff_text;
    let eff = normalize_chat_tenant_id(&b.m.tenant_id);
    let (mut tid, mut tf, mut ts) = (eff.as_str(), "tenant", "tenant");
    if eq_ci(&eff, "global") {
        (tid, tf, ts) = ("global", "", "global");
    }
    let (mut items, mut seen, mut covered) = (Vec::new(), HashSet::new(), HashSet::new());
    let (mid, mtag) = (&b.m.id, format!("mission:{}", b.m.id));
    let mut add = |ttl: &str, raw: String, cat: String, rat: String, tags: Vec<String>| -> bool {
        let lesson: String = raw.chars().take(500).collect();
        let ws: Vec<_> = lesson.split_whitespace().collect();
        let key = ws.join(" ").to_ascii_lowercase();
        if items.len() >= MAX_PROPOSALS || key.is_empty() || !seen.insert(key) {
            return false;
        }
        items.push(ProposedLearningItem {
            proposal_id: format!("prop_{}", Uuid::new_v4().simple()),
            tenant_id: tid.into(),
            tenant_field: tf.into(),
            tenant_scope: ts.into(),
            category: cat,
            title: ttl.chars().take(72).collect(),
            lesson,
            rationale: rat,
            tags,
            selected: true,
        });
        true
    };
    for h in b.hyps.iter().filter(|h| eq_ci(&h.status, "confirmed")) {
        let stmt = s(h.statement.trim());
        let note = s(h.verifier_note.trim());
        let kind = s(h.kind.trim());
        let c = pct(h.confidence);
        let mut raw = stmt.clone();
        if !note.is_empty() {
            raw.push_str(&format!(" (Note: {note})"));
        }
        let cat = category_for(Some(&kind), &raw);
        let rat = s(&format!("Confirmed {kind} ({c}%) from `{mid}`."));
        let tags = vec!["swarm".into(), "confirmed".into(), kind, mtag.clone()];
        if add(&stmt, raw, cat, rat, tags) {
            covered.extend(h.supporting_evidence_ids.iter().map(String::as_str));
        }
    }
    for e in &b.ev {
        if !is_conf(e) || covered.contains(e.id.as_str()) {
            continue;
        }
        let sum = s(e.summary.trim());
        let src = s(e.source.trim());
        let (c, eid) = (pct(e.confidence), &e.id);
        let mut raw = sum.clone();
        if !src.is_empty() {
            raw = format!("[{src}] {sum}");
        }
        let cat = category_for(None, &raw);
        let rat = s(&format!("Confirmed evidence `{eid}` ({c}%) from `{mid}`."));
        let tags = vec!["swarm".into(), "confirmed-evidence".into(), mtag.clone()];
        add(&sum, raw, cat, rat, tags);
    }
    let n = items.len();
    let title = &b.m.title;
    let summary = format!("Proposed {n} manual-review item(s) from `{mid}` (`{title}`, `{tid}`).");
    LearningProposalCard {
        status: "proposed".into(),
        source_summary: s(&summary),
        items,
        committed_ids: vec![],
    }
}

async fn audit(st: &AppState, ep: u64, act: &str, actor: &str, tgt: &str, ok: bool, d: &str) {
    if st.is_unlocked_at_epoch(ep) {
        let status = if ok { "ok" } else { "denied" };
        let entry = redacted_audit_log(actor, act, tgt, status, d);
        let _ = audit_repo::append_audit_log(&st.pool(), &entry).await;
    }
}

async fn load_mission(
    st: &AppState,
    ep: u64,
    ctx: (&str, &str),
    ids: (&str, &str, &str),
) -> Result<MissionBundle, String> {
    let ((act, actor), (ws, ten, id)) = (ctx, (ids.0.trim(), ids.1.trim(), ids.2.trim()));
    if ws.is_empty() || ten.is_empty() || id.is_empty() {
        return Err("Workspace ID, tenant ID, and mission ID are required.".into());
    }
    let p = st.pool();
    let row = ok_r(sr::get_mission(&p, id, ws, ten).await)?;
    let Some(m) = row.filter(|x| x.workspace_id == ws && x.tenant_id == ten) else {
        return Err(format!("Swarm mission `{}` not found.", redact_secrets(id)));
    };
    let mid = m.id.as_str();
    let sid = m.scope_id.as_str();
    let scope = m.scope_type.trim().to_ascii_lowercase();
    if scope != "channel" && scope != "queue" {
        let rs = redact_secrets(&m.scope_type);
        return Err(format!("Unsupported Swarm scope_type '{rs}'."));
    }
    if let Err(err) = ensure_scope_access(st, &scope, sid, actor).await {
        audit(st, ep, act, actor, mid, false, &err).await;
        return Err(err);
    }
    if scope == "queue" {
        let Some(alert) = ok_r(qr::get_queue_item(&p, sid).await)? else {
            return Err(format!("Queue alert '{}' not found.", redact_secrets(sid)));
        };
        if normalize_chat_tenant_id(&alert.tenant_id) != ten {
            let err = "Permission denied: queue alert tenant does not match mission tenant.";
            audit(st, ep, act, actor, mid, false, err).await;
            return Err(err.into());
        }
    }
    let mut workers = ok_r(sr::list_mission_workers(&p, mid, ten).await)?;
    workers.retain(|w| w.workspace_id == ws);
    let mut events = ok_r(sr::list_board_events(&p, mid, ten, 500).await)?;
    events.retain(|e| e.workspace_id == ws);
    let hyps = ok_r(sr2::list_hypotheses(&p, mid, ws, ten).await)?;
    let arts = ok_r(sr2::list_artifacts(&p, mid, ws, ten).await)?;
    ensure_still_unlocked_at_epoch(st, ep)?;

    let mut sigma_src = vec![m.final_report_md.clone()];
    let mut swids = HashSet::new();
    for w in workers.iter().filter(|w| is_sigma(Some(w.role), &w.name)) {
        swids.insert(w.id.as_str());
        sigma_src.push(w.output_summary.clone());
        sigma_src.extend(w.evidence.iter().map(|e| e.summary.clone()));
    }
    for e in events.iter().filter(|e| is_sigma(e.role, &e.author)) {
        sigma_src.push(e.content.clone());
        sigma_src.extend(e.evidence.iter().map(|x| x.summary.clone()));
    }
    for a in arts.iter().filter(|a| swids.contains(a.worker_id.as_str())) {
        sigma_src.extend([a.summary.clone(), a.redacted_payload.clone()]);
    }
    let s = sanitize_handoff_text;
    let mut fallback = Vec::new();
    for e in &events[events.len().saturating_sub(10)..] {
        let (a, k, c) = (s(&e.author), s(&e.event_kind), s(&e.content));
        fallback.push(format!("- **{a}** ({k}): {c}"));
    }
    let ev = collect_mission_evidence(&workers, &events);
    Ok(MissionBundle {
        m,
        scope,
        ev,
        hyps,
        sigma_src,
        fallback,
    })
}

async fn resolve_sub(st: &AppState, sc: &str, sid: &str, raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if sc != "queue" {
        return Ok(if t.is_empty() { "default" } else { t }.into());
    }
    let primary = format!("thr_{sid}_primary");
    if !t.is_empty() {
        let thr = ok_r(qr::get_triage_thread(&st.pool(), t).await)?;
        if t != primary && !thr.is_some_and(|x| x.alert_id == sid) {
            let (rt, rs) = (redact_secrets(t), redact_secrets(sid));
            return Err(format!("Triage thread '{rt}' does not belong to '{rs}'."));
        }
        return Ok(t.into());
    }
    if let Ok(list) = qr::list_triage_threads(&st.pool(), sid).await {
        let p = list.iter().find(|x| x.id.ends_with("_primary"));
        if let Some(x) = p.or(list.first()) {
            return Ok(x.id.clone());
        }
    }
    Ok(primary)
}

pub(crate) async fn format_swarm_closeout_handoff_inner(
    state: &AppState,
    ws: String,
    ten: String,
    id: String,
) -> Result<SwarmCloseoutHandoff, String> {
    let ep = require_unlocked_epoch(state)?;
    let act = "format_swarm_closeout_handoff";
    let actor = authorize_analyst_or_admin(state, act).await?;
    ensure_still_unlocked_at_epoch(state, ep)?;
    let b = load_mission(state, ep, (act, &actor), (&ws, &ten, &id)).await?;
    let h = build_closeout(&b);
    ensure_still_unlocked_at_epoch(state, ep)?;
    let (ns, ne) = (h.sigma_rules.len(), h.confirmed_entities.len());
    let d = format!("Formatted ({ns} sigma, {ne} ent)");
    audit(state, ep, act, &actor, &b.m.id, true, &d).await;
    Ok(h)
}

#[tauri::command]
pub async fn format_swarm_closeout_handoff(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
) -> Result<SwarmCloseoutHandoff, String> {
    let _ = require_unlocked_epoch(&state)?;
    format_swarm_closeout_handoff_inner(&state, workspace_id, tenant_id, mission_id).await
}

pub(crate) async fn post_swarm_summary_to_chat_inner(
    state: &AppState,
    ws: String,
    ten: String,
    id: String,
) -> Result<ChatMessage, String> {
    let ep = require_unlocked_epoch(state)?;
    let act = "post_swarm_summary_to_chat";
    let (actor, _) = require_swarm_operator(state, act).await?;
    ensure_still_unlocked_at_epoch(state, ep)?;
    let b = load_mission(state, ep, (act, &actor), (&ws, &ten, &id)).await?;
    let sub_id = resolve_sub(state, &b.scope, &b.m.scope_id, &b.m.sub_id).await?;
    let h = build_closeout(&b);
    let msg = ChatMessage {
        id: format!("msg_{}", Uuid::new_v4().simple()),
        scope_type: b.scope,
        scope_id: b.m.scope_id,
        sub_id,
        tenant_id: normalize_chat_tenant_id(&b.m.tenant_id),
        role: "assistant".into(),
        author: "SOCLens Swarm".into(),
        content: sanitize_handoff_text(&h.closeout_markdown),
        thinking_steps: vec![],
        tool_calls: vec![],
        matched_findings: h.confirmed_entities,
        sigma_card: None,
        learning_proposal: None,
        created_at: Utc::now(),
    };
    #[cfg(test)]
    {
        let key = format!("post_swarm_summary:{}", state.workspace_dir.display());
        crate::commands::test_support::maybe_hit_pause_gate(&key).await;
    }
    ensure_still_unlocked_at_epoch(state, ep)?;
    ok_r(channels_repo::append_chat_message(&state.pool(), &msg).await)?;
    ensure_still_unlocked_at_epoch(state, ep)?;
    let (id, sc, sid, sub) = (&msg.id, &msg.scope_type, &msg.scope_id, &msg.sub_id);
    let store = state.storage();
    store.emit_sync("chat_message_created", sc, sid, sub);
    let d = format!("Posted {id} to {sc}:{sid}/{sub}");
    audit(state, ep, act, &actor, &b.m.id, true, &d).await;
    Ok(msg)
}

#[tauri::command]
pub async fn post_swarm_summary_to_chat(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
) -> Result<ChatMessage, String> {
    let _ = require_unlocked_epoch(&state)?;
    post_swarm_summary_to_chat_inner(&state, workspace_id, tenant_id, mission_id).await
}

pub(crate) async fn propose_swarm_learnings_inner(
    state: &AppState,
    ws: String,
    ten: String,
    id: String,
) -> Result<LearningProposalCard, String> {
    let ep = require_unlocked_epoch(state)?;
    let act = "propose_swarm_learnings";
    let (actor, _) = require_swarm_operator(state, act).await?;
    ensure_still_unlocked_at_epoch(state, ep)?;
    let b = load_mission(state, ep, (act, &actor), (&ws, &ten, &id)).await?;
    let card = build_proposals(&b);
    ensure_still_unlocked_at_epoch(state, ep)?;
    let d = format!("Prepared {} proposal(s) (0 persisted)", card.items.len());
    audit(state, ep, act, &actor, &b.m.id, true, &d).await;
    Ok(card)
}

#[tauri::command]
pub async fn propose_swarm_learnings(
    state: State<'_, AppState>,
    workspace_id: String,
    tenant_id: String,
    mission_id: String,
) -> Result<LearningProposalCard, String> {
    let _ = require_unlocked_epoch(&state)?;
    propose_swarm_learnings_inner(&state, workspace_id, tenant_id, mission_id).await
}
