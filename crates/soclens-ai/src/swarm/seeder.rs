//! Phase-0 deterministic SOC context seeder (`T-01`, `T-02`).

use super::evidence::extract_evidence_entities;
use crate::prompt_safety::wrap_untrusted_data;
use crate::tool_exec::tenant_matches_scope;
use crate::triage::sanitize_untrusted_delimiters;
use crate::AiError;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::entity_map::extract_entities_and_edges_from_alert;
use soclens_core::redaction::redact_secrets;
use soclens_core::{normalize_chat_tenant_id, AlertQueueItem};
use soclens_storage::channels_repo::list_chat_messages_for_tenant;
use soclens_storage::{
    channels_repo, entity_repo, knowledge_repo, queue_repo, static_context_repo, StorageEngine,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

pub use super::dag::{validate_tool_call_against_allowlist, READ_SWARM_ARTIFACT_TOOL};

/// Hard byte cap (`12 KiB`) for `wrapped_context` and serialized `seed_json`.
pub const MAX_SWARM_SEED_CONTEXT_BYTES: usize = 12 * 1024;
/// Maximum recent channel messages seeded for `scope_type == "channel"`.
pub const MAX_SEED_CHANNEL_MESSAGES: usize = 15;
/// Maximum matching static SOC reference entries seeded.
pub const MAX_SEED_STATIC_CONTEXT: usize = 12;
/// Maximum approved tenant learnings seeded.
pub const MAX_SEED_APPROVED_LEARNINGS: usize = 8;
/// Maximum 1-hop entity graph edges seeded.
pub const MAX_SEED_ENTITY_EDGES: usize = 20;

const TRUNC_MARK: &str = "\n...[truncated]";
static SWARM_DELIM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)</?\s*(?:swarm_[a-z0-9_]*|analyst_steer|compacted_turn_checkpoint|coordinator_guidance|untrusted_context|developer|assistant|tool_call|tool_result|function_call)(?:\s[^>]*)?>").unwrap()
});
static SWARM_CLOSE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)</\s*swarm_").unwrap());

/// Input parameters for building a Phase-0 deterministic swarm seed context.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwarmSeedRequest {
    pub workspace_id: String,
    pub caller_tenant_id: String,
    pub scope_type: String,
    pub scope_id: String,
    pub sub_id: String,
    pub objective: String,
}

/// Sanitized chat message snapshot seeded for channel-scoped missions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedChatMessage {
    pub id: String,
    pub role: String,
    pub author: String,
    pub content: String,
    pub created_at: DateTime<Utc>,
}

/// Sanitized `soc_static_context` snapshot seeded in Phase 0.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedStaticContext {
    pub id: String,
    pub tenant_id: String,
    pub kind: String,
    pub key: String,
    pub title: String,
    pub body: String,
    pub priority: String,
}

/// Sanitized approved `soc_learnings` snapshot seeded in Phase 0.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedLearning {
    pub id: String,
    pub tenant_id: String,
    pub category: String,
    pub title: String,
    pub lesson: String,
    pub pinned: bool,
}

/// Sanitized 1-hop entity graph edge seeded in Phase 0.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedEntityEdge {
    pub edge_id: String,
    pub tenant_id: String,
    pub src: String,
    pub rel_type: String,
    pub dst: String,
    pub observation_count: i64,
}

/// Result of Phase-0 seeding; `wrapped_context` and serialized `seed_json` stay `<= 12 KiB`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwarmSeedContext {
    pub workspace_id: String,
    pub resolved_tenant_id: String,
    pub scope_type: String,
    pub scope_id: String,
    pub sub_id: String,
    pub extracted_entities: Vec<String>,
    pub alert: Option<Value>,
    pub channel_messages: Vec<SeedChatMessage>,
    pub static_context: Vec<SeedStaticContext>,
    pub approved_learnings: Vec<SeedLearning>,
    pub entity_edges: Vec<SeedEntityEdge>,
    pub wrapped_context: String,
    pub seed_json: Value,
    pub truncated: bool,
    pub byte_len: usize,
}

/// Redact secrets, strip invisible Unicode, and neutralize prompt/swarm delimiter tags.
pub fn sanitize_seed_text(raw: &str) -> String {
    let mut cur = sanitize_untrusted_delimiters(&redact_secrets(raw));
    for _ in 0..6 {
        let next = SWARM_DELIM_RE.replace_all(&cur, "[stripped-delimiter]");
        if next == cur {
            break;
        }
        cur = next.into_owned();
    }
    redact_secrets(&SWARM_CLOSE_RE.replace_all(&cur, "&lt;/swarm_"))
}

fn trunc_utf8(s: &str, max: usize) -> &str {
    let mut i = s.len().min(max);
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    &s[..i]
}

fn cap(raw: &str, max: usize, trunc: &mut bool) -> String {
    let clean = sanitize_seed_text(raw);
    if clean.len() <= max {
        clean
    } else {
        *trunc = true;
        trunc_utf8(&clean, max).into()
    }
}

fn add_ent(out: &mut Vec<String>, seen: &mut HashSet<String>, raw: &str, t: &mut bool) {
    if out.len() < 25 {
        let clean = cap(raw.trim(), 160, t);
        if clean.len() >= 2 && seen.insert(clean.to_ascii_lowercase()) {
            out.push(clean);
        }
    }
}

fn score(exact: &[&[String]], hay: &str, ents: &[String], kws: &HashSet<String>) -> usize {
    let hl = hay.to_ascii_lowercase();
    let has = |e: &str| {
        exact
            .iter()
            .any(|xs| xs.iter().any(|x| x.eq_ignore_ascii_case(e)))
    };
    let mut pts = kws.iter().filter(|k| hl.contains(k.as_str())).count() * 2;
    for e in ents {
        let h = has(e);
        pts += usize::from(h) * 12 + usize::from(!h && hl.contains(e.as_str())) * 6;
    }
    pts
}

fn build_alert_seed(a: &AlertQueueItem, t: &mut bool) -> Value {
    let raw = serde_json::to_string(&a.raw_json).unwrap_or_else(|_| "{}".into());
    let mk_note = |n: &soclens_core::AlertNote| json!({"author": cap(&n.author, 80, t), "text": cap(&n.text, 400, t)});
    let notes: Vec<Value> = a.notes.iter().take(5).map(mk_note).collect();
    let ents: Vec<String> = a.entities.iter().take(25).map(|e| cap(e, 160, t)).collect();
    let triage = a.ai_triage.as_ref().map(|tr| {
        json!({"verdict": cap(&tr.verdict, 64, t), "confidence": tr.confidence, "summary": cap(&tr.executive_summary, 400, t)})
    });
    json!({
        "id": cap(&a.id, 128, t), "source": cap(&a.source.default_display_label(), 80, t),
        "title": cap(&a.title, 300, t), "severity": cap(&a.severity, 32, t),
        "status": cap(&a.status, 32, t), "disposition": cap(&a.disposition, 64, t),
        "tenant_id": cap(&a.tenant_id, 128, t), "occurred_at": a.occurred_at.to_rfc3339(),
        "summary": cap(&a.summary, 2_000, t), "closeout_note": cap(&a.closeout_note, 600, t),
        "entities": ents, "notes": notes, "ai_triage": triage, "raw_json_preview": cap(&raw, 2_048, t),
    })
}

async fn load_edges(
    st: &StorageEngine,
    tenant: &str,
    entities: &[String],
    t: &mut bool,
) -> Result<Vec<SeedEntityEdge>, AiError> {
    let (mut seen, mut seeds) = (HashSet::new(), Vec::new());
    'outer: for c in entities.iter().take(8) {
        for e in entity_repo::list_entities(&st.pool, Some(tenant), None, Some(c), 3).await? {
            if tenant_matches_scope(&e.tenant_id, tenant) && seen.insert(e.entity_id.clone()) {
                seeds.push(e.entity_id);
                if seeds.len() >= 6 {
                    break 'outer;
                }
            }
        }
    }
    let (mut seen_e, mut edges) = (BTreeSet::new(), Vec::new());
    for eid in seeds {
        if let Some(h) = entity_repo::get_entity_neighborhood(&st.pool, &eid, Some(tenant)).await? {
            let mut names = BTreeMap::from([(h.entity.entity_id, h.entity.canonical_name)]);
            for n in h.neighbors {
                if tenant_matches_scope(&n.tenant_id, tenant) {
                    names.insert(n.entity_id, n.canonical_name);
                }
            }
            for e in h.edges {
                if !tenant_matches_scope(&e.tenant_id, tenant) || !seen_e.insert(e.edge_id.clone())
                {
                    continue;
                }
                let Some((src, dst)) = names.get(&e.src_entity_id).zip(names.get(&e.dst_entity_id))
                else {
                    continue;
                };
                edges.push(SeedEntityEdge {
                    edge_id: cap(&e.edge_id, 128, t),
                    tenant_id: cap(&e.tenant_id, 128, t),
                    src: cap(src, 160, t),
                    rel_type: cap(&e.rel_type, 64, t),
                    dst: cap(dst, 160, t),
                    observation_count: e.observation_count,
                });
            }
        }
    }
    edges.sort_by_key(|e| (Reverse(e.observation_count), e.edge_id.clone()));
    if edges.len() > MAX_SEED_ENTITY_EDGES {
        *t = true;
        edges.truncate(MAX_SEED_ENTITY_EDGES);
    }
    Ok(edges)
}

fn push_sec<T>(out: &mut Vec<String>, hdr: &str, items: &[T], f: impl Fn(&T) -> String) {
    if !items.is_empty() {
        let body = items.iter().map(f).collect::<Vec<_>>().join("\n");
        out.push(format!("{hdr}:\n{body}"));
    }
}

fn wrap_bounded(raw: &str, trunc: &mut bool, mk: impl Fn(&str, bool) -> Value) -> (String, Value) {
    let mut body = sanitize_seed_text(raw);
    let lim = MAX_SWARM_SEED_CONTEXT_BYTES;
    loop {
        let w = wrap_untrusted_data("swarm_seed", &body);
        let sj = mk(&w, *trunc);
        let jlen = serde_json::to_vec(&sj).map_or(usize::MAX, |b| b.len());
        let over = w.len().saturating_sub(lim).max(jlen.saturating_sub(lim));
        if over == 0 || body.is_empty() {
            return (w, sj);
        }
        *trunc = true;
        let extra = usize::from(!body.ends_with(TRUNC_MARK)) * TRUNC_MARK.len();
        let base = body.strip_suffix(TRUNC_MARK).unwrap_or(&body);
        let step = over.saturating_add(extra).max(16);
        body = trunc_utf8(base, base.len().saturating_sub(step)).into();
        if !body.is_empty() {
            body.push_str(TRUNC_MARK);
        }
    }
}

/// Build the Phase-0 deterministic, tenant-isolated, redacted, and untrusted-wrapped
/// seed context for a Swarm v2 mission (`<= 12 KiB`). On `scope_type == "queue"`,
/// loads the authoritative `AlertQueueItem` (failing closed if missing or in another
/// workspace) and unconditionally overrides `resolved_tenant_id` with its tenant.
pub async fn seed_swarm_mission_context(
    storage: &StorageEngine,
    req: &SwarmSeedRequest,
) -> Result<SwarmSeedContext, AiError> {
    let deny = |m: &str| AiError::PermissionDenied(m.into());
    let (ws, sid) = (req.workspace_id.trim(), req.scope_id.trim());
    let (sub_raw, ct) = (req.sub_id.trim(), req.caller_tenant_id.trim());
    let scope = req.scope_type.trim().to_ascii_lowercase();
    if ws.is_empty() || scope.is_empty() || sid.is_empty() {
        return Err(deny("Workspace ID, scope type, and scope ID are required."));
    }
    if ws.len() > 256 || sid.len() > 512 || sub_raw.len() > 256 || ct.len() > 256 {
        return Err(deny("Scope or tenant identifier too long."));
    }
    if scope != "queue" && scope != "channel" {
        return Err(deny("Unsupported swarm scope_type."));
    }
    let sub_id = Some(sub_raw).filter(|s| !s.is_empty()).unwrap_or("default");
    let (mut trunc, mut entities, mut seen) = (false, Vec::new(), HashSet::new());
    let t = &mut trunc;
    let obj = cap(req.objective.trim(), 1_000, t);
    let mut hay = format!("{}\n", req.objective);
    for e in extract_evidence_entities(&req.objective) {
        add_ent(&mut entities, &mut seen, &e, t);
    }

    let p = &storage.pool;
    let (mut alert_seed, mut msgs, mut ch_hdr) = (None, Vec::new(), None);
    let tenant = if scope == "queue" {
        let a = queue_repo::get_queue_item(p, sid)
            .await?
            .ok_or_else(|| deny("Queue alert not found."))?;
        if a.workspace_id.trim() != ws {
            return Err(deny("Queue alert does not belong to workspace."));
        }
        let g = extract_entities_and_edges_from_alert(&a);
        for e in a.entities.iter().chain(&g.summary_names) {
            add_ent(&mut entities, &mut seen, e, t);
        }
        let (at, as_, ac, ar) = (&a.title, &a.summary, &a.closeout_note, &a.raw_json);
        let raw = format!("{at}\n{as_}\n{ac}\n{ar}");
        hay.push_str(&raw);
        for e in extract_evidence_entities(&raw) {
            add_ent(&mut entities, &mut seen, &e, t);
        }
        a.notes
            .iter()
            .take(5)
            .for_each(|n| hay.push_str(&format!("\n{}", n.text)));
        alert_seed = Some(build_alert_seed(&a, t));
        normalize_chat_tenant_id(&a.tenant_id)
    } else {
        if let Some(ch) = channels_repo::get_channel(p, sid).await? {
            if ch.workspace_id.trim() != ws {
                return Err(deny("Channel does not belong to workspace."));
            }
            hay.push_str(&format!("{} {}\n", ch.name, ch.topic));
            for e in extract_evidence_entities(&ch.topic) {
                add_ent(&mut entities, &mut seen, &e, t);
            }
            let (cn, ct) = (cap(&ch.name, 120, t), cap(&ch.topic, 240, t));
            ch_hdr = Some(format!("{cn} — {ct}"));
        }
        let eff = normalize_chat_tenant_id(&req.caller_tenant_id);
        let lim = MAX_SEED_CHANNEL_MESSAGES;
        let raw_msgs = list_chat_messages_for_tenant(p, "channel", sid, sub_id, &eff, lim).await?;
        for m in raw_msgs {
            if !normalize_chat_tenant_id(&m.tenant_id).eq_ignore_ascii_case(&eff) {
                continue;
            }
            hay.push_str(&format!("{}\n", m.content));
            let iocs = extract_evidence_entities(&m.content);
            for e in m.matched_findings.iter().chain(&iocs) {
                add_ent(&mut entities, &mut seen, e, t);
            }
            msgs.push(SeedChatMessage {
                id: cap(&m.id, 128, t),
                role: cap(&m.role, 32, t),
                author: cap(&m.author, 80, t),
                content: cap(&m.content, 800, t),
                created_at: m.created_at,
            });
        }
        eff
    };

    let ents_low: Vec<String> = entities.iter().map(|e| e.to_ascii_lowercase()).collect();
    let sep = |c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.' | ':');
    let kws: HashSet<String> = hay
        .split(sep)
        .filter(|s| s.len() >= 4)
        .map(str::to_ascii_lowercase)
        .collect();

    let mut s_rows = Vec::new();
    let raw_s = static_context_repo::list_static_context(p, Some(&tenant), None, None, 200).await?;
    for e in raw_s {
        if tenant_matches_scope(&e.tenant_id, &tenant) {
            let txt = format!("{} {} {}", e.key, e.title, e.body);
            let xs = [
                &e.aliases[..],
                &e.expected_ips[..],
                &e.expected_processes[..],
            ];
            let kh = usize::from(ents_low.iter().any(|x| x.eq_ignore_ascii_case(&e.key))) * 12;
            let sc = score(&xs, &txt, &ents_low, &kws) + kh;
            let ex = usize::from(e.tenant_id.trim().eq_ignore_ascii_case(&tenant));
            s_rows.push((sc, sc * 2 + ex, e));
        }
    }
    s_rows.sort_by_key(|r| (Reverse(r.1), Reverse(r.2.updated_at), r.2.id.clone()));
    let matched = s_rows.iter().any(|r| r.0 > 0);
    let s_lim = if matched { MAX_SEED_STATIC_CONTEXT } else { 4 };
    let static_context: Vec<SeedStaticContext> = s_rows
        .into_iter()
        .filter(|r| !matched || r.0 > 0)
        .take(s_lim)
        .map(|(_, _, e)| SeedStaticContext {
            id: cap(&e.id, 128, t),
            tenant_id: cap(&e.tenant_id, 128, t),
            kind: e.kind.as_str().into(),
            key: cap(&e.key, 160, t),
            title: cap(&e.title, 200, t),
            body: cap(&e.body, 500, t),
            priority: cap(&e.priority, 32, t),
        })
        .collect();

    let now = Utc::now();
    let mut l_rows = Vec::new();
    let raw_l =
        knowledge_repo::query_relevant_learnings(p, Some(&tenant), Some("approved")).await?;
    for l in raw_l {
        let ok =
            l.status.eq_ignore_ascii_case("approved") && !l.expires_at.is_some_and(|x| x < now);
        if ok && tenant_matches_scope(&l.tenant_id, &tenant) {
            let txt = format!("{} {} {}", l.title, l.lesson, l.tags.join(" "));
            let sc =
                score(&[&l.linked_entities], &txt, &ents_low, &kws) + usize::from(l.pinned) * 4;
            let ex = usize::from(l.tenant_id.trim().eq_ignore_ascii_case(&tenant));
            let rank = (sc * 2 + usize::from(l.pinned)) * 2 + ex;
            l_rows.push((rank, l));
        }
    }
    l_rows.sort_by_key(|r| {
        (
            Reverse(r.0),
            Reverse(r.1.use_count),
            Reverse(r.1.created_at),
            r.1.id.clone(),
        )
    });
    let approved_learnings: Vec<SeedLearning> = l_rows
        .into_iter()
        .take(MAX_SEED_APPROVED_LEARNINGS)
        .map(|(_, l)| SeedLearning {
            id: cap(&l.id, 128, t),
            tenant_id: cap(&l.tenant_id, 128, t),
            category: cap(&l.category, 64, t),
            title: cap(&l.title, 200, t),
            lesson: cap(&l.lesson, 500, t),
            pinned: l.pinned,
        })
        .collect();

    let entity_edges = load_edges(storage, &tenant, &entities, t).await?;
    let head = format!("Scope: {scope}:{sid} | Tenant: {tenant}\nObjective: {obj}");
    let mut secs = vec![head];
    secs.extend(ch_hdr.map(|h| format!("Channel: {h}")));
    if let Some(a) = &alert_seed {
        secs.push(format!("Originating Alert:\n{a}"));
    }
    let (sc, al, ee) = (&static_context, &approved_learnings, &entity_edges);
    push_sec(&mut secs, "Recent Channel Messages", &msgs, |m| {
        format!("- [{}|{}] {}", m.role, m.author, m.content)
    });
    push_sec(&mut secs, "Static SOC Reference", sc, |s| {
        let (tid, k, key, pr, b) = (&s.tenant_id, &s.kind, &s.key, &s.priority, &s.body);
        format!("- [{tid}|{k}] {key} ({pr}): {b}")
    });
    push_sec(&mut secs, "Approved SOC Learnings", al, |l| {
        let (tid, cat, ti, ls) = (&l.tenant_id, &l.category, &l.title, &l.lesson);
        format!("- [{tid}|{cat}] {ti}: {ls}")
    });
    push_sec(&mut secs, "Entity Graph (1-hop)", ee, |e| {
        format!("- {} --[{}]--> {}", e.src, e.rel_type, e.dst)
    });
    let mk = |w: &str, tr: bool, n: usize| {
        json!({
            "workspace_id": ws, "resolved_tenant_id": tenant, "scope_type": scope, "scope_id": sid,
            "sub_id": sub_id, "extracted_entities": entities, "entity_edges": &entity_edges[..n],
            "truncated": tr, "wrapped_context": w,
        })
    };
    let (ew, mut ne) = (wrap_untrusted_data("swarm_seed", ""), ee.len());
    let lim = MAX_SWARM_SEED_CONTEXT_BYTES;
    let jlen = |v: &Value| serde_json::to_vec(v).map_or(usize::MAX, |b| b.len());
    while ne > 0 && jlen(&mk(&ew, true, ne)) > lim {
        (*t, ne) = (true, ne - 1);
    }
    let raw = secs.join("\n\n");
    let (wrapped_context, seed_json) = wrap_bounded(&raw, t, |w, tr| mk(w, tr, ne));
    let byte_len = wrapped_context.len();
    Ok(SwarmSeedContext {
        workspace_id: ws.into(),
        resolved_tenant_id: tenant,
        scope_type: scope,
        scope_id: sid.into(),
        sub_id: sub_id.into(),
        extracted_entities: entities,
        alert: alert_seed,
        channel_messages: msgs,
        static_context,
        approved_learnings,
        entity_edges,
        wrapped_context,
        seed_json,
        truncated: trunc,
        byte_len,
    })
}
