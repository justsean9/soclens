use super::activity_parser::{
    extract_activity_markdown_raw, extract_activity_stream_meta, extract_event_tool_call,
    extract_harness_entities, extract_trace_thinking_text, is_transitional_copilot_text, PlanState,
};
use super::session::{
    cache_put, fetch_activities_batch, push_seen_id, DirectLinePollConfig, DirectLineSession,
};
use super::stream_filters::{split_think_tags, StreamingFilterPipeline, TagStripStreamFilter};
use crate::providers::{StreamDelta, StreamDeltaTx};
use crate::AiError;
use reqwest::Client;
use serde_json::Value;
use soclens_core::redaction::{redact_secrets, StreamingSecretRedactor};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

const MAX_DIRECTLINE_STREAM_BYTES: usize = 2 * 1024 * 1024;
const MAX_ACTIVE_STREAMS: usize = 16;
const MAX_SEEN_THINKING_NOTES: usize = 256;

pub(super) struct SingleTurnPollOutcome {
    pub raw_content: String,
    pub event_tool_calls: Vec<(String, Value)>,
    pub streamed_visible: bool,
    pub saw_thinking: bool,
    pub transitional_only: bool,
    pub ended: bool,
}

async fn emit_thinking_line(
    delta_tx: &StreamDeltaTx,
    seen: &mut HashSet<String>,
    raw_text: &str,
) -> bool {
    let clean = redact_secrets(raw_text.trim());
    if clean.is_empty() || seen.contains(&clean) {
        return false;
    }
    if seen.len() < MAX_SEEN_THINKING_NOTES {
        seen.insert(clean.clone());
    }
    let line = if clean.ends_with('\n') {
        clean
    } else {
        format!("{clean}\n")
    };
    delta_tx.send(StreamDelta::Thinking(line)).await;
    true
}

#[derive(Default)]
struct PerStreamState {
    cumulative_raw: String,
    raw_no_think: String,
    emitted_vis: String,
    last_sequence: Option<i64>,
    pipe: StreamingFilterPipeline,
    vis_redactor: StreamingSecretRedactor,
    think_redactor: StreamingSecretRedactor,
    emitted_any_think: bool,
}

#[allow(clippy::too_many_arguments)]
async fn ingest_incremental_stream_chunk(
    sid: &str,
    seq: Option<i64>,
    raw_txt: String,
    streams: &mut HashMap<String, PerStreamState>,
    active_stream_ids: &mut HashSet<String>,
    total_stream_bytes: &mut usize,
    delta_tx: &StreamDeltaTx,
    streamed_visible: &mut bool,
    saw_thinking: &mut bool,
) -> Result<(), AiError> {
    if !streams.contains_key(sid) && streams.len() >= MAX_ACTIVE_STREAMS {
        return Err(AiError::Provider(format!(
            "Direct Line streaming response exceeded maximum concurrent streams ({MAX_ACTIVE_STREAMS})."
        )));
    }
    let st = streams.entry(sid.to_string()).or_default();
    if let (Some(prev), Some(cur)) = (st.last_sequence, seq) {
        if cur <= prev {
            return Ok(());
        }
    }
    if let Some(cur) = seq {
        st.last_sequence = Some(cur);
    }
    let delta = if raw_txt.starts_with(&st.cumulative_raw) {
        let d = raw_txt[st.cumulative_raw.len()..].to_string();
        st.cumulative_raw = raw_txt;
        d
    } else {
        st.cumulative_raw.push_str(&raw_txt);
        raw_txt
    };
    *total_stream_bytes = total_stream_bytes.saturating_add(delta.len());
    if *total_stream_bytes > MAX_DIRECTLINE_STREAM_BYTES {
        return Err(AiError::Provider(format!(
            "Direct Line streaming response exceeded maximum total size ({MAX_DIRECTLINE_STREAM_BYTES} bytes)."
        )));
    }
    active_stream_ids.insert(sid.to_string());
    if !delta.is_empty() {
        let (vis_d, think_d) = st.pipe.feed(&delta);
        if !think_d.is_empty() {
            st.emitted_any_think = true;
            *saw_thinking = true;
            let safe_think = st.think_redactor.push(&think_d);
            if !safe_think.is_empty() {
                delta_tx.send(StreamDelta::Thinking(safe_think)).await;
            }
        }
        if !vis_d.is_empty() {
            st.raw_no_think.push_str(&vis_d);
            let safe_vis = st.vis_redactor.push(&vis_d);
            if !safe_vis.is_empty() {
                delta_tx.send(StreamDelta::Token(safe_vis.clone())).await;
                if !safe_vis.trim().is_empty() {
                    *streamed_visible = true;
                }
                st.emitted_vis.push_str(&safe_vis);
            }
        }
    }
    Ok(())
}

async fn finalize_stream_state(
    mut st: PerStreamState,
    delta_tx: &StreamDeltaTx,
    seen_thinking: &mut HashSet<String>,
    streamed_visible: &mut bool,
    saw_thinking: &mut bool,
) -> (String, String) {
    let (rem_vis, rem_think) = st.pipe.flush();
    let mut think_tail = String::new();
    if !rem_think.is_empty() {
        st.emitted_any_think = true;
        think_tail.push_str(&st.think_redactor.push(&rem_think));
    }
    think_tail.push_str(&st.think_redactor.finish());
    if !think_tail.is_empty() {
        *saw_thinking = true;
        let line = if think_tail.ends_with('\n') {
            think_tail.clone()
        } else {
            format!("{think_tail}\n")
        };
        if seen_thinking.len() < MAX_SEEN_THINKING_NOTES {
            seen_thinking.insert(think_tail.trim().to_string());
        }
        delta_tx.send(StreamDelta::Thinking(line)).await;
    } else if st.emitted_any_think {
        delta_tx.send(StreamDelta::Thinking("\n".into())).await;
    }

    let mut vis_tail = String::new();
    if !rem_vis.is_empty() {
        st.raw_no_think.push_str(&rem_vis);
        vis_tail.push_str(&st.vis_redactor.push(&rem_vis));
    }
    vis_tail.push_str(&st.vis_redactor.finish());
    if !vis_tail.is_empty() {
        delta_tx.send(StreamDelta::Token(vis_tail.clone())).await;
        if !vis_tail.trim().is_empty() {
            *streamed_visible = true;
        }
        st.emitted_vis.push_str(&vis_tail);
    }
    (st.emitted_vis, redact_secrets(&st.raw_no_think))
}

fn parse_directline_seq(activity_id: &str) -> Option<(&str, u64)> {
    let (conv, seq_str) = activity_id.trim().rsplit_once('|')?;
    if conv.is_empty() || seq_str.is_empty() || !seq_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seq_str.parse::<u64>().ok().map(|seq| (conv, seq))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn poll_single_directline_turn(
    client: &Client,
    base_url: &str,
    secret: &str,
    cache_key: Option<&str>,
    cache_epoch: u64,
    session: &mut DirectLineSession,
    sent_id: Option<&str>,
    delta_tx: &StreamDeltaTx,
    config: DirectLinePollConfig,
) -> Result<SingleTurnPollOutcome, AiError> {
    if !config.initial_delay.is_zero() {
        tokio::time::sleep(config.initial_delay).await;
    }

    let deadline = Instant::now() + config.max_wait;
    let mut saw_sent_echo = sent_id.is_none();
    let mut ended = false;
    let mut follow_up_done = false;
    let mut saw_thinking = false;
    let mut saw_typing_heartbeat = false;
    let mut plan_in_progress = false;
    let mut saw_final_stream = false;
    let mut streamed_visible = false;
    let mut total_stream_bytes = 0usize;

    let mut seen_thinking: HashSet<String> = HashSet::new();
    let mut seen_tool_notes: HashSet<String> = HashSet::new();
    let mut active_stream_ids: HashSet<String> = HashSet::new();
    let mut active_tool_call_ids: HashSet<String> = HashSet::new();
    let mut streams: HashMap<String, PerStreamState> = HashMap::new();

    let mut replies: Vec<String> = Vec::new();
    let mut buffered_transitional: Vec<String> = Vec::new();
    let mut event_tool_calls: Vec<(String, Value)> = Vec::new();
    let prior_seen_ids: HashSet<String> = session.seen_ids.iter().cloned().collect();
    let mut current_turn_ids: Vec<String> = Vec::new();
    let mut settle_empty_polls: usize = 0;

    for poll_idx in 0..config.max_polls.max(1) {
        let activities =
            fetch_activities_batch(client, base_url, session, secret, cache_key).await?;
        if let Some(ck) = cache_key {
            cache_put(ck.to_string(), session.clone(), cache_epoch);
        }
        let mut saw_sent_in_batch = false;
        let mut batch_candidates: Vec<(String, Option<String>)> = Vec::new();
        let mut batch_saw_ignoring_input = false;
        let mut batch_saw_work = false;
        let mut last_work_idx: isize = -1;
        let mut last_msg_idx: isize = -1;

        for (idx, act) in activities.iter().enumerate() {
            let idx_i = idx as isize;
            let act_id = act["id"].as_str().map(str::trim).unwrap_or("");
            if let Some(sid) = sent_id {
                if act_id == sid {
                    saw_sent_echo = true;
                    saw_sent_in_batch = true;
                    if !act_id.is_empty() {
                        push_seen_id(&mut session.seen_ids, act_id.to_string());
                    }
                    continue;
                }
            }
            let act_type_raw = act["type"]
                .as_str()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let stream_meta = extract_activity_stream_meta(act);
            let is_incremental_stream = stream_meta.stream_type == "streaming";
            if !is_incremental_stream
                && !act_id.is_empty()
                && session.seen_ids.iter().any(|id| id == act_id)
            {
                continue;
            }

            let from_id = act["from"]["id"].as_str().map(str::trim).unwrap_or("");
            let from_role = act["from"]["role"]
                .as_str()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if from_id.eq_ignore_ascii_case(&session.user_id) || from_role == "user" {
                if !act_id.is_empty() {
                    push_seen_id(&mut session.seen_ids, act_id.to_string());
                }
                continue;
            }

            let reply_to = act["replyToId"].as_str().map(str::trim).unwrap_or("");
            let is_direct_reply =
                sent_id.is_some_and(|sid| !reply_to.is_empty() && reply_to == sid);
            let seq_cmp_vs_sent = sent_id.and_then(|sid| {
                let (s_conv, s_seq) = parse_directline_seq(sid)?;
                let (a_conv, a_seq) = parse_directline_seq(act_id)?;
                (s_conv == a_conv).then(|| a_seq.cmp(&s_seq))
            });
            let is_strictly_before_sent = seq_cmp_vs_sent == Some(std::cmp::Ordering::Less);
            let is_strictly_after_sent = seq_cmp_vs_sent == Some(std::cmp::Ordering::Greater);
            if is_strictly_before_sent
                || (!saw_sent_echo
                    && !saw_sent_in_batch
                    && !is_direct_reply
                    && !is_strictly_after_sent)
            {
                if !act_id.is_empty() {
                    push_seen_id(&mut session.seen_ids, act_id.to_string());
                }
                continue;
            }
            if is_direct_reply {
                saw_sent_echo = true;
            }
            if !reply_to.is_empty() {
                let is_prior_user =
                    !is_direct_reply && session.prior_user_ids.iter().any(|old| old == reply_to);
                let reply_allowed = !is_prior_user
                    && match sent_id {
                        None => !prior_seen_ids.contains(reply_to),
                        Some(sid) => {
                            reply_to == sid
                                || current_turn_ids.iter().any(|id| id == reply_to)
                                || (!prior_seen_ids.contains(reply_to)
                                    && matches!(
                                        (parse_directline_seq(sid), parse_directline_seq(reply_to)),
                                        (Some((s_conv, s_seq)), Some((r_conv, r_seq)))
                                            if s_conv == r_conv && r_seq >= s_seq
                                    ))
                        }
                    };
                if !reply_allowed {
                    if !act_id.is_empty() {
                        push_seen_id(&mut session.seen_ids, act_id.to_string());
                    }
                    continue;
                }
            }
            if !act_id.is_empty() && !current_turn_ids.iter().any(|id| id == act_id) {
                current_turn_ids.push(act_id.to_string());
            }
            if !is_incremental_stream && !act_id.is_empty() {
                push_seen_id(&mut session.seen_ids, act_id.to_string());
            }

            if act_type_raw == "endofconversation" {
                ended = true;
                plan_in_progress = false;
                active_stream_ids.clear();
                active_tool_call_ids.clear();
                continue;
            }

            if act_type_raw == "typing" {
                let raw_typing = extract_activity_markdown_raw(act);
                let typing_txt = redact_secrets(&raw_typing);
                let harness = extract_harness_entities(act, &stream_meta.stream_type, &typing_txt);
                for th in &harness.thoughts {
                    if emit_thinking_line(delta_tx, &mut seen_thinking, th).await {
                        saw_thinking = true;
                    }
                }
                for te in &harness.tool_events {
                    if te.active {
                        active_tool_call_ids.insert(te.id.clone());
                    } else {
                        active_tool_call_ids.remove(&te.id);
                    }
                    let state_lbl = if te.active { "active" } else { "done" };
                    let note = format!("Copilot tool {} ({state_lbl})", te.name);
                    if seen_tool_notes.len() < MAX_SEEN_THINKING_NOTES
                        && seen_tool_notes.insert(note.clone())
                        && emit_thinking_line(delta_tx, &mut seen_thinking, &note).await
                    {
                        saw_thinking = true;
                    }
                }
                batch_saw_work = true;
                last_work_idx = idx_i;

                if is_incremental_stream && !raw_typing.is_empty() {
                    let sid = if stream_meta.stream_id.is_empty() {
                        "_default".to_string()
                    } else {
                        stream_meta.stream_id.clone()
                    };
                    ingest_incremental_stream_chunk(
                        &sid,
                        stream_meta.sequence,
                        raw_typing,
                        &mut streams,
                        &mut active_stream_ids,
                        &mut total_stream_bytes,
                        delta_tx,
                        &mut streamed_visible,
                        &mut saw_thinking,
                    )
                    .await?;
                } else if !typing_txt.is_empty() {
                    if emit_thinking_line(delta_tx, &mut seen_thinking, &typing_txt).await {
                        saw_thinking = true;
                    }
                } else if !saw_typing_heartbeat {
                    saw_typing_heartbeat = true;
                    if emit_thinking_line(
                        delta_tx,
                        &mut seen_thinking,
                        "Copilot Studio agent is typing/working…",
                    )
                    .await
                    {
                        saw_thinking = true;
                    }
                }
                continue;
            }

            if act_type_raw == "trace" || act_type_raw == "event" {
                if let Some((ev_tool, ev_args)) = extract_event_tool_call(act) {
                    event_tool_calls.push((ev_tool, ev_args));
                    last_msg_idx = idx_i;
                    continue;
                }
                let trace_info = extract_trace_thinking_text(act);
                let harness =
                    extract_harness_entities(act, &stream_meta.stream_type, &trace_info.label);
                for th in &harness.thoughts {
                    if emit_thinking_line(delta_tx, &mut seen_thinking, th).await {
                        saw_thinking = true;
                    }
                }
                for te in &harness.tool_events {
                    if te.active {
                        active_tool_call_ids.insert(te.id.clone());
                        batch_saw_work = true;
                        last_work_idx = idx_i;
                    } else {
                        active_tool_call_ids.remove(&te.id);
                    }
                    let state_lbl = if te.active { "active" } else { "done" };
                    let note = format!("Copilot tool {} ({state_lbl})", te.name);
                    if seen_tool_notes.len() < MAX_SEEN_THINKING_NOTES
                        && seen_tool_notes.insert(note.clone())
                        && emit_thinking_line(delta_tx, &mut seen_thinking, &note).await
                    {
                        saw_thinking = true;
                    }
                }
                match trace_info.plan_state {
                    Some(PlanState::InProgress) => {
                        plan_in_progress = true;
                        batch_saw_work = true;
                        last_work_idx = idx_i;
                    }
                    Some(PlanState::Finished) => {
                        plan_in_progress = false;
                    }
                    None => {}
                }
                if !trace_info.label.is_empty()
                    && emit_thinking_line(delta_tx, &mut seen_thinking, &trace_info.label).await
                {
                    saw_thinking = true;
                }
                continue;
            }

            if act_type_raw != "message" {
                continue;
            }

            let raw_rendered = extract_activity_markdown_raw(act);
            let rendered = redact_secrets(&raw_rendered);
            let harness = extract_harness_entities(act, &stream_meta.stream_type, &rendered);
            for th in &harness.thoughts {
                if emit_thinking_line(delta_tx, &mut seen_thinking, th).await {
                    saw_thinking = true;
                }
            }
            for te in &harness.tool_events {
                if te.active {
                    active_tool_call_ids.insert(te.id.clone());
                    batch_saw_work = true;
                    last_work_idx = idx_i;
                } else {
                    active_tool_call_ids.remove(&te.id);
                }
                let state_lbl = if te.active { "active" } else { "done" };
                let note = format!("Copilot tool {} ({state_lbl})", te.name);
                if seen_tool_notes.len() < MAX_SEEN_THINKING_NOTES
                    && seen_tool_notes.insert(note.clone())
                    && emit_thinking_line(delta_tx, &mut seen_thinking, &note).await
                {
                    saw_thinking = true;
                }
            }

            let mut final_sid = None;
            if stream_meta.stream_type == "final" {
                let sid = if stream_meta.stream_id.is_empty() {
                    "_default".to_string()
                } else {
                    stream_meta.stream_id.clone()
                };
                active_stream_ids.remove(&sid);
                active_tool_call_ids.clear();
                plan_in_progress = false;
                saw_final_stream = true;
                final_sid = Some(sid);
            }

            if harness.is_thought_only {
                batch_saw_work = true;
                last_work_idx = idx_i;
                continue;
            }
            if raw_rendered.trim().is_empty() {
                if let Some(ref sid) = final_sid {
                    if let Some(st) = streams.remove(sid) {
                        let _ = finalize_stream_state(
                            st,
                            delta_tx,
                            &mut seen_thinking,
                            &mut streamed_visible,
                            &mut saw_thinking,
                        )
                        .await;
                    }
                }
                continue;
            }
            if stream_meta.stream_type == "informative" {
                batch_saw_work = true;
                last_work_idx = idx_i;
                if emit_thinking_line(delta_tx, &mut seen_thinking, &rendered).await {
                    saw_thinking = true;
                }
                continue;
            }
            if is_incremental_stream {
                batch_saw_work = true;
                last_work_idx = idx_i;
                let sid = if stream_meta.stream_id.is_empty() {
                    "_default".to_string()
                } else {
                    stream_meta.stream_id.clone()
                };
                ingest_incremental_stream_chunk(
                    &sid,
                    stream_meta.sequence,
                    raw_rendered,
                    &mut streams,
                    &mut active_stream_ids,
                    &mut total_stream_bytes,
                    delta_tx,
                    &mut streamed_visible,
                    &mut saw_thinking,
                )
                .await?;
                continue;
            }

            let (vis_txt, think_txt) = split_think_tags(&rendered);
            if let Some(ref sid) = final_sid {
                // If think_txt was already streamed via `PerStreamState`, finalize first so it is
                // recorded in `seen_thinking` without duplicate emission.
                if vis_txt.trim().is_empty() {
                    if let Some(st) = streams.remove(sid) {
                        let _ = finalize_stream_state(
                            st,
                            delta_tx,
                            &mut seen_thinking,
                            &mut streamed_visible,
                            &mut saw_thinking,
                        )
                        .await;
                    }
                    if !think_txt.is_empty()
                        && emit_thinking_line(delta_tx, &mut seen_thinking, &think_txt).await
                    {
                        saw_thinking = true;
                    }
                    continue;
                }
            } else {
                if !think_txt.is_empty()
                    && emit_thinking_line(delta_tx, &mut seen_thinking, &think_txt).await
                {
                    saw_thinking = true;
                }
                if vis_txt.trim().is_empty() {
                    batch_saw_work = true;
                    last_work_idx = idx_i;
                    continue;
                }
            }

            last_msg_idx = idx_i;
            let input_hint = act["inputHint"]
                .as_str()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            total_stream_bytes = total_stream_bytes.saturating_add(vis_txt.len());
            if total_stream_bytes > MAX_DIRECTLINE_STREAM_BYTES {
                return Err(AiError::Provider(format!(
                    "Direct Line response exceeded maximum total size ({MAX_DIRECTLINE_STREAM_BYTES} bytes)."
                )));
            }
            if input_hint == "ignoringinput" {
                batch_saw_ignoring_input = true;
                buffered_transitional.push(vis_txt.clone());
                if emit_thinking_line(delta_tx, &mut seen_thinking, &vis_txt).await {
                    saw_thinking = true;
                }
            } else {
                batch_candidates.push((vis_txt, final_sid));
            }
        }

        let still_streaming = !active_stream_ids.is_empty() || !active_tool_call_ids.is_empty();
        if !batch_candidates.is_empty() || !event_tool_calls.is_empty() {
            settle_empty_polls = 0;
            let has_trailing_work = (last_work_idx > last_msg_idx)
                || still_streaming
                || plan_in_progress
                || batch_saw_ignoring_input;
            let only_transitional = event_tool_calls.is_empty()
                && batch_candidates.len() == 1
                && is_transitional_copilot_text(&batch_candidates[0].0);

            if ended || (!has_trailing_work && !only_transitional) {
                for prev in buffered_transitional.drain(..) {
                    if emit_thinking_line(delta_tx, &mut seen_thinking, &prev).await {
                        saw_thinking = true;
                    }
                }
                for (vis_txt, maybe_sid) in batch_candidates {
                    if let Some(sid) = maybe_sid {
                        let already = if let Some(st) = streams.remove(&sid) {
                            finalize_stream_state(
                                st,
                                delta_tx,
                                &mut seen_thinking,
                                &mut streamed_visible,
                                &mut saw_thinking,
                            )
                            .await
                            .0
                        } else {
                            String::new()
                        };
                        if !already.trim().is_empty() {
                            let mut strip = TagStripStreamFilter::new();
                            let mut clean_final = strip.feed(&vis_txt);
                            clean_final.push_str(&strip.flush());
                            let clean_final = redact_secrets(&clean_final);
                            let already_norm = already.trim_start();
                            let final_norm = clean_final.trim_start();
                            if let Some(suffix) = final_norm.strip_prefix(already_norm) {
                                if !suffix.is_empty() {
                                    delta_tx.send(StreamDelta::Token(suffix.to_string())).await;
                                    if !suffix.trim().is_empty() {
                                        streamed_visible = true;
                                    }
                                }
                            } else if final_norm.trim_end() != already_norm.trim_end()
                                && !final_norm.trim().is_empty()
                            {
                                delta_tx
                                    .send(StreamDelta::Token(final_norm.to_string()))
                                    .await;
                                streamed_visible = true;
                            }
                        }
                    }
                    replies.push(vis_txt);
                }

                if ended || saw_final_stream || !event_tool_calls.is_empty() || follow_up_done {
                    break;
                }
                follow_up_done = true;
                if Instant::now() >= deadline {
                    break;
                }
                if !config.follow_up_delay.is_zero() {
                    tokio::time::sleep(config.follow_up_delay).await;
                }
                continue;
            }

            for (vis_txt, _) in batch_candidates {
                buffered_transitional.push(vis_txt);
            }
        } else if (!replies.is_empty() && follow_up_done) || ended {
            break;
        } else if !buffered_transitional.is_empty()
            && !batch_saw_work
            && !still_streaming
            && !plan_in_progress
        {
            settle_empty_polls += 1;
            if settle_empty_polls >= 2 {
                break;
            }
        }

        if Instant::now() >= deadline || poll_idx + 1 >= config.max_polls {
            break;
        }
        let sleep_for = config
            .poll_interval
            .min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }

    if replies.is_empty() && !streams.is_empty() {
        for (_sid, st) in streams {
            let (_emitted, raw_clean) = finalize_stream_state(
                st,
                delta_tx,
                &mut seen_thinking,
                &mut streamed_visible,
                &mut saw_thinking,
            )
            .await;
            if !raw_clean.trim().is_empty() {
                replies.push(raw_clean);
            }
        }
    }

    let mut transitional_only = false;
    if replies.is_empty() && event_tool_calls.is_empty() && !buffered_transitional.is_empty() {
        if buffered_transitional
            .iter()
            .all(|r| is_transitional_copilot_text(r))
        {
            for r in buffered_transitional.drain(..) {
                if emit_thinking_line(delta_tx, &mut seen_thinking, &r).await {
                    saw_thinking = true;
                }
            }
            transitional_only = true;
        } else {
            replies.extend(buffered_transitional);
        }
    }

    Ok(SingleTurnPollOutcome {
        raw_content: replies.join("\n\n"),
        event_tool_calls,
        streamed_visible,
        saw_thinking,
        transitional_only,
        ended,
    })
}
