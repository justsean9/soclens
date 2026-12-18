pub mod activity_parser;
mod poller;
mod session;
pub mod stream_filters;
mod tool_parser;
pub mod tool_protocol;

pub use session::{
    clear_directline_session_cache, probe_directline, validate_directline_base_url,
    validate_directline_token_endpoint, DirectLinePollConfig, DEFAULT_DIRECTLINE_BASE_URL,
    MAX_DIRECTLINE_RESPONSE_BYTES, MAX_DIRECTLINE_SESSIONS, MAX_SEEN_ACTIVITY_IDS,
};

pub use tool_protocol::format_directline_activity_text_with_history;

use self::activity_parser::looks_like_incomplete_copilot_response;
use self::poller::poll_single_directline_turn;
use self::session::{
    cache_get, cache_put, cache_remove, compute_session_cache_key, current_cache_epoch,
    post_user_activity, push_prior_user_id, refresh_session_token, sha256_hex, start_conversation,
};
use self::tool_protocol::{
    build_directline_analyst_instructions, clean_directline_base_context,
    compact_copilot_context_text, detect_repeating_cycle, extract_directline_tool_calls,
    format_directline_history_digest, format_directline_turn_outbound_text,
    format_tool_result_block, sanitize_directline_guardrail_notice, sanitize_directline_tool_name,
    summarize_tool_step_result, MAX_COMBINED_TOOL_FEEDBACK_CHARS, MAX_DIRECTLINE_UNTRUSTED_CHARS,
};
use super::{
    redact_json_value, LlmStreamRequest, NativeToolExecutor, StreamDelta, StreamDeltaTx,
    ToolLoopGuard, ToolLoopPolicy,
};
use crate::AiError;
use reqwest::Client;
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::ToolTrace;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

const MAX_MALFORMED_JSON_RETRIES: usize = 2;
const MAX_COPILOT_CONTINUATIONS: usize = 2;
const MAX_TOOL_CALLS_PER_DIRECTLINE_TURN: usize = 16;
const IDENTICAL_RESULT_STUB_MIN_BYTES: usize = 512;

pub fn format_directline_activity_text(
    system_prompt: &str,
    user_prompt: &str,
    context_changed: bool,
) -> String {
    let clean_user = redact_secrets(user_prompt.trim());
    let (base_ctx, _) = clean_directline_base_context(system_prompt);
    let clean_ctx = redact_secrets(&base_ctx);
    if context_changed && !clean_ctx.is_empty() {
        format!("{clean_ctx}\n\nUser request:\n{clean_user}")
    } else {
        clean_user
    }
}

pub async fn stream_directline(
    client: &Client,
    req: &LlmStreamRequest,
    delta_tx: StreamDeltaTx,
) -> Result<(), AiError> {
    stream_directline_with_tools_and_config(
        client,
        req,
        delta_tx,
        None,
        ToolLoopPolicy::default(),
        DirectLinePollConfig::default(),
    )
    .await
}

pub async fn stream_directline_with_config(
    client: &Client,
    req: &LlmStreamRequest,
    delta_tx: StreamDeltaTx,
    config: DirectLinePollConfig,
) -> Result<(), AiError> {
    stream_directline_with_tools_and_config(
        client,
        req,
        delta_tx,
        None,
        ToolLoopPolicy::default(),
        config,
    )
    .await
}

pub async fn stream_directline_with_tools(
    client: &Client,
    req: &LlmStreamRequest,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
) -> Result<(), AiError> {
    stream_directline_with_tools_and_config(
        client,
        req,
        delta_tx,
        tool_executor,
        loop_policy,
        DirectLinePollConfig::default(),
    )
    .await
}

pub async fn stream_directline_with_tools_and_config(
    client: &Client,
    req: &LlmStreamRequest,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
    config: DirectLinePollConfig,
) -> Result<(), AiError> {
    let base_url = validate_directline_base_url(&req.base_url)?;
    let secret = req.api_key.trim();
    let token_ep = req
        .directline_token_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let auth_material = if !secret.is_empty() {
        secret
    } else if let Some(ep) = token_ep {
        ep
    } else {
        return Err(AiError::Provider(
            "No Copilot Studio Direct Line secret or token endpoint configured.".into(),
        ));
    };

    let cache_epoch = current_cache_epoch();
    let cache_key = req
        .session_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|sk| compute_session_cache_key(sk, &base_url, auth_material));

    let (mut session, mut had_active_conv) = if let Some(ref ck) = cache_key {
        match cache_get(ck) {
            Some(mut cached) if Instant::now() < cached.expires_at => {
                if Instant::now() + Duration::from_secs(120) >= cached.expires_at
                    && refresh_session_token(client, &base_url, &mut cached)
                        .await
                        .is_err()
                {
                    cache_remove(ck);
                    (
                        start_conversation(client, &base_url, secret, token_ep).await?,
                        false,
                    )
                } else {
                    (cached, true)
                }
            }
            Some(_) => {
                cache_remove(ck);
                (
                    start_conversation(client, &base_url, secret, token_ep).await?,
                    false,
                )
            }
            None => (
                start_conversation(client, &base_url, secret, token_ep).await?,
                false,
            ),
        }
    } else {
        (
            start_conversation(client, &base_url, secret, token_ep).await?,
            false,
        )
    };

    let allowed_names: HashSet<String> = req
        .tools
        .iter()
        .filter_map(|t| {
            t.get("name")
                .or_else(|| t.pointer("/function/name"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        })
        .collect();
    let has_tool_mode = tool_executor.is_some() && !allowed_names.is_empty();
    let active_tool_decls: &[Value] = if has_tool_mode { &req.tools } else { &[] };

    let instructions = build_directline_analyst_instructions(&req.system_prompt, active_tool_decls);
    let ctx_hash = (!instructions.is_empty()).then(|| sha256_hex(&instructions));
    let context_changed = ctx_hash.is_some() && session.last_context_hash != ctx_hash;
    let history_digest = if !had_active_conv {
        format_directline_history_digest(&req.history, 6_000)
    } else {
        String::new()
    };
    let effective_instructions = if history_digest.is_empty() {
        instructions.clone()
    } else if instructions.is_empty() {
        history_digest
    } else {
        format!("{instructions}\n\n{history_digest}")
    };
    let mut next_outbound_text = format_directline_turn_outbound_text(
        &effective_instructions,
        &req.user_prompt,
        had_active_conv,
        context_changed,
    );

    let max_tool_steps = loop_policy.max_tool_steps.clamp(1, 8);
    let max_loop_turns = if has_tool_mode {
        (max_tool_steps + 4).max(6)
    } else {
        3
    };
    let mut loop_guard = ToolLoopGuard::new(loop_policy);
    let mut executed_steps = 0usize;
    let mut malformed_json_turns = 0usize;
    let mut continuations = 0usize;
    let mut ask_only_followup_done = false;
    let mut synthesis_requested = false;
    let mut emitted_any_visible = false;
    let mut ended_conv = false;
    let mut seen_large_results: HashMap<String, String> = HashMap::new();
    let mut call_history: Vec<((String, String), String)> = Vec::new();
    let mut collected_observations: Vec<String> = Vec::new();

    for turn_idx in 0..max_loop_turns {
        let sent_id =
            match post_user_activity(client, &base_url, &session, &next_outbound_text).await {
                Ok(id) => id,
                Err(err) if cache_key.is_some() && turn_idx == 0 => {
                    let msg = err.to_string();
                    if msg.contains("[status=401]")
                        || msg.contains("[status=403]")
                        || msg.contains("[status=404]")
                    {
                        if let Some(ref ck) = cache_key {
                            cache_remove(ck);
                        }
                        session = start_conversation(client, &base_url, secret, token_ep).await?;
                        had_active_conv = false;
                        let retry_digest = format_directline_history_digest(&req.history, 6_000);
                        let retry_instr = if retry_digest.is_empty() {
                            instructions.clone()
                        } else if instructions.is_empty() {
                            retry_digest
                        } else {
                            format!("{instructions}\n\n{retry_digest}")
                        };
                        let retry_text = format_directline_turn_outbound_text(
                            &retry_instr,
                            &req.user_prompt,
                            had_active_conv,
                            ctx_hash.is_some(),
                        );
                        post_user_activity(client, &base_url, &session, &retry_text).await?
                    } else {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            };
        if turn_idx == 0 {
            session.last_context_hash = ctx_hash.clone();
        }
        if let Some(ref sid) = sent_id {
            push_prior_user_id(&mut session.prior_user_ids, sid.clone());
        }
        if let Some(ref ck) = cache_key {
            cache_put(ck.clone(), session.clone(), cache_epoch);
        }

        let poll_out = poll_single_directline_turn(
            client,
            &base_url,
            secret,
            cache_key.as_deref(),
            cache_epoch,
            &mut session,
            sent_id.as_deref(),
            &delta_tx,
            config,
        )
        .await?;
        if poll_out.streamed_visible {
            emitted_any_visible = true;
        }
        if poll_out.ended {
            ended_conv = true;
        }

        let empty_allowed = HashSet::new();
        let extracted = extract_directline_tool_calls(
            &poll_out.raw_content,
            &poll_out.event_tool_calls,
            turn_idx + 1,
            if has_tool_mode && !synthesis_requested {
                &allowed_names
            } else {
                &empty_allowed
            },
        );

        if synthesis_requested {
            for call in &extracted.calls {
                delta_tx
                    .send(StreamDelta::GuardRejection(ToolTrace {
                        tool_name: sanitize_directline_tool_name(&call.name),
                        summary: "Guardrail synthesis active: post-breaker tool call blocked."
                            .into(),
                        status: "blocked".into(),
                        duration_ms: 0,
                    }))
                    .await;
            }
            if !poll_out.streamed_visible && !extracted.clean_content.trim().is_empty() {
                delta_tx
                    .send(StreamDelta::Token(redact_secrets(
                        extracted.clean_content.trim(),
                    )))
                    .await;
                emitted_any_visible = true;
            }
            break;
        }

        if !has_tool_mode {
            for call in &extracted.calls {
                let safe_name = sanitize_directline_tool_name(&call.name);
                delta_tx
                    .send(StreamDelta::GuardRejection(ToolTrace {
                        tool_name: safe_name,
                        summary:
                            "Ask-Only mode is enabled: tool execution is disabled for this turn."
                                .into(),
                        status: "blocked".into(),
                        duration_ms: 0,
                    }))
                    .await;
            }
            if (!extracted.calls.is_empty() || !extracted.parse_errors.is_empty())
                && extracted.clean_content.trim().is_empty()
                && !ask_only_followup_done
                && !ended_conv
                && turn_idx + 1 < max_loop_turns
            {
                ask_only_followup_done = true;
                next_outbound_text = "[System Notice] External tools are disabled for this turn. Do not emit <tool_call> tags. Answer strictly using the supplied context in plain Markdown.".into();
                continue;
            }
            if extracted.clean_content.trim().is_empty()
                && (poll_out.saw_thinking || poll_out.transitional_only)
                && continuations < MAX_COPILOT_CONTINUATIONS
                && !ended_conv
                && turn_idx + 1 < max_loop_turns
            {
                continuations += 1;
                next_outbound_text = "[System Continue] Your previous message only emitted reasoning/status updates. Provide the final answer strictly using the supplied context (no <tool_call> tags).".into();
                continue;
            }
            if !poll_out.streamed_visible && !extracted.clean_content.trim().is_empty() {
                delta_tx
                    .send(StreamDelta::Token(redact_secrets(
                        extracted.clean_content.trim(),
                    )))
                    .await;
                emitted_any_visible = true;
            }
            break;
        }

        if !extracted.parse_errors.is_empty() && extracted.calls.is_empty() {
            malformed_json_turns += 1;
            let err_summary = redact_secrets(&extracted.parse_errors.join("; "));
            delta_tx
                .send(StreamDelta::Thinking(format!(
                    "Malformed <tool_call> JSON ({err_summary}); requesting retry...\n"
                )))
                .await;
            if malformed_json_turns <= MAX_MALFORMED_JSON_RETRIES
                && !ended_conv
                && turn_idx + 1 < max_loop_turns
            {
                next_outbound_text = format_tool_result_block(
                    "parser",
                    false,
                    &format!(
                        "Invalid tool call JSON ({err_summary}). Provide valid JSON inside <tool_call> or respond with your final Markdown answer."
                    ),
                );
                continue;
            }
            if !poll_out.streamed_visible && !extracted.clean_content.trim().is_empty() {
                delta_tx
                    .send(StreamDelta::Token(redact_secrets(
                        extracted.clean_content.trim(),
                    )))
                    .await;
                emitted_any_visible = true;
            }
            break;
        }

        if extracted.calls.is_empty() {
            if continuations < MAX_COPILOT_CONTINUATIONS
                && !ended_conv
                && turn_idx + 1 < max_loop_turns
            {
                if extracted.clean_content.trim().is_empty()
                    && (poll_out.saw_thinking || poll_out.transitional_only)
                {
                    continuations += 1;
                    next_outbound_text = "[System Continue] Your previous message only emitted thinking/status updates without completing the investigation. Emit exact <tool_call>{\"name\": \"...\", \"arguments\": {...}}</tool_call> blocks if searches remain, or provide your complete verified final Markdown assessment.".into();
                    continue;
                }
                if executed_steps < max_tool_steps
                    && (poll_out.transitional_only
                        || looks_like_incomplete_copilot_response(&extracted.clean_content))
                {
                    continuations += 1;
                    if !poll_out.streamed_visible && !extracted.clean_content.trim().is_empty() {
                        delta_tx
                            .send(StreamDelta::Thinking(format!(
                                "Copilot intermediate step: {}\n",
                                redact_secrets(extracted.clean_content.trim())
                            )))
                            .await;
                    }
                    next_outbound_text = "[System Continue] You stopped after narrating an investigation step without completing remaining searches or emitting <tool_call> tags. Emit exact <tool_call>{\"name\": \"...\", \"arguments\": {...}}</tool_call> blocks now, or confirm all checks are complete and provide the full final Markdown assessment.".into();
                    continue;
                }
            }

            if !poll_out.streamed_visible && !extracted.clean_content.trim().is_empty() {
                delta_tx
                    .send(StreamDelta::Token(redact_secrets(
                        extracted.clean_content.trim(),
                    )))
                    .await;
                emitted_any_visible = true;
            }
            break;
        }

        let Some(ref exec) = tool_executor else {
            break;
        };
        if !poll_out.streamed_visible && !extracted.clean_content.trim().is_empty() {
            delta_tx
                .send(StreamDelta::Thinking(format!(
                    "Step {} plan: {}\n",
                    turn_idx + 1,
                    redact_secrets(extracted.clean_content.trim())
                )))
                .await;
        }

        let mut result_blocks = Vec::new();
        let mut breaker_tripped = false;
        let mut guardrail_reason = String::new();

        for (call_idx, call) in extracted.calls.into_iter().enumerate() {
            let safe_name = sanitize_directline_tool_name(&call.name);
            let norm_name = safe_name.to_ascii_lowercase();
            if breaker_tripped {
                let short_reason =
                    "Circuit breaker already tripped for this turn; remaining tool calls halted.";
                delta_tx
                    .send(StreamDelta::GuardRejection(ToolTrace {
                        tool_name: safe_name.clone(),
                        summary: short_reason.into(),
                        status: "blocked".into(),
                        duration_ms: 0,
                    }))
                    .await;
                result_blocks.push(format_tool_result_block(
                    &safe_name,
                    false,
                    &json!({
                        "ok": false,
                        "blocked": true,
                        "reason": short_reason
                    })
                    .to_string(),
                ));
                continue;
            }
            if call_idx >= MAX_TOOL_CALLS_PER_DIRECTLINE_TURN {
                breaker_tripped = true;
                guardrail_reason = format!(
                    "Exceeded maximum tool calls per turn ({MAX_TOOL_CALLS_PER_DIRECTLINE_TURN})"
                );
                delta_tx
                    .send(StreamDelta::GuardRejection(ToolTrace {
                        tool_name: safe_name.clone(),
                        summary: guardrail_reason.clone(),
                        status: "blocked".into(),
                        duration_ms: 0,
                    }))
                    .await;
                result_blocks.push(format_tool_result_block(
                    &safe_name,
                    false,
                    &json!({ "ok": false, "blocked": true, "reason": guardrail_reason })
                        .to_string(),
                ));
                continue;
            }
            if executed_steps >= max_tool_steps {
                breaker_tripped = true;
                guardrail_reason = format!("max_tool_steps ({max_tool_steps}) reached");
                delta_tx
                    .send(StreamDelta::GuardRejection(ToolTrace {
                        tool_name: safe_name.clone(),
                        summary: guardrail_reason.clone(),
                        status: "blocked".into(),
                        duration_ms: 0,
                    }))
                    .await;
                result_blocks.push(format_tool_result_block(
                    &safe_name,
                    false,
                    &json!({ "ok": false, "blocked": true, "reason": guardrail_reason })
                        .to_string(),
                ));
                continue;
            }
            if !allowed_names.contains(&norm_name) {
                loop_guard.record_outcome(&norm_name, "blocked");
                let reason = format!("Tool `{safe_name}` is not in the active declared tool set.");
                if loop_guard
                    .check_before_call(&norm_name, &json!({ "_undeclared": true }))
                    .is_err()
                {
                    breaker_tripped = true;
                    guardrail_reason = reason.clone();
                }
                delta_tx
                    .send(StreamDelta::GuardRejection(ToolTrace {
                        tool_name: safe_name.clone(),
                        summary: reason.clone(),
                        status: "blocked".into(),
                        duration_ms: 0,
                    }))
                    .await;
                result_blocks.push(format_tool_result_block(
                    &safe_name,
                    false,
                    &json!({
                        "ok": false,
                        "blocked": true,
                        "error": reason,
                        "instruction": "Use ONLY tools listed under Permitted Read-Only Tools."
                    })
                    .to_string(),
                ));
                continue;
            }
            if let Err(reason) = loop_guard.check_before_call(&norm_name, &call.arguments) {
                breaker_tripped = true;
                let clean_reason = redact_secrets(&reason);
                guardrail_reason = clean_reason.clone();
                delta_tx
                    .send(StreamDelta::Thinking(format!("{clean_reason}\n")))
                    .await;
                delta_tx
                    .send(StreamDelta::GuardRejection(ToolTrace {
                        tool_name: safe_name.clone(),
                        summary: clean_reason.clone(),
                        status: "blocked".into(),
                        duration_ms: 0,
                    }))
                    .await;
                result_blocks.push(format_tool_result_block(
                    &safe_name,
                    false,
                    &json!({ "ok": false, "blocked": true, "reason": clean_reason }).to_string(),
                ));
                continue;
            }

            delta_tx
                .send(StreamDelta::Thinking(format!(
                    "Executing tool `{safe_name}`...\n"
                )))
                .await;
            let t0 = Instant::now();
            let out = exec(norm_name.clone(), call.arguments.clone()).await;
            let elapsed_ms = t0.elapsed().as_millis() as u64;
            executed_steps += 1;
            loop_guard.record_outcome(&norm_name, &out.status);

            delta_tx
                .send(StreamDelta::ToolTrace(ToolTrace {
                    tool_name: safe_name.clone(),
                    summary: redact_secrets(&out.summary),
                    status: out.status.clone(),
                    duration_ms: elapsed_ms,
                }))
                .await;
            for mf in out.matched_findings {
                delta_tx
                    .send(StreamDelta::MatchedFinding(redact_secrets(&mf)))
                    .await;
            }
            if let Some(card) = out.sigma_card {
                delta_tx.send(StreamDelta::SigmaCard(card)).await;
            }
            let step_note = summarize_tool_step_result(
                &safe_name,
                &out.result_json,
                executed_steps,
                max_tool_steps,
            );
            delta_tx
                .send(StreamDelta::Thinking(format!("{step_note}\n")))
                .await;

            let serialized = redact_secrets(&redact_json_value(&out.result_json).to_string());
            let res_hash = sha256_hex(&serialized);
            let body_for_llm = if serialized.len() >= IDENTICAL_RESULT_STUB_MIN_BYTES {
                if let Some(prev_tool) = seen_large_results.get(&res_hash) {
                    format!(
                        "[Duplicate result identical to earlier '{prev_tool}' call ({} bytes, sha256:{})]",
                        serialized.len(),
                        &res_hash[..12]
                    )
                } else {
                    seen_large_results.insert(res_hash.clone(), safe_name.clone());
                    serialized.clone()
                }
            } else {
                serialized.clone()
            };

            let preview: String = redact_secrets(&out.summary).chars().take(280).collect();
            collected_observations.push(format!("- `{safe_name}` ({}): {preview}", out.status));

            let sig = (
                norm_name,
                sha256_hex(&serde_json::to_string(&call.arguments).unwrap_or_default()),
            );
            call_history.push((sig, res_hash));
            if detect_repeating_cycle(&call_history, 2) {
                breaker_tripped = true;
                guardrail_reason = format!("repeating tool cycle detected involving `{safe_name}`");
                delta_tx
                    .send(StreamDelta::GuardRejection(ToolTrace {
                        tool_name: safe_name.clone(),
                        summary: guardrail_reason.clone(),
                        status: "blocked".into(),
                        duration_ms: 0,
                    }))
                    .await;
            }

            let mut capped_body = body_for_llm;
            if capped_body.len() > MAX_DIRECTLINE_UNTRUSTED_CHARS {
                capped_body
                    .truncate(capped_body.floor_char_boundary(MAX_DIRECTLINE_UNTRUSTED_CHARS));
                capped_body.push_str("\n...[tool result truncated]...");
            }
            result_blocks.push(format_tool_result_block(
                &safe_name,
                out.status.eq_ignore_ascii_case("ok"),
                &capped_body,
            ));
        }

        if ended_conv {
            break;
        }

        let total_blocks = result_blocks.len();
        let mut feedback = String::new();
        for (idx, block) in result_blocks.into_iter().enumerate() {
            let sep_len = if feedback.is_empty() { 0 } else { 2 };
            if !feedback.is_empty()
                && feedback.len() + sep_len + block.len() > MAX_COMBINED_TOOL_FEEDBACK_CHARS
            {
                let omitted = total_blocks.saturating_sub(idx);
                feedback.push_str("\n\n");
                feedback.push_str(&format_tool_result_block(
                    "context_budget",
                    true,
                    &format!(
                        "[{omitted} remaining tool result block(s) omitted to stay within context budget]"
                    ),
                ));
                break;
            }
            if !feedback.is_empty() {
                feedback.push_str("\n\n");
            }
            feedback.push_str(&block);
        }
        if breaker_tripped || executed_steps >= max_tool_steps {
            synthesis_requested = true;
            let raw_why = if guardrail_reason.is_empty() {
                format!("max_tool_steps ({max_tool_steps}) reached")
            } else {
                guardrail_reason
            };
            let why = sanitize_directline_guardrail_notice(&raw_why);
            feedback.push_str(&format!(
                "\n\n[Guardrail Notice: {why}. Do not call any more tools; provide your final Markdown summary now using the collected evidence.]"
            ));
        } else {
            feedback.push_str(
                "\n\n[Next Step Rule] Review the tool outputs above. If more read-only searches or corroboration are needed, respond ONLY with <tool_call>{\"name\": \"...\", \"arguments\": {...}}</tool_call> now. Do NOT pause with status narration while searches remain; otherwise provide your complete final Markdown assessment without <tool_call> tags.",
            );
        }
        next_outbound_text = redact_secrets(&compact_copilot_context_text(
            &feedback,
            MAX_DIRECTLINE_UNTRUSTED_CHARS,
        ));
    }

    if let Some(ck) = cache_key {
        if ended_conv {
            cache_remove(&ck);
        } else {
            cache_put(ck, session, cache_epoch);
        }
    }

    if !emitted_any_visible {
        if !collected_observations.is_empty() {
            let fallback = format!(
                "Investigation stopped safely by guardrail.\n\n### Collected Read-Only Observations\n{}",
                collected_observations.join("\n")
            );
            delta_tx
                .send(StreamDelta::Token(redact_secrets(&fallback)))
                .await;
            return Ok(());
        }
        if malformed_json_turns > MAX_MALFORMED_JSON_RETRIES {
            return Err(AiError::Provider(
                "Copilot Studio Direct Line returned malformed tool-call JSON after maximum retries."
                    .into(),
            ));
        }
        return Err(AiError::Provider(
            "Copilot Studio Direct Line timed out waiting for an agent response.".into(),
        ));
    }
    Ok(())
}
