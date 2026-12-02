"""AI-first lesson synthesis, markdown cleanup, and entity/role classification."""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.agent_guards import PromptAndSecretGuard
from soclens.knowledge.tenant_hygiene import (
    _ADMIN_HINTS,
    _BACKUP_TOOL_HINTS,
    _CODE_FENCE_RE,
    _CORROBORATED_VIA_RE,
    _DECLARATIVE_CHAT_LEARN_RE,
    _GENERIC_HEADINGS,
    _GENERIC_MOCK_TEXTS,
    _HOST_RE,
    _HRULE_RE,
    _IP_RE,
    _JUMP_HOST_HINTS,
    _MD_DECORATION_RE,
    _MD_HEADING_PREFIX_RE,
    _MD_LIST_PREFIX_RE,
    _PROXY_EGRESS_HINTS,
    _RMM_AUTOMATION_HINTS,
    _SCANNER_HINTS,
    _SCHEDULE_TIME_TEXT_RE,
    _SENTENCE_SPLIT_RE,
    _SERVICE_ACCOUNT_HINTS,
    _SVC_OR_ADMIN_RE,
    _TENANT_RE,
    _THINK_BLOCK_RE,
    _VALID_CATEGORIES,
    extract_tenant_info,
    sanitize_knowledge_tags,
    strip_speculative_recommendations,
)

logger = logging.getLogger("soclens.knowledge_ai")

def _normalize_category(category: str | None, default: str = "environment_fact") -> str:
    clean = str(category or "").strip().lower()
    if clean in _VALID_CATEGORIES:
        return clean
    if clean in {"benign_baseline", "benign", "scanner", "whitelist"}:
        return "benign_tool"
    if clean in {"sop", "runbook", "procedure"}:
        return "playbook"
    if clean in {"escalate", "escalation", "alert_rule"}:
        return "escalation_rule"
    return default


def _strip_markdown_to_sentences(raw_markdown: str) -> list[str]:
    """Extract clean human-readable content lines from Markdown, skipping section headers."""
    text = _THINK_BLOCK_RE.sub("", str(raw_markdown or "")).strip()
    text = _CORROBORATED_VIA_RE.sub("", text).strip()
    if not text:
        return []

    in_code = False
    sentences: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("```"):
            in_code = not in_code
            continue
        if in_code or not line or _HRULE_RE.match(line):
            continue

        is_heading = bool(_MD_HEADING_PREFIX_RE.match(line))
        clean = _MD_HEADING_PREFIX_RE.sub("", line)
        clean = _MD_LIST_PREFIX_RE.sub("", clean)
        clean = _MD_DECORATION_RE.sub("", clean).strip()
        clean = _CORROBORATED_VIA_RE.sub("", clean).strip()
        if not clean:
            continue

        # Skip standalone label-only headings such as "## Executive Summary" or "**Verdict:**".
        bare = clean.rstrip(":").strip().lower()
        if bare in _GENERIC_HEADINGS:
            continue
        if is_heading and len(clean.split()) <= 4 and ":" not in clean and "." not in clean:
            continue

        sentences.append(clean)
    return sentences


def _extract_llm_json_object(raw_text: str) -> dict[str, Any] | None:
    """Parse the first JSON object returned by an LLM (handling code fences and <think>)."""
    cleaned = _THINK_BLOCK_RE.sub("", str(raw_text or "")).strip()
    if not cleaned:
        return None
    candidates: list[str] = []
    for m in _CODE_FENCE_RE.finditer(cleaned):
        candidates.append(m.group(1).strip())
    candidates.append(cleaned)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        candidates.append(cleaned[start : end + 1])

    for cand in candidates:
        if not cand.startswith("{"):
            continue
        try:
            parsed = json.loads(cand)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _call_llm_json(
    *,
    system_prompt: str,
    user_prompt: str,
    llm_client: Any = None,
    llm_client_factory: Callable[[], Any] | None = None,
    provider: str | None = None,
    model: str | None = None,
) -> tuple[dict[str, Any] | None, str, str]:
    """Invoke an LLM client for structured JSON distillation, returning ``(parsed, provider, model)``."""
    client = llm_client
    owns_client = False
    if client is None and callable(llm_client_factory):
        try:
            client = llm_client_factory()
            owns_client = True
        except Exception as exc:
            logger.debug("Knowledge AI client factory failed: %s", exc)
            return None, str(provider or ""), str(model or "")
    if client is None:
        return None, str(provider or ""), str(model or "")

    # Never reuse an active stateful Copilot session that already holds conversation state.
    if getattr(client, "is_copilot_provider", False) and not owns_client:
        return None, str(getattr(client, "provider", provider or "")), str(
            getattr(client, "model", model or "")
        )

    eff_provider = str(getattr(client, "provider", provider or "") or "")
    eff_model = str(getattr(client, "model", model or "") or "")
    try:
        resp = client.chat(
            [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            model=model or None,
        )
        raw_content = str(resp.get("content") or "") if isinstance(resp, Mapping) else str(resp or "")
        if raw_content.strip().lower() in _GENERIC_MOCK_TEXTS:
            return None, eff_provider, eff_model
        parsed = _extract_llm_json_object(raw_content)
        return parsed, eff_provider, eff_model
    except Exception as exc:
        logger.debug("Knowledge AI LLM call skipped/failed: %s", exc)
        return None, eff_provider, eff_model
    finally:
        if owns_client and hasattr(client, "close"):
            try:
                client.close()
            except Exception:
                pass


def _infer_entities_and_domain_tags(text: str) -> tuple[list[str], list[str]]:
    """Extract clean human entities (hosts, IPs, accounts, tenants) and domain tags."""
    blob = str(text or "")
    low = blob.lower()
    entities: list[str] = []
    for regex in (_TENANT_RE, _HOST_RE, _SVC_OR_ADMIN_RE, _IP_RE):
        for m in regex.finditer(blob):
            val = m.group(0).strip()
            if val and val not in entities:
                entities.append(val)

    tags: list[str] = []
    if any(h in low for h in _SCANNER_HINTS):
        tags.append("vulnerability_scanner")
    if any(h in low for h in _ADMIN_HINTS):
        tags.append("admin_account")
    if any(h in low for h in _SERVICE_ACCOUNT_HINTS):
        tags.append("service_account")
    if any(h in low for h in _JUMP_HOST_HINTS):
        tags.append("jump_host")
    if any(h in low for h in _PROXY_EGRESS_HINTS):
        tags.append("proxy_egress")
    if "powershell" in low:
        tags.append("powershell")
    if "splunk" in low or "index=" in low or "sourcetype=" in low:
        tags.append("splunk")
    if "sentinelone" in low or "deep visibility" in low:
        tags.append("sentinelone")
    if "recorded future" in low:
        tags.append("recorded_future")
    if any(w in low for w in ("benign", "authorized", "expected", "false positive", "approved")):
        tags.append("benign_baseline")
    if any(w in low for w in ("malicious", "true positive", "escalate", "compromise", "page ir")):
        tags.append("escalation")

    for ent in entities[:4]:
        tags.append(ent.lower())
    return entities, sanitize_knowledge_tags(tags, max_tags=6)


def _infer_category_from_text(text: str, disposition: str = "") -> str:
    low = f"{disposition} {text}".lower()
    disp = disposition.strip().lower()
    if disp in {"bad", "malicious", "escalate", "true_positive"}:
        return "escalation_rule"
    if disp in {"good", "benign", "expected", "false_positive"}:
        if any(
            t in low
            for t in (
                *_SCANNER_HINTS,
                *_SERVICE_ACCOUNT_HINTS,
                *_ADMIN_HINTS,
                *_JUMP_HOST_HINTS,
                "tool",
                "backup",
                "agent",
                "script",
                "job",
            )
        ):
            return "benign_tool"
        if any(h in low for h in (*_PROXY_EGRESS_HINTS, "subnet", "vlan", "index=", "sourcetype=")):
            return "environment_fact"
        return "benign_tool"
    if disp in {"playbook", "sop", "runbook"}:
        return "playbook"
    if disp in {"fact", "environment", "environment_fact", "splunk"}:
        return "environment_fact"
    if any(
        k in low
        for k in (
            "always page",
            "escalate immediately",
            "true positive",
            "malicious",
            "forbidden",
            "should never run",
        )
    ):
        return "escalation_rule"
    if any(
        k in low
        for k in (
            "when closing",
            "verify parent",
            "before marking",
            "triage step",
            "runbook",
            "playbook",
            "check first",
        )
    ):
        return "playbook"
    if any(
        k in low
        for k in (
            "authorized",
            "verified benign",
            "expected",
            "scheduled scanner",
            "backup",
            "benign",
            "false positive",
        )
    ):
        if any(h in low for h in _PROXY_EGRESS_HINTS) and "scanner" not in low:
            return "environment_fact"
        return "benign_tool"
    if any(k in low for k in ("index=", "sourcetype=", "proxy gateway", "subnet", "cidr", "crown jewel")):
        return "environment_fact"
    return "takeaway"


def _build_human_title(
    *,
    summary_text: str,
    category: str,
    entities: Sequence[str],
    disposition: str = "",
) -> str:
    """Create a concise, human-readable title without UUIDs or tool names."""
    low = summary_text.lower()
    tenant = next((e for e in entities if e.startswith("TENANT_")), "")
    non_tenant = [e for e in entities if not e.startswith("TENANT_")]
    primary_ent = non_tenant[0] if non_tenant else ""

    role = ""
    if any(h in low for h in _SCANNER_HINTS):
        role = "Authorized Vulnerability Scanner" if "benign" in low or "authorized" in low or disposition == "good" else "Vulnerability Scanner Activity"
    elif any(h in low for h in _JUMP_HOST_HINTS):
        role = "Authorized Jump Host" if "benign" in low or "authorized" in low or disposition == "good" else "Jump Host Activity"
    elif any(h in low for h in _SERVICE_ACCOUNT_HINTS):
        role = "Service Account Baseline" if disposition != "bad" else "Suspicious Service Account Rule"
    elif any(h in low for h in _ADMIN_HINTS):
        role = "Admin Account Escalation Rule" if category == "escalation_rule" else "Admin Account Baseline"
    elif any(h in low for h in _PROXY_EGRESS_HINTS):
        role = "Outbound Proxy Gateway"
    elif "powershell" in low and category == "playbook":
        role = "PowerShell Triage Verification SOP"

    if role:
        parts = [role]
        if primary_ent and primary_ent.lower() not in role.lower():
            parts.append(primary_ent)
        if tenant:
            parts.append(f"({tenant})")
        return " ".join(parts)[:110]

    # Fall back to first informative clause (clean prose, no markdown).
    first = _SENTENCE_SPLIT_RE.split(summary_text.strip())[0].strip()
    words = [w for w in re.split(r"\s+", first) if w]
    if words:
        snippet = " ".join(words[:10]).rstrip(".,;:")
        if tenant and tenant.lower() not in snippet.lower():
            snippet = f"{tenant}: {snippet}"
        return snippet[:110]
    return "SOC Operational Knowledge"


def synthesize_takeaway_lesson(
    *,
    event_key: str,
    answer_markdown: str,
    event_context: str = "",
    observations: Sequence[str] = (),
    llm_client: Any = None,
    llm_client_factory: Callable[[], Any] | None = None,
    provider: str | None = None,
    model: str | None = None,
) -> dict[str, Any] | None:
    """Distill a completed SOC investigation into human-readable institutional knowledge.

    Returns ``None`` when the investigation produced no durable/reusable SOC knowledge
    (e.g., heading-only text or empty observations), or returns a dictionary with
    ``title``, ``content``, ``category``, ``tags``, ``confidence``, ``fingerprint_key``,
    and ``ai_generated``.
    """
    clean_answer = str(answer_markdown or "").strip()
    if not clean_answer:
        return None
    if clean_answer.lower() in _GENERIC_MOCK_TEXTS and not event_context.strip():
        return None

    guard = PromptAndSecretGuard()
    safe_answer = str(guard.redact_text(clean_answer))
    safe_context = str(guard.redact_text(str(event_context or "")[:2500]))
    safe_obs = "\n".join(str(guard.redact_text(str(o)[:350])) for o in observations[:8])

    # 1. AI-first distillation when an LLM client or factory is available.
    if llm_client is not None or llm_client_factory is not None:
        sys_prompt = (
            "You are a Senior SOC Knowledge Engineer recording pure factual institutional knowledge "
            "from a completed security investigation.\n"
            "Rules:\n"
            "1. Record ONLY verified factual observations: which tenant/client, IP, host, account, tool, "
            "index/sourcetype, or schedule was observed and what behavior occurred.\n"
            "2. NEVER include speculative advice, 'Verification Check:' sections, 'If unapproved...' clauses, "
            "'Cross-reference...' instructions, or guessing.\n"
            "3. NEVER mention which SOCLens tools or APIs were invoked (NEVER write 'Corroborated via' "
            "or tool identifiers like splunk_search, local_search_soc_knowledge, s1_list_agents).\n"
            "4. NEVER copy markdown headings like 'Executive Summary' or opaque alert UUIDs into title or body.\n"
            "5. Output ONLY valid JSON: "
            '{"should_save": true, "category": "environment_fact|playbook|escalation_rule|benign_tool|watchlist|takeaway", '
            '"title": "Concise human-readable title (4-10 words)", '
            '"content": "1-3 crisp factual sentences stating only what was observed and which tenant/scope it belongs to.", '
            '"tags": ["3-6 lowercase domain tags without tool names"], "confidence": 0.85}'
        )
        usr_prompt = (
            f"Event Reference: {event_key}\n"
            f"Event Context:\n{safe_context or '(none)'}\n\n"
            f"Investigation Report:\n{safe_answer[:3500]}\n\n"
            f"Telemetry Observations:\n{safe_obs or '(none)'}"
        )
        parsed, used_prov, used_mod = _call_llm_json(
            system_prompt=sys_prompt,
            user_prompt=usr_prompt,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            provider=provider,
            model=model,
        )
        if isinstance(parsed, dict):
            if parsed.get("should_save") is False:
                return None
            ai_title = str(parsed.get("title") or "").strip()
            ai_cat = _normalize_category(parsed.get("category"), default="takeaway")
            ai_content = _CORROBORATED_VIA_RE.sub("", str(parsed.get("content") or "")).strip()
            ai_content = strip_speculative_recommendations(
                ai_content,
                preserve_playbook=(ai_cat in ("playbook", "escalation_rule")),
            )
            if ai_title and ai_content and ai_title.lower() not in _GENERIC_HEADINGS:
                ai_tags = sanitize_knowledge_tags(parsed.get("tags"))
                if not ai_tags:
                    _, ai_tags = _infer_entities_and_domain_tags(f"{ai_title}\n{ai_content}")
                try:
                    conf = max(0.5, min(1.0, float(parsed.get("confidence", 0.85))))
                except (TypeError, ValueError):
                    conf = 0.85
                fp_key = hashlib.sha256(
                    f"{ai_cat}:{ai_title.lower()}:{ai_content[:120].lower()}".encode()
                ).hexdigest()[:24]
                return {
                    "title": ai_title[:120],
                    "content": ai_content[:1200],
                    "category": ai_cat,
                    "tags": ai_tags or [ai_cat],
                    "confidence": conf,
                    "fingerprint_key": fp_key,
                    "ai_generated": True,
                    "provider": used_prov,
                    "model": used_mod,
                }

    # 2. Structured human-readable synthesis fallback (never saves headings or tool-call stubs).
    sentences = _strip_markdown_to_sentences(safe_answer)
    if not sentences:
        return None

    # Filter out generic mock/stub lines when no meaningful substance exists.
    meaningful = [
        s
        for s in sentences
        if s.lower() not in _GENERIC_MOCK_TEXTS and len(s.split()) >= 3
    ]
    if not meaningful:
        return None

    body = " ".join(meaningful[:4]).strip()
    if len(body) > 900:
        body = body[:897].rstrip() + "..."

    combined = f"{body}\n{safe_context}"
    entities, domain_tags = _infer_entities_and_domain_tags(combined)
    category = _infer_category_from_text(combined)
    body = strip_speculative_recommendations(
        body,
        preserve_playbook=(category in ("playbook", "escalation_rule")),
    )
    title = _build_human_title(
        summary_text=body,
        category=category,
        entities=entities,
    )
    if not domain_tags:
        domain_tags = [category]

    fp_key = hashlib.sha256(
        f"{category}:{title.lower()}:{body[:120].lower()}".encode()
    ).hexdigest()[:24]
    return {
        "title": title,
        "content": body,
        "category": category,
        "tags": domain_tags,
        "confidence": 0.82,
        "fingerprint_key": fp_key,
        "ai_generated": False,
        "provider": str(provider or ""),
        "model": str(model or ""),
    }


def draft_lesson_with_ai(
    *,
    note: str,
    disposition: str = "",
    context: str = "",
    category_hint: str = "",
    refinement: str = "",
    previous_draft: Mapping[str, Any] | None = None,
    tenant_fields: Sequence[str] | None = None,
    llm_client: Any = None,
    llm_client_factory: Callable[[], Any] | None = None,
    provider: str | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    """Generate an AI-authored title, category, tags, and human-readable knowledge body.

    Analysts simply tell the AI what is good/benign or bad/risky (plus optional refinement).
    Secrets are redacted before leaving the local process, and the generated draft is scanned
    with ``PromptAndSecretGuard`` before returning for analyst confirmation or adjustment.
    """
    raw_note = str(note or "").strip()
    if not raw_note and not (previous_draft and str(previous_draft.get("content") or "").strip()):
        raise ValueError("Describe what is good, bad, or important to learn first.")

    guard = PromptAndSecretGuard()
    combined_input = "\n".join(
        p
        for p in (
            raw_note,
            str(context or "").strip(),
            str(refinement or "").strip(),
            str((previous_draft or {}).get("title") or "").strip(),
            str((previous_draft or {}).get("content") or "").strip(),
        )
        if p
    )
    input_guard = guard.scan_candidate(combined_input)
    if not input_guard.allowed:
        raise ValueError("; ".join(input_guard.blocked_reasons))

    safe_note = str(guard.redact_text(raw_note))
    safe_ctx = str(guard.redact_text(str(context or "").strip()[:2500]))
    safe_ref = str(guard.redact_text(str(refinement or "").strip()[:600]))
    norm_disp = str(disposition or "").strip().lower()

    disp_label = {
        "good": "GOOD / BENIGN / EXPECTED BASELINE (should usually be treated as authorized/benign when verified under the stated conditions)",
        "bad": "BAD / MALICIOUS / ESCALATE (high-risk pattern or violation that analysts/AI should escalate immediately)",
        "fact": "ENVIRONMENT / INFRASTRUCTURE FACT (telemetry mapping, Splunk index/sourcetype, asset role, or network zone)",
        "playbook": "PLAYBOOK / TRIAGE PROCEDURE (repeatable analyst/AI verification steps)",
    }.get(norm_disp, "UNSPECIFIED (infer from analyst note)")

    prev_block = ""
    if isinstance(previous_draft, Mapping) and previous_draft.get("content"):
        prev_block = (
            f"\nPrevious Draft:\n"
            f"- Title: {guard.redact_text(str(previous_draft.get('title') or ''))}\n"
            f"- Category: {previous_draft.get('category') or ''}\n"
            f"- Tags: {previous_draft.get('tags') or []}\n"
            f"- Body: {guard.redact_text(str(previous_draft.get('content') or ''))}\n"
        )

    sys_prompt = (
        "You are a Senior SOC Knowledge Engineer helping an analyst record pure institutional SOC knowledge.\n"
        "The analyst is telling you what is observed, authorized, or escalated in plain language. Your job is to:\n"
        "1. Write a clear, concise, human-readable Title (4-10 words).\n"
        "2. Choose the single best Category from: environment_fact, benign_tool, escalation_rule, playbook, watchlist, takeaway.\n"
        "3. Generate 3-6 crisp lowercase Tags (entity type, tool/platform, tenant, role like scanner/admin_account/service_account/jump_host/splunk_index). NEVER use SOCLens internal tool names.\n"
        "4. Write a crisp, pure factual Knowledge Body (1-3 sentences) stating only what the entity/pattern is, its exact tenant/host/index/schedule scope, and its confirmed status from the analyst's note.\n"
        "   NEVER add unsolicited 'Verification Check:', 'If unapproved...', or speculative next-step advice unless the analyst explicitly chose playbook.\n"
        "5. Respond ONLY with valid JSON: "
        '{"title": "...", "category": "...", "tags": ["..."], "content": "..."}'
    )
    usr_prompt = (
        f"Analyst Disposition: {disp_label}\n"
        f"Requested Category Hint: {category_hint or 'auto'}\n"
        f"Analyst Note:\n{safe_note or '(see previous draft)'}\n"
        f"{f'Attached Context:{chr(10)}{safe_ctx}{chr(10)}' if safe_ctx else ''}"
        f"{prev_block}"
        f"{f'Analyst Refinement Request: {safe_ref}' if safe_ref else ''}"
    )

    parsed, used_prov, used_mod = _call_llm_json(
        system_prompt=sys_prompt,
        user_prompt=usr_prompt,
        llm_client=llm_client,
        llm_client_factory=llm_client_factory,
        provider=provider,
        model=model,
    )

    used_ai = False
    if isinstance(parsed, dict) and str(parsed.get("content") or "").strip():
        used_ai = True
        title = str(parsed.get("title") or "").strip()[:120]
        content = _CORROBORATED_VIA_RE.sub("", str(parsed.get("content") or "")).strip()[:1500]
        category = _normalize_category(
            parsed.get("category") or category_hint,
            default=_infer_category_from_text(f"{safe_note}\n{content}", norm_disp),
        )
        tags = sanitize_knowledge_tags(parsed.get("tags"), max_tags=8)
        if not title:
            entities, _ = _infer_entities_and_domain_tags(f"{safe_note}\n{content}")
            title = _build_human_title(
                summary_text=content,
                category=category,
                entities=entities,
                disposition=norm_disp,
            )
        if not tags:
            _, tags = _infer_entities_and_domain_tags(f"{title}\n{content}")
    else:
        # Clean deterministic AI-style synthesis when offline or no LLM configured.
        base_text = safe_note or str((previous_draft or {}).get("content") or "")
        if safe_ref:
            base_text = f"{base_text} ({safe_ref})"
        combined = f"{base_text}\n{safe_ctx}".strip()
        entities, tags = _infer_entities_and_domain_tags(combined)
        category = _normalize_category(
            category_hint,
            default=_infer_category_from_text(combined, norm_disp),
        )
        title = _build_human_title(
            summary_text=base_text,
            category=category,
            entities=entities,
            disposition=norm_disp,
        )
        clean_base = base_text.rstrip(".")
        if norm_disp == "good" and "authorized" not in clean_base.lower() and "benign" not in clean_base.lower():
            content = f"{clean_base} (analyst-confirmed authorized baseline)."
        elif norm_disp == "bad" and "escalat" not in clean_base.lower():
            content = f"{clean_base} (analyst-flagged high-risk pattern for escalation)."
        else:
            content = f"{clean_base}."
        if not tags:
            tags = sanitize_knowledge_tags([category, norm_disp] if norm_disp else [category])

    content = strip_speculative_recommendations(
        content,
        preserve_playbook=(norm_disp == "playbook" or category in ("playbook", "escalation_rule")),
    )
    draft_guard = guard.scan_candidate(f"{title}\n{content}")
    if not draft_guard.allowed:
        raise ValueError("; ".join(draft_guard.blocked_reasons))

    clean_title = str(guard.redact_text(title)).strip()
    clean_content = str(guard.redact_text(content)).strip()
    clean_tags = sanitize_knowledge_tags(
        [str(guard.redact_text(t)) for t in tags],
        max_tags=8,
    ) or [category]
    det_tfield, det_tid = extract_tenant_info(f"{safe_note}\n{safe_ctx}\n{clean_content}", tenant_fields)
    det_scope = "tenant" if det_tid else ("global" if category == "playbook" else "unmapped")

    return {
        "draft": {
            "title": clean_title,
            "category": category,
            "tags": clean_tags,
            "content": clean_content,
            "tenant_id": det_tid,
            "tenant_field": det_tfield,
            "tenant_scope": det_scope,
            "disposition": norm_disp or ("good" if category == "benign_tool" else ("bad" if category == "escalation_rule" else "fact")),
            "confidence": 1.0,
            "ai_generated": used_ai,
            "provider": used_prov,
            "model": used_mod,
        },
        "guard": {
            "allowed": draft_guard.allowed,
            "blocked_reasons": list(draft_guard.blocked_reasons),
            "findings": list(draft_guard.findings),
            "redacted_content": draft_guard.redacted_content,
        },
    }


def _classify_asset_role(row: Mapping[str, Any]) -> tuple[str, str] | None:
    """Classify an ES asset, host, or application record into a SOC operational role."""
    blob = " ".join(
        str(row.get(k) or "")
        for k in (
            "nt_host",
            "dns",
            "ip",
            "category",
            "pci_domain",
            "owner",
            "bunit",
            "city",
            "notes",
            "name",
            "applicationName",
            "publisher",
        )
    ).lower()
    if any(h in blob for h in _SCANNER_HINTS):
        return "scanner", "Vulnerability Scanner"
    if any(h in blob for h in _BACKUP_TOOL_HINTS):
        return "backup_tool", "Backup & Recovery Infrastructure"
    if any(h in blob for h in _RMM_AUTOMATION_HINTS):
        return "rmm_automation", "RMM / IT Management Tooling"
    if any(h in blob for h in _JUMP_HOST_HINTS):
        return "jump_host", "Jump Host / Bastion"
    if any(h in blob for h in _PROXY_EGRESS_HINTS):
        return "proxy_egress", "Proxy / NAT / VPN Gateway"
    prio = str(row.get("priority") or "").strip().lower()
    if prio in {"critical", "high"} or any(
        h in blob for h in ("domain controller", "crown_jewel", "vault", "pci", "database", "dc-")
    ):
        return "crown_jewel", "Critical / Crown-Jewel Asset"
    return None


def _classify_identity_role(row: Mapping[str, Any]) -> tuple[str, str] | None:
    """Classify an ES identity or Splunk user into admin vs service account roles."""
    ident = str(
        row.get("identity") or row.get("username") or row.get("email") or row.get("nick") or ""
    ).strip()
    roles_val = row.get("roles")
    roles_blob = " ".join(str(r) for r in roles_val) if isinstance(roles_val, Sequence) and not isinstance(roles_val, (str, bytes)) else str(roles_val or "")
    blob = " ".join(
        [
            ident,
            str(row.get("category") or ""),
            str(row.get("bunit") or ""),
            str(row.get("priority") or ""),
            str(row.get("realname") or ""),
            roles_blob,
        ]
    ).lower()
    if any(h in blob for h in _SERVICE_ACCOUNT_HINTS) or ident.endswith("$"):
        return "service_account", "Service / Automation Account"
    if any(h in blob for h in _ADMIN_HINTS) or str(row.get("priority") or "").strip().lower() == "critical":
        return "admin_account", "Privileged / Admin Account"
    return None


def synthesize_chat_turn_lesson(
    *,
    user_prompt: str,
    answer_markdown: str,
    history: Sequence[Mapping[str, Any]] | None = None,
    attached_context: str = "",
    tenant_fields: Sequence[str] | None = None,
    llm_client: Any = None,
    llm_client_factory: Callable[[], Any] | None = None,
    provider: str | None = None,
    model: str | None = None,
) -> dict[str, Any] | None:
    """Optimistically extract reusable SOC institutional knowledge from a chat turn (even with 0 tools)."""
    raw_user = str(user_prompt or "").strip()
    raw_answer = str(answer_markdown or "").strip()
    if not raw_user or len(raw_user) < 12 or raw_user.startswith("/"):
        return None
    if raw_user.lower() in _GENERIC_MOCK_TEXTS or raw_answer.lower() in _GENERIC_MOCK_TEXTS:
        return None

    guard = PromptAndSecretGuard()
    combined_input = f"{raw_user}\n{raw_answer}\n{attached_context[:1000]}"
    if not guard.scan_candidate(combined_input).allowed:
        return None

    t_field, t_val = extract_tenant_info(combined_input, tenant_fields)
    low_u = raw_user.lower()
    low_all = combined_input.lower()
    has_role_or_fp_signal = any(
        h in low_all
        for h in (
            *_SCANNER_HINTS,
            *_RMM_AUTOMATION_HINTS,
            *_BACKUP_TOOL_HINTS,
            *_JUMP_HOST_HINTS,
            *_PROXY_EGRESS_HINTS,
            *_SERVICE_ACCOUNT_HINTS,
            "admin",
            "domain admin",
            "service account",
            "false positive",
            "benign",
            "authorized",
            "approved",
            "escalate",
            "maintenance window",
        )
    )
    has_schedule = bool(_SCHEDULE_TIME_TEXT_RE.search(combined_input))
    has_declarative = bool(_DECLARATIVE_CHAT_LEARN_RE.search(raw_user))
    has_tenant = bool(t_field and t_val)

    # Gate casual Q&A or generic lookups with no institutional assertion/discovery.
    if not (has_declarative or (has_tenant and (has_role_or_fp_signal or has_schedule)) or (has_role_or_fp_signal and has_schedule)):
        return None

    safe_user = str(guard.redact_text(raw_user))[:1200]
    safe_answer = str(guard.redact_text(raw_answer))[:2000]
    safe_ctx = str(guard.redact_text(attached_context))[:1000]

    if llm_client is not None or llm_client_factory is not None:
        hist_snip = ""
        if history:
            parts = [
                f"{str(m.get('role') or 'user')}: {str(guard.redact_text(str(m.get('content') or '')))[:240]}"
                for m in list(history)[-4:]
                if isinstance(m, Mapping) and m.get("content")
            ]
            if parts:
                hist_snip = "Recent Context:\n" + "\n".join(parts) + "\n\n"
        tenant_note = f"{t_field}={t_val}" if t_field and t_val else "none detected"
        sys_prompt = (
            "You are a SOC Institutional Knowledge Extractor watching an analyst chat turn.\n"
            "Extract pure factual institutional knowledge ONLY if the turn reveals or confirms a real SOC fact "
            "(such as which account is an admin at a tenant like tenant=ACME / cust_id=1042, a recurring scanner/backup/RMM schedule, "
            "an authorized tool baseline, or an observed host/IP role).\n"
            "If the turn is purely a temporary question with no settled fact or baseline, return {\"should_save\": false}.\n"
            "NEVER add speculative 'Verification Check:', 'If unapproved...', or next-step advice. NEVER cite internal tool names or index=*.\n"
            'Respond ONLY with JSON: {"should_save": true|false, "title": "...", '
            '"category": "environment_fact|benign_tool|escalation_rule|playbook|takeaway", '
            '"tags": ["..."], "content": "...", "confidence": 0.85}'
        )
        usr_prompt = (
            f"Detected Tenant Key: {tenant_note}\n"
            f"{hist_snip}"
            f"Analyst Message:\n{safe_user}\n\n"
            f"Assistant Reply:\n{safe_answer}\n\n"
            f"Attached Context:\n{safe_ctx or '(none)'}"
        )
        parsed, used_prov, used_mod = _call_llm_json(
            system_prompt=sys_prompt,
            user_prompt=usr_prompt,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            provider=provider,
            model=model,
        )
        if isinstance(parsed, dict):
            if parsed.get("should_save") is False:
                return None
            ai_title = str(parsed.get("title") or "").strip()
            ai_cat = _normalize_category(parsed.get("category"), default="environment_fact")
            ai_content = _CORROBORATED_VIA_RE.sub("", str(parsed.get("content") or "")).strip()
            ai_content = strip_speculative_recommendations(
                ai_content,
                preserve_playbook=(ai_cat in ("playbook", "escalation_rule")),
            )
            if ai_title and ai_content and ai_title.lower() not in _GENERIC_HEADINGS:
                extra_tags = [t_field.lower(), f"{t_field.lower()}_{t_val.lower()}"] if (t_field and t_val) else []
                ai_tags = sanitize_knowledge_tags([*(parsed.get("tags") or []), *extra_tags])
                try:
                    conf = max(0.65, min(0.98, float(parsed.get("confidence", 0.84))))
                except (TypeError, ValueError):
                    conf = 0.84
                fp_key = hashlib.sha256(f"chat:{ai_cat}:{ai_title.lower()}:{t_val.lower()}".encode()).hexdigest()[:24]
                return {
                    "title": ai_title[:120],
                    "content": ai_content[:1200],
                    "category": ai_cat,
                    "tags": ai_tags or [ai_cat],
                    "confidence": conf,
                    "fingerprint_key": fp_key,
                    "ai_generated": True,
                    "provider": used_prov,
                    "model": used_mod,
                }

    # Structured heuristic fallback only when the analyst clearly asserted a baseline/role/schedule fact
    # (never save bare questions like "Is user X an admin?").
    if raw_user.endswith("?") and not has_declarative:
        return None

    clean_fact = re.sub(r"^(?:by the way|btw|fyi|remember(?: that)?|note(?: that)?)[,:]?\s+", "", safe_user, flags=re.IGNORECASE).strip()
    if len(clean_fact) < 12:
        return None
    entities, d_tags = _infer_entities_and_domain_tags(f"{clean_fact}\n{t_field}={t_val}")
    if t_field and t_val:
        d_tags = sanitize_knowledge_tags([*d_tags, t_field.lower(), t_val.lower(), f"{t_field.lower()}_{t_val.lower()}"])
    category = _infer_category_from_text(clean_fact)
    if "admin" in low_u and category == "environment_fact":
        category = "environment_fact"
    title = _build_human_title(summary_text=clean_fact, category=category, entities=entities)
    if t_field and t_val and t_val.lower() not in title.lower():
        title = f"{t_field} {t_val}: {title}"[:95]
    fp_key = hashlib.sha256(f"chat:{category}:{title.lower()}".encode()).hexdigest()[:24]
    return {
        "title": title,
        "content": clean_fact.rstrip(".") + ".",
        "category": category,
        "tags": d_tags or [category],
        "tenant_id": t_val if (t_field and t_val) else "",
        "tenant_field": t_field if (t_field and t_val) else "",
        "confidence": 0.82,
        "fingerprint_key": fp_key,
        "ai_generated": False,
        "provider": str(provider or ""),
        "model": str(model or ""),
    }
