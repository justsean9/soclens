"""Bot Framework / Copilot Studio activity, OAuthCard, stream, and harness entity parsers."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any


def extract_oauth_card(activity: Mapping[str, Any]) -> dict[str, Any] | None:
    """Extract normalized Bot Framework OAuthCard fields from an activity, if present."""
    attachments = activity.get("attachments")
    if not isinstance(attachments, list):
        return None
    for att in attachments:
        if not isinstance(att, Mapping):
            continue
        ctype = str(att.get("contentType") or "").strip().lower()
        if ctype != "application/vnd.microsoft.card.oauth":
            continue
        content = att.get("content")
        if not isinstance(content, Mapping):
            continue
        raw_ex = content.get("tokenExchangeResource")
        ex_map = raw_ex if isinstance(raw_ex, Mapping) else {}
        raw_post = content.get("tokenPostResource")
        post_map = raw_post if isinstance(raw_post, Mapping) else {}
        signin_url = ""
        buttons = content.get("buttons")
        if isinstance(buttons, list):
            for btn in buttons:
                if not isinstance(btn, Mapping):
                    continue
                btype = str(btn.get("type") or "").strip().lower()
                bval = str(btn.get("value") or "").strip()
                if bval and btype in ("signin", "openurl", ""):
                    signin_url = bval
                    break
        return {
            "connection_name": str(content.get("connectionName") or "").strip(),
            "text": str(content.get("text") or "").strip(),
            "token_exchange_id": str(ex_map.get("id") or "").strip(),
            "token_exchange_uri": str(ex_map.get("uri") or "").strip(),
            "token_exchange_provider_id": str(ex_map.get("providerId") or "").strip(),
            "sas_url": str(post_map.get("sasUrl") or "").strip(),
            "signin_url": signin_url,
        }
    return None


def _extract_adaptive_card_text(card: Mapping[str, Any]) -> list[str]:
    """Recursively collect readable text from an Adaptive Card body."""
    lines: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, Mapping):
            text = node.get("text")
            if isinstance(text, str) and text.strip():
                lines.append(text.strip())
            title = node.get("title")
            if isinstance(title, str) and title.strip() and node.get("type") != "Action.OpenUrl":
                lines.append(title.strip())
            facts = node.get("facts")
            if isinstance(facts, list):
                for fact in facts:
                    if isinstance(fact, Mapping):
                        ft = str(fact.get("title") or "").strip()
                        fv = str(fact.get("value") or "").strip()
                        if ft and fv:
                            lines.append(f"- **{ft}**: {fv}")
                        elif fv:
                            lines.append(f"- {fv}")
            for key in ("body", "items", "columns"):
                children = node.get(key)
                if isinstance(children, list):
                    for child in children:
                        _walk(child)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(card)
    return lines


def extract_activity_text(activity: Mapping[str, Any]) -> str:
    """Render a Bot Framework / Copilot Studio activity (text + Adaptive Cards + citations)."""
    parts: list[str] = []
    text = activity.get("text")
    if isinstance(text, str) and text.strip():
        parts.append(text.strip())

    attachments = activity.get("attachments")
    if isinstance(attachments, list):
        for att in attachments:
            if not isinstance(att, Mapping):
                continue
            ctype = str(att.get("contentType") or "").lower()
            if ctype == "application/vnd.microsoft.card.oauth":
                continue
            content = att.get("content")
            if ("adaptive" in ctype or (isinstance(content, Mapping) and str(content.get("type") or "").lower() == "adaptivecard")) and isinstance(content, Mapping):
                card_lines = _extract_adaptive_card_text(content)
                if card_lines:
                    parts.append("\n".join(card_lines))
            elif isinstance(content, Mapping):
                for key in ("title", "subtitle", "text"):
                    val = content.get(key)
                    if isinstance(val, str) and val.strip():
                        parts.append(val.strip())

    entities = activity.get("entities")
    citations: list[str] = []
    if isinstance(entities, list):
        for ent in entities:
            if not isinstance(ent, Mapping):
                continue
            url = ent.get("url") or ent.get("@id")
            name = ent.get("name") or ent.get("title")
            if isinstance(url, str) and url.startswith(("http://", "https://")):
                label = str(name).strip() if name else url
                citations.append(f"- [{label}]({url})")
    if citations:
        parts.append("\nSources:\n" + "\n".join(dict.fromkeys(citations)))

    return "\n\n".join(p for p in parts if p).strip()


def extract_m365_reply_text(payload: Mapping[str, Any]) -> str:
    """Extract assistant response text and citations from an M365 Copilot Chat API response."""
    # Direct message response or conversation object with messages[]
    text_candidates: list[str] = []
    citations: list[str] = []

    def _collect_attributions(obj: Mapping[str, Any]) -> None:
        attrs = obj.get("attributions")
        if isinstance(attrs, list):
            for attr in attrs:
                if not isinstance(attr, Mapping):
                    continue
                url = attr.get("seeMoreWebUrl") or attr.get("url")
                title = (
                    (attr.get("providerDisplayName") or "")
                    if not attr.get("title")
                    else attr.get("title")
                )
                if isinstance(url, str) and url.startswith(("http://", "https://")):
                    label = str(title).strip() or url
                    citations.append(f"- [{label}]({url})")

    messages = payload.get("messages")
    if isinstance(messages, list) and messages:
        # Grab the latest non-user / response message
        for msg in reversed(messages):
            if not isinstance(msg, Mapping):
                continue
            odata_type = str(msg.get("@odata.type") or "").lower()
            author = str(msg.get("author") or msg.get("role") or "").lower()
            if "requestmessage" in odata_type or author == "user":
                continue
            msg_text = msg.get("text") or msg.get("content")
            if isinstance(msg_text, str) and msg_text.strip():
                text_candidates.append(msg_text.strip())
                _collect_attributions(msg)
                break
    else:
        for key in ("text", "content"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                text_candidates.append(val.strip())
                break
        if not text_candidates and isinstance(payload.get("message"), Mapping):
            inner = payload["message"]
            val = inner.get("text") or inner.get("content")
            if isinstance(val, str) and val.strip():
                text_candidates.append(val.strip())
            _collect_attributions(inner)
        _collect_attributions(payload)

    body = "\n\n".join(text_candidates).strip()
    if citations:
        deduped = "\n".join(dict.fromkeys(citations))
        body = f"{body}\n\nSources:\n{deduped}".strip()
    return body


_CP_THINK_BLOCK_RE = re.compile(r"<think(?:\s+[^>]*)?>.*?</think>", re.IGNORECASE | re.DOTALL)
_CP_THINK_UNCLOSED_RE = re.compile(r"<think(?:\s+[^>]*)?>.*", re.IGNORECASE | re.DOTALL)
_CP_TRANSITIONAL_START_RE = re.compile(
    r"^\s*(?:"
    r"now\s+(?:the\s+|for\s+|let(?:'s|\s+me)\s+|i(?:'ll|\s+will)\s+|we(?:'ll|\s+will)\s+|"
    r"checking\b|searching\b|querying\b|looking\b|pulling\b|fetching\b|running\b|reviewing\b|inspecting\b|extracting\b|"
    r"to\s+(?:check|search|query|inspect|pull|fetch)\b)"
    r"|next(?:\s*,|\s+let(?:'s|\s+me)|\s+i(?:'ll|\s+will)|\s+checking|\s+searching|\s+querying)"
    r"|moving\s+on\s+to\b"
    r"|let(?:'s|\s+me)\s+(?:now\s+)?(?:search|query|check|inspect|look\s+up|pull|fetch|verify|corroborate|extract|review)\b"
    r"|i(?:'ll|'m\s+going\s+to|\s+will)\s+(?:now\s+)?(?:search|query|check|inspect|look\s+up|pull|fetch|extract)\b"
    r"|(?:searching|querying|checking|fetching|pulling|extracting)\s+(?:the\s+|for\s+)?"
    r"(?:splunk|notables?|risk\s+events?|sentinelone|s1|recorded\s+future|rf|logs?|alerts?|events?|extraction|iocs?|hosts?|endpoints?)\b"
    r")",
    re.IGNORECASE,
)
_CP_RECOMMENDATION_HDR_RE = re.compile(
    r"\b(?:recommended\s+next\s+steps|next\s+steps\s+for|remediation\s+steps)\b",
    re.IGNORECASE,
)
_CP_SANDBOX_SELF_TALK_RE = re.compile(
    r"^\s*(?:"
    r"(?:write|writing|save|saving|create|creating|put|putting)\s+(?:the\s+|a\s+|an\s+)?"
    r"(?:python\s+|bash\s+|shell\s+|helper\s+|parser\s+)?(?:script|code|snippet|file)\b"
    r"|(?:run|running|execute|executing)\s+(?:the\s+|a\s+|an\s+)?(?:python|bash|shell|script|code|command)\b"
    r"|(?:let(?:'s|\s+me)|i(?:'ll|'m\s+going\s+to|\s+will))\s+(?:write|save|create|run|execute|parse|use\s+python)\b"
    r"|command\s+failed\b"
    r"|bash:\s*line\s+\d+"
    r"|traceback\s*\(most\s+recent\s+call\s+last\):"
    r"|(?:syntax|indentation|name|type|value|key|file)error:"
    r")",
    re.IGNORECASE,
)
_CP_STRUCTURED_FINAL_RE = re.compile(
    r"(?:^\s*#{1,4}\s+\S|\bVERDICT\s*:)",
    re.IGNORECASE | re.MULTILINE,
)


def needs_thinking_step_separator(prev: str, nxt: str) -> bool:
    """Return True when two discrete reasoning chunks need a newline boundary."""
    if (
        not prev
        or not nxt
        or prev.endswith(("\n", " ", "\t"))
        or nxt.startswith(("\n", " ", "\t"))
    ):
        return False
    if nxt.lstrip().startswith(("Step ", "Copilot ", "Reasoning:", "[")):
        return True
    prev_s = prev.strip()
    if len(prev_s) >= 8 and prev_s[-1] in ".!?…)]":
        return True
    nxt_s = nxt.strip()
    return bool(len(nxt_s) >= 14 and " " in nxt_s and nxt_s[0].isupper() and prev[-1].islower())


def _split_think_tags(text: str) -> tuple[str, str]:
    """Split ``<think>...</think>`` sections from ``text`` into ``(visible, thinking)``."""
    if not text or "<think" not in text.lower():
        return text, ""
    thoughts: list[str] = []

    def _collect(match: re.Match[str]) -> str:
        inner = match.group(0)
        start_gt = inner.find(">")
        end_lt = inner.lower().rfind("</think>")
        if start_gt != -1 and end_lt > start_gt:
            body = inner[start_gt + 1 : end_lt].strip()
            if body:
                thoughts.append(body)
        return ""

    visible = _CP_THINK_BLOCK_RE.sub(_collect, text)
    if "<think" in visible.lower():
        m_unclosed = _CP_THINK_UNCLOSED_RE.search(visible)
        if m_unclosed is not None:
            raw_tail = m_unclosed.group(0)
            gt_idx = raw_tail.find(">")
            if gt_idx != -1:
                body = raw_tail[gt_idx + 1 :].strip()
                if body:
                    thoughts.append(body)
            visible = visible[: m_unclosed.start()]

    if thoughts:
        visible = visible.lstrip("\r\n")
    return visible.strip(), "\n".join(thoughts).strip()


class _StreamThinkSplitter:
    """Streaming filter separating ``<think>...</think>`` chunks cleanly without leaking to content."""

    _OPEN_TAG = "<think>"
    _CLOSE_TAG = "</think>"

    def __init__(self) -> None:
        self._in_think = False
        self._buf = ""

    def feed(self, chunk: str) -> tuple[str, str]:
        if not chunk:
            return "", ""
        if not self._in_think and not self._buf and "<" not in chunk:
            return chunk, ""
        vis_parts: list[str] = []
        think_parts: list[str] = []
        data = self._buf + chunk
        self._buf = ""
        i = 0
        n = len(data)
        while i < n:
            target = self._CLOSE_TAG if self._in_think else self._OPEN_TAG
            lt_idx = data.find("<", i)
            if lt_idx == -1:
                seg = data[i:]
                (think_parts if self._in_think else vis_parts).append(seg)
                break
            if lt_idx > i:
                seg = data[i:lt_idx]
                (think_parts if self._in_think else vis_parts).append(seg)
            rem = data[lt_idx:]
            rem_low = rem.lower()
            if rem_low.startswith(target):
                self._in_think = not self._in_think
                i = lt_idx + len(target)
                continue
            if len(rem) < len(target) and target.startswith(rem_low):
                self._buf = rem
                break
            (think_parts if self._in_think else vis_parts).append("<")
            i = lt_idx + 1
        return "".join(vis_parts), "".join(think_parts)

    def flush(self) -> tuple[str, str]:
        if not self._buf:
            return "", ""
        rem = self._buf
        self._buf = ""
        return ("", rem) if self._in_think else (rem, "")


def _extract_activity_stream_meta(activity: Mapping[str, Any]) -> tuple[str, str, int | None]:
    """Extract normalized ``(stream_type, stream_id, stream_sequence)`` from channelData or streaminfo entity."""
    raw_cd = activity.get("channelData")
    cd: Mapping[str, Any] = raw_cd if isinstance(raw_cd, Mapping) else {}
    stream_type = str(cd.get("streamType") or "").strip().lower()
    stream_id = str(cd.get("streamId") or "").strip()
    raw_seq = cd.get("streamSequence")

    entities = activity.get("entities")
    if isinstance(entities, list):
        for ent in entities:
            if not isinstance(ent, Mapping):
                continue
            if str(ent.get("type") or "").strip().lower() != "streaminfo":
                continue
            if not stream_type:
                stream_type = str(ent.get("streamType") or "").strip().lower()
            if not stream_id:
                stream_id = str(ent.get("streamId") or "").strip()
            if raw_seq is None:
                raw_seq = ent.get("streamSequence")

    seq_num: int | None = None
    if raw_seq is not None:
        try:
            seq_num = int(raw_seq)
        except (TypeError, ValueError):
            seq_num = None
    return stream_type, stream_id, seq_num


def _extract_trace_thinking_text(activity: Mapping[str, Any]) -> tuple[str, str]:
    """Extract readable thinking label and DynamicPlan state (``in_progress``/``finished``/``''``)."""
    act_name = str(activity.get("name") or "").strip()
    low_name = act_name.lower()
    plan_state = ""
    if low_name in (
        "dynamicplanreceived",
        "dynamicplansteptriggered",
        "dynamicplanstepbindupdate",
    ):
        plan_state = "in_progress"
    elif low_name in ("dynamicplanstepfinished", "dynamicplanfinished"):
        plan_state = "finished"

    val = activity.get("value")
    detail = ""
    if isinstance(val, Mapping):
        thought = str(val.get("thought") or "").strip()
        task_id = str(val.get("taskDialogId") or val.get("stepId") or "").strip()
        steps = val.get("steps")
        if thought:
            detail = thought
        elif task_id:
            detail = f"{act_name or 'Step'}: {task_id}"
        elif isinstance(steps, list) and steps:
            step_names = [
                str(s.get("taskDialogId") or s.get("name") or s)
                if isinstance(s, Mapping)
                else str(s)
                for s in steps[:5]
            ]
            clean_steps = [s.strip() for s in step_names if s and s.strip()]
            if clean_steps:
                detail = "Copilot Plan: " + " -> ".join(clean_steps)

    label = (
        detail
        or str(activity.get("label") or "").strip()
        or act_name
        or extract_activity_text(activity)
    )
    return label.strip(), plan_state


def _extract_harness_entities(
    activity: Mapping[str, Any],
    *,
    stream_type: str = "",
    rendered_text: str = "",
) -> tuple[list[str], list[tuple[str, str, str]], bool]:
    """Extract Copilot Studio / GitHub Copilot harness ``thought`` and ``toolCall`` entities.

    Returns ``(thought_texts, tool_events[(id, name, state)], is_thought_only)`` where
    ``state`` is ``'active'`` or ``'done'``.
    """
    entities = activity.get("entities")
    if not isinstance(entities, list) or not entities:
        return [], [], False
    thought_texts: list[str] = []
    tool_events: list[tuple[str, str, str]] = []
    for ent in entities:
        if not isinstance(ent, Mapping):
            continue
        etype = str(ent.get("type") or "").strip().lower()
        if not etype:
            continue
        if etype == "thought":
            t_val = (
                ent.get("text")
                or ent.get("thought")
                or ent.get("content")
                or (ent.get("properties", {}).get("thought") if isinstance(ent.get("properties"), Mapping) else "")
            )
            t_str = str(t_val or "").strip()
            if t_str:
                thought_texts.append(t_str)
        elif etype in ("toolcall", "tool_call"):
            tc_id = str(ent.get("id") or ent.get("callId") or ent.get("toolCallId") or "").strip()
            tc_name = str(
                ent.get("name") or ent.get("toolName") or ent.get("functionName") or "tool"
            ).strip()
            raw_status = str(ent.get("status") or ent.get("state") or "").strip().lower()
            has_output = ent.get("result") is not None or ent.get("output") is not None
            if raw_status in (
                "completed",
                "complete",
                "finished",
                "done",
                "succeeded",
                "failed",
                "error",
                "cancelled",
                "canceled",
            ) or (not raw_status and has_output):
                tc_state = "done"
            else:
                tc_state = "active"
            tool_events.append((tc_id or tc_name, tc_name, tc_state))

    clean_rendered = (rendered_text or "").strip()
    is_thought_only = bool(
        thought_texts
        and stream_type != "final"
        and (not clean_rendered or clean_rendered in thought_texts)
    )
    return thought_texts, tool_events, is_thought_only


def is_transitional_copilot_text(text: str) -> bool:
    """Return True when a short Copilot message is clearly mid-step or sandbox narration rather than a finished answer."""
    stripped = (text or "").strip()
    if not stripped or len(stripped) > 450:
        return False
    low = stripped.lower()
    if "<tool_call" in low or '"arguments"' in low:
        return False
    if _CP_RECOMMENDATION_HDR_RE.search(stripped) or _CP_STRUCTURED_FINAL_RE.search(stripped):
        return False
    first_line = stripped.splitlines()[0].strip()
    if _CP_TRANSITIONAL_START_RE.search(first_line) or _CP_SANDBOX_SELF_TALK_RE.search(first_line):
        return True
    last_line = stripped.splitlines()[-1].strip()
    if last_line != first_line and (
        _CP_TRANSITIONAL_START_RE.search(last_line) or _CP_SANDBOX_SELF_TALK_RE.search(last_line)
    ):
        return True
    if len(stripped) <= 200 and stripped.endswith(("...", "…", ":")):
        return True
    return False


_is_transitional_copilot_text = is_transitional_copilot_text
