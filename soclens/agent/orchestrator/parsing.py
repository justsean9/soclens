"""Tool-call tag/JSON extraction, stream tag filters, secret redaction, and stop-event helpers."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from datetime import UTC, datetime
from typing import Any

from soclens.agent.audit import redact_sensitive_data
from soclens.agent.policy import DEFAULT_MAX_SAME_TOOL_FAILURES
from soclens.copilot_runtime import is_transitional_copilot_text, needs_thinking_step_separator

logger = logging.getLogger("soclens.agent.orchestrator")

_MAX_EVENT_CONTEXT_CHARS: int = 32_000
_MAX_LOCAL_DB_CONTEXT_CHARS: int = 6_000
_MAX_TOOL_RESULT_LLM_CHARS: int = 12_000
_IDENTICAL_RESULT_STUB_MIN_CHARS: int = 512
_MAX_MALFORMED_JSON_RETRIES: int = 2
_MAX_COPILOT_CONTINUATIONS: int = 2
_MAX_SAME_TOOL_FAILURES: int = DEFAULT_MAX_SAME_TOOL_FAILURES

_OPEN_TOOL_CALL_RE = re.compile(r"<tool_call\b[^>]*>", re.IGNORECASE)
_CLOSE_TOOL_CALL_RE = re.compile(r"</tool_call\b[^>]*>", re.IGNORECASE)
_ANY_TOOL_CALL_TAG_RE = re.compile(r"</?tool_call\b[^>]*>", re.IGNORECASE)
_OPEN_FENCE_RE = re.compile(r"```(?:json)?\s*", re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.IGNORECASE | re.DOTALL)
_FENCED_TOOL_JSON_RE = re.compile(
    r"```(?:json)?\s*([\[{].*?[\]}])\s*```",
    re.IGNORECASE | re.DOTALL,
)
_INCOMPLETE_SEARCH_LINE_RE = re.compile(
    r"^\s*(?:"
    r"now\s+(?:the\s+|for\s+|let(?:'s|\s+me)\s+|i(?:'ll|\s+will)\s+|we(?:'ll|\s+will)\s+|"
    r"checking\b|searching\b|querying\b|looking\b|pulling\b|fetching\b|running\b|reviewing\b|inspecting\b|extracting\b|"
    r"to\s+(?:check|search|query|inspect|pull|fetch)\b)"
    r"|next(?:\s*,)?\s+(?:let(?:'s|\s+me)\s+|i(?:'ll|\s+will)\s+|checking\b|searching\b|querying\b|pulling\b)"
    r"|moving\s+on\s+to\b"
    r"|let(?:'s|\s+me)\s+(?:now\s+)?(?:search|query|check|inspect|look\s+up|pull|fetch|extract)\b"
    r"|(?:searching|querying|checking|fetching|pulling)\s+(?:the\s+|for\s+)?"
    r"(?:splunk|notables?|risk\s+events?|sentinelone|recorded\s+future|logs?|alerts?|events?|extraction|iocs?|hosts?)\b"
    r")",
    re.IGNORECASE,
)
_UNTRUSTED_CLOSE_RE = re.compile(
    r"</\s*untrusted_event_context(?:\s*/?>)?",
    re.IGNORECASE,
)
_LOCAL_DB_OPEN_RE = re.compile(
    r"<\s*local_db_context(?:\b[^>]*>|(?=\s|$))",
    re.IGNORECASE,
)
_LOCAL_DB_CLOSE_RE = re.compile(
    r"</\s*local_db_context(?:\s*/?>)?",
    re.IGNORECASE,
)
_SOC_KNOWLEDGE_OPEN_RE = re.compile(
    r"<\s*soc_knowledge_snapshot(?:\b[^>]*>|(?=\s|$))",
    re.IGNORECASE,
)
_SOC_KNOWLEDGE_CLOSE_RE = re.compile(
    r"</\s*soc_knowledge_snapshot(?:\s*/?>)?",
    re.IGNORECASE,
)
_TOOL_RESULT_CLOSE_RE = re.compile(
    r"</\s*tool_result(?:\s*/?>)?",
    re.IGNORECASE,
)
_PRECHECK_CIDR_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)/(?:3[0-2]|[12]?\d)\b"
)
_PRECHECK_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_PRECHECK_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_PRECHECK_HASH_RE = re.compile(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
_PRECHECK_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24})\b"
)
_PRECHECK_KEYWORD_RE = re.compile(r"[A-Za-z0-9_.-]{4,}")


def _now_utc_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _hash_signature(tool_name: str, arguments: Any) -> tuple[str, str]:
    if isinstance(arguments, Mapping):
        canonical = json.dumps(
            dict(arguments),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        )
    else:
        canonical = json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str)
    return (tool_name, _hash_text(canonical))


def _truncate_for_llm(text: str, limit: int = _MAX_TOOL_RESULT_LLM_CHARS) -> str:
    if len(text) <= limit:
        return text
    dropped = len(text) - limit
    return f"{text[:limit]}\n... [truncated {dropped} chars]"


def _detect_repeating_cycle(
    history: Sequence[tuple[tuple[str, str], str]],
    *,
    min_laps: int = 2,
) -> bool:
    """Detect period-2..4 repeating (signature, result_hash) cycles."""
    eff_laps = max(2, min_laps)
    for period in (2, 3, 4):
        window = period * eff_laps
        if len(history) < window:
            continue
        tail = history[-window:]
        pattern = tail[:period]
        if all(tail[idx] == pattern[idx % period] for idx in range(window)):
            return True
    return False


def _extract_payload_calls(
    payload: Any,
    *,
    turn_idx: int,
    parsed_calls: list[dict[str, Any]],
    parse_errors: list[str],
) -> None:
    """Validate decoded JSON payload from a <tool_call> block and append parsed calls."""
    items = payload if isinstance(payload, list) else [payload]
    for item in items:
        if not isinstance(item, Mapping):
            parse_errors.append("Expected JSON object inside <tool_call>.")
            continue
        name = str(item.get("name") or item.get("tool") or "").strip()
        if not name:
            parse_errors.append("Missing 'name' field in <tool_call>.")
            continue
        if "arguments" in item:
            raw_args = item.get("arguments")
        elif "args" in item:
            raw_args = item.get("args")
        else:
            raw_args = {}

        args: Any
        if raw_args is None:
            args = {}
        elif isinstance(raw_args, Mapping):
            args = dict(raw_args)
        elif isinstance(raw_args, str):
            stripped = raw_args.strip()
            if not stripped:
                args = {}
            else:
                try:
                    args = json.loads(stripped)
                except ValueError as exc:
                    parse_errors.append(
                        f"Invalid JSON arguments in <tool_call> for '{name}': {exc}"
                    )
                    continue
        else:
            args = raw_args

        parsed_calls.append(
            {
                "id": f"tag_{turn_idx}_{len(parsed_calls) + 1}",
                "name": name,
                "arguments": args,
                "source": "tag",
            }
        )


def _skip_ws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos].isspace():
        pos += 1
    return pos


def _try_decode_tool_call_json_block(content: str, cursor: int) -> tuple[bool, Any, int]:
    """Try JSON-string-aware decoding of a <tool_call> block starting right after '>'."""
    p = _skip_ws(content, cursor)
    fenced = False
    fence_m = _OPEN_FENCE_RE.match(content, p)
    if fence_m is not None:
        fenced = True
        p = _skip_ws(content, fence_m.end())

    if p >= len(content) or content[p] not in ("{", "["):
        return False, None, cursor

    try:
        payload, json_end = json.JSONDecoder().raw_decode(content, p)
    except ValueError:
        return False, None, cursor

    after = _skip_ws(content, json_end)
    if fenced:
        if not content.startswith("```", after):
            return False, None, cursor
        after = _skip_ws(content, after + 3)

    close_m = _CLOSE_TOOL_CALL_RE.match(content, after)
    if close_m is None:
        return False, None, cursor

    return True, payload, close_m.end()


def _scan_and_extract_tag_blocks(
    content: str,
    *,
    turn_idx: int,
    parsed_calls: list[dict[str, Any]],
    parse_errors: list[str],
) -> str:
    """Scan <tool_call>...</tool_call> blocks (nested & JSON-string safe) and strip them."""
    spans: list[tuple[int, int]] = []
    pos = 0
    n = len(content)
    while pos < n:
        open_m = _OPEN_TOOL_CALL_RE.search(content, pos)
        if open_m is None:
            break
        block_start = open_m.start()
        cursor = open_m.end()

        decoded_ok, payload, block_end = _try_decode_tool_call_json_block(content, cursor)
        if decoded_ok:
            _extract_payload_calls(
                payload,
                turn_idx=turn_idx,
                parsed_calls=parsed_calls,
                parse_errors=parse_errors,
            )
            spans.append((block_start, block_end))
            pos = block_end
            continue

        depth = 1
        scan_pos = cursor
        inner_end = n
        block_end = n
        while scan_pos < n and depth > 0:
            tag_m = _ANY_TOOL_CALL_TAG_RE.search(content, scan_pos)
            if tag_m is None:
                break
            if tag_m.group(0).startswith("</"):
                depth -= 1
                if depth == 0:
                    inner_end = tag_m.start()
                    block_end = tag_m.end()
                    break
                scan_pos = tag_m.end()
            else:
                inner_ok, _, inner_block_end = _try_decode_tool_call_json_block(
                    content, tag_m.end()
                )
                if inner_ok:
                    scan_pos = inner_block_end
                else:
                    depth += 1
                    scan_pos = tag_m.end()

        inner_raw = content[cursor:inner_end]
        if _OPEN_TOOL_CALL_RE.search(inner_raw):
            before_calls = len(parsed_calls)
            before_errs = len(parse_errors)
            _scan_and_extract_tag_blocks(
                inner_raw,
                turn_idx=turn_idx,
                parsed_calls=parsed_calls,
                parse_errors=parse_errors,
            )
            if len(parsed_calls) == before_calls and len(parse_errors) == before_errs:
                parse_errors.append("Empty <tool_call> block.")
        else:
            inner = inner_raw.strip()
            fence_match = _CODE_FENCE_RE.match(inner)
            if fence_match:
                inner = fence_match.group(1).strip()
            if not inner:
                parse_errors.append("Empty <tool_call> block.")
            else:
                try:
                    payload = json.loads(inner)
                except ValueError as exc:
                    parse_errors.append(f"Invalid JSON in <tool_call>: {exc}")
                else:
                    _extract_payload_calls(
                        payload,
                        turn_idx=turn_idx,
                        parsed_calls=parsed_calls,
                        parse_errors=parse_errors,
                    )

        spans.append((block_start, block_end))
        pos = block_end

    if not spans:
        return _ANY_TOOL_CALL_TAG_RE.sub("", content).strip()

    parts: list[str] = []
    last = 0
    for s_start, s_end in spans:
        if s_start > last:
            parts.append(content[last:s_start])
        last = s_end
    if last < n:
        parts.append(content[last:])
    stripped = "".join(parts)
    return _ANY_TOOL_CALL_TAG_RE.sub("", stripped).strip()


def _extract_fenced_tool_calls(
    content: str,
    *,
    turn_idx: int,
    allowed_tool_names: AbstractSet[str],
    parsed_calls: list[dict[str, Any]],
) -> str:
    """Recover untagged ```json tool calls matching permitted tool names cleanly."""
    if not content or not allowed_tool_names or "{" not in content:
        return content

    consumed_spans: list[tuple[int, int]] = []
    for match in _FENCED_TOOL_JSON_RE.finditer(content):
        try:
            payload = json.loads(match.group(1))
        except ValueError:
            continue
        items = payload if isinstance(payload, list) else [payload]
        if not items or not all(isinstance(it, Mapping) for it in items):
            continue
        candidate_calls: list[dict[str, Any]] = []
        valid_block = True
        for item in items:
            name = str(item.get("name") or item.get("tool") or "").strip()
            if not name or name not in allowed_tool_names:
                valid_block = False
                break
            if "arguments" in item:
                raw_args = item.get("arguments")
            elif "args" in item:
                raw_args = item.get("args")
            else:
                raw_args = {}
            if raw_args is None:
                args: dict[str, Any] = {}
            elif isinstance(raw_args, Mapping):
                args = dict(raw_args)
            else:
                valid_block = False
                break
            candidate_calls.append(
                {
                    "id": f"tag_{turn_idx}_{len(parsed_calls) + len(candidate_calls) + 1}",
                    "name": name,
                    "arguments": args,
                    "source": "tag",
                }
            )
        if valid_block and candidate_calls:
            parsed_calls.extend(candidate_calls)
            consumed_spans.append((match.start(), match.end()))

    if not consumed_spans:
        return content
    parts: list[str] = []
    last = 0
    for s_start, s_end in consumed_spans:
        if s_start > last:
            parts.append(content[last:s_start])
        last = s_end
    if last < len(content):
        parts.append(content[last:])
    return "".join(parts).strip()


def _looks_like_incomplete_copilot_response(content: str) -> bool:
    """Detect mid-step Copilot search/narration prose emitted before executing further searches."""
    if is_transitional_copilot_text(content):
        return True
    stripped = (content or "").strip()
    if not stripped or len(stripped) > 1800:
        return False
    without_fences = _FENCED_TOOL_JSON_RE.sub("", stripped)
    for raw_line in without_fences.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if _INCOMPLETE_SEARCH_LINE_RE.search(line):
            return True
    return False


def _extract_tool_calls(
    content: str,
    native_tool_calls: Any,
    *,
    turn_idx: int,
    allowed_tool_names: AbstractSet[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str], str]:
    """Parse native tool_calls and <tool_call> tags from an assistant response."""
    parsed_calls: list[dict[str, Any]] = []
    parse_errors: list[str] = []

    if isinstance(native_tool_calls, Sequence) and not isinstance(
        native_tool_calls, (str, bytes)
    ):
        for idx, tc in enumerate(native_tool_calls, start=1):
            if not isinstance(tc, Mapping):
                continue
            fn_raw = tc.get("function")
            fn = fn_raw if isinstance(fn_raw, Mapping) else tc
            name = str(fn.get("name") or "").strip()
            if not name:
                continue
            call_id = str(tc.get("id") or f"call_{turn_idx}_{idx}").strip() or f"call_{turn_idx}_{idx}"
            raw_args = fn.get("arguments")
            args: Any
            if raw_args is None:
                args = {}
            elif isinstance(raw_args, Mapping):
                args = dict(raw_args)
            elif isinstance(raw_args, str):
                stripped = raw_args.strip()
                if not stripped:
                    args = {}
                else:
                    try:
                        args = json.loads(stripped)
                    except ValueError as exc:
                        parse_errors.append(
                            f"Invalid JSON arguments in native tool_call '{name}': {exc}"
                        )
                        continue
            else:
                args = raw_args
            native_tc_copy = dict(tc)
            native_tc_copy["id"] = call_id
            parsed_calls.append(
                {
                    "id": call_id,
                    "name": name,
                    "arguments": args,
                    "source": "native",
                    "native_tc": native_tc_copy,
                }
            )

    clean_content = ""
    if content:
        clean_content = _scan_and_extract_tag_blocks(
            content,
            turn_idx=turn_idx,
            parsed_calls=parsed_calls,
            parse_errors=parse_errors,
        )
        if not parsed_calls and not parse_errors and allowed_tool_names:
            clean_content = _extract_fenced_tool_calls(
                clean_content,
                turn_idx=turn_idx,
                allowed_tool_names=allowed_tool_names,
                parsed_calls=parsed_calls,
            )

    return parsed_calls, parse_errors, clean_content


def _summarize_tool_step_result(tool_name: str, redacted_result: Any, *, step: int, max_steps: int) -> str:
    """Build a short redacted summary line describing one completed tool step."""
    suffix = ""
    if isinstance(redacted_result, Mapping):
        for key in ("count", "total", "total_count", "hits", "matched"):
            val = redacted_result.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                suffix = f" ({val} {key.replace('_', ' ')})"
                break
        if not suffix:
            for key in ("results", "items", "events", "notables", "findings", "alerts", "matches", "rows"):
                val = redacted_result.get(key)
                if isinstance(val, list):
                    suffix = f" ({len(val)} {key})"
                    break
    elif isinstance(redacted_result, list):
        suffix = f" ({len(redacted_result)} items)"
    return f"Completed {tool_name} (step {step}/{max_steps}){suffix}."


def _str_or_none(value: Any) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned:
            return cleaned
    return None


class _TagStripStreamFilter:
    """Strip ``<tool_call>...</tool_call>`` blocks out of streamed UI deltas cleanly."""

    _OPEN_PREFIX = "<tool_call"
    _CLOSE_TAG = "</tool_call>"

    def __init__(self, callback: Callable[[str], None] | None) -> None:
        self._callback = callback
        self._in_tool = False
        self._buf = ""

    def _emit(self, text: str) -> None:
        if text and self._callback is not None:
            self._callback(text)

    def feed(self, chunk: str) -> None:
        if not chunk:
            return
        if not self._in_tool and not self._buf and "<" not in chunk:
            self._emit(chunk)
            return
        data = self._buf + chunk
        self._buf = ""
        i = 0
        n = len(data)
        vis_parts: list[str] = []
        while i < n:
            lt_idx = data.find("<", i)
            if lt_idx == -1:
                if not self._in_tool:
                    vis_parts.append(data[i:])
                break
            if lt_idx > i and not self._in_tool:
                vis_parts.append(data[i:lt_idx])
            rem = data[lt_idx:]
            rem_low = rem.lower()
            if self._in_tool:
                if rem_low.startswith(self._CLOSE_TAG):
                    self._in_tool = False
                    i = lt_idx + len(self._CLOSE_TAG)
                    continue
                if len(rem) < len(self._CLOSE_TAG) and self._CLOSE_TAG.startswith(rem_low):
                    self._buf = rem
                    break
                i = lt_idx + 1
                continue
            if rem_low.startswith(self._OPEN_PREFIX):
                gt_idx = rem.find(">")
                if gt_idx == -1:
                    self._buf = rem
                    break
                self._in_tool = True
                i = lt_idx + gt_idx + 1
                continue
            if len(rem) < len(self._OPEN_PREFIX) and self._OPEN_PREFIX.startswith(rem_low):
                self._buf = rem
                break
            vis_parts.append("<")
            i = lt_idx + 1
        self._emit("".join(vis_parts))

    def flush(self) -> None:
        if self._buf:
            rem = self._buf
            self._buf = ""
            if not self._in_tool:
                self._emit(rem)
        self._in_tool = False


class _ThinkingSecretRedactor:
    """Streaming secret redactor for LLM thinking deltas (catches split-chunk secrets)."""

    _MAX_HOLD_CHARS = 4096
    _MAX_PEM_HOLD_CHARS = 16384
    _AUTH_HEADER_LINE_RE = re.compile(
        r"(?i)(?:^|[\s,;\"'(\[{])(?:proxy[-_])?authorization\s*:"
    )
    _AUTH_SCHEME_TAIL_RE = re.compile(
        r"(?i)(?:^|[\s,;\"'(\[{])(?:authorization|proxy[-_]authorization|bearer|apitoken|basic|"
        r"splunk|token|jwt|oauth|negotiate|ntlm|ssws|bot|dpop|apikey|digest|"
        r"aws4-hmac-sha256|aws4-ecdsa-p256-sha256|hmac|hoba|mutual|"
        r"scram-sha-256|scram-sha-1|signature|hawk|vapid)\s*[:=]?\s*$"
    )
    _ASSIGNMENT_TAIL_RE = re.compile(
        r"(?:[A-Za-z0-9_-]{1,64}|[\"'][A-Za-z0-9_-]{1,64}[\"'])\s*[:=]\s*[\"']?\s*$"
    )
    _QUOTED_ASSIGN_OPEN_RE = re.compile(
        r"(?:[A-Za-z0-9_-]{1,64}|[\"'][A-Za-z0-9_-]{1,64}[\"'])\s*[:=]\s*([\"'])"
    )
    _QUOTED_AUTH_OPEN_RE = re.compile(
        r"(?i)(?:^|[\s,;:=\"'(\[{])((?:bearer|apitoken|splunk|token|jwt|oauth|basic|"
        r"negotiate|ntlm|ssws|bot|dpop|apikey|digest|"
        r"aws4-hmac-sha256|aws4-ecdsa-p256-sha256|hmac|hoba|mutual|"
        r"scram-sha-256|scram-sha-1|signature|hawk|vapid)\s+([\"']))"
    )

    def __init__(self, callback: Callable[[str], None] | None) -> None:
        self._callback = callback
        self._buf = ""
        self._shadow_buf = ""
        self._orig_starts: list[int] = []
        self._orig_ends: list[int] = []
        self._non_ascii_active = False
        self._last_raw_chunk = ""
        self.saw_turn_input = False

    def reset_turn_seen(self) -> None:
        self.saw_turn_input = False

    @staticmethod
    def _build_nfkd_shadow(buf: str, *, base_offset: int = 0) -> tuple[str, list[tuple[int, int]]]:
        shadow_chars: list[str] = []
        orig_spans: list[tuple[int, int]] = []
        for idx, ch in enumerate(buf):
            src_idx = base_offset + idx
            if ch.isascii():
                shadow_chars.append(ch)
                orig_spans.append((src_idx, src_idx + 1))
                continue
            cp = ord(ch)
            if unicodedata.category(ch) in ("Cf", "Mn") or (0xE0000 <= cp <= 0xE007F):
                continue
            for sub in unicodedata.normalize("NFKD", ch):
                sub_cp = ord(sub)
                if unicodedata.category(sub) in ("Cf", "Mn") or (0xE0000 <= sub_cp <= 0xE007F):
                    continue
                shadow_chars.append(sub)
                orig_spans.append((src_idx, src_idx + 1))
        return "".join(shadow_chars), orig_spans

    def _append_chunk_to_state(self, chunk: str) -> None:
        prev_len = len(self._buf)
        self._buf += chunk
        if not self._non_ascii_active:
            if chunk.isascii():
                return
            self._non_ascii_active = True
            if prev_len > 0:
                self._shadow_buf = self._buf[:prev_len]
                self._orig_starts = list(range(prev_len))
                self._orig_ends = list(range(1, prev_len + 1))
            else:
                self._shadow_buf = ""
                self._orig_starts = []
                self._orig_ends = []
        if chunk.isascii():
            self._shadow_buf += chunk
            self._orig_starts.extend(range(prev_len, prev_len + len(chunk)))
            self._orig_ends.extend(range(prev_len + 1, prev_len + len(chunk) + 1))
            return
        sh_part, spans = self._build_nfkd_shadow(chunk, base_offset=prev_len)
        if sh_part:
            self._shadow_buf += sh_part
            self._orig_starts.extend(s for s, _e in spans)
            self._orig_ends.extend(e for _s, e in spans)

    def _consume_prefix_state(self, split_idx: int) -> str:
        import bisect

        ready = self._buf[:split_idx]
        self._buf = self._buf[split_idx:]
        if not self._buf or self._buf.isascii():
            self._non_ascii_active = False
            self._shadow_buf = ""
            self._orig_starts = []
            self._orig_ends = []
            return ready
        cut = bisect.bisect_left(self._orig_starts, split_idx)
        self._shadow_buf = self._shadow_buf[cut:]
        self._orig_starts = [s - split_idx for s in self._orig_starts[cut:]]
        self._orig_ends = [e - split_idx for e in self._orig_ends[cut:]]
        return ready

    @staticmethod
    def _has_unclosed_pem(shadow: str) -> int | None:
        if "-----" not in shadow:
            return None
        last_begin = shadow.rfind("-----BEGIN")
        if last_begin == -1:
            return None
        after_end = shadow.find("-----END", last_begin + 10)
        if after_end == -1:
            return last_begin
        end_close = shadow.find("-----", after_end + 8)
        if (
            end_close == -1
            or (end_close + 5) >= len(shadow)
            or not shadow[end_close + 5].isspace()
        ):
            return last_begin
        return None

    @classmethod
    def _iter_quoted_opens(cls, line: str) -> list[tuple[int, str, int]]:
        opens: list[tuple[int, str, int]] = []
        for m in cls._QUOTED_ASSIGN_OPEN_RE.finditer(line):
            opens.append((m.start(), m.group(1), m.end()))
        for m in cls._QUOTED_AUTH_OPEN_RE.finditer(line):
            opens.append((m.start(1), m.group(2), m.end()))
        opens.sort(key=lambda item: item[0])
        return opens

    def _safe_split_index_from_shadow(
        self,
        buf: str,
        shadow: str,
        orig_starts: list[int] | None,
        orig_ends: list[int] | None,
    ) -> int:
        if orig_starts is not None and not shadow:
            if len(buf) > self._MAX_HOLD_CHARS:
                return len(buf) - 512
            return 0

        def _to_buf_idx(shadow_idx: int) -> int:
            if orig_starts is None or orig_ends is None:
                return shadow_idx
            if shadow_idx <= 0:
                return 0
            if shadow_idx >= len(orig_starts):
                return orig_ends[-1]
            return orig_starts[shadow_idx]

        pem_shadow_start = self._has_unclosed_pem(shadow)
        if pem_shadow_start is not None:
            pem_buf_start = _to_buf_idx(pem_shadow_start)
            if (len(buf) - pem_buf_start) <= self._MAX_PEM_HOLD_CHARS:
                return pem_buf_start

        last_ws = -1
        for i in range(len(shadow) - 1, -1, -1):
            if shadow[i].isspace():
                last_ws = i
                break

        if last_ws == -1:
            if len(buf) > self._MAX_HOLD_CHARS:
                return len(buf) - 512
            return 0

        safe_shadow_end = last_ws + 1
        line_start = shadow.rfind("\n", 0, safe_shadow_end) + 1
        current_line = shadow[line_start:safe_shadow_end]

        if self._AUTH_HEADER_LINE_RE.search(current_line):
            line_buf_start = _to_buf_idx(line_start)
            if (len(buf) - line_buf_start) <= self._MAX_HOLD_CHARS:
                return line_buf_start

        covered_until = 0
        for q_start, q_ch, scan_from in self._iter_quoted_opens(current_line):
            if q_start < covered_until:
                continue
            pos = scan_from
            closed = False
            while pos < len(current_line):
                ch = current_line[pos]
                if ch == "\\":
                    pos += 2
                    continue
                if ch == q_ch:
                    closed = True
                    break
                pos += 1
            if closed:
                covered_until = pos + 1
                continue
            hold_shadow_idx = line_start + q_start
            hold_buf_idx = _to_buf_idx(hold_shadow_idx)
            if (len(buf) - hold_buf_idx) <= self._MAX_HOLD_CHARS:
                safe_shadow_end = min(safe_shadow_end, hold_shadow_idx)
            break

        prefix_shadow = shadow[:safe_shadow_end]
        if (m_auth := self._AUTH_SCHEME_TAIL_RE.search(prefix_shadow)) is not None:
            hold_from = m_auth.start()
            if hold_from < safe_shadow_end and prefix_shadow[hold_from].isspace():
                hold_from += 1
            hold_buf_from = _to_buf_idx(hold_from)
            if (len(buf) - hold_buf_from) <= self._MAX_HOLD_CHARS:
                safe_shadow_end = min(safe_shadow_end, hold_from)

        prefix_shadow = shadow[:safe_shadow_end]
        if (m_assign := self._ASSIGNMENT_TAIL_RE.search(prefix_shadow)) is not None:
            hold_from = m_assign.start()
            hold_buf_from = _to_buf_idx(hold_from)
            if (len(buf) - hold_buf_from) <= self._MAX_HOLD_CHARS:
                safe_shadow_end = min(safe_shadow_end, hold_from)

        safe_end = _to_buf_idx(safe_shadow_end)
        if len(buf) - safe_end > self._MAX_HOLD_CHARS:
            safe_end = len(buf) - 512
        return safe_end

    def _safe_split_index(self, buf: str) -> int:
        if buf.isascii():
            return self._safe_split_index_from_shadow(buf, buf, None, None)
        shadow, spans = self._build_nfkd_shadow(buf)
        return self._safe_split_index_from_shadow(
            buf,
            shadow,
            [s for s, _e in spans],
            [e for _s, e in spans],
        )

    def _emit_redacted(self, raw_text: str) -> None:
        if self._callback is None or not raw_text:
            return
        try:
            redacted = str(redact_sensitive_data(raw_text))
            if redacted:
                self._callback(redacted)
        except Exception:
            pass

    def feed(self, chunk: str) -> None:
        if not chunk:
            return
        text = str(chunk)
        if not text:
            return
        self.saw_turn_input = True
        if self._callback is None:
            return
        if needs_thinking_step_separator(self._last_raw_chunk, text):
            fed_text = "\n" + text
        else:
            fed_text = text
        self._last_raw_chunk = text
        self._append_chunk_to_state(fed_text)
        if not self._non_ascii_active:
            split_idx = self._safe_split_index_from_shadow(self._buf, self._buf, None, None)
        else:
            split_idx = self._safe_split_index_from_shadow(
                self._buf,
                self._shadow_buf,
                self._orig_starts,
                self._orig_ends,
            )
        if split_idx <= 0:
            return
        ready = self._consume_prefix_state(split_idx)
        self._emit_redacted(ready)

    def flush(self) -> None:
        if not self._buf:
            return
        tail = self._buf
        self._buf = ""
        self._shadow_buf = ""
        self._orig_starts = []
        self._orig_ends = []
        self._non_ascii_active = False
        self._emit_redacted(tail)


class _CombinedStopEvent(threading.Event):
    """Read-only composite ``threading.Event`` active when either event is set."""

    def __init__(self, primary: threading.Event, secondary: threading.Event) -> None:
        super().__init__()
        self.primary = primary
        self.secondary = secondary

    def is_set(self) -> bool:
        return self.primary.is_set() or self.secondary.is_set()

    def wait(self, timeout: float | None = None) -> bool:
        if self.is_set():
            return True
        if timeout is not None and timeout <= 0:
            return False
        deadline = None if timeout is None else (time.monotonic() + timeout)
        while not self.is_set():
            slice_timeout = 0.02
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return self.is_set()
                slice_timeout = min(slice_timeout, remaining)
            super().wait(timeout=slice_timeout)
        return True
