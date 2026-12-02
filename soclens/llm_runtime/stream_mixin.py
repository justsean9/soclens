"""Streaming (SSE/NDJSON) and non-streaming response consumers for ``LocalLLMClient``."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

import requests

from soclens.core_config.config import LocalLLMConfig, iter_cancellable_lines

from .errors_templates import LocalLLMError
from .thinking_context import (
    _REASONING_KEYS_OLLAMA,
    _REASONING_KEYS_OPENAI,
    _extract_first_reasoning,
    _extract_think_tags,
    _split_openai_content_parts,
    _ThinkTagStreamSplitter,
)

if TYPE_CHECKING:
    import threading


class LLMStreamConsumerMixin:
    """Mixin handling SSE/NDJSON streaming and non-streaming response decoding."""

    if TYPE_CHECKING:
        config: LocalLLMConfig
        _stop_event: threading.Event

        @staticmethod
        def _extract_gemini_parts(
            candidate: Mapping[str, Any],
            *,
            start_call_idx: int = 1,
            thought_chunks_out: list[str] | None = None,
        ) -> tuple[str, list[dict[str, Any]]]: ...
        @staticmethod
        def _normalize_tool_calls(raw_calls: Any) -> list[dict[str, Any]]: ...

    def _consume_non_stream(
        self,
        response: requests.Response,
        *,
        selected_model: str,
        url: str,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        try:
            data = response.json()
        except ValueError as exc:
            raise LocalLLMError(
                f"Invalid JSON response from {url}: {exc}",
                status_code=response.status_code,
                provider=self.config.provider,
                endpoint=url,
            ) from exc

        if not isinstance(data, dict):
            raise LocalLLMError(
                f"Unexpected non-object response from {url}.",
                status_code=response.status_code,
                provider=self.config.provider,
                endpoint=url,
            )

        raw_tool_calls: Any = None
        pre_normalized_tcs: list[dict[str, Any]] | None = None
        thinking_parts: list[str] = []
        if self.config.provider == "ollama":
            msg = data.get("message")
            content = ""
            if isinstance(msg, Mapping):
                content, part_think = _split_openai_content_parts(msg.get("content"), is_delta=False)
                if part_think:
                    thinking_parts.append(part_think)
                raw_tool_calls = msg.get("tool_calls")
                extra_think = _extract_first_reasoning(msg, _REASONING_KEYS_OLLAMA, is_delta=False)
                if extra_think:
                    thinking_parts.append(extra_think)
            if not thinking_parts:
                top_think = _extract_first_reasoning(data, _REASONING_KEYS_OLLAMA, is_delta=False)
                if top_think:
                    thinking_parts.append(top_think)
            resp_model = str(data.get("model") or selected_model)
            done = bool(data.get("done", True))
        elif self.config.provider == "gemini":
            candidates = data.get("candidates")
            content = ""
            pre_normalized_tcs = []
            if isinstance(candidates, list) and candidates and isinstance(candidates[0], Mapping):
                content, pre_normalized_tcs = self._extract_gemini_parts(
                    candidates[0],
                    thought_chunks_out=thinking_parts,
                )
            else:
                feedback = data.get("promptFeedback")
                if isinstance(feedback, Mapping) and feedback.get("blockReason"):
                    raise LocalLLMError(
                        f"Gemini blocked the request: {feedback.get('blockReason')}",
                        status_code=response.status_code,
                        provider=self.config.provider,
                        endpoint=url,
                    )
            resp_model = str(data.get("modelVersion") or selected_model)
            done = True
        else:
            choices = data.get("choices")
            content = ""
            if isinstance(choices, list) and choices:
                first = choices[0]
                if isinstance(first, Mapping):
                    msg = first.get("message")
                    if isinstance(msg, Mapping):
                        content, part_think = _split_openai_content_parts(msg.get("content"), is_delta=False)
                        if part_think:
                            thinking_parts.append(part_think)
                        raw_tool_calls = msg.get("tool_calls")
                        extra_think = _extract_first_reasoning(msg, _REASONING_KEYS_OPENAI, is_delta=False)
                        if extra_think:
                            thinking_parts.append(extra_think)
                    if not thinking_parts:
                        first_think = _extract_first_reasoning(first, _REASONING_KEYS_OPENAI, is_delta=False)
                        if first_think:
                            thinking_parts.append(first_think)
            if not thinking_parts:
                top_think = _extract_first_reasoning(data, _REASONING_KEYS_OPENAI, is_delta=False)
                if top_think:
                    thinking_parts.append(top_think)
            resp_model = str(data.get("model") or selected_model)
            done = True

        visible_content, tag_thinking = _extract_think_tags(content)
        if tag_thinking:
            thinking_parts.append(tag_thinking)
        combined_thinking = "\n".join(p for p in thinking_parts if p)

        if combined_thinking and thinking_callback is not None:
            thinking_callback(combined_thinking)

        normalized_tcs = (
            pre_normalized_tcs
            if pre_normalized_tcs is not None
            else self._normalize_tool_calls(raw_tool_calls)
        )
        thinking_only = bool(combined_thinking and not visible_content.strip() and not normalized_tcs)
        if thinking_only:
            done = False

        result: dict[str, Any] = {
            "content": visible_content,
            "model": resp_model,
            "provider": self.config.provider,
            "done": done,
            "raw": data,
        }
        if combined_thinking:
            result["thinking"] = combined_thinking
        if thinking_only:
            result["thinking_only"] = True
        if normalized_tcs:
            result["tool_calls"] = normalized_tcs
        if status_callback is not None:
            try:
                if normalized_tcs:
                    names = ", ".join(
                        str((tc.get("function") or {}).get("name") or tc.get("name") or "tool")
                        for tc in normalized_tcs[:3]
                        if isinstance(tc, Mapping)
                    )
                    if names:
                        status_callback(f"Preparing tool call: {names}…")
                elif thinking_only:
                    status_callback(f"{self.config.provider} ({resp_model}) emitted reasoning only…")
            except Exception:
                pass
        return result


    def _consume_stream(
        self,
        response: requests.Response,
        *,
        selected_model: str,
        url: str,
        stream_callback: Callable[[str], None] | None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        chunks: list[str] = []
        thinking_chunks: list[str] = []
        raw_events: list[dict[str, Any]] = []
        ollama_tool_calls: list[dict[str, Any]] = []
        gemini_tool_calls: list[dict[str, Any]] = []
        openai_tool_call_acc: dict[int, dict[str, Any]] = {}
        resp_model = selected_model
        done = False
        think_splitter = _ThinkTagStreamSplitter()
        emitted_tool_prep: set[str] = set()

        def _notify_status(msg: str) -> None:
            if status_callback is None or not msg:
                return
            try:
                status_callback(msg)
            except Exception:
                pass

        def _announce_tool_prep(tool_name: str) -> None:
            clean = str(tool_name or "").strip()
            if not clean or clean in emitted_tool_prep:
                return
            emitted_tool_prep.add(clean)
            _notify_status(f"Preparing tool call: {clean}…")

        def _emit_think(delta: str) -> None:
            if not delta:
                return
            thinking_chunks.append(delta)
            if thinking_callback is not None:
                thinking_callback(delta)

        def _emit_content_with_think_split(raw_delta: str) -> None:
            if not raw_delta:
                return
            vis_delta, tag_think = think_splitter.feed(raw_delta)
            if tag_think:
                _emit_think(tag_think)
            if vis_delta:
                chunks.append(vis_delta)
                if stream_callback is not None:
                    stream_callback(vis_delta)

        for raw_line in iter_cancellable_lines(response, self._stop_event):
            if self._stop_event.is_set():
                done = False
                break
            if raw_line is None:
                continue
            line = raw_line.decode("utf-8", errors="replace") if isinstance(raw_line, bytes) else raw_line
            stripped = line.strip()
            if not stripped:
                continue

            if self.config.provider == "ollama":
                try:
                    event = json.loads(stripped)
                except ValueError as exc:
                    raise LocalLLMError(
                        f"Malformed Ollama NDJSON chunk from {url}: {exc}",
                        provider=self.config.provider,
                        endpoint=url,
                    ) from exc
                if not isinstance(event, dict):
                    continue
                raw_events.append(event)
                if event.get("model"):
                    resp_model = str(event["model"])
                msg = event.get("message")
                if isinstance(msg, Mapping):
                    t_val = _extract_first_reasoning(msg, _REASONING_KEYS_OLLAMA, is_delta=True)
                    if t_val:
                        _emit_think(t_val)
                    delta_text, part_think = _split_openai_content_parts(msg.get("content"), is_delta=True)
                    if part_think:
                        _emit_think(part_think)
                    if delta_text:
                        _emit_content_with_think_split(delta_text)
                    chunk_tcs = msg.get("tool_calls")
                    if isinstance(chunk_tcs, list):
                        for tc in chunk_tcs:
                            if not isinstance(tc, Mapping):
                                continue
                            tc_dict = dict(tc)
                            ollama_tool_calls.append(tc_dict)
                            fn = tc_dict.get("function")
                            tc_name = fn.get("name") if isinstance(fn, Mapping) else tc_dict.get("name")
                            if tc_name:
                                _announce_tool_prep(str(tc_name))
                if event.get("done"):
                    done = True
                    break
            elif self.config.provider == "gemini":
                if stripped.startswith(":"):
                    continue
                if stripped.startswith("data:"):
                    data_str = stripped[5:].strip()
                else:
                    data_str = stripped
                if data_str == "[DONE]":
                    done = True
                    break
                try:
                    event = json.loads(data_str)
                except ValueError as exc:
                    raise LocalLLMError(
                        f"Malformed Gemini SSE chunk from {url}: {exc}",
                        provider=self.config.provider,
                        endpoint=url,
                    ) from exc
                if not isinstance(event, dict):
                    continue
                raw_events.append(event)
                if event.get("modelVersion"):
                    resp_model = str(event["modelVersion"])
                candidates = event.get("candidates")
                if (
                    isinstance(candidates, list)
                    and candidates
                    and isinstance(candidates[0], Mapping)
                ):
                    cand = candidates[0]
                    chunk_thoughts: list[str] = []
                    delta_text, chunk_tcs = self._extract_gemini_parts(
                        cand,
                        start_call_idx=len(gemini_tool_calls) + 1,
                        thought_chunks_out=chunk_thoughts,
                    )
                    for t_chunk in chunk_thoughts:
                        _emit_think(t_chunk)
                    if delta_text:
                        _emit_content_with_think_split(delta_text)
                    if chunk_tcs:
                        gemini_tool_calls.extend(chunk_tcs)
                        for g_tc in chunk_tcs:
                            fn = g_tc.get("function") if isinstance(g_tc, Mapping) else None
                            tc_name = fn.get("name") if isinstance(fn, Mapping) else ""
                            if tc_name:
                                _announce_tool_prep(str(tc_name))
                    if cand.get("finishReason") is not None:
                        done = True
            else:
                if stripped.startswith(":"):
                    continue
                if stripped.startswith("data:"):
                    data_str = stripped[5:].strip()
                else:
                    data_str = stripped
                if data_str == "[DONE]":
                    done = True
                    break
                try:
                    event = json.loads(data_str)
                except ValueError as exc:
                    raise LocalLLMError(
                        f"Malformed OpenAI SSE chunk from {url}: {exc}",
                        provider=self.config.provider,
                        endpoint=url,
                    ) from exc
                if not isinstance(event, dict):
                    continue
                raw_events.append(event)
                if event.get("model"):
                    resp_model = str(event["model"])
                choices = event.get("choices")
                if isinstance(choices, list) and choices:
                    first = choices[0]
                    if isinstance(first, Mapping):
                        delta_obj = first.get("delta")
                        if isinstance(delta_obj, Mapping):
                            t_val = _extract_first_reasoning(delta_obj, _REASONING_KEYS_OPENAI, is_delta=True)
                            if not t_val:
                                t_val = _extract_first_reasoning(first, _REASONING_KEYS_OPENAI, is_delta=True)
                            if t_val:
                                _emit_think(t_val)
                            delta_text, part_think = _split_openai_content_parts(
                                delta_obj.get("content"),
                                is_delta=True,
                            )
                            if part_think:
                                _emit_think(part_think)
                            if delta_text:
                                _emit_content_with_think_split(delta_text)
                            delta_tcs = delta_obj.get("tool_calls")
                            if isinstance(delta_tcs, list):
                                for frag in delta_tcs:
                                    if not isinstance(frag, Mapping):
                                        continue
                                    raw_idx = frag.get("index", 0)
                                    idx = (
                                        raw_idx
                                        if isinstance(raw_idx, int)
                                        and not isinstance(raw_idx, bool)
                                        else 0
                                    )
                                    acc_entry = openai_tool_call_acc.setdefault(
                                        idx,
                                        {
                                            "id": "",
                                            "type": "function",
                                            "function": {"name": "", "arguments": ""},
                                        },
                                    )
                                    if frag.get("id"):
                                        acc_entry["id"] = str(frag["id"])
                                    if frag.get("type"):
                                        acc_entry["type"] = str(frag["type"])
                                    frag_fn = frag.get("function")
                                    if isinstance(frag_fn, Mapping):
                                        if frag_fn.get("name"):
                                            fn_name = str(frag_fn["name"])
                                            acc_entry["function"]["name"] = fn_name
                                            _announce_tool_prep(fn_name)
                                        if frag_fn.get("arguments") is not None:
                                            frag_args = frag_fn["arguments"]
                                            if isinstance(frag_args, Mapping):
                                                acc_entry["function"]["arguments"] = json.dumps(
                                                    dict(frag_args),
                                                    ensure_ascii=False,
                                                    default=str,
                                                )
                                            else:
                                                acc_entry["function"]["arguments"] = str(
                                                    acc_entry["function"]["arguments"]
                                                ) + str(frag_args)
                        elif isinstance(first.get("message"), Mapping):
                            msg_obj = first["message"]
                            t_val = _extract_first_reasoning(msg_obj, _REASONING_KEYS_OPENAI, is_delta=True)
                            if t_val:
                                _emit_think(t_val)
                            msg_text, part_think = _split_openai_content_parts(
                                msg_obj.get("content"),
                                is_delta=True,
                            )
                            if part_think:
                                _emit_think(part_think)
                            if msg_text:
                                _emit_content_with_think_split(msg_text)
                        if first.get("finish_reason") is not None:
                            done = True

        vis_rem, think_rem = think_splitter.flush()
        if think_rem:
            _emit_think(think_rem)
        if vis_rem:
            chunks.append(vis_rem)
            if stream_callback is not None:
                stream_callback(vis_rem)

        joined_content = "".join(chunks)
        joined_thinking = "".join(thinking_chunks)
        if self.config.provider == "ollama":
            normalized_tcs = self._normalize_tool_calls(ollama_tool_calls)
        elif self.config.provider == "gemini":
            normalized_tcs = gemini_tool_calls
        else:
            ordered = [openai_tool_call_acc[k] for k in sorted(openai_tool_call_acc)]
            normalized_tcs = self._normalize_tool_calls(ordered)

        thinking_only = bool(joined_thinking and not joined_content.strip() and not normalized_tcs)
        if thinking_only:
            done = False

        result: dict[str, Any] = {
            "content": joined_content,
            "model": resp_model,
            "provider": self.config.provider,
            "done": done,
            "raw": raw_events,
        }
        if joined_thinking:
            result["thinking"] = joined_thinking
        if thinking_only:
            result["thinking_only"] = True
        if normalized_tcs:
            result["tool_calls"] = normalized_tcs
        return result
