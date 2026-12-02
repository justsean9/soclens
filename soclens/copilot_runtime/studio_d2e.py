"""Copilot Studio Direct-to-Engine (D2E) POST + SSE transport."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests

from soclens.core_config.config import (
    LocalLLMConfig,
    build_copilot_d2e_url,
    cancellable_http_call,
    is_copilot_d2e_url,
    iter_cancellable_lines,
)

from .activity_parser import (
    _extract_activity_stream_meta,
    _extract_harness_entities,
    _extract_trace_thinking_text,
    _is_transitional_copilot_text,
    _split_think_tags,
    _StreamThinkSplitter,
    extract_activity_text,
    extract_oauth_card,
)
from .auth import CopilotTokenResolver
from .base_transport import _BaseCopilotTransport
from .common import _USER_AGENT, _powerplatform_resource_from_url


class CopilotStudioD2ETransport(_BaseCopilotTransport):
    """Copilot Studio Direct-to-Engine (D2E) POST + SSE transport.

    Supports connection strings from Copilot Studio -> Channels -> Native/Mobile App
    or Power Platform Environment ID + Agent Schema Name, e.g.::

        https://<env>.environment.api.powerplatform.com/copilotstudio/
        dataverse-backed/authenticated/bots/<schema>/conversations?api-version=2022-03-01-preview
    """

    provider_name = "copilot_studio"

    def __init__(
        self,
        config: LocalLLMConfig,
        session: requests.Session,
        *,
        stop_event: threading.Event,
        max_retries: int = 2,
        backoff_base: float = 0.5,
        error_factory: Callable[..., Exception],
        connection_error_factory: Callable[..., Exception],
        token_resolver: CopilotTokenResolver | None = None,
        d2e_url: str | None = None,
    ) -> None:
        super().__init__(
            config,
            session,
            stop_event=stop_event,
            max_retries=max_retries,
            backoff_base=backoff_base,
            error_factory=error_factory,
            connection_error_factory=connection_error_factory,
        )
        built_url = ""
        if not d2e_url and not config.ms_d2e_url and not is_copilot_d2e_url(config.base_url):
            if config.ms_environment_id and config.ms_agent_schema:
                try:
                    built_url = build_copilot_d2e_url(
                        config.ms_environment_id,
                        config.ms_agent_schema,
                        authority_host=config.ms_authority_host,
                    )
                except Exception:
                    built_url = ""
        candidate_url = (
            (d2e_url or "").strip()
            or (config.ms_d2e_url or "").strip()
            or (config.base_url if is_copilot_d2e_url(config.base_url) else "")
            or (
                config.ms_token_endpoint
                if config.ms_token_endpoint and is_copilot_d2e_url(config.ms_token_endpoint)
                else ""
            )
            or built_url
        ).strip()
        self.raw_d2e_url = candidate_url
        self._start_url, self._turn_url_prefix, self._query = self._normalize_d2e_url(candidate_url)
        low_start = self._start_url.lower()
        self._requires_auth = ("/authenticated/" in low_start) or (
            bool(self._start_url) and "/unauthenticated/" not in low_start
        )
        resource = _powerplatform_resource_from_url(self._start_url)
        token = config.ms_bearer_token or config.api_key
        self.token_resolver = token_resolver or CopilotTokenResolver.from_config(
            config,
            resource=resource,
            bearer_token=token,
            session=session,
            provider="copilot_studio",
        )
        self._pending_oauth_cards: list[dict[str, Any]] = []
        self._last_activity_trace: list[str] = []

    def reset_conversation(self) -> None:
        super().reset_conversation()
        self._pending_oauth_cards.clear()

    @staticmethod
    def _normalize_d2e_url(raw_url: str) -> tuple[str, str, str]:
        if not raw_url:
            return "", "", ""
        parts = urlsplit(raw_url.strip())
        path = parts.path.rstrip("/")
        if not path.lower().endswith("/conversations"):
            path = f"{path}/conversations"
        query = parts.query or "api-version=2022-03-01-preview"
        start_url = urlunsplit((parts.scheme, parts.netloc, path, query, ""))
        turn_prefix = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
        return start_url, turn_prefix, query

    def _turn_url(self, conv_id: str) -> str:
        return f"{self._turn_url_prefix}/{conv_id}?{self._query}"

    def _headers(
        self,
        *,
        accept: str = "text/event-stream",
        force_refresh: bool = False,
    ) -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": accept,
            "Accept-Language": "en-US",
            "User-Agent": _USER_AGENT,
        }
        if self._requires_auth or self.token_resolver.is_auth_configured():
            token = self.token_resolver.get_token(
                force_refresh=force_refresh,
                error_cls=lambda msg: self._make_error(
                    msg, provider=self.provider_name, endpoint=self._start_url
                ),
            )
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _ensure_url(self) -> None:
        if not self._start_url:
            if self.config.ms_environment_id and self.config.ms_agent_schema:
                build_copilot_d2e_url(
                    self.config.ms_environment_id,
                    self.config.ms_agent_schema,
                    authority_host=self.config.ms_authority_host,
                )
            raise self._make_error(
                "No Copilot Studio Direct (D2E) URL configured. Paste your Copilot Studio Connection String "
                "(https://<env>.environment.api.powerplatform.com/copilotstudio/.../conversations?api-version=...) "
                "or set Environment ID + Agent Schema Name in Settings -> AI & LLM.",
                provider=self.provider_name,
            )

    def _parse_sse_or_json(
        self,
        response: requests.Response,
        *,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
    ) -> tuple[str | None, list[str], list[dict[str, Any]], bool, list[dict[str, Any]], list[str]]:
        """Parse D2E SSE or JSON response, returning ``(conv_id, messages, raw_events, done, oauth_cards, thinking_notes)``."""
        conv_id: str | None = None
        for hdr_key, hdr_val in response.headers.items():
            if hdr_key.lower() == "x-ms-conversationid" and str(hdr_val).strip():
                conv_id = str(hdr_val).strip()
                break

        raw_events: list[dict[str, Any]] = []
        activity_trace: list[str] = []
        final_messages: list[str] = []
        streamed_chunks: list[str] = []
        stream_text_by_id: dict[str, str] = {}
        informative_notes: list[str] = []
        oauth_cards: list[dict[str, Any]] = []
        done = True
        start_ts = time.monotonic()
        last_hb = start_ts
        seen_typing_texts: set[str] = set()
        seen_tool_events: set[str] = set()
        think_splitter = _StreamThinkSplitter()

        ctype = str(response.headers.get("Content-Type") or "").lower()
        if "application/json" in ctype:
            try:
                data = response.json()
            except ValueError:
                data = {}
            if isinstance(data, dict):
                raw_events.append(data)
                conv_id = conv_id or self._extract_conv_id(data)
                if isinstance(data.get("error"), Mapping):
                    err_obj = data["error"]
                    msg = str(err_obj.get("message") or err_obj.get("code") or "Copilot Studio error")
                    raise self._make_error(msg, provider=self.provider_name, endpoint=self._start_url)
                act = data.get("activity") if isinstance(data.get("activity"), Mapping) else data
                if isinstance(act, Mapping) and str(act.get("type") or "").lower() == "message":
                    card = extract_oauth_card(act)
                    if card is not None:
                        oauth_cards.append(card)
                    else:
                        st_type, _, _ = _extract_activity_stream_meta(act)
                        rendered = extract_activity_text(act)
                        if rendered:
                            if st_type == "informative":
                                informative_notes.append(rendered)
                                self._emit_callback(thinking_callback, rendered)
                                done = False
                            else:
                                vis_txt, th_txt = _split_think_tags(rendered)
                                if th_txt:
                                    informative_notes.append(th_txt)
                                    self._emit_callback(thinking_callback, th_txt)
                                if vis_txt:
                                    final_messages.append(vis_txt)
                                    if stream_callback is not None:
                                        stream_callback(vis_txt)
                                elif th_txt:
                                    done = False
            self._last_activity_trace = activity_trace[:50]
            return conv_id, final_messages, raw_events, done, oauth_cards, informative_notes

        for raw_line in iter_cancellable_lines(response, self._stop_event):
            if self._stop_event.is_set():
                done = False
                break
            now_mono = time.monotonic()
            if not streamed_chunks and not final_messages and (now_mono - last_hb) >= 4.0:
                last_hb = now_mono
                self._emit_callback(
                    status_callback,
                    f"Waiting on Copilot Studio agent stream ({int(max(0.0, now_mono - start_ts))}s elapsed)…",
                )
            if raw_line is None:
                continue
            line = (
                raw_line.decode("utf-8", errors="replace")
                if isinstance(raw_line, bytes)
                else raw_line
            )
            stripped = line.strip()
            if not stripped or stripped.startswith(":") or stripped.startswith("event:") or stripped.startswith("id:"):
                continue
            data_str = stripped[5:].strip() if stripped.startswith("data:") else stripped
            if data_str in ("[DONE]", "end"):
                break
            try:
                event = json.loads(data_str)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            raw_events.append(event)
            if not conv_id:
                conv_id = self._extract_conv_id(event)

            if isinstance(event.get("error"), Mapping):
                err_obj = event["error"]
                msg = str(err_obj.get("message") or err_obj.get("code") or "Copilot Studio SSE error")
                raise self._make_error(msg, provider=self.provider_name, endpoint=self._start_url)

            act = event.get("activity") if isinstance(event.get("activity"), dict) else event
            if not isinstance(act, dict):
                continue
            act_type = str(act.get("type") or "").lower()
            st_preview, st_id_preview, _ = _extract_activity_stream_meta(act)
            if len(activity_trace) < 50:
                act_name_dbg = str(act.get("name") or "").strip()
                tag_dbg = f"{act_type}:{st_preview}" if st_preview else act_type
                if act_name_dbg:
                    tag_dbg += f"({act_name_dbg})"
                activity_trace.append(tag_dbg)
            if act_type == "endofconversation":
                break
            if act_type == "error":
                err_text = str(act.get("text") or act.get("message") or "Copilot Studio activity error")
                raise self._make_error(err_text, provider=self.provider_name, endpoint=self._start_url)
            if act_type == "typing":
                st_type, st_id, _ = _extract_activity_stream_meta(act)
                typing_txt = extract_activity_text(act)
                ent_thoughts, ent_tools, _ = _extract_harness_entities(
                    act, stream_type=st_type, rendered_text=typing_txt
                )
                for th_item in ent_thoughts:
                    if th_item not in seen_typing_texts:
                        seen_typing_texts.add(th_item)
                        informative_notes.append(th_item)
                        self._emit_callback(thinking_callback, th_item)
                for _tc_id, tc_name, tc_state in ent_tools:
                    tc_note = f"Copilot tool {tc_name} ({tc_state})"
                    if tc_note not in seen_tool_events:
                        seen_tool_events.add(tc_note)
                        informative_notes.append(tc_note)
                        self._emit_callback(thinking_callback, tc_note)
                if st_type == "streaming" and typing_txt:
                    sid = st_id or "_default"
                    prev_s = stream_text_by_id.get(sid, "")
                    if prev_s and typing_txt.startswith(prev_s):
                        delta = typing_txt[len(prev_s) :]
                        stream_text_by_id[sid] = typing_txt
                    else:
                        delta = typing_txt
                        stream_text_by_id[sid] = prev_s + delta
                    if delta:
                        vis_d = self._emit_delta_with_think_filter(
                            delta,
                            splitter=think_splitter,
                            stream_callback=stream_callback,
                            thinking_callback=thinking_callback,
                            seen_thinking=seen_typing_texts,
                            thinking_acc=informative_notes,
                        )
                        if vis_d:
                            streamed_chunks.append(vis_d)
                elif typing_txt and (st_type == "informative" or typing_txt not in seen_typing_texts):
                    if typing_txt not in seen_typing_texts:
                        seen_typing_texts.add(typing_txt)
                        informative_notes.append(typing_txt)
                        self._emit_callback(thinking_callback, typing_txt)
                    self._emit_callback(status_callback, typing_txt[:180])
                elif not typing_txt:
                    self._emit_callback(
                        status_callback,
                        f"Copilot Studio agent is typing/working ({int(max(0.0, time.monotonic() - start_ts))}s elapsed)…",
                    )
                continue
            if act_type in ("trace", "event"):
                trace_lbl, _ = _extract_trace_thinking_text(act)
                ent_thoughts, ent_tools, _ = _extract_harness_entities(
                    act, stream_type=st_preview, rendered_text=trace_lbl
                )
                for th_item in ent_thoughts:
                    if th_item not in seen_typing_texts:
                        seen_typing_texts.add(th_item)
                        informative_notes.append(th_item)
                        self._emit_callback(thinking_callback, th_item)
                for _tc_id, tc_name, tc_state in ent_tools:
                    tc_note = f"Copilot tool {tc_name} ({tc_state})"
                    if tc_note not in seen_tool_events:
                        seen_tool_events.add(tc_note)
                        informative_notes.append(tc_note)
                        self._emit_callback(thinking_callback, tc_note)
                if trace_lbl and trace_lbl not in seen_typing_texts:
                    seen_typing_texts.add(trace_lbl)
                    informative_notes.append(trace_lbl)
                    self._emit_callback(thinking_callback, trace_lbl)
                    self._emit_callback(status_callback, f"Copilot Studio: {trace_lbl[:160]}")
                continue
            if act_type != "message":
                continue
            sender = act.get("from")
            if isinstance(sender, dict) and str(sender.get("role") or "").lower() == "user":
                continue

            card = extract_oauth_card(act)
            if card is not None:
                oauth_cards.append(card)
                continue

            stream_type, stream_id, _ = _extract_activity_stream_meta(act)
            input_hint = str(act.get("inputHint") or "").strip().lower()
            rendered = extract_activity_text(act)
            ent_thoughts, ent_tools, is_thought_only = _extract_harness_entities(
                act, stream_type=stream_type, rendered_text=rendered
            )
            for th_item in ent_thoughts:
                if th_item not in seen_typing_texts:
                    seen_typing_texts.add(th_item)
                    informative_notes.append(th_item)
                    self._emit_callback(thinking_callback, th_item)
            for _tc_id, tc_name, tc_state in ent_tools:
                tc_note = f"Copilot tool {tc_name} ({tc_state})"
                if tc_note not in seen_tool_events:
                    seen_tool_events.add(tc_note)
                    informative_notes.append(tc_note)
                    self._emit_callback(thinking_callback, tc_note)
            if is_thought_only:
                continue
            if not rendered:
                continue
            if stream_type == "informative" or input_hint == "ignoringinput":
                if rendered not in seen_typing_texts:
                    seen_typing_texts.add(rendered)
                    informative_notes.append(rendered)
                    self._emit_callback(thinking_callback, rendered)
                self._emit_callback(status_callback, rendered[:180])
            elif stream_type == "streaming":
                sid = stream_id or st_id_preview or "_default"
                prev_s = stream_text_by_id.get(sid, "")
                if prev_s and rendered.startswith(prev_s):
                    delta = rendered[len(prev_s) :]
                    stream_text_by_id[sid] = rendered
                else:
                    delta = rendered
                    stream_text_by_id[sid] = prev_s + delta
                if delta:
                    vis_d = self._emit_delta_with_think_filter(
                        delta,
                        splitter=think_splitter,
                        stream_callback=stream_callback,
                        thinking_callback=thinking_callback,
                        seen_thinking=seen_typing_texts,
                        thinking_acc=informative_notes,
                    )
                    if vis_d:
                        streamed_chunks.append(vis_d)
            else:
                vis_txt, th_txt = _split_think_tags(rendered)
                if th_txt and th_txt not in seen_typing_texts:
                    seen_typing_texts.add(th_txt)
                    informative_notes.append(th_txt)
                    self._emit_callback(thinking_callback, th_txt)
                if vis_txt:
                    final_messages.append(vis_txt)
                    if stream_callback is not None and not streamed_chunks:
                        stream_callback(vis_txt)

        if self._stop_event.is_set():
            done = False
        flushed_vis = self._flush_think_filter(
            splitter=think_splitter,
            stream_callback=stream_callback if not final_messages else None,
            thinking_callback=thinking_callback,
            thinking_acc=informative_notes,
        )
        if flushed_vis:
            streamed_chunks.append(flushed_vis)

        if len(final_messages) > 1:
            kept_finals: list[str] = []
            for idx_m, cand_m in enumerate(final_messages):
                if idx_m < len(final_messages) - 1 and _is_transitional_copilot_text(cand_m):
                    if cand_m not in seen_typing_texts:
                        seen_typing_texts.add(cand_m)
                        informative_notes.append(cand_m)
                        self._emit_callback(thinking_callback, cand_m)
                else:
                    kept_finals.append(cand_m)
            final_messages = kept_finals or [final_messages[-1]]

        messages = (
            final_messages
            if final_messages
            else (["".join(streamed_chunks)] if streamed_chunks else [])
        )
        if not messages and informative_notes:
            done = False
        self._last_activity_trace = activity_trace[:50]
        return conv_id, messages, raw_events, done, oauth_cards, informative_notes

    @staticmethod
    def _extract_conv_id(obj: Mapping[str, Any]) -> str | None:
        for key in ("conversationId", "conversation_id"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        conv = obj.get("conversation")
        if isinstance(conv, Mapping):
            cid = conv.get("id")
            if isinstance(cid, str) and cid.strip():
                return cid.strip()
        act = obj.get("activity")
        if isinstance(act, Mapping):
            inner_conv = act.get("conversation")
            if isinstance(inner_conv, Mapping):
                cid = inner_conv.get("id")
                if isinstance(cid, str) and cid.strip():
                    return cid.strip()
        return None

    def check_connection(self) -> dict[str, Any]:
        """Verify URL and start a lightweight D2E conversation to confirm auth & routing."""
        try:
            self._ensure_url()
            conv_id = self.start_conversation()
            return {
                "ok": True,
                "provider": self.provider_name,
                "base_url": self._start_url,
                "models": ["Copilot Studio Agent"],
                "conversation_id": conv_id,
                "error": None,
            }
        except Exception as exc:
            return {
                "ok": False,
                "provider": self.provider_name,
                "base_url": self._start_url or self.raw_d2e_url,
                "models": [],
                "error": str(exc),
            }

    def start_conversation(self) -> str:
        self._ensure_url()
        resp = self._request_with_token_retry(
            "POST",
            self._start_url,
            headers_fn=lambda fr: self._headers(accept="text/event-stream", force_refresh=fr),
            token_resolver=self.token_resolver,
            auth_active=bool(self._requires_auth or self.token_resolver.is_auth_configured()),
            json_payload={"emitStartConversationEvent": True},
            stream=True,
        )
        try:
            conv_id, _msgs, _raw, _done, _cards, _notes = self._parse_sse_or_json(resp)
            if _cards:
                self._pending_oauth_cards.extend(_cards)
        finally:
            resp.close()

        self._check_cancelled(self._start_url)
        if not conv_id:
            raise self._make_error(
                "Copilot Studio Direct-to-Engine did not return a conversation ID "
                "(expected x-ms-conversationid header or conversation.id in SSE payload).",
                provider=self.provider_name,
                endpoint=self._start_url,
            )
        self.conversation_id = conv_id
        return conv_id

    def _dispatch_d2e_card_reply(
        self,
        card: Mapping[str, Any],
        *,
        conv_id: str,
        stream_callback: Callable[[str], None] | None,
        thinking_callback: Callable[[str], None] | None,
        status_callback: Callable[[str], None] | None = None,
    ) -> tuple[str | None, list[str], list[dict[str, Any]], bool, list[str]]:
        url = self._turn_url(conv_id)
        self._check_cancelled(url)
        self._emit_callback(status_callback, "Authenticating Copilot Studio OAuth SSO card…")
        with cancellable_http_call(self._stop_event):
            ms_token = self._acquire_token_for_oauth_card(self.token_resolver, card, url)
        self._check_cancelled(url)
        conn_name = str(card.get("connection_name") or "").strip()
        ex_id = str(card.get("token_exchange_id") or "").strip()
        ex_uri = str(card.get("token_exchange_uri") or "").strip()
        sas_url = str(card.get("sas_url") or "").strip()
        signin_url = str(card.get("signin_url") or "").strip()

        if ex_id or ex_uri:
            payload = {
                "activity": {
                    "type": "invoke",
                    "name": "signin/tokenExchange",
                    "value": {
                        "id": ex_id,
                        "connectionName": conn_name,
                        "token": ms_token,
                    },
                    "channelData": {"locale": "en-US"},
                }
            }
            resp = self._request_with_token_retry(
                "POST",
                url,
                headers_fn=lambda fr: self._headers(accept="text/event-stream", force_refresh=fr),
                token_resolver=self.token_resolver,
                auth_active=bool(self._requires_auth or self.token_resolver.is_auth_configured()),
                json_payload=payload,
                stream=True,
            )
            try:
                parsed_cid, msgs, raw_evs, is_done, _next_cards, notes = self._parse_sse_or_json(
                    resp,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    status_callback=status_callback,
                )
            finally:
                resp.close()
            return parsed_cid, msgs, raw_evs, is_done, notes

        if sas_url:
            self._post_oauth_sas_token(sas_url, ms_token)
            return conv_id, [], [], True, []

        url_hint = f" Sign-in URL: {signin_url}" if signin_url else ""
        raise self._make_error(
            f"Copilot Studio D2E OAuthCard for '{conn_name}' did not include tokenExchangeResource or sasUrl.{url_hint}",
            provider=self.provider_name,
            endpoint=url,
        )

    def send_turn(
        self,
        text: str,
        *,
        conversation_id: str | None = None,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        model_label: str = "Copilot Studio Agent",
    ) -> dict[str, Any]:
        self._ensure_url()
        auth_active = bool(self._requires_auth or self.token_resolver.is_auth_configured())
        if auth_active:
            self._emit_callback(
                status_callback, "Authenticating with Microsoft Entra ID for Copilot Studio…"
            )
        conv_id = (conversation_id or self.conversation_id or "").strip()
        if not conv_id:
            self._emit_callback(status_callback, "Starting Copilot Studio D2E conversation…")
            conv_id = self.start_conversation()
        else:
            self.conversation_id = conv_id

        url = self._turn_url(conv_id)
        payload = {
            "activity": {
                "type": "message",
                "text": text,
                "channelData": {"locale": "en-US"},
            }
        }
        self._emit_callback(status_callback, "Waiting on Copilot Studio D2E agent response…")
        resp = self._request_with_token_retry(
            "POST",
            url,
            headers_fn=lambda fr: self._headers(accept="text/event-stream", force_refresh=fr),
            token_resolver=self.token_resolver,
            auth_active=auth_active,
            json_payload=payload,
            stream=True,
        )
        try:
            parsed_conv_id, messages, raw_events, done, pending_cards, notes = self._parse_sse_or_json(
                resp,
                stream_callback=stream_callback,
                thinking_callback=thinking_callback,
                status_callback=status_callback,
            )
        finally:
            resp.close()

        self._check_cancelled(url)

        if parsed_conv_id:
            conv_id = parsed_conv_id
            self.conversation_id = conv_id

        combined_cards: list[dict[str, Any]] = []
        if self._pending_oauth_cards:
            combined_cards.extend(self._pending_oauth_cards)
            self._pending_oauth_cards.clear()
        if pending_cards:
            combined_cards.extend(pending_cards)

        if combined_cards and not messages:
            for card in combined_cards[:1]:
                self._check_cancelled(url)
                reply_cid, reply_msgs, reply_raw, reply_done, card_notes = self._dispatch_d2e_card_reply(
                    card,
                    conv_id=conv_id,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    status_callback=status_callback,
                )
                self._check_cancelled(url)
                if reply_cid:
                    conv_id = reply_cid
                    self.conversation_id = conv_id
                messages.extend(reply_msgs)
                raw_events.extend(reply_raw)
                notes.extend(card_notes)
                done = reply_done

        joined_content = "\n\n".join(m for m in messages if m).strip()
        thinking_text = "\n".join(n.strip() for n in notes if n and n.strip()).strip()
        thinking_only = bool(thinking_text and not joined_content)
        transitional_only = bool(joined_content and _is_transitional_copilot_text(joined_content))
        out: dict[str, Any] = {
            "content": joined_content,
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "done": False if (thinking_only or transitional_only) else done,
            "raw": raw_events,
            "activity_summary": list(self._last_activity_trace),
        }
        if thinking_text:
            out["thinking"] = thinking_text
        if thinking_only:
            out["thinking_only"] = True
        if transitional_only:
            out["transitional_only"] = True
        return out
