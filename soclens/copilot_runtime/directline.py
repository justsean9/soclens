"""Copilot Studio Bot Framework Direct Line v3 transport (Direct Line Secret & Token Endpoint)."""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

import requests

from soclens.core_config.config import DEFAULT_COPILOT_DIRECTLINE_URL, LocalLLMConfig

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
from .common import _USER_AGENT


class CopilotDirectLineTransport(_BaseCopilotTransport):
    """Copilot Studio Direct Line v3 / Token Endpoint transport with optional Microsoft Entra SSO."""

    provider_name = "copilot_directline"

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
        poll_interval: float = 1.2,
        conversation_token: str | None = None,
        watermark: str | None = None,
        token_resolver: CopilotTokenResolver | None = None,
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
        self.directline_base_url = (
            config.ms_directline_url or DEFAULT_COPILOT_DIRECTLINE_URL
        ).rstrip("/")
        # Allow passing Token Endpoint directly via base_url if it looks like a powerplatform token endpoint
        base_override = (config.base_url or "").strip()
        self.token_endpoint = (config.ms_token_endpoint or "").strip()
        if (
            not self.token_endpoint
            and base_override
            and base_override.rstrip("/") != self.directline_base_url
            and ("powerplatform" in base_override.lower() or "directline/token" in base_override.lower())
        ):
            self.token_endpoint = base_override
        self.directline_secret = (config.ms_directline_secret or "").strip()
        if not self.directline_secret and config.api_key and not config.ms_bearer_token:
            # Backward compatibility: api_key may carry a Direct Line secret when no MS bearer token is set
            if config.ms_auth_mode == "token":
                self.directline_secret = config.api_key.strip()
        self.poll_interval = max(0.1, float(poll_interval))
        self._dl_token: str | None = (conversation_token or "").strip() or None
        self._watermark: str | None = (watermark or "").strip() or None
        self.token_resolver = token_resolver or CopilotTokenResolver.from_config(
            config,
            resource="https://graph.microsoft.com",
            bearer_token=config.ms_bearer_token,
            session=session,
            provider="copilot_directline",
        )
        self._user_name = "SOCLens Analyst"
        self._bind_dl_user = bool(
            (config.ms_directline_user_id or "").strip()
            or self.token_resolver.can_supply_microsoft_token()
        )
        self._user_id = self._resolve_user_id(config.ms_directline_user_id)
        self._pending_oauth_cards: list[dict[str, Any]] = []
        self._stream_url: str | None = None
        self._use_websocket: bool = bool(getattr(config, "ms_directline_use_websocket", True))

    def _resolve_user_id(self, configured_id: str | None) -> str:
        raw = (configured_id or "").strip()
        if raw:
            return raw if raw.startswith("dl_") else f"dl_{raw}"
        if self.token_resolver.can_supply_microsoft_token():
            upn = self.token_resolver.get_signed_in_upn()
            if upn:
                safe = re.sub(r"[^A-Za-z0-9._-]", "_", upn)[:48]
                if safe:
                    return f"dl_{safe}"
            return "dl_soclens-analyst"
        return "soclens-analyst"

    def reset_conversation(self) -> None:
        super().reset_conversation()
        self._dl_token = None
        self._watermark = None
        self._stream_url = None
        self._pending_oauth_cards.clear()

    def _refresh_directline_token(self) -> str | None:
        if not self._dl_token:
            return None
        if self.directline_secret and self._dl_token == self.directline_secret:
            return self._dl_token
        url = f"{self.directline_base_url}/tokens/refresh"
        try:
            resp = self._request(
                "POST",
                url,
                headers={
                    "Authorization": f"Bearer {self._dl_token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": _USER_AGENT,
                },
            )
            try:
                data = resp.json()
            except ValueError:
                data = {}
            finally:
                resp.close()
            tok = str(data.get("token") or "").strip() if isinstance(data, dict) else ""
            if tok:
                self._dl_token = tok
                return tok
        except Exception:
            if self.directline_secret:
                self._dl_token = self.directline_secret
                return self._dl_token
        return None

    def _acquire_directline_token(self) -> str:
        if self._dl_token:
            return self._dl_token
        if self.token_endpoint:
            headers = {"Accept": "application/json", "User-Agent": _USER_AGENT}
            try:
                resp = self._request("GET", self.token_endpoint, headers=headers)
            except Exception as exc:
                status_code = getattr(exc, "status_code", None)
                if status_code in (401, 403) and self.token_resolver.can_supply_microsoft_token():
                    ms_tok = self.token_resolver.get_token(
                        error_cls=lambda msg: self._make_error(
                            msg, provider=self.provider_name, endpoint=self.token_endpoint
                        )
                    )
                    headers["Authorization"] = f"Bearer {ms_tok}"
                    resp = self._request("GET", self.token_endpoint, headers=headers)
                else:
                    raise
            try:
                data = resp.json()
            except ValueError as exc:
                raise self._make_error(
                    f"Invalid JSON from Copilot Studio Token Endpoint: {exc}",
                    provider=self.provider_name,
                    endpoint=self.token_endpoint,
                ) from exc
            finally:
                resp.close()
            tok = str(data.get("token") or "").strip() if isinstance(data, dict) else ""
            if not tok:
                raise self._make_error(
                    "Copilot Studio Token Endpoint did not return a 'token' field.",
                    provider=self.provider_name,
                    endpoint=self.token_endpoint,
                )
            self._dl_token = tok
            return tok

        if self.directline_secret:
            url = f"{self.directline_base_url}/tokens/generate"
            if self._bind_dl_user:
                self._user_id = self._resolve_user_id(self.config.ms_directline_user_id)
            req_kwargs: dict[str, Any] = {}
            if self._bind_dl_user:
                req_kwargs["json_payload"] = {
                    "user": {"id": self._user_id, "name": self._user_name}
                }
            resp = self._request(
                "POST",
                url,
                headers={
                    "Authorization": f"Bearer {self.directline_secret}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": _USER_AGENT,
                },
                **req_kwargs,
            )
            try:
                data = resp.json()
            except ValueError as exc:
                raise self._make_error(
                    f"Invalid JSON from Direct Line tokens/generate: {exc}",
                    provider=self.provider_name,
                    endpoint=url,
                ) from exc
            finally:
                resp.close()
            tok = str(data.get("token") or "").strip() if isinstance(data, dict) else ""
            if not tok:
                raise self._make_error(
                    "Direct Line tokens/generate did not return a 'token' field.",
                    provider=self.provider_name,
                    endpoint=url,
                )
            self._dl_token = tok
            return tok

        raise self._make_error(
            "Copilot Studio Direct Line requires either a Token Endpoint URL "
            "(SOCLENS_MS_COPILOT_TOKEN_ENDPOINT) or a Direct Line Secret "
            "(SOCLENS_MS_COPILOT_DIRECTLINE_SECRET).",
            provider=self.provider_name,
            endpoint=self.directline_base_url,
        )

    def check_connection(self) -> dict[str, Any]:
        try:
            self._dl_token = None
            self._acquire_directline_token()
            if self.token_resolver.can_supply_microsoft_token():
                self.token_resolver.get_token(
                    error_cls=lambda msg: self._make_error(
                        msg,
                        provider=self.provider_name,
                        endpoint=self.token_endpoint or self.directline_base_url,
                    )
                )
            return {
                "ok": True,
                "provider": self.provider_name,
                "base_url": self.token_endpoint or self.directline_base_url,
                "models": ["Copilot Studio Agent"],
                "error": None,
            }
        except Exception as exc:
            return {
                "ok": False,
                "provider": self.provider_name,
                "base_url": self.token_endpoint or self.directline_base_url,
                "models": [],
                "error": str(exc),
            }

    def _scan_initial_activities(self, data: Mapping[str, Any]) -> None:
        if data.get("watermark"):
            self._watermark = str(data["watermark"])
        acts = data.get("activities")
        if not isinstance(acts, list):
            return
        for act in acts:
            if not isinstance(act, Mapping):
                continue
            card = extract_oauth_card(act)
            if card is not None:
                self._pending_oauth_cards.append(card)

    def _handle_oauth_card(
        self,
        card: Mapping[str, Any],
        *,
        conv_id: str,
        dl_token: str,
        handled_cards: set[tuple[str, str]],
    ) -> bool:
        card_key = (
            str(card.get("connection_name") or ""),
            str(card.get("token_exchange_id") or card.get("sas_url") or ""),
        )
        if card_key in handled_cards:
            return False
        handled_cards.add(card_key)

        send_url = f"{self.directline_base_url}/conversations/{conv_id}/activities"
        ms_token = self._acquire_token_for_oauth_card(self.token_resolver, card, send_url)
        conn_name = str(card.get("connection_name") or "").strip()
        ex_id = str(card.get("token_exchange_id") or "").strip()
        ex_uri = str(card.get("token_exchange_uri") or "").strip()
        sas_url = str(card.get("sas_url") or "").strip()
        signin_url = str(card.get("signin_url") or "").strip()

        if ex_id or ex_uri:
            invoke_payload = {
                "type": "invoke",
                "name": "signin/tokenExchange",
                "value": {
                    "id": ex_id,
                    "connectionName": conn_name,
                    "token": ms_token,
                },
                "from": {"id": self._user_id, "name": self._user_name},
            }
            try:
                inv_resp = self._request(
                    "POST",
                    send_url,
                    headers={
                        "Authorization": f"Bearer {dl_token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "User-Agent": _USER_AGENT,
                    },
                    json_payload=invoke_payload,
                )
                inv_resp.close()
                return True
            except Exception as exc:
                if sas_url:
                    self._post_oauth_sas_token(sas_url, ms_token)
                    return True
                url_hint = f" Interactive sign-in URL: {signin_url}" if signin_url else ""
                raise self._make_error(
                    f"Direct Line Entra ID tokenExchange failed for connection '{conn_name}': {exc}.{url_hint}",
                    provider=self.provider_name,
                    endpoint=send_url,
                ) from exc

        if sas_url:
            self._post_oauth_sas_token(sas_url, ms_token)
            return True

        url_hint = f" Sign-in URL: {signin_url}" if signin_url else ""
        raise self._make_error(
            f"Copilot Studio Direct Line OAuthCard for '{conn_name}' did not include tokenExchangeResource "
            f"or tokenPostResource.sasUrl.{url_hint}",
            provider=self.provider_name,
            endpoint=send_url,
        )

    def start_conversation(self) -> str:
        token = self._acquire_directline_token()
        url = f"{self.directline_base_url}/conversations"
        resp = self._request(
            "POST",
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": _USER_AGENT,
            },
        )
        try:
            data = resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON starting Direct Line conversation: {exc}",
                provider=self.provider_name,
                endpoint=url,
            ) from exc
        finally:
            resp.close()

        conv_id = str(data.get("conversationId") or "").strip() if isinstance(data, dict) else ""
        if not conv_id:
            raise self._make_error(
                "Direct Line did not return a conversationId.",
                provider=self.provider_name,
                endpoint=url,
            )
        if isinstance(data, dict) and data.get("token"):
            self._dl_token = str(data["token"]).strip()
        self._stream_url = str(data.get("streamUrl") or "").strip() or None if isinstance(data, dict) else None
        self.conversation_id = conv_id
        self._watermark = None
        self._pending_oauth_cards.clear()

        # Drain any initial greeting so watermark advances past it (while capturing any OAuthCard)
        try:
            init_resp = self._request(
                "GET",
                f"{self.directline_base_url}/conversations/{conv_id}/activities",
                headers={"Authorization": f"Bearer {self._dl_token}", "Accept": "application/json"},
                timeout=min(10.0, self.config.timeout),
            )
            try:
                init_data = init_resp.json()
                if isinstance(init_data, dict):
                    self._scan_initial_activities(init_data)
            except ValueError:
                pass
            finally:
                init_resp.close()
        except Exception:
            pass
        return conv_id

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
        conv_id = (conversation_id or self.conversation_id or "").strip()
        resuming_existing = bool(conv_id)
        if not conv_id:
            self._emit_callback(status_callback, "Starting Copilot Studio Direct Line conversation…")
            conv_id = self.start_conversation()
            token = self._acquire_directline_token()
        else:
            self.conversation_id = conv_id
            if self._dl_token:
                token = self._dl_token
            elif self.directline_secret:
                # Direct Line secret is valid for any existing conversation owned by this bot,
                # whereas /tokens/generate creates a token bound to a *new* conversation.
                token = self.directline_secret
                self._dl_token = token
            else:
                # Token Endpoint cannot re-attach to an old conversation without its token;
                # start a fresh conversation cleanly.
                self._emit_callback(status_callback, "Starting Copilot Studio Direct Line conversation…")
                conv_id = self.start_conversation()
                token = self._acquire_directline_token()

            # Sync watermark before sending when resuming an existing conversation without watermark
            if self._watermark is None:
                try:
                    sync_resp = self._request(
                        "GET",
                        f"{self.directline_base_url}/conversations/{conv_id}/activities",
                        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                        timeout=min(10.0, self.config.timeout),
                    )
                    try:
                        sync_data = sync_resp.json()
                        if isinstance(sync_data, dict):
                            self._scan_initial_activities(sync_data)
                    except ValueError:
                        pass
                    finally:
                        sync_resp.close()
                except Exception:
                    pass

        handled_cards: set[tuple[str, str]] = set()
        if self._pending_oauth_cards:
            pending = list(self._pending_oauth_cards)
            self._pending_oauth_cards.clear()
            for card in pending:
                self._handle_oauth_card(
                    card,
                    conv_id=conv_id,
                    dl_token=token,
                    handled_cards=handled_cards,
                )

        send_url = f"{self.directline_base_url}/conversations/{conv_id}/activities"
        post_body = {
            "type": "message",
            "from": {"id": self._user_id, "name": self._user_name},
            "text": text,
        }
        try:
            send_resp = self._request(
                "POST",
                send_url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": _USER_AGENT,
                },
                json_payload=post_body,
            )
            send_resp.close()
        except Exception as exc:
            err_status = getattr(exc, "status_code", None)
            if err_status == 401:
                refreshed = self._refresh_directline_token()
                if refreshed:
                    token = refreshed
                    send_resp = self._request(
                        "POST",
                        send_url,
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Content-Type": "application/json",
                            "Accept": "application/json",
                            "User-Agent": _USER_AGENT,
                        },
                        json_payload=post_body,
                    )
                    send_resp.close()
                else:
                    raise
            elif (
                err_status in (403, 404)
                and resuming_existing
                and (self.directline_secret or self.token_endpoint)
            ):
                self._emit_callback(
                    status_callback,
                    "Previous Direct Line conversation expired; starting a fresh conversation…",
                )
                self.reset_conversation()
                conv_id = self.start_conversation()
                token = self._acquire_directline_token()
                send_url = f"{self.directline_base_url}/conversations/{conv_id}/activities"
                send_resp = self._request(
                    "POST",
                    send_url,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "User-Agent": _USER_AGENT,
                    },
                    json_payload=post_body,
                )
                send_resp.close()
            else:
                raise

        self._emit_callback(status_callback, "Sending turn to Copilot Studio Direct Line…")
        deadline = time.monotonic() + max(5.0, float(self.config.timeout))
        start_ts = time.monotonic()
        last_heartbeat = 0.0
        poll_count = 0
        seen_typing_texts: set[str] = set()
        seen_trace_labels: set[str] = set()
        seen_tool_events: set[str] = set()
        informative_notes: list[str] = []
        replies: list[str] = []
        buffered_replies: list[str] = []
        raw_activities: list[dict[str, Any]] = []
        activity_trace: list[str] = []
        stream_text_by_id: dict[str, str] = {}
        stream_splitters: dict[str, _StreamThinkSplitter] = {}
        stream_vis_emitted: dict[str, str] = {}
        active_stream_ids: set[str] = set()
        active_tool_call_ids: set[str] = set()
        plan_in_progress = False
        saw_end_of_conv = False
        saw_thinking_only = False
        transitional_only = False
        settle_deadline: float | None = None

        def _collect_streamed_replies() -> list[str]:
            for sid, spl in stream_splitters.items():
                rem_v = self._flush_think_filter(
                    splitter=spl,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    thinking_acc=informative_notes,
                )
                if rem_v:
                    stream_vis_emitted[sid] = stream_vis_emitted.get(sid, "") + rem_v
            return [v.strip() for v in stream_vis_emitted.values() if v and v.strip()]

        def _flush_buffered_replies() -> None:
            nonlocal transitional_only
            if not buffered_replies:
                return
            if all(_is_transitional_copilot_text(r) for r in buffered_replies):
                for r_txt in buffered_replies:
                    if r_txt not in seen_typing_texts:
                        seen_typing_texts.add(r_txt)
                        informative_notes.append(r_txt)
                        self._emit_callback(thinking_callback, r_txt)
                transitional_only = True
            else:
                replies.extend(buffered_replies)
                if stream_callback is not None:
                    for r_txt in replies:
                        self._emit_callback(stream_callback, r_txt)

        ws_completed = False
        if self._stream_url and self._use_websocket:
            from soclens.copilot_runtime.directline_ws import DirectLineWebSocketConsumer

            def _ws_turn_complete(batch: list[dict[str, Any]]) -> bool:
                for act in batch:
                    if act.get("type") != "message":
                        continue
                    frm_raw = act.get("from")
                    frm: dict[str, Any] = frm_raw if isinstance(frm_raw, dict) else {}
                    if str(frm.get("id") or "") == self._user_id:
                        continue
                    txt = str(act.get("text") or "").strip()
                    if txt and not _is_transitional_copilot_text(txt):
                        return True
                return False

            ws_res = DirectLineWebSocketConsumer(recv_poll_seconds=0.25).consume_turn(
                self._stream_url,
                initial_watermark=self._watermark,
                timeout_seconds=max(5.0, float(self.config.timeout)),
                stop_event=self._stop_event,
                is_turn_complete_fn=_ws_turn_complete,
            )
            if ws_res.watermark:
                self._watermark = ws_res.watermark
            if ws_res.cancelled:
                self._check_cancelled(send_url)
            if ws_res.completed:
                ws_completed = True
                raw_activities.extend(ws_res.activities)
                for act in ws_res.activities:
                    if act.get("type") != "message":
                        continue
                    frm_raw = act.get("from")
                    frm_d: dict[str, Any] = frm_raw if isinstance(frm_raw, dict) else {}
                    if str(frm_d.get("id") or "") == self._user_id:
                        continue
                    txt = str(act.get("text") or "").strip()
                    if txt and not _is_transitional_copilot_text(txt):
                        replies.append(txt)
                        if stream_callback is not None:
                            self._emit_callback(stream_callback, txt)

        while not ws_completed and time.monotonic() < deadline:
            self._check_cancelled(send_url)
            poll_count += 1
            now_mono = time.monotonic()
            if poll_count == 1 or (now_mono - last_heartbeat) >= 4.0:
                last_heartbeat = now_mono
                self._emit_callback(
                    status_callback,
                    f"Waiting on Copilot Direct Line response ({int(max(0.0, now_mono - start_ts))}s elapsed, poll #{poll_count})…",
                )
            params = {"watermark": self._watermark} if self._watermark else None
            poll_resp = self._request(
                "GET",
                send_url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                    "User-Agent": _USER_AGENT,
                },
                params=params,
            )
            try:
                poll_data = poll_resp.json()
            except ValueError:
                poll_data = {}
            finally:
                poll_resp.close()

            batch_msg_candidates: list[tuple[str, str]] = []  # (vis_text, stream_id_if_final)
            batch_saw_ignoring_input = False
            batch_saw_work = False
            last_work_idx = -1
            last_msg_idx = -1
            acts_len = 0

            if isinstance(poll_data, dict):
                if poll_data.get("watermark"):
                    self._watermark = str(poll_data["watermark"])
                activities = poll_data.get("activities")
                if isinstance(activities, list):
                    acts_len = len(activities)
                    for idx, act in enumerate(activities):
                        if not isinstance(act, dict):
                            continue
                        sender = act.get("from")
                        sender_id = str(sender.get("id") or "") if isinstance(sender, dict) else ""
                        sender_role = str(sender.get("role") or "").lower() if isinstance(sender, dict) else ""
                        if sender_id in (self._user_id, "soclens-analyst") or sender_role == "user":
                            continue
                        act_type = str(act.get("type") or "").lower()
                        st_preview, _, _ = _extract_activity_stream_meta(act)
                        if len(activity_trace) < 50:
                            act_name_dbg = str(act.get("name") or "").strip()
                            tag_dbg = f"{act_type}:{st_preview}" if st_preview else act_type
                            if act_name_dbg:
                                tag_dbg += f"({act_name_dbg})"
                            activity_trace.append(tag_dbg)
                        if act_type == "endofconversation":
                            saw_end_of_conv = True
                            plan_in_progress = False
                            active_stream_ids.clear()
                            active_tool_call_ids.clear()
                            continue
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
                                saw_thinking_only = True
                            for tc_id, tc_name, tc_state in ent_tools:
                                if tc_state == "active":
                                    active_tool_call_ids.add(tc_id)
                                else:
                                    active_tool_call_ids.discard(tc_id)
                                tc_note = f"Copilot tool {tc_name} ({tc_state})"
                                if tc_note not in seen_tool_events:
                                    seen_tool_events.add(tc_note)
                                    informative_notes.append(tc_note)
                                    self._emit_callback(thinking_callback, tc_note)
                                saw_thinking_only = True
                            elapsed_s = int(max(0.0, time.monotonic() - start_ts))
                            batch_saw_work = True
                            last_work_idx = idx
                            if st_type == "streaming" and typing_txt:
                                sid = st_id or "_default"
                                prev_s = stream_text_by_id.get(sid, "")
                                if typing_txt.startswith(prev_s):
                                    delta = typing_txt[len(prev_s) :]
                                    stream_text_by_id[sid] = typing_txt
                                else:
                                    delta = typing_txt
                                    stream_text_by_id[sid] = prev_s + delta
                                active_stream_ids.add(sid)
                                if delta:
                                    spl = stream_splitters.setdefault(sid, _StreamThinkSplitter())
                                    vis_d = self._emit_delta_with_think_filter(
                                        delta,
                                        splitter=spl,
                                        stream_callback=stream_callback,
                                        thinking_callback=thinking_callback,
                                        seen_thinking=seen_typing_texts,
                                        thinking_acc=informative_notes,
                                    )
                                    if vis_d:
                                        stream_vis_emitted[sid] = stream_vis_emitted.get(sid, "") + vis_d
                                continue
                            if typing_txt:
                                if typing_txt not in seen_typing_texts:
                                    seen_typing_texts.add(typing_txt)
                                    informative_notes.append(typing_txt)
                                    self._emit_callback(thinking_callback, typing_txt)
                                self._emit_callback(status_callback, typing_txt[:180])
                                saw_thinking_only = True
                            else:
                                self._emit_callback(
                                    status_callback,
                                    f"Copilot Studio agent is typing/working ({elapsed_s}s elapsed)…",
                                )
                            continue
                        if act_type in ("trace", "event"):
                            trace_lbl, plan_state = _extract_trace_thinking_text(act)
                            ent_thoughts, ent_tools, _ = _extract_harness_entities(
                                act, stream_type=st_preview, rendered_text=trace_lbl
                            )
                            for th_item in ent_thoughts:
                                if th_item not in seen_typing_texts:
                                    seen_typing_texts.add(th_item)
                                    informative_notes.append(th_item)
                                    self._emit_callback(thinking_callback, th_item)
                                saw_thinking_only = True
                            for tc_id, tc_name, tc_state in ent_tools:
                                if tc_state == "active":
                                    active_tool_call_ids.add(tc_id)
                                    batch_saw_work = True
                                    last_work_idx = idx
                                else:
                                    active_tool_call_ids.discard(tc_id)
                                tc_note = f"Copilot tool {tc_name} ({tc_state})"
                                if tc_note not in seen_tool_events:
                                    seen_tool_events.add(tc_note)
                                    informative_notes.append(tc_note)
                                    self._emit_callback(thinking_callback, tc_note)
                                saw_thinking_only = True
                            if plan_state == "in_progress":
                                plan_in_progress = True
                                batch_saw_work = True
                                last_work_idx = idx
                            elif plan_state == "finished":
                                plan_in_progress = False
                            if trace_lbl and trace_lbl not in seen_trace_labels:
                                seen_trace_labels.add(trace_lbl)
                                informative_notes.append(trace_lbl)
                                self._emit_callback(thinking_callback, trace_lbl)
                                self._emit_callback(status_callback, f"Copilot activity: {trace_lbl[:160]}")
                                saw_thinking_only = True
                            continue
                        if act_type != "message":
                            continue
                        oauth_card = extract_oauth_card(act)
                        if oauth_card is not None:
                            batch_saw_work = True
                            last_work_idx = idx
                            self._emit_callback(
                                status_callback, "Handling Copilot OAuth SSO authentication card…"
                            )
                            self._handle_oauth_card(
                                oauth_card,
                                conv_id=conv_id,
                                dl_token=token,
                                handled_cards=handled_cards,
                            )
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
                            saw_thinking_only = True
                        for tc_id, tc_name, tc_state in ent_tools:
                            if tc_state == "active":
                                active_tool_call_ids.add(tc_id)
                                batch_saw_work = True
                                last_work_idx = idx
                            else:
                                active_tool_call_ids.discard(tc_id)
                            tc_note = f"Copilot tool {tc_name} ({tc_state})"
                            if tc_note not in seen_tool_events:
                                seen_tool_events.add(tc_note)
                                informative_notes.append(tc_note)
                                self._emit_callback(thinking_callback, tc_note)
                            saw_thinking_only = True
                        if is_thought_only:
                            batch_saw_work = True
                            last_work_idx = idx
                            continue
                        if not rendered:
                            continue
                        if stream_type == "informative":
                            batch_saw_work = True
                            last_work_idx = idx
                            if rendered not in seen_typing_texts:
                                seen_typing_texts.add(rendered)
                                informative_notes.append(rendered)
                                self._emit_callback(thinking_callback, rendered)
                            self._emit_callback(status_callback, rendered[:180])
                            saw_thinking_only = True
                            continue
                        if stream_type == "streaming":
                            batch_saw_work = True
                            last_work_idx = idx
                            sid = stream_id or "_default"
                            prev_s = stream_text_by_id.get(sid, "")
                            if rendered.startswith(prev_s):
                                delta = rendered[len(prev_s) :]
                                stream_text_by_id[sid] = rendered
                            else:
                                delta = rendered
                                stream_text_by_id[sid] = prev_s + delta
                            active_stream_ids.add(sid)
                            if delta:
                                spl = stream_splitters.setdefault(sid, _StreamThinkSplitter())
                                vis_d = self._emit_delta_with_think_filter(
                                    delta,
                                    splitter=spl,
                                    stream_callback=stream_callback,
                                    thinking_callback=thinking_callback,
                                    seen_thinking=seen_typing_texts,
                                    thinking_acc=informative_notes,
                                )
                                if vis_d:
                                    stream_vis_emitted[sid] = stream_vis_emitted.get(sid, "") + vis_d
                            continue

                        vis_txt, think_txt = _split_think_tags(rendered)
                        if think_txt:
                            if think_txt not in seen_typing_texts:
                                seen_typing_texts.add(think_txt)
                                informative_notes.append(think_txt)
                                self._emit_callback(thinking_callback, think_txt)
                            saw_thinking_only = True
                        if not vis_txt:
                            batch_saw_work = True
                            last_work_idx = idx
                            continue
                        if self._is_integrated_auth_channel_error(vis_txt):
                            raise self._integrated_auth_error(vis_txt, send_url)

                        last_msg_idx = idx
                        raw_activities.append(act)
                        final_sid = ""
                        if stream_type == "final":
                            final_sid = stream_id or "_default"
                            active_stream_ids.discard(final_sid)
                            active_tool_call_ids.clear()
                            plan_in_progress = False
                        if input_hint == "ignoringinput":
                            batch_saw_ignoring_input = True
                            buffered_replies.append(vis_txt)
                            if vis_txt not in seen_typing_texts:
                                seen_typing_texts.add(vis_txt)
                                informative_notes.append(vis_txt)
                                self._emit_callback(thinking_callback, vis_txt)
                            self._emit_callback(status_callback, vis_txt[:180])
                        else:
                            batch_msg_candidates.append((vis_txt, final_sid))

            # Decide whether to finalize this turn or continue polling for remaining steps
            now_after = time.monotonic()
            still_streaming = bool(active_stream_ids or active_tool_call_ids)
            if batch_msg_candidates:
                has_trailing_work = (
                    (last_work_idx > last_msg_idx)
                    or still_streaming
                    or plan_in_progress
                    or batch_saw_ignoring_input
                )
                only_transitional = (
                    len(batch_msg_candidates) == 1
                    and _is_transitional_copilot_text(batch_msg_candidates[0][0])
                )
                if saw_end_of_conv or (not has_trailing_work and not only_transitional):
                    # Earlier buffered intermediate bubbles become thinking notes now that final answer arrived.
                    for prev_buf in buffered_replies:
                        if prev_buf not in seen_typing_texts:
                            seen_typing_texts.add(prev_buf)
                            informative_notes.append(prev_buf)
                            self._emit_callback(thinking_callback, prev_buf)
                    buffered_replies.clear()
                    for vis_txt, final_sid in batch_msg_candidates:
                        replies.append(vis_txt)
                        if stream_callback is not None:
                            already = stream_vis_emitted.get(final_sid, "") if final_sid else ""
                            if already:
                                final_spl = stream_splitters.get(final_sid)
                                if final_spl is not None:
                                    rem_vis = self._flush_think_filter(
                                        splitter=final_spl,
                                        stream_callback=stream_callback,
                                        thinking_callback=thinking_callback,
                                        thinking_acc=informative_notes,
                                    )
                                    if rem_vis:
                                        already += rem_vis
                                if vis_txt.startswith(already):
                                    suffix = vis_txt[len(already) :]
                                    if suffix:
                                        self._emit_callback(stream_callback, suffix)
                                elif vis_txt != already:
                                    self._emit_callback(stream_callback, vis_txt)
                            else:
                                self._emit_callback(stream_callback, vis_txt)
                    break

                # Hold transitional / mid-plan message and allow Copilot to deliver subsequent steps
                for vis_txt, _ in batch_msg_candidates:
                    buffered_replies.append(vis_txt)
                    self._emit_callback(status_callback, vis_txt[:180])
                if not still_streaming:
                    settle_deadline = min(
                        deadline,
                        now_after + min(2.5, max(0.3, float(self.poll_interval) * 3)),
                    )
            else:
                if saw_end_of_conv:
                    streamed_vals = _collect_streamed_replies()
                    if streamed_vals:
                        replies.extend(streamed_vals)
                        break
                    if buffered_replies:
                        _flush_buffered_replies()
                        break
                elif buffered_replies:
                    if batch_saw_work or still_streaming:
                        if not still_streaming:
                            settle_deadline = min(
                                deadline,
                                now_after + min(2.5, max(0.3, float(self.poll_interval) * 3)),
                            )
                    elif acts_len == 0 and settle_deadline is not None and now_after >= settle_deadline:
                        _flush_buffered_replies()
                        break

            self._wait_or_cancel(self.poll_interval, send_url)

        if not replies and not transitional_only:
            streamed_vals = _collect_streamed_replies()
            if streamed_vals:
                replies.extend(streamed_vals)
            elif buffered_replies:
                _flush_buffered_replies()

        if not replies and not transitional_only:
            if saw_thinking_only:
                raise self._make_conn_error(
                    "Copilot Studio Direct Line emitted thinking/progress updates without returning a final reply before timeout.",
                    provider=self.provider_name,
                    endpoint=send_url,
                )
            raise self._make_conn_error(
                f"Timed out waiting for Copilot Studio Direct Line reply after {self.config.timeout:.0f}s.",
                provider=self.provider_name,
                endpoint=send_url,
            )

        out: dict[str, Any] = {
            "content": "\n\n".join(replies),
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "conversation_token": self._dl_token,
            "watermark": self._watermark,
            "done": not transitional_only,
            "raw": raw_activities,
            "activity_summary": activity_trace[:50],
        }
        if informative_notes:
            out["thinking"] = "\n".join(n.strip() for n in informative_notes if n and n.strip())
        if transitional_only:
            out["transitional_only"] = True
            if not out["content"] and informative_notes:
                out["thinking_only"] = True
        return out
