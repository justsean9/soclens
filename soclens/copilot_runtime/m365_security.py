"""Microsoft 365 Copilot Chat API and Microsoft Security Copilot Graph transports."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

import requests

from soclens.core_config.config import (
    DEFAULT_M365_COPILOT_GRAPH_URL,
    LocalLLMConfig,
    iter_cancellable_lines,
)
from soclens.platform.timezone import get_active_timezone

from .activity_parser import (
    _extract_activity_stream_meta,
    _extract_trace_thinking_text,
    _is_transitional_copilot_text,
    _split_think_tags,
    _StreamThinkSplitter,
    extract_m365_reply_text,
    is_transitional_copilot_text,
)
from .auth import CopilotTokenResolver
from .base_transport import _BaseCopilotTransport
from .common import _USER_AGENT, _graph_resource_from_url, _resolve_copilot_attr


class M365CopilotTransport(_BaseCopilotTransport):
    """Enterprise Microsoft 365 Copilot Chat API transport (Microsoft Graph Beta)."""

    provider_name = "m365_copilot"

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
        base = (config.base_url or config.ms_graph_base_url or DEFAULT_M365_COPILOT_GRAPH_URL).rstrip("/")
        self.graph_base_url = base
        token = config.ms_bearer_token or config.api_key
        self.token_resolver = token_resolver or CopilotTokenResolver.from_config(
            config,
            resource=_graph_resource_from_url(base),
            bearer_token=token,
            session=session,
            provider="m365_copilot",
        )

    def _headers(
        self,
        *,
        accept: str = "application/json",
        force_refresh: bool = False,
    ) -> dict[str, str]:
        if self.token_resolver.auth_mode == "entra_client_credentials":
            raise self._make_error(
                "Microsoft 365 Copilot Chat API requires delegated Microsoft Entra user sign-in "
                "(app-only 'entra_client_credentials' is not supported by Graph /copilot/conversations). "
                "Switch MS Copilot Auth Mode to 'entra_interactive' or 'entra_device_code' and sign in.",
                provider=self.provider_name,
                endpoint=self.graph_base_url,
            )
        token = self.token_resolver.get_token(
            force_refresh=force_refresh,
            error_cls=lambda msg: self._make_error(
                msg, provider=self.provider_name, endpoint=self.graph_base_url
            ),
        )
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": accept,
            "User-Agent": _USER_AGENT,
        }

    def _request_with_msal_retry(
        self,
        method: str,
        url: str,
        *,
        accept: str = "application/json",
        json_payload: dict[str, Any] | None = None,
        stream: bool = False,
        timeout: float | None = None,
    ) -> requests.Response:
        return self._request_with_token_retry(
            method,
            url,
            headers_fn=lambda force_refresh: self._headers(
                accept=accept, force_refresh=force_refresh
            ),
            token_resolver=self.token_resolver,
            json_payload=json_payload,
            stream=stream,
            timeout=timeout,
        )

    def check_connection(self) -> dict[str, Any]:
        """Validate Graph token and probe ``/me`` (gracefully handles minimal token scopes)."""
        try:
            url = f"{self.graph_base_url}/me"
            resp = self._request_with_msal_retry(
                "GET", url, timeout=min(20.0, self.config.timeout)
            )
            try:
                data = resp.json()
            except ValueError:
                data = {}
            finally:
                resp.close()
            upn = ""
            if isinstance(data, dict):
                upn = str(data.get("userPrincipalName") or data.get("displayName") or "")
            label = f"M365 Copilot ({upn})" if upn else "M365 Copilot Chat"
            return {
                "ok": True,
                "provider": self.provider_name,
                "base_url": self.graph_base_url,
                "models": [label],
                "error": None,
            }
        except Exception as exc:
            return {
                "ok": False,
                "provider": self.provider_name,
                "base_url": self.graph_base_url,
                "models": [],
                "error": str(exc),
            }

    def start_conversation(self) -> str:
        url = f"{self.graph_base_url}/copilot/conversations"
        resp = self._request_with_msal_retry("POST", url, json_payload={})
        try:
            data = resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON starting M365 Copilot conversation: {exc}",
                status_code=resp.status_code,
                provider=self.provider_name,
                endpoint=url,
            ) from exc
        finally:
            resp.close()
        conv_id = str(data.get("id") or "").strip() if isinstance(data, dict) else ""
        if not conv_id:
            raise self._make_error(
                "M365 Copilot API did not return a conversation id.",
                provider=self.provider_name,
                endpoint=url,
            )
        self.conversation_id = conv_id
        return conv_id

    def send_turn(
        self,
        text: str,
        *,
        conversation_id: str | None = None,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        model_label: str = "M365 Copilot Chat",
    ) -> dict[str, Any]:
        self._emit_callback(
            status_callback, "Authenticating & connecting to Microsoft 365 Copilot…"
        )
        conv_id = (conversation_id or self.conversation_id or "").strip()
        if not conv_id:
            self._emit_callback(status_callback, "Starting Microsoft 365 Copilot conversation…")
            conv_id = self.start_conversation()
        else:
            self.conversation_id = conv_id

        tz_name = _resolve_copilot_attr("get_active_timezone", get_active_timezone)() or "UTC"
        payload: dict[str, Any] = {
            "message": {"text": text},
            "locationHint": {"timeZone": tz_name},
            "contextualResources": {
                "webContext": {"isWebEnabled": bool(self.config.ms_web_grounding)}
            },
        }

        if stream_callback is not None:
            self._emit_callback(status_callback, "Streaming Microsoft 365 Copilot response…")
            url = f"{self.graph_base_url}/copilot/conversations/{conv_id}/chatOverStream"
            resp = self._request_with_msal_retry(
                "POST",
                url,
                accept="text/event-stream",
                json_payload=payload,
                stream=True,
            )
            try:
                out = self._consume_sse(
                    resp,
                    conv_id=conv_id,
                    url=url,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    status_callback=status_callback,
                    model_label=model_label,
                )
                self._check_cancelled(url)
                return out
            finally:
                resp.close()

        self._emit_callback(status_callback, "Waiting on Microsoft 365 Copilot response…")
        url = f"{self.graph_base_url}/copilot/conversations/{conv_id}/chat"
        resp = self._request_with_msal_retry("POST", url, json_payload=payload)
        try:
            data = resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON from M365 Copilot chat endpoint: {exc}",
                status_code=resp.status_code,
                provider=self.provider_name,
                endpoint=url,
            ) from exc
        finally:
            resp.close()

        content_raw = extract_m365_reply_text(data) if isinstance(data, dict) else ""
        content, think_txt = _split_think_tags(content_raw)
        if think_txt:
            self._emit_callback(thinking_callback, think_txt)
        thinking_only = bool(think_txt and not content.strip())
        transitional_only = bool(content.strip() and is_transitional_copilot_text(content))
        out = {
            "content": content,
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "done": not (thinking_only or transitional_only),
            "raw": data,
        }
        if think_txt:
            out["thinking"] = think_txt
        if thinking_only:
            out["thinking_only"] = True
        if transitional_only:
            out["transitional_only"] = True
        return out

    def _consume_sse(
        self,
        response: requests.Response,
        *,
        conv_id: str,
        url: str,
        stream_callback: Callable[[str], None],
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        model_label: str,
    ) -> dict[str, Any]:
        last_full_text = ""
        vis_chunks: list[str] = []
        think_chunks: list[str] = []
        seen_hints: set[str] = set()
        raw_events: list[dict[str, Any]] = []
        done = True
        start_ts = time.monotonic()
        last_hb = start_ts
        think_splitter = _StreamThinkSplitter()
        sse_event_name = ""

        for raw_line in iter_cancellable_lines(response, self._stop_event):
            if self._stop_event.is_set():
                done = False
                break
            now_mono = time.monotonic()
            if not vis_chunks and (now_mono - last_hb) >= 4.0:
                last_hb = now_mono
                self._emit_callback(
                    status_callback,
                    f"Waiting on Microsoft 365 Copilot stream ({int(now_mono - start_ts)}s elapsed)…",
                )
            if raw_line is None:
                continue
            line = (
                raw_line.decode("utf-8", errors="replace")
                if isinstance(raw_line, bytes)
                else raw_line
            )
            stripped = line.strip()
            if not stripped:
                sse_event_name = ""
                continue
            if stripped.startswith(":"):
                continue
            if stripped.startswith("event:"):
                sse_event_name = stripped[6:].strip().lower()
                continue
            data_str = stripped[5:].strip() if stripped.startswith("data:") else stripped
            if data_str == "[DONE]":
                break
            try:
                event = json.loads(data_str)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            raw_events.append(event)
            ev_type = str(event.get("type") or sse_event_name or "").strip().lower()
            if ev_type == "typing":
                self._emit_callback(status_callback, "Microsoft 365 Copilot is formulating response…")
                hint_txt = str(event.get("text") or "").strip()
                if hint_txt and hint_txt not in seen_hints:
                    seen_hints.add(hint_txt)
                    think_chunks.append(hint_txt)
                    self._emit_callback(thinking_callback, hint_txt)
                continue
            if ev_type in ("trace", "event"):
                trace_lbl, _ = _extract_trace_thinking_text(event)
                if trace_lbl and trace_lbl not in seen_hints:
                    seen_hints.add(trace_lbl)
                    think_chunks.append(trace_lbl)
                    self._emit_callback(thinking_callback, trace_lbl)
                    self._emit_callback(status_callback, f"M365 Copilot: {trace_lbl[:160]}")
                continue
            stream_type, _, _ = _extract_activity_stream_meta(event)
            full = extract_m365_reply_text(event)
            if stream_type == "informative":
                if full and full not in seen_hints:
                    seen_hints.add(full)
                    think_chunks.append(full)
                    self._emit_callback(thinking_callback, full)
                    self._emit_callback(status_callback, full[:180])
                continue
            if full:
                if full.startswith(last_full_text):
                    delta = full[len(last_full_text) :]
                    last_full_text = full
                else:
                    delta = full
                    last_full_text = last_full_text + delta
                if delta:
                    vis_delta = self._emit_delta_with_think_filter(
                        delta,
                        splitter=think_splitter,
                        stream_callback=stream_callback,
                        thinking_callback=thinking_callback,
                        thinking_acc=think_chunks,
                    )
                    if vis_delta:
                        vis_chunks.append(vis_delta)

        if self._stop_event.is_set():
            done = False
        flushed_vis = self._flush_think_filter(
            splitter=think_splitter,
            stream_callback=stream_callback,
            thinking_callback=thinking_callback,
            thinking_acc=think_chunks,
        )
        if flushed_vis:
            vis_chunks.append(flushed_vis)

        visible_full, extra_think = _split_think_tags(last_full_text)
        final_content = visible_full or "".join(vis_chunks)
        if extra_think and extra_think not in "\n".join(think_chunks):
            think_chunks.append(extra_think)
        combined_think = "\n".join(t.strip() for t in think_chunks if t and t.strip()).strip()
        thinking_only = bool(combined_think and not final_content.strip())
        transitional_only = bool(final_content.strip() and is_transitional_copilot_text(final_content))
        out: dict[str, Any] = {
            "content": final_content,
            "model": model_label,
            "provider": self.provider_name,
            "conversation_id": conv_id,
            "done": False if (thinking_only or transitional_only) else done,
            "raw": raw_events,
        }
        if combined_think:
            out["thinking"] = combined_think
        if thinking_only:
            out["thinking_only"] = True
        if transitional_only:
            out["transitional_only"] = True
        return out


class SecurityCopilotTransport(_BaseCopilotTransport):
    """Microsoft Security Copilot Graph Beta transport (workspaces/sessions/prompts/evaluations)."""

    provider_name = "security_copilot"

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
        base = (config.base_url or config.ms_graph_base_url or DEFAULT_M365_COPILOT_GRAPH_URL).rstrip("/")
        self.graph_base_url = base
        self.workspace_id = (config.ms_security_workspace or "default").strip() or "default"
        self.poll_interval = max(0.1, float(config.ms_security_poll_interval))
        token = config.ms_bearer_token or config.api_key
        self.token_resolver = token_resolver or CopilotTokenResolver.from_config(
            config,
            resource=_graph_resource_from_url(base),
            bearer_token=token,
            session=session,
            provider="security_copilot",
        )

    def _headers(self, *, force_refresh: bool = False) -> dict[str, str]:
        token = self.token_resolver.get_token(
            force_refresh=force_refresh,
            error_cls=lambda msg: self._make_error(
                msg, provider=self.provider_name, endpoint=self.graph_base_url
            ),
        )
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        }

    def _workspace_url(self) -> str:
        return f"{self.graph_base_url}/security/securityCopilot/workspaces/{self.workspace_id}"

    def _request_msal(
        self,
        method: str,
        url: str,
        *,
        json_payload: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> requests.Response:
        return self._request_with_token_retry(
            method,
            url,
            headers_fn=lambda fr: self._headers(force_refresh=fr),
            token_resolver=self.token_resolver,
            json_payload=json_payload,
            timeout=timeout,
        )

    def check_connection(self) -> dict[str, Any]:
        """Probe the configured Security Copilot workspace."""
        url = self._workspace_url()
        try:
            resp = self._request_msal("GET", url, timeout=min(20.0, self.config.timeout))
            try:
                data = resp.json()
            except ValueError:
                data = {}
            finally:
                resp.close()
            ws_name = str(data.get("displayName") or self.workspace_id) if isinstance(data, dict) else self.workspace_id
            return {
                "ok": True,
                "provider": self.provider_name,
                "base_url": url,
                "models": [f"Security Copilot ({ws_name})"],
                "error": None,
            }
        except Exception as exc:
            return {
                "ok": False,
                "provider": self.provider_name,
                "base_url": url,
                "models": [],
                "error": str(exc),
            }

    def create_session(self, display_name: str | None = None) -> str:
        url = f"{self._workspace_url()}/sessions"
        title = display_name or f"SOCLens Investigation {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}"
        resp = self._request_msal(
            "POST",
            url,
            json_payload={"displayName": title},
        )
        try:
            data = resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON creating Security Copilot session: {exc}",
                provider=self.provider_name,
                endpoint=url,
            ) from exc
        finally:
            resp.close()
        session_id = str(data.get("id") or "").strip() if isinstance(data, dict) else ""
        if not session_id:
            raise self._make_error(
                "Security Copilot API did not return a session id.",
                provider=self.provider_name,
                endpoint=url,
            )
        self.conversation_id = session_id
        return session_id

    def send_turn(
        self,
        text: str,
        *,
        conversation_id: str | None = None,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        model_label: str = "Security Copilot",
    ) -> dict[str, Any]:
        self._emit_callback(
            status_callback, "Authenticating with Microsoft Entra ID for Security Copilot…"
        )
        session_id = (conversation_id or self.conversation_id or "").strip()
        if not session_id:
            self._emit_callback(status_callback, "Creating Security Copilot session…")
            session_id = self.create_session()
        else:
            self.conversation_id = session_id

        # 1. Create prompt
        self._emit_callback(status_callback, "Submitting Security Copilot prompt…")
        prompts_url = f"{self._workspace_url()}/sessions/{session_id}/prompts"
        p_resp = self._request_msal(
            "POST",
            prompts_url,
            json_payload={"content": text, "type": "prompt"},
        )
        try:
            p_data = p_resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON creating Security Copilot prompt: {exc}",
                provider=self.provider_name,
                endpoint=prompts_url,
            ) from exc
        finally:
            p_resp.close()

        prompt_id = str(p_data.get("id") or "").strip() if isinstance(p_data, dict) else ""
        if not prompt_id:
            raise self._make_error(
                "Security Copilot API did not return a prompt id.",
                provider=self.provider_name,
                endpoint=prompts_url,
            )

        # 2. Trigger evaluation
        self._emit_callback(status_callback, "Triggering Security Copilot evaluation…")
        evals_url = f"{prompts_url}/{prompt_id}/evaluations"
        e_resp = self._request_msal("POST", evals_url, json_payload={})
        try:
            e_data = e_resp.json()
        except ValueError as exc:
            raise self._make_error(
                f"Invalid JSON triggering Security Copilot evaluation: {exc}",
                provider=self.provider_name,
                endpoint=evals_url,
            ) from exc
        finally:
            e_resp.close()

        eval_id = str(e_data.get("id") or "").strip() if isinstance(e_data, dict) else ""
        if not eval_id:
            raise self._make_error(
                "Security Copilot API did not return an evaluation id.",
                provider=self.provider_name,
                endpoint=evals_url,
            )

        # 3. Poll evaluation until completed/failed/cancelled
        poll_url = f"{evals_url}/{eval_id}"
        start_ts = time.monotonic()
        deadline = start_ts + max(10.0, float(self.config.timeout))
        last_data: dict[str, Any] = e_data if isinstance(e_data, dict) else {}
        last_state = ""
        last_hb = 0.0
        seen_progress: set[str] = set()

        while time.monotonic() < deadline:
            self._check_cancelled(poll_url)
            state = str(last_data.get("state") or "").strip().lower()
            prog_msg = str(
                last_data.get("statusMessage") or last_data.get("progressMessage") or ""
            ).strip()
            if prog_msg and prog_msg not in seen_progress:
                seen_progress.add(prog_msg)
                self._emit_callback(thinking_callback, prog_msg)
            now_mono = time.monotonic()
            if state != last_state or (now_mono - last_hb) >= 4.0:
                last_state = state
                last_hb = now_mono
                elapsed_s = int(max(0.0, now_mono - start_ts))
                self._emit_callback(
                    status_callback,
                    f"Polling Security Copilot evaluation (state: {state or 'queued'}, {elapsed_s}s elapsed)…",
                )
            if state in ("completed", "succeeded"):
                result_obj = last_data.get("result")
                raw_content = ""
                if isinstance(result_obj, Mapping):
                    raw_content = str(result_obj.get("content") or result_obj.get("text") or "").strip()
                elif isinstance(last_data.get("content"), str):
                    raw_content = last_data["content"].strip()
                content, extra_think = _split_think_tags(raw_content)
                if extra_think and extra_think not in seen_progress:
                    seen_progress.add(extra_think)
                    self._emit_callback(thinking_callback, extra_think)
                if content and stream_callback is not None:
                    stream_callback(content)
                combined_think = "\n".join(
                    p.strip() for p in ([*seen_progress]) if p and p.strip()
                ).strip()
                thinking_only = bool(combined_think and not content)
                transitional_only = bool(content and _is_transitional_copilot_text(content))
                out: dict[str, Any] = {
                    "content": content,
                    "model": model_label,
                    "provider": self.provider_name,
                    "conversation_id": session_id,
                    "done": not (thinking_only or transitional_only),
                    "raw": last_data,
                }
                if combined_think:
                    out["thinking"] = combined_think
                if thinking_only:
                    out["thinking_only"] = True
                if transitional_only:
                    out["transitional_only"] = True
                return out
            if state in ("failed", "cancelled", "canceled"):
                err_detail = str(last_data.get("error") or last_data.get("state") or state)
                raise self._make_error(
                    f"Security Copilot evaluation {state}: {err_detail}",
                    provider=self.provider_name,
                    endpoint=poll_url,
                )

            self._wait_or_cancel(self.poll_interval, poll_url)
            g_resp = self._request_msal("GET", poll_url)
            try:
                polled = g_resp.json()
                if isinstance(polled, dict):
                    last_data = polled
            except ValueError:
                pass
            finally:
                g_resp.close()

        raise self._make_conn_error(
            f"Timed out waiting for Security Copilot evaluation after {self.config.timeout:.0f}s.",
            provider=self.provider_name,
            endpoint=poll_url,
        )
