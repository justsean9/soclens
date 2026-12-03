"""WebRuntimeState subsystem mixin: RuntimeClientsMixin."""

from __future__ import annotations

import contextlib
import copy
import functools
import hashlib
import logging
import os
import re
import threading
import time
import uuid
import weakref
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from soclens.connectors.osint import OSINTClient
from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es import (
    SPLUNK_ES_APP,
    SplunkESClient,
)
from soclens.core_config.config import (
    ConfigurationError,
    OSINTConfig,
    SentinelOneConfig,
    SplunkConfig,
    _normalize_llm_provider,
    get_local_llm_config,
    get_osint_config,
    get_rf_base_url,
    get_rf_sandbox_token,
    get_rf_token,
    get_rf_token_instances,
    get_rf_verify_ssl,
    get_sentinelone_config,
    get_sentinelone_instances,
    get_splunk_config,
    get_splunk_instances,
    is_global_insecure_ssl,
    normalize_llm_model_name,
    suppress_insecure_ssl_warnings,
)
from soclens.core_config.settings import (
    LLM_PROVIDER_CHOICES,
    get_effective_setting,
)
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
)
from soclens.llm_runtime import LocalLLMClient, discover_available_ai_models
from soclens.platform.api_access import (
    credential_fingerprint,
    is_permanent_access_denial,
)
from soclens.web.runtime.helpers import (
    WebRuntimeAttrs,
    _accepts_kwarg,
    _bounded_wire_preview,
    _has_concrete_request,
    _normalize_wire_path,
)
from soclens.web.security import (
    get_request_user_scope,
    redact_web_payload,
)

if TYPE_CHECKING:
    pass

logger = logging.getLogger("soclens.web")
_CLIENT_POOL_KDF_SALT: bytes = os.urandom(16)


@functools.lru_cache(maxsize=256)
def _derive_pool_cred_digest(normalized_parts: tuple[str, ...]) -> str:
    """Derive a non-reversible PBKDF2-HMAC-SHA256 fingerprint for in-memory client pooling."""
    material = "\x00".join(normalized_parts).encode("utf-8", errors="replace")
    return hashlib.pbkdf2_hmac("sha256", material, _CLIENT_POOL_KDF_SALT, 200_000).hex()[:16]

def _state_mod() -> Any:
    import soclens.web.state as _st

    return _st

class RuntimeClientsMixin(WebRuntimeAttrs):
    @staticmethod
    def _is_loopback_url(url: str | None) -> bool:
        raw = str(url or "").strip()
        if not raw:
            return False
        parsed = urlsplit(raw if "://" in raw else f"https://{raw}")
        host = (parsed.hostname or "").strip().lower()
        return host in ("127.0.0.1", "localhost", "::1")

    def is_mock_db_isolated(self) -> bool:
        """Return True when active storage is a dedicated isolated mock DB (SQLite or Postgres)."""
        if self.storage_error is not None:
            return False
        cfg = getattr(self.storage, "config", None)
        if cfg is None:
            return False
        try:
            dialect = cfg.effective_dialect()
            if dialect == "sqlite" and cfg.sqlite_path is not None:
                return Path(cfg.sqlite_path).resolve() == self.mock_api_manager.isolated_db_path.resolve()
            if dialect == "postgres":
                iso_pg = str(getattr(self.mock_api_manager, "isolated_pg_db_name", "") or "").strip()
                if not iso_pg:
                    return False
                db_name = str(cfg.database or "").strip()
                if not db_name and cfg.dsn:
                    from sqlalchemy.engine import make_url

                    db_name = str(make_url(cfg.dsn).database or "").strip()
                return db_name == iso_pg
            return False
        except Exception:
            return False

    def is_mock_isolation_active(self) -> bool:
        """Return True when strict mock isolation mode is active via setting or active mock URLs."""
        flag = str(get_effective_setting("mock_ai_real_data_isolation") or "").strip().lower()
        if flag in ("1", "true", "yes", "on"):
            return True
        if self.is_mock_db_isolated():
            return True
        try:
            rf_url = get_rf_base_url("core")
            if self.mock_api_manager.is_url_targeting_rf_mock(rf_url):
                return True
        except Exception:
            pass
        try:
            s1_url = get_sentinelone_config(required=False).console_url
            if self.mock_api_manager.is_url_targeting_s1_mock(s1_url):
                return True
        except Exception:
            pass
        return False

    def _is_real_db_blocked_for_ai(self) -> bool:
        """Return True when mock isolation is on and active DB could contain real historical data."""
        return self.is_mock_isolation_active() and not self.is_mock_db_isolated()

    @property
    def web_layout_profile(self) -> str:
        """Return the isolated workspace layout profile key for the Web UI."""
        return f"{self.storage.config.profile_name}::web"

    def _resolve_runtime_verify_ssl_override(
        self,
        *,
        force_insecure_only: bool = False,
    ) -> bool | str | None:
        """Return active runtime SSL override, or ``None`` to preserve config precedence."""
        override = self._verify_ssl_override
        if override is not None:
            if force_insecure_only and override is not False:
                return None
            return override
        if is_global_insecure_ssl():
            return False
        return None

    def get_effective_verify_ssl(self) -> bool | str:
        """Return the active SSL verification mode."""
        if self._verify_ssl_override is not None:
            return self._verify_ssl_override
        if is_global_insecure_ssl():
            return False
        if self.rf_client is not None:
            cv = getattr(self.rf_client, "verify_ssl", None)
            if isinstance(cv, (bool, str)):
                return cv
        return get_rf_verify_ssl()

    def set_insecure_ssl(self, insecure: bool) -> bool | str:
        """Toggle session SSL verification mode across all integrations."""
        target: bool | str = False if insecure else True
        with self._lock:
            self._verify_ssl_override = target
            if target is False:
                suppress_insecure_ssl_warnings()

            rf = self.rf_client
            if rf is not None:
                set_fn = getattr(rf, "set_verify_ssl", None)
                if callable(set_fn):
                    set_fn(target)
                elif hasattr(rf, "verify_ssl"):
                    rf.verify_ssl = target
                    rf_sess = getattr(rf, "session", None)
                    if rf_sess is not None and hasattr(rf_sess, "verify"):
                        rf_sess.verify = target

            s1 = self.s1_client
            if s1 is not None:
                if hasattr(s1, "verify_ssl"):
                    s1.verify_ssl = target
                if isinstance(getattr(s1, "config", None), SentinelOneConfig):
                    s1.config = replace(s1.config, verify_ssl=target)
                s1_sess = getattr(s1, "session", None)
                if s1_sess is not None and hasattr(s1_sess, "verify"):
                    s1_sess.verify = target

            for sp in (self.splunk_client, self.splunk_es_client):
                if sp is None:
                    continue
                inner = getattr(sp, "client", None)
                target_sp: Any = inner if inner is not None else sp
                if hasattr(target_sp, "verify_ssl"):
                    target_sp.verify_ssl = target
                sp_cfg = getattr(target_sp, "config", None)
                if isinstance(sp_cfg, SplunkConfig):
                    target_sp.config = replace(sp_cfg, verify_ssl=target)
                sp_sess = getattr(target_sp, "session", None)
                if sp_sess is not None and hasattr(sp_sess, "verify"):
                    sp_sess.verify = target

            osint_cli = self.osint_client
            if osint_cli is not None:
                osint_cfg = getattr(osint_cli, "config", None)
                if isinstance(osint_cfg, OSINTConfig):
                    osint_cli.config = replace(osint_cfg, verify_ssl=target)

            llm = self.llm_client
            if llm is not None:
                llm_set_fn = getattr(llm, "set_verify_ssl", None)
                if callable(llm_set_fn):
                    llm_set_fn(target)

        self.clear_ai_models_cache()
        self.sse_bus.publish("status", self.get_status_payload())
        return target

    def record_http_wire(
        self,
        *,
        service: str,
        method: str,
        path: str,
        status_code: int | None,
        duration_ms: float | None = None,
        request_preview: Any = None,
        response_preview: Any = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        """Append a redacted outbound HTTP wire metadata record to the ring buffer."""
        clean_path = str(redact_web_payload(_normalize_wire_path(path)[:2048]))
        entry: dict[str, Any] = {
            "id": f"wire-{uuid.uuid4().hex[:10]}",
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "stream": "HTTP_WIRE",
            "service": str(service or "http"),
            "method": str(method or "GET").upper(),
            "path": clean_path,
            "status_code": status_code,
            "duration_ms": round(float(duration_ms), 2) if duration_ms is not None else None,
            "request_preview": _bounded_wire_preview(request_preview),
            "response_preview": _bounded_wire_preview(response_preview),
            "error": _bounded_wire_preview(error, 500) if error else "",
        }
        with self._wire_lock:
            self.http_wire_buffer.append(entry)
        return entry

    def get_http_wire_entries(self, limit: int = 500) -> list[dict[str, Any]]:
        """Return a snapshot of recent redacted HTTP wire records."""
        safe_limit = max(1, min(int(limit), 500))
        with self._wire_lock:
            items = list(self.http_wire_buffer)
        return items[-safe_limit:]

    def clear_http_wire(self) -> None:
        """Clear the in-memory HTTP wire ring buffer."""
        with self._wire_lock:
            self.http_wire_buffer.clear()

    def _attach_wire_hook(self, client_obj: Any, *, service: str) -> Any:
        """Attach a weakref-safe HTTP wire recorder to concrete client ``_request``."""
        if client_obj is None:
            return None
        target = client_obj
        if not _has_concrete_request(target):
            inner = getattr(client_obj, "client", None)
            if _has_concrete_request(inner):
                target = inner
            else:
                return client_obj

        orig_fn = getattr(target, "_request", None)
        if not callable(orig_fn) or getattr(orig_fn, "__soclens_wire_wrapped__", False):
            return client_obj

        rt_ref = weakref.ref(self)

        @functools.wraps(orig_fn)
        def _wrapped_request(*args: Any, **kwargs: Any) -> Any:
            t0 = time.perf_counter()
            method = str(args[0] if len(args) >= 1 else kwargs.get("method") or "GET")
            raw_path = (
                args[1]
                if len(args) >= 2
                else (kwargs.get("endpoint") or kwargs.get("url") or kwargs.get("path") or "/")
            )
            req_preview: Any = None
            for key in ("json_data", "json_body", "json", "json_payload", "data", "params"):
                if kwargs.get(key) is not None:
                    req_preview = kwargs[key]
                    break
            if req_preview is None and len(args) >= 3 and args[2] is not None:
                req_preview = args[2]

            try:
                res = orig_fn(*args, **kwargs)
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                rt = rt_ref()
                if rt is not None:
                    try:
                        sc = getattr(exc, "status_code", None)
                        rt.record_http_wire(
                            service=service,
                            method=method,
                            path=str(raw_path),
                            status_code=sc if isinstance(sc, int) else None,
                            duration_ms=elapsed_ms,
                            request_preview=req_preview,
                            response_preview=None,
                            error=str(exc),
                        )
                    except Exception:
                        pass
                raise

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            rt = rt_ref()
            if rt is not None:
                try:
                    if isinstance(res, dict):
                        sc_val: int | None = 200
                        resp_preview: Any = res
                    elif bool(kwargs.get("stream")):
                        raw_sc = getattr(res, "status_code", None)
                        sc_val = raw_sc if isinstance(raw_sc, int) else None
                        resp_preview = "<streaming response>"
                    else:
                        raw_sc = getattr(res, "status_code", None)
                        sc_val = raw_sc if isinstance(raw_sc, int) else None
                        raw_content = getattr(res, "_content", None)
                        if isinstance(raw_content, (bytes, bytearray)) and len(raw_content) > 16384:
                            resp_preview = bytes(raw_content[:16384]).decode(
                                "utf-8", errors="replace"
                            )
                        else:
                            raw_text = getattr(res, "text", None)
                            resp_preview = raw_text if isinstance(raw_text, str) else None
                    rt.record_http_wire(
                        service=service,
                        method=method,
                        path=str(raw_path),
                        status_code=sc_val,
                        duration_ms=elapsed_ms,
                        request_preview=req_preview,
                        response_preview=resp_preview,
                    )
                except Exception:
                    pass
            return res

        _wrapped_request.__soclens_wire_wrapped__ = True  # type: ignore[attr-defined]
        try:
            setattr(target, "_request", _wrapped_request)
        except Exception:
            pass

        def _reattach(new_client: Any) -> Any:
            rt = rt_ref()
            return rt._attach_wire_hook(new_client, service=service) if rt is not None else new_client

        try:
            setattr(client_obj, "_soclens_wire_attach", _reattach)
        except Exception:
            pass
        return client_obj

    def set_active_user_session(
        self,
        analyst_id: str,
        creds: list[dict[str, Any]] | None = None,
        *,
        pam_creds: list[dict[str, Any]] | None = None,
    ) -> None:
        """Hydrate decrypted personal user credentials in memory for the active analyst session."""
        clean_id = str(analyst_id or "").strip()
        norm_id = clean_id.lower()
        cred_map: dict[tuple[str, str], dict[str, Any]] = {}
        for item in creds or []:
            if not isinstance(item, dict):
                continue
            svc = str(item.get("service") or "").strip().lower()
            inst = str(item.get("instance_id") or "").strip() or "primary"
            if svc:
                cred_map[(svc, inst)] = dict(item)
        with self._user_cred_lock:
            self._active_user_analyst_id = clean_id
            self._active_user_creds = cred_map
            if norm_id:
                self._user_creds_by_analyst[norm_id] = dict(cred_map)
            if pam_creds is not None:
                pam_map: dict[tuple[str, str], dict[str, Any]] = {}
                for item in pam_creds:
                    if not isinstance(item, dict):
                        continue
                    svc = str(item.get("service") or "").strip().lower()
                    inst = str(item.get("instance_id") or "").strip() or "primary"
                    if svc:
                        pam_map[(svc, inst)] = dict(item)
                self._user_pam_creds = pam_map
                if norm_id:
                    self._user_pam_creds_by_analyst[norm_id] = dict(pam_map)
                self._user_pam_last_error = ""
        for svc_name in ("recorded_future", "recorded_future_sandbox", "sentinelone", "splunk", "splunk_es"):
            self.clear_service_denials(svc_name)
        self.reload_clients()

    def clear_active_user_session(self, *, analyst_id: str | None = None) -> None:
        """Purge in-memory decrypted personal & PAM-hydrated user credentials on lock."""
        norm_target = str(analyst_id or "").strip().lower()
        with self._user_cred_lock:
            if norm_target:
                self._user_creds_by_analyst.pop(norm_target, None)
                self._user_pam_creds_by_analyst.pop(norm_target, None)
                if str(self._active_user_analyst_id or "").strip().lower() == norm_target:
                    self._active_user_analyst_id = ""
                    self._active_user_creds.clear()
                    self._user_pam_creds.clear()
                    self._user_pam_last_error = ""
            else:
                self._active_user_analyst_id = ""
                self._active_user_creds.clear()
                self._user_pam_creds.clear()
                self._user_creds_by_analyst.clear()
                self._user_pam_creds_by_analyst.clear()
                self._user_pam_last_error = ""
        self.reload_clients()

    def get_user_pam_status(self) -> dict[str, Any]:
        with self._user_cred_lock:
            return {
                "hydrated": bool(self._user_pam_creds),
                "hydrated_slots": sorted(f"{svc}:{inst}" for svc, inst in self._user_pam_creds),
                "last_error": self._user_pam_last_error,
            }

    def _get_user_cred(
        self,
        service: str,
        instance_id: str = "primary",
        *,
        analyst_id: str | None = None,
    ) -> dict[str, Any] | None:
        svc = str(service or "").strip().lower()
        inst = str(instance_id or "").strip() or "primary"
        req_scope = get_request_user_scope()
        eff_aid = str(analyst_id or "").strip()
        if not eff_aid and req_scope is not None:
            req_uid, req_unlocked = req_scope
            if not req_unlocked:
                return None
            eff_aid = req_uid
        norm_aid = eff_aid.lower()
        with self._user_cred_lock:
            if norm_aid:
                pam_map = self._user_pam_creds_by_analyst.get(norm_aid, {})
                db_map = self._user_creds_by_analyst.get(norm_aid, {})
                if not pam_map and not db_map and str(self._active_user_analyst_id or "").strip().lower() == norm_aid:
                    pam_map = self._user_pam_creds
                    db_map = self._active_user_creds
            else:
                pam_map = self._user_pam_creds
                db_map = self._active_user_creds
            pam_rec = pam_map.get((svc, inst))
            db_rec = db_map.get((svc, inst))
            if pam_rec is not None:
                merged = dict(db_rec or {})
                merged.update(pam_rec)
                if db_rec and isinstance(db_rec.get("secrets"), dict) and isinstance(pam_rec.get("secrets"), dict):
                    s = dict(db_rec["secrets"])
                    s.update(pam_rec["secrets"])
                    merged["secrets"] = s
                return merged
            return dict(db_rec) if db_rec is not None else None

    def _get_user_secret(self, service: str, instance_id: str, secret_key: str) -> str | None:
        rec = self._get_user_cred(service, instance_id)
        if not rec:
            return None
        secrets_dict = rec.get("secrets")
        if not isinstance(secrets_dict, dict):
            return None
        val = str(secrets_dict.get(secret_key) or "").strip()
        return val or None

    @staticmethod
    def _normalize_credential_scope(scope: str | None) -> Literal["global", "personal"]:
        clean = str(scope or "global").strip().lower()
        if clean not in ("global", "personal"):
            raise ValueError(f"Unsupported credential scope: {scope!r}")
        return clean  # type: ignore[return-value]

    def is_user_session_unlocked(self) -> bool:
        """Return True if an individual user session is unlocked in memory."""
        with self._user_cred_lock:
            return bool(self._active_user_analyst_id)

    def get_active_user_analyst_id(self) -> str:
        """Return the analyst ID currently unlocked in runtime memory (empty if locked)."""
        with self._user_cred_lock:
            return str(self._active_user_analyst_id or "").strip()

    def _service_aliases(self, service: str) -> tuple[str, ...]:
        svc = str(service or "").strip().lower()
        if svc in ("splunk", "splunk_es"):
            return ("splunk", "splunk_es")
        return (svc,) if svc else ()

    def _get_splunk_personal_auth(
        self, instance_id: str = "primary"
    ) -> tuple[str | None, str | None, str | None]:
        """Resolve ``(token, username, password)`` for personal Splunk/ES access."""
        for svc in ("splunk", "splunk_es"):
            cred = self._get_user_cred(svc, instance_id)
            tok = (
                self._get_user_secret(svc, instance_id, "token")
                or self._get_user_secret(svc, instance_id, "api_token")
            )
            pwd = self._get_user_secret(svc, instance_id, "password")
            user = (str(cred.get("username") or "").strip() if cred else "") or None
            if tok or (user and pwd):
                return tok, user, pwd
        return None, None, None

    def get_personal_credentials_summary(self) -> dict[str, bool]:
        """Return ``{service: bool}`` indicating which personal clients have active credentials."""
        rf_active = self.rf_client is not None
        if not rf_active:
            primary_rf_url = get_rf_base_url("core")
            if self.mock_api_manager.is_url_targeting_rf_mock(primary_rf_url) or bool(
                self._get_user_secret("recorded_future", "primary", "api_token")
            ):
                rf_active = True
            else:
                for inst in get_rf_token_instances(include_unauthenticated=True):
                    if inst.is_primary:
                        continue
                    if self.mock_api_manager.is_url_targeting_rf_mock(inst.base_url) or bool(
                        self._get_user_secret("recorded_future", inst.instance_id, "api_token")
                    ):
                        rf_active = True
                        break

        s1_active = self.s1_client is not None
        if not s1_active:
            verify_ssl = self._resolve_runtime_verify_ssl_override()
            for s1_inst in get_sentinelone_instances(verify_ssl=verify_ssl, include_unauthenticated=True):
                if self.mock_api_manager.is_url_targeting_s1_mock(s1_inst.config.console_url) or bool(
                    self._get_user_secret("sentinelone", s1_inst.instance_id, "api_token")
                ):
                    s1_active = True
                    break

        es_active = self.splunk_es_client is not None
        if not es_active:
            for sp_inst in get_splunk_instances(include_unauthenticated=True, app=SPLUNK_ES_APP):
                tok, user, pwd = self._get_splunk_personal_auth(sp_inst.instance_id)
                if sp_inst.config.host and (tok or (user and pwd)):
                    es_active = True
                    break

        return {
            "splunk_es": es_active,
            "sentinelone": s1_active,
            "recorded_future": rf_active,
        }

    def describe_missing_personal_credential_payload(
        self,
        service_label: str,
        *,
        service: str | None = None,
        instance_id: str | None = None,
    ) -> dict[str, Any]:
        """Return structured 400 payload and message when a mutating action lacks a personal token."""
        clean_inst = str(instance_id or "").strip()
        inst_hint = f" for instance '{clean_inst}'" if clean_inst and clean_inst != "primary" else ""
        norm_svc = str(service or service_label or "").strip().lower().replace(" ", "_")
        if norm_svc in ("splunk", "splunk_es"):
            canonical_svc = "splunk"
        elif norm_svc in ("s1", "sentinelone"):
            canonical_svc = "sentinelone"
        elif norm_svc in ("rf", "recorded_future"):
            canonical_svc = "recorded_future"
        else:
            canonical_svc = norm_svc

        unlocked = self.is_user_session_unlocked()
        active_uid = self.get_active_user_analyst_id()
        cur_prof = str(getattr(self.storage.config, "profile_name", "default") or "default").strip() or "default"

        if not unlocked:
            has_pw = False
            if self.storage_error is None:
                with contextlib.suppress(Exception):
                    has_pw = self.storage.has_user_profile()
            if has_pw:
                msg = (
                    f"{service_label} actions require an unlocked personal token{inst_hint}: "
                    "unlock your User Profile to activate your saved personal credentials (or configure in User Settings Alt+3)."
                )
            else:
                msg = (
                    f"{service_label} actions require a personal token{inst_hint}: "
                    "unlock your User Profile and configure your personal credential in User Settings (Alt+3)."
                )
            return {
                "ok": False,
                "error": msg,
                "requires_user_unlock": True,
                "requires_personal_credential": True,
                "user_unlocked": False,
                "service": canonical_svc,
                "instance_id": clean_inst or "primary",
                "profile_name": cur_prof,
            }

        extra_hints: list[str] = []
        aliases = self._service_aliases(canonical_svc)
        with self._user_cred_lock:
            configured_insts = sorted(
                {
                    inst_k
                    for (svc_k, inst_k), rec in self._active_user_creds.items()
                    if svc_k in aliases and bool(rec.get("secrets"))
                }
            )
            pam_insts = sorted(
                {
                    inst_k
                    for (svc_k, inst_k), rec in self._user_pam_creds.items()
                    if svc_k in aliases and bool(rec.get("secrets"))
                }
            )
        all_other_insts = sorted(
            i for i in (set(configured_insts) | set(pam_insts)) if i != (clean_inst or "primary")
        )
        if all_other_insts:
            extra_hints.append(f"configured on instance(s): {', '.join(all_other_insts)}")

        if not configured_insts and active_uid and self.storage_error is None:
            with contextlib.suppress(Exception):
                prof_rows = self.storage.list_user_credential_profiles(active_uid)
                other_profs = [
                    str(r["profile_name"])
                    for r in prof_rows
                    if str(r.get("profile_name") or "") != cur_prof
                    and any(s in aliases for s in (r.get("services") or []))
                ]
                if other_profs:
                    extra_hints.append(
                        f"saved under profile(s): {', '.join(other_profs)}; active profile is '{cur_prof}'"
                    )

        hint_suffix = f" ({'; '.join(extra_hints)})" if extra_hints else ""
        return {
            "ok": False,
            "error": (
                f"Personal {service_label} token{inst_hint} is not configured{hint_suffix}: "
                "add your personal API token in User Settings (Alt+3) before taking action."
            ),
            "requires_user_unlock": False,
            "requires_personal_credential": True,
            "user_unlocked": True,
            "service": canonical_svc,
            "instance_id": clean_inst or "primary",
            "profile_name": cur_prof,
        }

    def describe_missing_personal_credential_error(
        self,
        service_label: str,
        *,
        instance_id: str | None = None,
    ) -> str:
        """Return an actionable message when a mutating action lacks a personal token."""
        payload = self.describe_missing_personal_credential_payload(
            service_label, instance_id=instance_id
        )
        return str(payload["error"])

    def _select_instance_client(
        self,
        clients: list[tuple[str, str, Any]],
        *,
        service: str,
        injected_client: Any = None,
        instance_id: str | None = None,
    ) -> Any:
        clean_inst = str(instance_id or "").strip() or None
        if clean_inst is not None:
            if clean_inst.lower() == "primary" and injected_client is not None:
                return self._attach_wire_hook(injected_client, service=service)
            for cid, _lbl, cli in clients:
                if cid == clean_inst:
                    return cli
            low_inst = clean_inst.lower()
            for cid, _lbl, cli in clients:
                if str(cid).strip().lower() == low_inst:
                    return cli
            return None
        if injected_client is not None:
            return self._attach_wire_hook(injected_client, service=service)
        return clients[0][2] if clients else None

    def _ensure_client_pool(self) -> tuple[threading.RLock, OrderedDict[tuple[Any, ...], Any]]:
        pool_lock = getattr(self, "_client_pool_lock", None)
        pool_cache = getattr(self, "_client_pool_cache", None)
        if pool_lock is not None and pool_cache is not None:
            return pool_lock, pool_cache
        guard = getattr(self, "_lock", None)
        if guard is not None:
            with guard:
                if getattr(self, "_client_pool_lock", None) is None:
                    self._client_pool_lock = threading.RLock()
                if getattr(self, "_client_pool_cache", None) is None:
                    self._client_pool_cache: OrderedDict[tuple[Any, ...], Any] = OrderedDict()
                return self._client_pool_lock, self._client_pool_cache
        self._client_pool_lock = threading.RLock()
        self._client_pool_cache = OrderedDict()
        return self._client_pool_lock, self._client_pool_cache

    @staticmethod
    def _cred_digest(*parts: Any) -> str:
        return _derive_pool_cred_digest(tuple(str(part or "") for part in parts))

    @staticmethod
    def _close_client_quietly(client: Any) -> None:
        if client is None:
            return
        close_fn = getattr(client, "close", None)
        if callable(close_fn):
            with contextlib.suppress(Exception):
                close_fn()
            return
        sess = getattr(client, "session", None)
        if sess is not None:
            sess_close = getattr(sess, "close", None)
            if callable(sess_close):
                with contextlib.suppress(Exception):
                    sess_close()

    def _get_or_create_pooled_client(
        self,
        cache_key: tuple[Any, ...],
        factory: Callable[[], Any],
        *,
        max_entries: int = 48,
    ) -> Any:
        pool_lock, pool = self._ensure_client_pool()
        with pool_lock:
            cached = pool.get(cache_key)
            if cached is not None:
                pool.move_to_end(cache_key)
                return cached
        created = factory()
        evicted_list: list[Any] = []
        with pool_lock:
            existing = pool.get(cache_key)
            if existing is not None:
                pool.move_to_end(cache_key)
                evicted_list.append(created)
                created = existing
            else:
                pool[cache_key] = created
                while len(pool) > max_entries:
                    _, old_cli = pool.popitem(last=False)
                    evicted_list.append(old_cli)
        for old in evicted_list:
            self._close_client_quietly(old)
        return created

    def invalidate_cached_clients(self) -> None:
        """Close and evict all pooled connector/LLM HTTP clients (called on settings/auth change or shutdown)."""
        pool_lock, pool = self._ensure_client_pool()
        with pool_lock:
            stale = list(pool.values())
            pool.clear()
        _derive_pool_cred_digest.cache_clear()
        for cli in stale:
            self._close_client_quietly(cli)

    def get_rf_clients(
        self, *, scope: Literal["global", "personal"] = "global"
    ) -> list[tuple[str, str, RecordedFutureClient]]:
        """Return configured Recorded Future clients for ``scope`` (``global`` or ``personal``)."""
        eff_scope = self._normalize_credential_scope(scope)
        clients: list[tuple[str, str, RecordedFutureClient]] = []
        verify_ssl = self.get_effective_verify_ssl()
        mock_isolated = self.is_mock_isolation_active()
        primary_url = get_rf_base_url("core")
        primary_is_mock = self.mock_api_manager.is_url_targeting_rf_mock(primary_url)
        if self.rf_client is not None:
            clients.append(
                ("primary", "Primary RF Token", self._attach_wire_hook(self.rf_client, service="recorded_future"))
            )
        else:
            primary_tok: str | None
            primary_sbx: str | None
            if eff_scope == "personal":
                if primary_is_mock:
                    primary_tok = self.mock_api_manager.rf_config.api_token
                    primary_sbx = primary_tok
                else:
                    primary_tok = self._get_user_secret("recorded_future", "primary", "api_token")
                    primary_sbx = self._get_user_secret("recorded_future", "primary", "sandbox_token")
            else:
                primary_tok = get_rf_token(required=False)
                primary_sbx = (
                    get_rf_sandbox_token(required=False, default_core_token=primary_tok)
                    if primary_tok
                    else None
                )
            if primary_tok and (not mock_isolated or primary_is_mock or self._is_loopback_url(primary_url)):
                try:
                    rf_cls = _state_mod().RecordedFutureClient
                    pool_key = (
                        "rf",
                        id(rf_cls),
                        eff_scope,
                        "primary",
                        primary_url,
                        self._cred_digest(primary_tok, primary_sbx),
                        str(verify_ssl),
                        bool(mock_isolated),
                        str(self.workspace_dir),
                    )

                    def _make_primary_rf() -> RecordedFutureClient:
                        c = rf_cls(
                            api_token=primary_tok,
                            sandbox_token=(primary_sbx or "") if eff_scope == "personal" else primary_sbx,
                            asi_api_key="" if eff_scope == "personal" else None,
                            pfi_token="" if eff_scope == "personal" else None,
                            riskrecon_token="" if eff_scope == "personal" else None,
                            error_log_dir=self.workspace_dir / "logs",
                            verify_ssl=verify_ssl,
                            stop_event=self.shutdown_event,
                        )
                        if primary_is_mock or self._is_loopback_url(primary_url):
                            c.session.trust_env = False
                        return c

                    cli = self._get_or_create_pooled_client(pool_key, _make_primary_rf)
                    clients.append(
                        ("primary", "Primary RF Token", self._attach_wire_hook(cli, service="recorded_future"))
                    )
                except ConfigurationError:
                    pass
        for inst in get_rf_token_instances(include_unauthenticated=True):
            if inst.is_primary:
                continue
            inst_is_mock = self.mock_api_manager.is_url_targeting_rf_mock(inst.base_url)
            if mock_isolated and not inst_is_mock and not self._is_loopback_url(inst.base_url):
                continue
            eff_inst_tok: str | None
            eff_inst_sbx: str | None
            if eff_scope == "personal":
                if inst_is_mock:
                    eff_inst_tok = self.mock_api_manager.rf_config.api_token
                    eff_inst_sbx = eff_inst_tok
                else:
                    eff_inst_tok = self._get_user_secret("recorded_future", inst.instance_id, "api_token")
                    eff_inst_sbx = self._get_user_secret("recorded_future", inst.instance_id, "sandbox_token")
            else:
                eff_inst_tok = inst.api_token or None
                eff_inst_sbx = None
            if not eff_inst_tok:
                continue
            try:
                rf_cls = _state_mod().RecordedFutureClient
                inst_pool_key = (
                    "rf",
                    id(rf_cls),
                    eff_scope,
                    inst.instance_id,
                    inst.base_url,
                    self._cred_digest(eff_inst_tok, eff_inst_sbx),
                    str(verify_ssl),
                    bool(mock_isolated),
                    str(self.workspace_dir),
                )

                def _make_inst_rf() -> RecordedFutureClient:
                    c = rf_cls(
                        api_token=eff_inst_tok,
                        sandbox_token=(eff_inst_sbx or "") if eff_scope == "personal" else eff_inst_sbx,
                        asi_api_key="" if eff_scope == "personal" else None,
                        pfi_token="" if eff_scope == "personal" else None,
                        riskrecon_token="" if eff_scope == "personal" else None,
                        base_url=inst.base_url,
                        error_log_dir=self.workspace_dir / "logs",
                        verify_ssl=verify_ssl,
                        stop_event=self.shutdown_event,
                    )
                    if inst_is_mock or self._is_loopback_url(inst.base_url):
                        c.session.trust_env = False
                    return c

                client = self._get_or_create_pooled_client(inst_pool_key, _make_inst_rf)
                clients.append(
                    (inst.instance_id, inst.label, self._attach_wire_hook(client, service="recorded_future"))
                )
            except ConfigurationError:
                continue
        return clients

    def get_rf_client(
        self,
        *,
        instance_id: str | None = None,
        scope: Literal["global", "personal"] = "global",
    ) -> RecordedFutureClient | None:
        return self._select_instance_client(
            self.get_rf_clients(scope=scope),
            service="recorded_future",
            injected_client=self.rf_client,
            instance_id=instance_id,
        )

    def get_personal_rf_clients(self) -> list[tuple[str, str, RecordedFutureClient]]:
        """Return Recorded Future clients backed strictly by personal tokens (or injected test client)."""
        return self.get_rf_clients(scope="personal")

    def get_personal_rf_client(self, *, instance_id: str | None = None) -> RecordedFutureClient | None:
        """Return a personal-credential Recorded Future client for mutating actions."""
        return self._select_instance_client(
            self.get_personal_rf_clients(),
            service="recorded_future",
            injected_client=self.rf_client,
            instance_id=instance_id,
        )

    def get_rf_research_client(self) -> RecordedFutureClient | None:
        """Return the active tenant's global RF client, or fall back to the 'default' profile's global RF key."""
        cli = self.get_rf_client()
        if cli is not None:
            return cli
        if self.is_mock_isolation_active():
            # Never fall back to the default profile's real RF credentials in mock isolation mode
            return None
        fallback_tok: str | None = None
        try:
            from soclens.core_config.settings import get_profile_settings

            def_settings = get_profile_settings(profile="default")
            cand = str(def_settings.get("rf_api_token") or "").strip()
            if cand:
                fallback_tok = cand
        except Exception:
            pass
        if not fallback_tok and self.storage_error is None:
            try:
                db_def = self.storage.get_admin_controlled_setting_map(profile_name="default")
                cand = str(db_def.get("rf_api_token") or "").strip()
                if cand:
                    fallback_tok = cand
            except Exception:
                pass
        if not fallback_tok:
            fallback_tok = str(os.environ.get("RF_API_TOKEN") or "").strip() or None
        if not fallback_tok:
            return None
        try:
            fb_cli = _state_mod().RecordedFutureClient(
                api_token=fallback_tok,
                error_log_dir=self.workspace_dir / "logs",
                verify_ssl=self.get_effective_verify_ssl(),
                stop_event=self.shutdown_event,
            )
            return self._attach_wire_hook(fb_cli, service="recorded_future")
        except ConfigurationError:
            return None

    def require_rf_client(self) -> RecordedFutureClient:
        if self.rf_client is not None:
            return self._attach_wire_hook(self.rf_client, service="recorded_future")
        client = _state_mod().RecordedFutureClient(
            error_log_dir=self.workspace_dir / "logs",
            verify_ssl=self.get_effective_verify_ssl(),
            stop_event=self.shutdown_event,
        )
        return self._attach_wire_hook(client, service="recorded_future")

    def get_service_credential_fp(
        self,
        service: str,
        *,
        scope: Literal["global", "personal"] = "global",
        instance_id: str | None = None,
    ) -> str:
        eff_scope = self._normalize_credential_scope(scope)
        inst = str(instance_id or "").strip() or "primary"
        svc = str(service or "").strip().lower()
        if eff_scope == "personal":
            with self._user_cred_lock:
                uid = self._active_user_analyst_id or "anonymous"
            if svc in ("recorded_future", "recorded_future_sandbox"):
                key_name = "sandbox_token" if svc == "recorded_future_sandbox" else "api_token"
                tok = self._get_user_secret("recorded_future", inst, key_name)
                if not tok and svc == "recorded_future_sandbox":
                    tok = self._get_user_secret("recorded_future", inst, "api_token")
                return credential_fingerprint("personal", uid, svc, inst, tok)
            if svc == "sentinelone":
                tok = self._get_user_secret("sentinelone", inst, "api_token")
                return credential_fingerprint("personal", uid, svc, inst, tok)
            if svc in ("splunk", "splunk_es"):
                cred = self._get_user_cred("splunk", inst)
                p_tok = self._get_user_secret("splunk", inst, "token")
                p_user = str(cred.get("username") or "").strip() if cred else ""
                p_pwd = self._get_user_secret("splunk", inst, "password")
                return credential_fingerprint("personal", uid, svc, inst, p_tok or p_user, p_pwd)
            return credential_fingerprint("personal", uid, svc or "default", inst)

        if svc == "sentinelone":
            if self.s1_client is not None or "s1_client" in self._injected_clients:
                return credential_fingerprint("injected-s1")
            cfg = get_sentinelone_config(required=False)
            return credential_fingerprint(cfg.console_url, cfg.api_token)
        if svc == "recorded_future":
            if self.rf_client is not None or "rf_client" in self._injected_clients:
                tok = getattr(self.rf_client, "api_token", None)
                return credential_fingerprint(tok if isinstance(tok, str) else "injected-rf")
            return credential_fingerprint(get_rf_token(required=False))
        if svc == "recorded_future_sandbox":
            if self.rf_client is not None or "rf_client" in self._injected_clients:
                tok = getattr(self.rf_client, "sandbox_token", None) or getattr(
                    self.rf_client, "api_token", None
                )
                return credential_fingerprint(
                    tok if isinstance(tok, str) else "injected-rf-sandbox"
                )
            core_tok = get_rf_token(required=False)
            return credential_fingerprint(
                get_rf_sandbox_token(required=False, default_core_token=core_tok)
            )
        if svc == "splunk_es":
            if self.splunk_es_client is not None or "splunk_es_client" in self._injected_clients:
                return credential_fingerprint("injected-es")
            es_cfg = get_splunk_config(app=SPLUNK_ES_APP, required=False)
            return credential_fingerprint(es_cfg.host, es_cfg.token or es_cfg.username)
        if svc == "splunk":
            if self.splunk_client is not None or "splunk_client" in self._injected_clients:
                return credential_fingerprint("injected-splunk")
            sp_cfg = get_splunk_config(required=False)
            return credential_fingerprint(sp_cfg.host, sp_cfg.token or sp_cfg.username)
        return credential_fingerprint(svc or "default")

    def record_service_access_denial(
        self,
        service: str,
        exc: Exception,
        *,
        capability: str | None = None,
        scope: Literal["global", "personal"] = "global",
        instance_id: str | None = None,
    ) -> bool:
        raw_sc = getattr(exc, "status_code", None)
        sc: int | None = raw_sc if isinstance(raw_sc, int) else None
        perm_type = str(getattr(exc, "permission_type", "") or "")
        msg = str(redact_web_payload(str(exc)))
        if sc is None:
            m = re.search(r"(?:http\s+|status[=:\s]+)(401|403)\b", msg, re.IGNORECASE)
            if m:
                sc = int(m.group(1))
        if not is_permanent_access_denial(sc, permission_type=perm_type, message=msg):
            return False
        cap = str(capability or service or "api_access").strip()
        fp = self.get_service_credential_fp(service, scope=scope, instance_id=instance_id)
        self.api_access.record_denial(
            cap,
            credential_fp=fp,
            status_code=sc,
            reason=msg,
            permission_type=perm_type,
        )
        return True

    def get_s1_clients(
        self, *, scope: Literal["global", "personal"] = "global"
    ) -> list[tuple[str, str, SentinelOneClient]]:
        """Return configured SentinelOne clients for ``scope`` (``global`` or ``personal``)."""
        eff_scope = self._normalize_credential_scope(scope)
        clients: list[tuple[str, str, SentinelOneClient]] = []
        if self.s1_client is not None:
            clients.append(
                ("primary", "Primary SentinelOne", self._attach_wire_hook(self.s1_client, service="sentinelone"))
            )
        verify_ssl = self._resolve_runtime_verify_ssl_override()
        mock_isolated = self.is_mock_isolation_active()
        for inst in get_sentinelone_instances(verify_ssl=verify_ssl, include_unauthenticated=True):
            if inst.is_primary and self.s1_client is not None:
                continue
            inst_is_mock = self.mock_api_manager.is_url_targeting_s1_mock(inst.config.console_url)
            if mock_isolated and not inst_is_mock and not self._is_loopback_url(inst.config.console_url):
                continue
            if eff_scope == "personal":
                if inst_is_mock:
                    eff_tok = self.mock_api_manager.s1_config.api_token
                else:
                    eff_tok = self._get_user_secret("sentinelone", inst.instance_id, "api_token") or ""
            else:
                eff_tok = inst.config.api_token or ""
            if not eff_tok:
                continue
            eff_cfg = SentinelOneConfig(
                console_url=inst.config.console_url,
                api_token=eff_tok,
                account_id=inst.config.account_id,
                site_id=inst.config.site_id,
                verify_ssl=inst.config.verify_ssl,
                timeout=inst.config.timeout,
            )
            try:
                s1_cls = _state_mod().SentinelOneClient
                s1_key = (
                    "s1",
                    id(s1_cls),
                    eff_scope,
                    inst.instance_id,
                    inst.config.console_url,
                    self._cred_digest(eff_tok, inst.config.account_id, inst.config.site_id),
                    str(inst.config.verify_ssl),
                    bool(mock_isolated),
                )

                def _make_s1() -> SentinelOneClient:
                    c = s1_cls(config=eff_cfg, stop_event=self.shutdown_event)
                    if inst_is_mock or self._is_loopback_url(inst.config.console_url):
                        c.session.trust_env = False
                    return c

                client = self._get_or_create_pooled_client(s1_key, _make_s1)
                clients.append(
                    (inst.instance_id, inst.label, self._attach_wire_hook(client, service="sentinelone"))
                )
            except ConfigurationError:
                continue
        return clients

    def get_s1_client(self, *, instance_id: str | None = None) -> SentinelOneClient | None:
        return self._select_instance_client(
            self.get_s1_clients(),
            service="sentinelone",
            injected_client=self.s1_client,
            instance_id=instance_id,
        )

    def get_personal_s1_clients(self) -> list[tuple[str, str, SentinelOneClient]]:
        """Return SentinelOne clients backed strictly by personal tokens (or injected test client)."""
        return self.get_s1_clients(scope="personal")

    def get_personal_s1_client(self, *, instance_id: str | None = None) -> SentinelOneClient | None:
        """Return a personal-credential SentinelOne client for mutating actions."""
        return self._select_instance_client(
            self.get_personal_s1_clients(),
            service="sentinelone",
            injected_client=self.s1_client,
            instance_id=instance_id,
        )

    def _build_splunk_family_clients(
        self,
        *,
        app_override: str | None,
        service_name: str,
        injected_client: Any,
        client_cls: type[Any],
        default_label: str,
        scope: Literal["global", "personal"],
    ) -> list[tuple[str, str, Any]]:
        eff_scope = self._normalize_credential_scope(scope)
        clients: list[tuple[str, str, Any]] = []
        if injected_client is not None:
            clients.append(
                ("primary", default_label, self._attach_wire_hook(injected_client, service=service_name))
            )
        inst_kw: dict[str, Any] = {"include_unauthenticated": True}
        if app_override is not None:
            inst_kw["app"] = app_override
        verify_override = self._resolve_runtime_verify_ssl_override(force_insecure_only=True)
        if verify_override is not None:
            inst_kw["verify_ssl"] = verify_override
        for inst in get_splunk_instances(**inst_kw):
            if inst.is_primary and injected_client is not None:
                continue
            if eff_scope == "personal":
                eff_tok, eff_user, eff_pwd = self._get_splunk_personal_auth(inst.instance_id)
            else:
                eff_tok = inst.config.token
                eff_user = inst.config.username
                eff_pwd = inst.config.password
            if not inst.config.host or (not eff_tok and not (eff_user and eff_pwd)):
                continue
            try:
                eff_app = (inst.config.app or app_override) if app_override else inst.config.app
                spl_key = (
                    service_name,
                    id(client_cls),
                    eff_scope,
                    inst.instance_id,
                    inst.config.host,
                    eff_app,
                    self._cred_digest(eff_tok, eff_user, eff_pwd),
                    str(inst.config.verify_ssl),
                )

                def _make_splunk() -> Any:
                    return client_cls(
                        host=inst.config.host,
                        token=(eff_tok or "") if eff_scope == "personal" else eff_tok,
                        username=(eff_user or "") if eff_scope == "personal" else eff_user,
                        password=(eff_pwd or "") if eff_scope == "personal" else eff_pwd,
                        app=eff_app,
                        verify_ssl=inst.config.verify_ssl,
                        stop_event=self.shutdown_event,
                    )

                client = self._get_or_create_pooled_client(spl_key, _make_splunk)
                clients.append(
                    (inst.instance_id, inst.label, self._attach_wire_hook(client, service=service_name))
                )
            except ConfigurationError:
                continue
        return clients

    def get_splunk_clients(
        self, *, scope: Literal["global", "personal"] = "global"
    ) -> list[tuple[str, str, SplunkClient]]:
        """Return configured Splunk Core clients for ``scope`` (``global`` or ``personal``)."""
        return self._build_splunk_family_clients(
            app_override=None,
            service_name="splunk",
            injected_client=self.splunk_client,
            client_cls=_state_mod().SplunkClient,
            default_label="Primary Splunk",
            scope=scope,
        )

    def get_splunk_client(self, *, instance_id: str | None = None) -> SplunkClient | None:
        return self._select_instance_client(
            self.get_splunk_clients(),
            service="splunk",
            injected_client=self.splunk_client,
            instance_id=instance_id,
        )

    def get_personal_splunk_clients(self) -> list[tuple[str, str, SplunkClient]]:
        """Return Splunk Core clients backed strictly by personal credentials (or injected test client)."""
        return self.get_splunk_clients(scope="personal")

    def get_personal_splunk_client(self, *, instance_id: str | None = None) -> SplunkClient | None:
        """Return a personal-credential Splunk Core client."""
        return self._select_instance_client(
            self.get_personal_splunk_clients(),
            service="splunk",
            injected_client=self.splunk_client,
            instance_id=instance_id,
        )

    def get_splunk_es_clients(
        self, *, scope: Literal["global", "personal"] = "global"
    ) -> list[tuple[str, str, SplunkESClient]]:
        """Return configured Splunk ES clients for ``scope`` (``global`` or ``personal``)."""
        return self._build_splunk_family_clients(
            app_override=SPLUNK_ES_APP,
            service_name="splunk_es",
            injected_client=self.splunk_es_client,
            client_cls=_state_mod().SplunkESClient,
            default_label="Primary Splunk ES",
            scope=scope,
        )

    def get_splunk_es_client(self, *, instance_id: str | None = None) -> SplunkESClient | None:
        return self._select_instance_client(
            self.get_splunk_es_clients(),
            service="splunk_es",
            injected_client=self.splunk_es_client,
            instance_id=instance_id,
        )

    def get_personal_splunk_es_clients(self) -> list[tuple[str, str, SplunkESClient]]:
        """Return Splunk ES clients backed strictly by personal credentials (or injected test client)."""
        return self.get_splunk_es_clients(scope="personal")

    def get_personal_splunk_es_client(self, *, instance_id: str | None = None) -> SplunkESClient | None:
        """Return a personal-credential Splunk ES client for mutating actions."""
        return self._select_instance_client(
            self.get_personal_splunk_es_clients(),
            service="splunk_es",
            injected_client=self.splunk_es_client,
            instance_id=instance_id,
        )

    def get_osint_client(self) -> OSINTClient | None:
        if self.osint_client is not None:
            return self.osint_client
        runtime_verify = self._resolve_runtime_verify_ssl_override()
        cfg = get_osint_config(verify_ssl=runtime_verify) if runtime_verify is not None else get_osint_config()
        osint_key = (
            "osint",
            id(OSINTClient),
            self._cred_digest(
                getattr(cfg, "vt_api_key", ""),
                getattr(cfg, "abuseipdb_api_key", ""),
                getattr(cfg, "otx_api_key", ""),
                getattr(cfg, "urlscan_api_key", ""),
                getattr(cfg, "greynoise_api_key", ""),
                getattr(cfg, "nvd_api_key", ""),
                getattr(cfg, "verify_ssl", True),
                getattr(cfg, "cache_dir", ""),
            ),
        )
        return self._get_or_create_pooled_client(osint_key, lambda: OSINTClient(config=cfg))

    def get_llm_client(self) -> LocalLLMClient:
        if self.llm_client is not None:
            return self._attach_wire_hook(self.llm_client, service="ai")
        runtime_verify = self._resolve_runtime_verify_ssl_override()
        cfg = get_local_llm_config(verify_ssl=runtime_verify)
        llm_key = (
            "llm",
            id(LocalLLMClient),
            cfg.provider,
            cfg.base_url,
            cfg.model,
            self._cred_digest(
                getattr(cfg, "api_key", ""),
                getattr(cfg, "ms_tenant_id", ""),
                getattr(cfg, "ms_client_id", ""),
                getattr(cfg, "ms_client_secret", ""),
                getattr(cfg, "verify_ssl", True),
            ),
        )
        cli = self._get_or_create_pooled_client(llm_key, lambda: LocalLLMClient(cfg))
        return self._attach_wire_hook(cli, service="ai")

    def _seed_api_access_from_error_log(self) -> int:
        logs_dir = self.workspace_dir / "logs"
        path = logs_dir / "rf_api_errors.jsonl"
        if not path.is_file():
            fallback = logs_dir / "rf_api_errors.log"
            if fallback.is_file():
                path = fallback
            else:
                return 0
        try:
            seeded = self.api_access.seed_from_error_log(
                path,
                rf_core_fp=self.get_service_credential_fp("recorded_future"),
                rf_sandbox_fp=self.get_service_credential_fp("recorded_future_sandbox"),
                require_credential_fp=True,
            )
        except Exception as exc:
            logger.debug("Unable to seed API access from %s: %s", path, exc)
            return 0
        if seeded:
            logger.info("Seeded %d API access denial(s) from %s.", seeded, path)
        return seeded

    def clear_service_denials(
        self,
        service: str | None = None,
        *,
        status_codes: Iterable[int] | None = None,
    ) -> int:
        """Clear cached ``api_access`` denials and preload errors for ``service`` (or all)."""
        svc = str(service or "").strip().lower()
        rf_caps = {
            "recorded_future",
            "alerts_v3",
            "playbook_alerts",
            "cases",
            "watchlists",
            "collective_insights",
            "risk_history",
            "identity",
            "v2_company",
            "malware_intel",
            "detection_rules",
            "analyst_notes",
            "links",
            "threat_maps",
            "soar_v3",
            "ato",
            "fusion",
            "taxii2",
        }
        snap_caps = set(self.api_access.snapshot().keys())
        if not svc:
            target_caps: set[str] | None = None
            target_sources: tuple[str, ...] = (
                CACHE_SOURCE_RF,
                CACHE_SOURCE_RF_PLAYBOOK,
                CACHE_SOURCE_ES,
                CACHE_SOURCE_S1,
            )
        elif svc == "recorded_future":
            dynamic_rf = {
                c
                for c in snap_caps
                if c != "sandbox_v0"
                and not (
                    c in ("splunk", "splunk_es", "sentinelone", "database", "db", "storage", "ai", "llm")
                    or c.startswith("splunk")
                    or c.startswith("s1_")
                )
            }
            target_caps = rf_caps | dynamic_rf
            target_sources = (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK)
        elif svc == "recorded_future_sandbox":
            target_caps = {"sandbox_v0"}
            target_sources = ()
        elif svc == "splunk_es":
            target_caps = {c for c in snap_caps if c == "splunk_es" or c.startswith("splunk_es_")} | {"splunk_es"}
            target_sources = (CACHE_SOURCE_ES,)
        elif svc == "splunk":
            target_caps = {
                c for c in snap_caps if c == "splunk" or (c.startswith("splunk_") and not c.startswith("splunk_es"))
            } | {"splunk"}
            target_sources = ()
        elif svc == "sentinelone":
            target_caps = {c for c in snap_caps if c == "sentinelone" or c.startswith("s1_")} | {"sentinelone"}
            target_sources = (CACHE_SOURCE_S1,)
        else:
            target_caps = {svc}
            target_sources = ()

        removed = self.api_access.clear_capabilities(target_caps, status_codes=status_codes)
        with self._preload_lock:
            for src in target_sources:
                if status_codes is None:
                    self._preload_errors.pop(src, None)
                else:
                    err_rec = self._preload_errors.get(src)
                    if err_rec and err_rec.get("status_code") in set(status_codes):
                        self._preload_errors.pop(src, None)
        if removed:
            logger.info(
                "Cleared %d cached API denial(s) for service=%s (status_codes=%s).",
                removed,
                svc or "all",
                sorted(status_codes) if status_codes is not None else "all",
            )
        return removed

    def get_cached_ai_models(self, provider: str | None = None) -> list[dict[str, Any]]:
        """Return redacted copies of cached per-provider AI model discovery results."""
        norm_provider: str | None = None
        if provider is not None and str(provider).strip():
            try:
                norm_provider = _normalize_llm_provider(str(provider))
            except ConfigurationError:
                return []
        with self._ai_models_cache_lock:
            if norm_provider is not None:
                entry = self._ai_models_cache.get(norm_provider)
                return [copy.deepcopy(entry)] if isinstance(entry, dict) else []
            ordered: list[dict[str, Any]] = []
            seen: set[str] = set()
            for prov in LLM_PROVIDER_CHOICES:
                if prov in self._ai_models_cache:
                    ordered.append(copy.deepcopy(self._ai_models_cache[prov]))
                    seen.add(prov)
            for prov, entry in self._ai_models_cache.items():
                if prov not in seen:
                    ordered.append(copy.deepcopy(entry))
            return ordered

    def clear_ai_models_cache(self, provider: str | None = None) -> None:
        """Clear cached AI model discovery results (all or a single provider)."""
        if provider is not None and str(provider).strip():
            try:
                norm_provider = _normalize_llm_provider(str(provider))
            except ConfigurationError:
                return
            with self._ai_models_cache_lock:
                self._ai_models_cache.pop(norm_provider, None)
            return
        with self._ai_models_cache_lock:
            self._ai_models_cache.clear()

    def get_copilot_conversation(self, scope_key: str) -> dict[str, str | None]:
        """Return persisted Copilot conversation_id/token/watermark for a chat scope."""
        key = str(scope_key or "").strip()
        if not key:
            return {}
        with self._copilot_conv_lock:
            entry = self._copilot_conversations.get(key)
            return dict(entry) if isinstance(entry, dict) else {}

    def set_copilot_conversation(
        self,
        scope_key: str,
        *,
        conversation_id: str | None = None,
        conversation_token: str | None = None,
        watermark: str | None = None,
    ) -> None:
        """Persist Copilot server-side conversation state for stateful multi-turn chats."""
        key = str(scope_key or "").strip()
        cid = str(conversation_id or "").strip() or None
        tok = str(conversation_token or "").strip() or None
        wm = str(watermark or "").strip() or None
        if not key or (cid is None and tok is None and wm is None):
            return
        with self._copilot_conv_lock:
            prev = self._copilot_conversations.pop(key, {})
            self._copilot_conversations[key] = {
                "conversation_id": cid or prev.get("conversation_id"),
                "conversation_token": tok or prev.get("conversation_token"),
                "watermark": wm or prev.get("watermark"),
            }
            while len(self._copilot_conversations) > 500:
                oldest = next(iter(self._copilot_conversations))
                self._copilot_conversations.pop(oldest, None)

    def clear_copilot_conversations(self, prefix: str | None = None) -> int:
        """Clear cached Copilot conversation handles (all or matching prefix)."""
        with self._copilot_conv_lock:
            if prefix is None:
                count = len(self._copilot_conversations)
                self._copilot_conversations.clear()
                return count
            pfx = str(prefix).strip()
            if not pfx:
                return 0
            keys = [k for k in self._copilot_conversations if k.startswith(pfx)]
            for k in keys:
                self._copilot_conversations.pop(k, None)
            return len(keys)

    def discover_and_cache_ai_models(
        self,
        *,
        provider: str | None = None,
        probe: bool = True,
        discover_fn: Callable[..., Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Return cached or freshly probed AI models per provider."""
        norm_provider: str | None = None
        if provider is not None and str(provider).strip():
            try:
                norm_provider = _normalize_llm_provider(str(provider))
            except ConfigurationError as exc:
                return [
                    {
                        "provider": str(provider).strip().lower(),
                        "ok": False,
                        "models": [],
                        "base_url": "",
                        "error": str(exc),
                        "checked_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ]
        if not probe:
            return self.get_cached_ai_models(provider=norm_provider)

        probe_fn = discover_fn or discover_available_ai_models
        probe_kwargs: dict[str, Any] = {
            "selected_provider": norm_provider,
            "stop_event": self.shutdown_event,
        }
        if _accepts_kwarg(probe_fn, "providers"):
            probe_kwargs["providers"] = [norm_provider] if norm_provider else None
        runtime_verify = self._resolve_runtime_verify_ssl_override()
        if runtime_verify is not None and _accepts_kwarg(probe_fn, "verify_ssl"):
            probe_kwargs["verify_ssl"] = runtime_verify
        raw_results = probe_fn(**probe_kwargs)
        checked_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        entries: dict[str, dict[str, Any]] = {}
        for item in raw_results or ():
            if isinstance(item, Mapping):
                raw_entry = dict(item)
            else:
                raw_entry = {
                    "provider": getattr(item, "provider", ""),
                    "ok": bool(getattr(item, "ok", False)),
                    "models": list(getattr(item, "models", ()) or ()),
                    "base_url": getattr(item, "base_url", "") or "",
                    "error": getattr(item, "error", None),
                }
            prov_name = str(raw_entry.get("provider") or "").strip().lower()
            if not prov_name:
                continue
            safe_raw = redact_web_payload(
                {
                    "provider": prov_name,
                    "ok": bool(raw_entry.get("ok", False)),
                    "models": [
                        str(m)
                        for m in (raw_entry.get("models") or ())
                        if normalize_llm_model_name(m) is not None
                    ],
                    "base_url": str(raw_entry.get("base_url") or ""),
                    "error": str(raw_entry.get("error")) if raw_entry.get("error") else None,
                    "checked_at": str(raw_entry.get("checked_at") or checked_at),
                }
            )
            clean_entry = dict(safe_raw) if isinstance(safe_raw, dict) else raw_entry
            entries[prov_name] = clean_entry
            if clean_entry.get("ok"):
                logger.info(
                    "Cached AI model discovery %s (%s): %d model(s)",
                    prov_name,
                    clean_entry.get("base_url") or "",
                    len(clean_entry.get("models") or ()),
                )
            else:
                logger.warning(
                    "AI model discovery %s failed: %s",
                    prov_name,
                    clean_entry.get("error") or "unknown error",
                )

        if norm_provider and norm_provider not in entries:
            entries[norm_provider] = {
                "provider": norm_provider,
                "ok": False,
                "models": [],
                "base_url": "",
                "error": f"No probe result returned for {norm_provider}.",
                "checked_at": checked_at,
            }

        with self._ai_models_cache_lock:
            self._ai_models_cache.update(entries)

        return self.get_cached_ai_models(provider=norm_provider)

