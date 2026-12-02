"""WebRuntimeState subsystem mixin: RuntimeNotesIdentityMixin."""

from __future__ import annotations

import contextlib
import copy
import logging
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import TYPE_CHECKING, Any

from soclens.connectors.recorded_future import RecordedFutureError
from soclens.connectors.splunk_es import (
    MC_DISPOSITIONS,
    MC_FINDING_STATUSES,
    NOTABLE_STATUS_LABELS,
    NOTABLE_STATUS_MAP,
    compute_es_earliest_for_items,
    extract_es_finding_rows,
    extract_es_finding_time,
)
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    build_cached_item_current_state,
    cached_item_id,
    entry_covered_seconds,
    entry_covered_timeframe,
    item_state_key,
)
from soclens.events.cache_timeframes import _alert_item_epoch
from soclens.events.note_utils import extract_item_notes, merge_normalized_notes, summarize_notes
from soclens.web.runtime.clients_mixin import RuntimeClientsMixin
from soclens.web.runtime.helpers import (
    _ES_CLOSING_SCHEMA_TTL_SECONDS,
    _accepts_kwarg,
)
from soclens.web.runtime.hydration_helpers import select_poll_reconcile_keys
from soclens.web.security import (
    redact_web_payload,
)

if TYPE_CHECKING:
    pass

logger = logging.getLogger("soclens.web")

def _state_mod() -> Any:
    import soclens.web.state as _st

    return _st

class RuntimeNotesIdentityMixin(RuntimeClientsMixin):

    def _default_es_closing_schema(self) -> dict[str, Any]:
        return {
            "source": "fallback",
            "endpoint": "/servicesNS/-/-/configs/conf-incident_review",
            "statuses": [
                {
                    "code": code,
                    "label": lbl,
                    "description": "",
                    "enabled": True,
                    "is_closed": code in (4, 5),
                    "is_custom": False,
                    "require_owner": False,
                    "require_comment": False,
                }
                for code, lbl in sorted(NOTABLE_STATUS_LABELS.items())
            ],
            "dispositions": [
                {
                    "id": disp_id,
                    "label": disp_label,
                    "description": "",
                    "default": disp_id == "disposition:6",
                }
                for disp_label, disp_id in MC_DISPOSITIONS
            ],
            "mc_finding_statuses": list(MC_FINDING_STATUSES),
            "notable_status_map": dict(NOTABLE_STATUS_MAP),
            "require_comment": False,
            "comment_minimum_length": 0,
        }

    def get_es_closing_schema(
        self,
        *,
        force_refresh: bool = False,
        instance_id: str | None = None,
    ) -> dict[str, Any]:
        """Return Splunk ES closing statuses/dispositions and users cached per instance for 5 minutes."""
        cache_key = str(instance_id or "").strip() or "primary"
        now_mono = time.monotonic()
        with self._es_closing_schema_lock:
            cached = self._es_closing_schema_cache.get(cache_key)
            if not force_refresh and cached is not None:
                cached_ts, cached_val = cached
                if (now_mono - cached_ts) < _ES_CLOSING_SCHEMA_TTL_SECONDS:
                    out = copy.deepcopy(cached_val)
                    out["default_owner"] = self._resolve_es_default_owner(out.get("current_user"))
                    return out

        schema: dict[str, Any] | None = None
        schema_error = ""
        es = (
            self.get_splunk_es_client(instance_id=cache_key)
            if cache_key != "primary"
            else self.get_splunk_es_client()
        )
        all_es_clients = self.get_splunk_es_clients()
        instance_label = next(
            (lbl for cid, lbl, _cli in all_es_clients if cid == cache_key),
            "Primary Splunk ES" if cache_key == "primary" else cache_key,
        )
        available_instances = [
            {"instance_id": cid, "label": lbl}
            for cid, lbl, _cli in all_es_clients
        ]
        if es is None:
            schema_error = (
                f"No global Splunk ES sync client configured for instance '{cache_key}'. "
                "Verify Splunk Host and global token/credentials in Admin Splunk settings."
            )
        elif callable(getattr(es, "get_closing_schema", None)):
            try:
                raw_schema = es.get_closing_schema(force_refresh=force_refresh)
                if isinstance(raw_schema, dict):
                    schema = dict(raw_schema)
            except Exception as exc:
                schema = None
                schema_error = str(redact_web_payload(str(exc)))

        users: list[dict[str, Any]] = []
        current_user = ""
        if es is not None:
            if callable(getattr(es, "list_users", None)):
                try:
                    raw_users = es.list_users(count=200)
                    if isinstance(raw_users, list):
                        for u in raw_users:
                            if isinstance(u, dict) and str(u.get("username") or "").strip():
                                uname = str(u["username"]).strip()
                                rname = str(u.get("realname") or "").strip()
                                uemail = str(u.get("email") or "").strip()
                                users.append(
                                    {
                                        "username": uname,
                                        "realname": rname,
                                        "email": uemail,
                                        "roles": list(u.get("roles") or []),
                                    }
                                )
                        if users:
                            amap = self.build_platform_user_alias_map()
                            for u in users:
                                hit_lbl = self.resolve_soclens_user_label(
                                    u["username"],
                                    aliases=[u["username"], u["realname"], u["email"]],
                                    alias_map=amap,
                                )
                                if hit_lbl and hit_lbl in amap.values():
                                    self.learn_platform_user_aliases(
                                        (u["username"], u["realname"], u["email"]),
                                        soclens_label=hit_lbl,
                                    )
                except Exception:
                    users = []
            if callable(getattr(es, "get_current_user", None)):
                try:
                    current_user = str(es.get_current_user() or "").strip()
                except Exception:
                    current_user = ""

        if schema is None:
            schema = self._default_es_closing_schema()
        if schema_error and not schema.get("error"):
            schema["error"] = schema_error
        schema["instance_id"] = cache_key
        schema["instance_label"] = instance_label
        schema["available_instances"] = available_instances
        schema["users"] = users
        schema["current_user"] = current_user
        schema["default_owner"] = self._resolve_es_default_owner(current_user)

        if schema.get("source") == "live":
            with self._es_closing_schema_lock:
                self._es_closing_schema_cache[cache_key] = (
                    time.monotonic(),
                    copy.deepcopy(schema),
                )
        else:
            with self._es_closing_schema_lock:
                self._es_closing_schema_cache.pop(cache_key, None)
        return copy.deepcopy(schema)

    def _resolve_es_default_owner(self, current_es_user: str | None = None) -> str:
        """Resolve default Splunk ES owner from user profile, setting, or current ES user."""
        profile_es_user = ""
        try:
            active_uid = str(getattr(self, "_active_user_analyst_id", "") or "").strip()
            if active_uid and self.storage_error is None:
                prof = self.storage.get_user_profile(active_uid)
                if prof and str(prof.get("splunk_es_user") or "").strip():
                    profile_es_user = str(prof["splunk_es_user"]).strip()
        except Exception:
            profile_es_user = ""
        if profile_es_user:
            return profile_es_user
        try:
            from soclens.core_config.settings import get_effective_setting

            configured = str(get_effective_setting("splunk_es_default_owner") or "").strip()
            if configured:
                return configured
        except Exception:
            pass
        if current_es_user and str(current_es_user).strip():
            return str(current_es_user).strip()
        return "soc_analyst"

    def resolve_personal_es_owner(
        self,
        analyst_id: str | None = None,
        *,
        es: Any = None,
        instance_id: str | None = None,
    ) -> str:
        """Resolve the Splunk ES username for the active analyst (profile -> cred username -> current ES user -> analyst_id)."""
        eff_aid = str(analyst_id or getattr(self, "_active_user_analyst_id", "") or "").strip()
        inst = str(instance_id or "").strip() or "primary"
        if eff_aid and self.storage_error is None:
            try:
                prof = self.storage.get_user_profile(eff_aid)
                if prof and str(prof.get("splunk_es_user") or "").strip():
                    return str(prof["splunk_es_user"]).strip()
            except Exception:
                pass
        for svc in ("splunk_es", "splunk"):
            cred = self._get_user_cred(svc, instance_id=inst)
            if cred is not None:
                uname = str(cred.get("username") or "").strip()
                if uname and uname.lower() not in {"__token__", "token"}:
                    return uname
        if es is not None and callable(getattr(es, "get_current_user", None)):
            try:
                cur_u = str(es.get_current_user() or "").strip()
                if cur_u:
                    return cur_u
            except Exception:
                pass
        return eff_aid or str(self.get_analyst_identity().get("analyst_id") or "soc_analyst")

    def resolve_rf_assignee_for_user(
        self,
        analyst_id: str | None = None,
        *,
        rf_client: Any = None,
        instance_id: str | None = None,
        allow_auto_discover: bool = True,
    ) -> tuple[str, str]:
        """Resolve Recorded Future assignee identifier for an analyst from mapping, profile, or auto-discovery."""
        eff_aid = str(
            analyst_id
            or getattr(self, "_active_user_analyst_id", "")
            or self.get_analyst_identity().get("analyst_id")
            or ""
        ).strip()
        inst = str(instance_id or "").strip() or "primary"
        if not eff_aid:
            return "", ""

        if self.storage_error is None:
            try:
                mapping = self.storage.get_rf_user_mapping(eff_aid, instance_id=inst)
                if mapping:
                    for key in ("rf_user_id", "rf_email", "rf_username", "rf_display_name"):
                        val = str(mapping.get(key) or "").strip()
                        if val:
                            return val, "mapping"
                prof = self.storage.get_user_profile(eff_aid)
                if prof and str(prof.get("rf_user") or "").strip():
                    return str(prof["rf_user"]).strip(), "profile"
            except Exception as exc:
                logger.debug("RF user mapping lookup failed for %s: %s", eff_aid, exc)

        if allow_auto_discover and rf_client is not None:
            try:
                from soclens.connectors.recorded_future.user_mapping import match_analyst_to_rf_user

                discover_fn = getattr(rf_client, "discover_rf_users", None)
                rf_users: list[dict[str, str]] = []
                if callable(discover_fn):
                    obs: list[dict[str, Any]] = []
                    for src in (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK):
                        ent = self.alert_cache.get(src)
                        if ent:
                            obs.extend(dict(it) for it in ent.items if isinstance(it, Mapping))
                    rf_users = list(discover_fn(observed_alerts=obs))
                elif callable(getattr(rf_client, "get_playbook_alert_assignees", None)):
                    rf_users = list(rf_client.get_playbook_alert_assignees())
                if rf_users:
                    prof_obj = (
                        self.storage.get_user_profile(eff_aid)
                        if self.storage_error is None
                        else None
                    ) or {
                        "analyst_id": eff_aid,
                        "display_name": str(self.get_analyst_identity().get("display_name") or ""),
                        "splunk_es_user": "",
                        "rf_user": "",
                    }
                    hit = match_analyst_to_rf_user(prof_obj, rf_users)
                    if hit is not None and hit[1] >= 0.85:
                        rf_u, conf, _reason = hit
                        pref = str(
                            rf_u.get("id")
                            or rf_u.get("email")
                            or rf_u.get("username")
                            or rf_u.get("name")
                            or ""
                        ).strip()
                        if pref:
                            soclens_lbl = str(
                                prof_obj.get("display_name") or prof_obj.get("analyst_id") or eff_aid
                            ).strip()
                            if soclens_lbl:
                                self.learn_platform_user_aliases(
                                    (
                                        str(rf_u.get("id") or ""),
                                        str(rf_u.get("username") or ""),
                                        str(rf_u.get("email") or ""),
                                        str(rf_u.get("name") or ""),
                                    ),
                                    soclens_label=soclens_lbl,
                                )
                            if self.storage_error is None:
                                with contextlib.suppress(Exception):
                                    self.storage.upsert_rf_user_mapping(
                                        eff_aid,
                                        instance_id=inst,
                                        rf_user_id=rf_u.get("id", ""),
                                        rf_username=rf_u.get("username", ""),
                                        rf_email=rf_u.get("email", ""),
                                        rf_display_name=rf_u.get("name", ""),
                                        source="auto",
                                        confidence=conf,
                                        locked=False,
                                        respect_locked=True,
                                    )
                            return pref, "auto_discovered"
            except Exception as exc:
                logger.debug("RF user auto-discovery failed for %s: %s", eff_aid, exc)
        return "", ""

    _IGNORED_PLATFORM_AUTHOR_TOKENS: frozenset[str] = frozenset(
        {"", "-", "—", "unassigned", "unknown", "nobody", "system", "none", "null", "n/a", "__token__", "token"}
    )

    @staticmethod
    def _person_lookup_variants(raw_val: str) -> list[str]:
        """Generate strict and normalized human-name variants for unambiguous platform identity matching."""
        clean = str(raw_val or "").strip()
        if not clean:
            return []
        variants: list[str] = [clean.casefold()]
        stripped_paren = re.sub(r"\s*\([^)]*\)\s*$", "", clean).strip()
        if stripped_paren and stripped_paren.casefold() not in variants:
            variants.append(stripped_paren.casefold())
        local_src = stripped_paren or clean
        if "@" in local_src:
            local_part = local_src.split("@", 1)[0].strip()
            if local_part and local_part.casefold() not in variants:
                variants.append(local_part.casefold())
            local_src = local_part
        # Normalize separators ("daniel.brooks" <-> "daniel brooks") without collapsing IDs like uhash:...
        if ":" not in clean and len(local_src) >= 3:
            spaced = re.sub(r"[._-]+", " ", local_src).strip()
            spaced = " ".join(spaced.split())
            if spaced and spaced.casefold() not in variants:
                variants.append(spaced.casefold())
        return variants

    def learn_platform_user_aliases(
        self,
        aliases: Iterable[str],
        *,
        soclens_label: str,
    ) -> None:
        """Cache newly observed platform identifiers (realname, id, email) against a SOCLens label."""
        clean_target = str(soclens_label or "").strip()
        if not clean_target or clean_target.casefold() in self._IGNORED_PLATFORM_AUTHOR_TOKENS:
            return
        with self._platform_alias_lock:
            for item in aliases:
                for var in self._person_lookup_variants(str(item or "")):
                    if var in self._IGNORED_PLATFORM_AUTHOR_TOKENS:
                        continue
                    self._learned_platform_aliases.setdefault(var, clean_target)

    def build_platform_user_alias_map(
        self,
        *,
        analyst_id: str | None = None,
        display_name: str | None = None,
        alias_bundle: Mapping[str, Any] | None = None,
    ) -> dict[str, str]:
        """Build a case-insensitive map from Splunk ES, S1, and RF user identifiers to SOCLens display names."""
        exact_map: dict[str, str] = {}
        fuzzy_owners: dict[str, set[str]] = {}
        label_by_aid: dict[str, str] = {}

        def _register(aid_key: str, label: str, identifiers: Iterable[str], *, allow_fuzzy: bool = True) -> None:
            clean_lbl = str(label or "").strip()
            if not clean_lbl or clean_lbl.casefold() in self._IGNORED_PLATFORM_AUTHOR_TOKENS:
                return
            if aid_key:
                label_by_aid.setdefault(aid_key.casefold(), clean_lbl)
            for raw_ident in identifiers:
                clean_id = str(raw_ident or "").strip()
                low = clean_id.casefold()
                if not clean_id or low in self._IGNORED_PLATFORM_AUTHOR_TOKENS:
                    continue
                exact_map.setdefault(low, clean_lbl)
                if allow_fuzzy:
                    for var in self._person_lookup_variants(clean_id):
                        if var and var not in self._IGNORED_PLATFORM_AUTHOR_TOKENS:
                            fuzzy_owners.setdefault(var, set()).add(clean_lbl)

        if self.storage_error is None:
            prof_name = str(getattr(self.storage.config, "profile_name", "default") or "default").strip() or "default"
            bundle: Mapping[str, Any] | None = alias_bundle
            if bundle is None and callable(getattr(self.storage, "get_queue_alias_bundle", None)):
                with contextlib.suppress(Exception):
                    bundle = self.storage.get_queue_alias_bundle(profile_name=prof_name)
            if isinstance(bundle, Mapping):
                profiles = bundle.get("user_profiles") or ()
                rf_maps = bundle.get("rf_user_mappings") or ()
                cred_unames_rows = bundle.get("user_credential_usernames") or ()
            else:
                profiles = []
                rf_maps = []
                cred_unames_rows = []
                with contextlib.suppress(Exception):
                    profiles = self.storage.list_user_profiles()
                with contextlib.suppress(Exception):
                    rf_maps = self.storage.list_rf_user_mappings()
                with contextlib.suppress(Exception):
                    cred_unames_rows = self.storage.list_user_credential_usernames(profile_name=prof_name)

            for p in profiles:
                aid = str(p.get("analyst_id") or "").strip()
                disp = str(p.get("display_name") or "").strip()
                lbl = disp or aid
                _register(
                    aid,
                    lbl,
                    (
                        aid,
                        disp,
                        str(p.get("splunk_es_user") or "").strip(),
                        str(p.get("rf_user") or "").strip(),
                    ),
                )
            for m in rf_maps:
                aid = str(m.get("analyst_id") or "").strip()
                lbl = label_by_aid.get(aid.casefold()) or aid
                _register(
                    aid,
                    lbl,
                    (
                        str(m.get("rf_user_id") or "").strip(),
                        str(m.get("rf_username") or "").strip(),
                        str(m.get("rf_email") or "").strip(),
                        str(m.get("rf_display_name") or "").strip(),
                    ),
                )
            for row in cred_unames_rows:
                aid = str(row.get("analyst_id") or "").strip()
                lbl = label_by_aid.get(aid.casefold()) or aid
                _register(aid, lbl, (str(row.get("username") or "").strip(),))

        with self._user_cred_lock:
            active_aid = str(analyst_id or self._active_user_analyst_id or "").strip()
            active_disp = str(display_name or "").strip()
            if not active_disp and active_aid:
                active_disp = label_by_aid.get(active_aid.casefold()) or ""
            active_lbl = active_disp or active_aid or label_by_aid.get(active_aid.casefold(), "")
            if active_lbl:
                cred_unames = [
                    str(rec.get("username") or "").strip()
                    for rec in (*self._active_user_creds.values(), *self._user_pam_creds.values())
                    if isinstance(rec, Mapping)
                ]
                _register(active_aid, active_lbl, [active_aid, active_disp, *cred_unames])

        with self._platform_alias_lock:
            for k, v in self._learned_platform_aliases.items():
                exact_map.setdefault(k, v)

        for var, owners in fuzzy_owners.items():
            if len(owners) == 1:
                exact_map.setdefault(var, next(iter(owners)))
        return exact_map

    def resolve_soclens_user_label(
        self,
        raw_author: Any,
        *,
        raw_author_obj: Any = None,
        aliases: Sequence[str] | None = None,
        alias_map: Mapping[str, str] | None = None,
    ) -> str:
        """Map any platform author/username/realname/uhash directly to the SOCLens user name when known."""
        amap = alias_map if alias_map is not None else self.build_platform_user_alias_map()
        candidates: list[str] = []

        def _collect(val: Any) -> None:
            if val is None or isinstance(val, bool):
                return
            if isinstance(val, Mapping):
                for key in (
                    "username",
                    "user",
                    "email",
                    "id",
                    "uid",
                    "creatorId",
                    "display_name",
                    "displayName",
                    "realname",
                    "name",
                    "full_name",
                ):
                    sv = str(val.get(key) or "").strip()
                    if sv and sv not in candidates:
                        candidates.append(sv)
                return
            sv = str(val).strip()
            if sv and sv not in candidates:
                candidates.append(sv)

        for item in aliases or ():
            _collect(item)
        _collect(raw_author_obj)
        _collect(raw_author)

        for cand in candidates:
            for var in self._person_lookup_variants(cand):
                mapped = amap.get(var)
                if mapped:
                    if len(candidates) > 1:
                        self.learn_platform_user_aliases(candidates, soclens_label=mapped)
                    return mapped

        if isinstance(raw_author_obj, Mapping):
            for key in ("display_name", "displayName", "realname", "name", "full_name", "username", "email", "id"):
                sv = str(raw_author_obj.get(key) or "").strip()
                if sv:
                    return sv
        clean_raw = str(raw_author or "").strip() if not isinstance(raw_author, Mapping) else ""
        return clean_raw

    def make_note_author_resolver(
        self,
        *,
        analyst_id: str | None = None,
        display_name: str | None = None,
    ) -> Callable[..., str]:
        """Return a fast request/batch-scoped author resolver closure for ``note_utils``."""
        alias_map = self.build_platform_user_alias_map(
            analyst_id=analyst_id,
            display_name=display_name,
        )

        def _resolve(label: str, *, raw_author: Any = None, aliases: list[str] | None = None) -> str:
            return self.resolve_soclens_user_label(
                label,
                raw_author_obj=raw_author,
                aliases=aliases,
                alias_map=alias_map,
            )

        return _resolve

    def claim_recent_note_submission(
        self,
        *,
        source_kind: str,
        native_id: str,
        note_text: str,
        note_title: str = "",
        window_seconds: float = 10.0,
    ) -> bool:
        """Prevent duplicate note POSTs for identical text/title on the same item inside a short guard window."""
        norm_text = " ".join(str(note_text or "").split()).casefold()
        norm_title = " ".join(str(note_title or "").split()).casefold()
        key = f"{str(source_kind or '').strip().lower()}::{str(native_id or '').strip()}::{norm_title}::{norm_text}"
        now = time.monotonic()
        with self._recent_note_claims_lock:
            expired = [k for k, exp in self._recent_note_claims.items() if exp <= now]
            for k in expired:
                self._recent_note_claims.pop(k, None)
            if key in self._recent_note_claims:
                return False
            self._recent_note_claims[key] = now + max(1.0, float(window_seconds))
            return True

    def release_recent_note_submission(
        self,
        *,
        source_kind: str,
        native_id: str,
        note_text: str,
        note_title: str = "",
    ) -> None:
        """Release a note submission claim when the upstream platform call fails before creating the note."""
        norm_text = " ".join(str(note_text or "").split()).casefold()
        norm_title = " ".join(str(note_title or "").split()).casefold()
        key = f"{str(source_kind or '').strip().lower()}::{str(native_id or '').strip()}::{norm_title}::{norm_text}"
        with self._recent_note_claims_lock:
            self._recent_note_claims.pop(key, None)

    def _fetch_notes_batch_concurrent(
        self,
        item_ids: Sequence[str],
        fetch_fn: Callable[[str], Any],
        *,
        thread_prefix: str = "soclens-note-sync",
        max_workers: int = 6,
        status_out: dict[str, Any] | None = None,
    ) -> dict[str, list[Any]]:
        """Fetch raw notes concurrently for ``item_ids`` with auth and 429 abort protection."""
        unique_ids: list[str] = []
        seen: set[str] = set()
        for raw_id in item_ids:
            cid = str(raw_id or "").strip()
            if cid and cid not in seen:
                seen.add(cid)
                unique_ids.append(cid)
        if not unique_ids or self.shutdown_event.is_set() or self._cleaned_up:
            return {}

        abort_event = threading.Event()

        def _worker(cid: str) -> tuple[str, list[Any]] | None:
            if abort_event.is_set() or self.shutdown_event.is_set() or self._cleaned_up:
                return None
            try:
                raw = fetch_fn(cid)
            except Exception as exc:
                sc, _cat = self._classify_source_exception(exc)
                if sc in (401, 403, 429):
                    # Signal peer workers before returning control to the executor queue.
                    abort_event.set()
                raise
            return cid, list(raw) if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes, bytearray)) else []

        def _handle_exc(cid: str, exc: Exception) -> bool:
            sc, _cat = self._classify_source_exception(exc)
            if sc in (401, 403, 429):
                abort_event.set()
                if status_out is not None:
                    if sc == 429:
                        status_out["rate_limited"] = True
                    else:
                        status_out["auth_error"] = True
                if sc == 429:
                    logger.warning(
                        "Note sync (%s) aborted early after HTTP 429 rate limit on %s (%d/%d resolved).",
                        thread_prefix,
                        cid,
                        len(results),
                        len(unique_ids),
                    )
                return True
            logger.debug("Note fetch skipped for %s: %s", cid, exc)
            return False

        results: dict[str, list[Any]] = {}
        workers = max(1, min(max_workers, len(unique_ids)))
        if workers == 1:
            for cid in unique_ids:
                if abort_event.is_set():
                    break
                try:
                    res = _worker(cid)
                    if res is not None:
                        results[res[0]] = res[1]
                except Exception as exc:
                    if _handle_exc(cid, exc):
                        break
            return results

        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=thread_prefix) as pool:
            futs = {pool.submit(_worker, cid): cid for cid in unique_ids}
            for fut in as_completed(futs):
                cid = futs[fut]
                try:
                    res = fut.result()
                    if res is not None:
                        results[res[0]] = res[1]
                except Exception as exc:
                    if _handle_exc(cid, exc):
                        for pending in futs:
                            pending.cancel()
                        break
        return results

    def _fetch_details_batch_concurrent(
        self,
        targets: Sequence[tuple[str, Any]],
        fetch_fn: Callable[[Any], Any],
        *,
        thread_prefix: str = "soclens-detail-sync",
        max_workers: int = 6,
    ) -> dict[str, dict[str, Any]]:
        """Fetch detail payloads concurrently for keyed items with auth-error abort protection."""
        unique_targets: list[tuple[str, Any]] = []
        seen: set[str] = set()
        for key, arg in targets:
            ck = str(key or "").strip()
            if ck and ck not in seen:
                seen.add(ck)
                unique_targets.append((ck, arg))
        if not unique_targets or self.shutdown_event.is_set() or self._cleaned_up:
            return {}

        def _worker(pair: tuple[str, Any]) -> tuple[str, dict[str, Any]] | None:
            ck, arg = pair
            if self.shutdown_event.is_set() or self._cleaned_up:
                return None
            resp = fetch_fn(arg)
            payload = (
                resp.get("data")
                if isinstance(resp, Mapping) and isinstance(resp.get("data"), Mapping)
                else resp
            )
            if isinstance(payload, Mapping) and payload:
                return ck, dict(payload)
            return None

        results: dict[str, dict[str, Any]] = {}
        workers = max(1, min(max_workers, len(unique_targets)))
        if workers == 1:
            for pair in unique_targets:
                try:
                    res = _worker(pair)
                    if res is not None:
                        results[res[0]] = res[1]
                except Exception as exc:
                    if getattr(exc, "status_code", None) in (401, 403):
                        break
                    logger.debug("Detail fetch skipped for %s: %s", pair[0], exc)
            return results

        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=thread_prefix) as pool:
            futs = [pool.submit(_worker, pair) for pair in unique_targets]
            for fut in as_completed(futs):
                try:
                    res = fut.result()
                    if res is not None:
                        results[res[0]] = res[1]
                except Exception as exc:
                    if getattr(exc, "status_code", None) in (401, 403):
                        for pending in futs:
                            pending.cancel()
                        break
                    logger.debug("Concurrent detail fetch skipped item: %s", exc)
        return results

    @staticmethod
    def _chunk_ids(ids: Sequence[str], size: int = 50) -> list[list[str]]:
        out: list[list[str]] = []
        seen: set[str] = set()
        deduped: list[str] = []
        for raw_id in ids:
            cid = str(raw_id or "").strip()
            if cid and cid not in seen:
                seen.add(cid)
                deduped.append(cid)
        for i in range(0, len(deduped), max(1, size)):
            out.append(deduped[i : i + max(1, size)])
        return out

    @staticmethod
    def _group_sync_items_by_instance(
        items: Sequence[dict[str, Any]],
    ) -> dict[str, list[dict[str, Any]]]:
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in items:
            inst = str(row.get("_instance_id") or "primary").strip() or "primary"
            grouped.setdefault(inst, []).append(row)
        return grouped

    @staticmethod
    def _find_working_index(
        item_id: str,
        inst_id: str,
        idx_by_skey: Mapping[str, int],
        idx_by_id: Mapping[str, int],
    ) -> int | None:
        pos = idx_by_skey.get(item_state_key(item_id, inst_id))
        if pos is None:
            pos = idx_by_id.get(item_id)
        return pos

    @staticmethod
    def _merge_refreshed_summary_into_item(
        cur: dict[str, Any],
        fresh: Mapping[str, Any],
        *,
        inst_id: str,
        inst_label: str,
        preserve_assigned_to: bool = False,
    ) -> None:
        prev_assigned = str(cur.get("assignedTo") or "").strip()
        prev_notes = cur.get("notes")
        prev_cnt = cur.get("notes_count")
        prev_latest = cur.get("latest_note")
        cur.update(fresh)
        cur["_instance_id"] = inst_id
        cur["_instance_label"] = inst_label
        fr_val = fresh.get("raw")
        fresh_raw: Mapping[str, Any] = fr_val if isinstance(fr_val, Mapping) else {}
        for sub_k in ("threatInfo", "alertInfo"):
            fr_sub = fresh_raw.get(sub_k)
            if isinstance(fr_sub, Mapping):
                cur[sub_k] = dict(fr_sub)
            elif isinstance(cur.get(sub_k), Mapping):
                sub_copy = dict(cur[sub_k])
                for fk in ("incidentStatus", "analystVerdict", "mitigationStatus", "updatedAt", "noteExists"):
                    if fk in fresh and fresh.get(fk) not in (None, ""):
                        sub_copy[fk] = fresh[fk]
                cur[sub_k] = sub_copy
        if preserve_assigned_to and not str(fresh.get("assignedTo") or "").strip() and prev_assigned:
            cur["assignedTo"] = prev_assigned
        if not fresh.get("notes") and isinstance(prev_notes, list):
            cur["notes"] = prev_notes
            if prev_cnt is not None:
                cur["notes_count"] = prev_cnt
            if prev_latest is not None:
                cur["latest_note"] = prev_latest

    def _sync_s1_state_and_notes_items(
        self,
        working_items: list[dict[str, Any]],
        *,
        idx_by_skey: Mapping[str, int],
        idx_by_id: Mapping[str, int],
        before_sigs: Sequence[str],
        before_hydrated: Sequence[bool],
        sync_state: bool,
        fetch_notes: bool,
        force_all_notes: bool,
        allow_list_fallback: bool,
        author_resolver: Any,
        auth_note_ids: set[str],
        details_updates: dict[str, dict[str, Any]],
    ) -> int:
        client_rows = self.get_s1_clients(scope="global")
        if not client_rows:
            return 0
        s1_clients = {cid: cli for cid, _lbl, cli in client_rows}
        s1_labels = {cid: lbl for cid, lbl, _cli in client_rows}
        default_s1 = next(iter(s1_clients.values()), None)
        checked = 0
        state_refreshed_idxs: set[int] = set()

        for inst_id, inst_rows in self._group_sync_items_by_instance(working_items).items():
            s1_cli = s1_clients.get(inst_id) or default_s1
            if s1_cli is None:
                continue
            inst_lbl = s1_labels.get(inst_id, inst_id)
            if sync_state:
                threat_ids = [
                    cached_item_id(r)
                    for r in inst_rows
                    if str(r.get("recordType") or "") != "cloud_alert" and cached_item_id(r)
                ]
                cloud_ids = [
                    cached_item_id(r)
                    for r in inst_rows
                    if str(r.get("recordType") or "") == "cloud_alert" and cached_item_id(r)
                ]
                list_threats_fn = getattr(s1_cli, "list_threats", None)
                list_cloud_fn = getattr(s1_cli, "list_cloud_alerts", None)
                norm_fn = getattr(s1_cli, "normalize_alert", None)

                def _apply_s1_rows(
                    raw_rows: Sequence[Mapping[str, Any]],
                    skind: str,
                    *,
                    cur_inst_id: str = inst_id,
                    cur_inst_lbl: str = inst_lbl,
                    cur_norm_fn: Any = norm_fn,
                ) -> None:
                    resolved_batch: list[dict[str, Any]] = []
                    for r in raw_rows:
                        norm_r = (
                            cur_norm_fn(dict(r), source_kind=skind)
                            if callable(cur_norm_fn)
                            else dict(r)
                        )
                        norm_r["_instance_id"] = cur_inst_id
                        norm_r["_instance_label"] = cur_inst_lbl
                        resolved_batch.append(norm_r)
                    if resolved_batch:
                        with contextlib.suppress(Exception):
                            resolved_batch = self.s1_site_resolver.resolve_items(
                                resolved_batch,
                                allow_live_api=False,
                                include_es_assets=False,
                                persist=False,
                            )
                    for nr in resolved_batch:
                        pos = self._find_working_index(
                            cached_item_id(nr), cur_inst_id, idx_by_skey, idx_by_id
                        )
                        if pos is None:
                            continue
                        self._merge_refreshed_summary_into_item(
                            working_items[pos],
                            nr,
                            inst_id=cur_inst_id,
                            inst_label=cur_inst_lbl,
                            preserve_assigned_to=True,
                        )
                        state_refreshed_idxs.add(pos)

                used_batch_state = False
                if threat_ids and callable(list_threats_fn) and _accepts_kwarg(list_threats_fn, "ids"):
                    used_batch_state = True
                    for chunk in self._chunk_ids(threat_ids, size=50):
                        checked += len(chunk)
                        with contextlib.suppress(Exception):
                            fetched_threats = list_threats_fn(ids=chunk, limit=max(50, len(chunk)))
                            if isinstance(fetched_threats, Sequence):
                                _apply_s1_rows(fetched_threats, "s1_threat")
                if cloud_ids and callable(list_cloud_fn) and _accepts_kwarg(list_cloud_fn, "ids"):
                    used_batch_state = True
                    for chunk in self._chunk_ids(cloud_ids, size=50):
                        checked += len(chunk)
                        with contextlib.suppress(Exception):
                            fetched_cloud = list_cloud_fn(ids=chunk, limit=max(50, len(chunk)))
                            if isinstance(fetched_cloud, Sequence):
                                _apply_s1_rows(fetched_cloud, "s1_cloud_alert")
                if not used_batch_state and allow_list_fallback:
                    uni_fn = getattr(s1_cli, "list_unified_alerts", None)
                    if callable(uni_fn):
                        with contextlib.suppress(Exception):
                            all_rows = uni_fn(limit=max(200, len(inst_rows)))
                            checked += len(inst_rows)
                            if isinstance(all_rows, Sequence):
                                _apply_s1_rows(
                                    [dict(x) for x in all_rows if isinstance(x, Mapping)],
                                    "s1_threat",
                                )

            list_s1_notes = getattr(s1_cli, "list_threat_notes", None) if fetch_notes else None
            if callable(list_s1_notes):
                note_ids: list[str] = []
                for pos, it in enumerate(working_items):
                    if (str(it.get("_instance_id") or "primary").strip() or "primary") != inst_id:
                        continue
                    if str(it.get("recordType") or "") == "cloud_alert":
                        continue
                    tid = cached_item_id(it)
                    if not tid:
                        continue
                    after_sig = str(
                        build_cached_item_current_state(it, source=CACHE_SOURCE_S1).get("signature") or ""
                    )
                    if (
                        force_all_notes
                        or not before_hydrated[pos]
                        or after_sig != before_sigs[pos]
                    ):
                        note_ids.append(tid)
                if note_ids:
                    checked += len(note_ids)
                    def _sync_s1_notes(tid_val: str, fn: Any = list_s1_notes) -> Any:
                        return fn(tid_val, limit=100, max_pages=3)

                    raw_notes_map = self._fetch_notes_batch_concurrent(
                        note_ids,
                        _sync_s1_notes,
                        thread_prefix="soclens-s1-sync-notes",
                    )
                    for tid_val, raw_notes in raw_notes_map.items():
                        found_pos = self._find_working_index(tid_val, inst_id, idx_by_skey, idx_by_id)
                        if found_pos is None:
                            continue
                        it = working_items[found_pos]
                        merged_notes = merge_normalized_notes(
                            raw_notes,
                            [],
                            default_source="sentinelone",
                            author_resolver=author_resolver,
                        )
                        cnt, latest = summarize_notes(merged_notes)
                        it["notes"] = merged_notes
                        it["notes_count"] = cnt
                        it["latest_note"] = latest
                        it["noteExists"] = bool(cnt > 0)
                        details_updates[tid_val] = {"notes": merged_notes, "data": list(raw_notes)}
                        auth_note_ids.add(tid_val)
                        auth_note_ids.add(item_state_key(tid_val, inst_id))
        return checked

    def _sync_es_state_and_notes_items(
        self,
        working_items: list[dict[str, Any]],
        *,
        idx_by_skey: Mapping[str, int],
        idx_by_id: Mapping[str, int],
        before_sigs: Sequence[str],
        before_hydrated: Sequence[bool],
        sync_state: bool,
        fetch_notes: bool,
        force_all_notes: bool,
        allow_list_fallback: bool,
        author_resolver: Any,
        auth_note_ids: set[str],
        details_updates: dict[str, dict[str, Any]],
    ) -> int:
        del allow_list_fallback
        client_rows = self.get_splunk_es_clients(scope="global")
        if not client_rows:
            return 0
        es_clients = {cid: cli for cid, _lbl, cli in client_rows}
        es_labels = {cid: lbl for cid, lbl, _cli in client_rows}
        default_es = next(iter(es_clients.values()), None)
        checked = 0
        state_refreshed_idxs: set[int] = set()
        sync_rate_limited = False

        for inst_id, inst_rows in self._group_sync_items_by_instance(working_items).items():
            es_cli = es_clients.get(inst_id) or default_es
            if es_cli is None:
                continue
            inst_lbl = es_labels.get(inst_id, inst_id)
            state_rate_limited = False
            if sync_state:
                finding_ids: list[str] = []
                inv_ids: list[str] = []
                items_by_eid: dict[str, Mapping[str, Any]] = {}
                for r in inst_rows:
                    eid = cached_item_id(r)
                    if not eid:
                        continue
                    items_by_eid.setdefault(eid, r)
                    if (
                        str(r.get("record_type") or "").strip().lower() == "investigation"
                        or bool(r.get("is_investigation"))
                    ):
                        inv_ids.append(eid)
                    else:
                        finding_ids.append(eid)

                def _apply_es_rows(
                    rows_in: Sequence[Mapping[str, Any]],
                    *,
                    cur_inst_id: str = inst_id,
                    cur_inst_lbl: str = inst_lbl,
                ) -> None:
                    for row in rows_in:
                        if not isinstance(row, Mapping):
                            continue
                        eid = cached_item_id(row)
                        if not eid:
                            continue
                        pos = self._find_working_index(eid, cur_inst_id, idx_by_skey, idx_by_id)
                        if pos is None:
                            continue
                        self._merge_refreshed_summary_into_item(
                            working_items[pos],
                            row,
                            inst_id=cur_inst_id,
                            inst_label=cur_inst_lbl,
                        )
                        state_refreshed_idxs.add(pos)

                list_findings_fn = getattr(es_cli, "list_findings", None)
                if (
                    finding_ids
                    and callable(list_findings_fn)
                    and _accepts_kwarg(list_findings_fn, "finding_ids")
                ):
                    sorted_fids = sorted(
                        finding_ids,
                        key=lambda fid: _alert_item_epoch(items_by_eid.get(fid, {})) or 0.0,
                        reverse=True,
                    )
                    fid_chunks = self._chunk_ids(sorted_fids, size=50)
                    es_abort = threading.Event()

                    def _fetch_es_chunk(chunk_ids: list[str]) -> list[dict[str, Any]]:
                        if es_abort.is_set() or self.shutdown_event.is_set() or self._cleaned_up:
                            return []
                        chunk_earliest = compute_es_earliest_for_items(
                            [items_by_eid[eid_k] for eid_k in chunk_ids if eid_k in items_by_eid]
                        )
                        raw_res = list_findings_fn(
                            finding_ids=chunk_ids,
                            earliest=chunk_earliest,
                            latest="now",
                            limit=max(50, len(chunk_ids)),
                        )
                        return extract_es_finding_rows(raw_res)

                    if len(fid_chunks) == 1:
                        checked += len(fid_chunks[0])
                        try:
                            rows = _fetch_es_chunk(fid_chunks[0])
                            if rows:
                                _apply_es_rows(rows)
                        except Exception as exc:
                            sc, _cat = self._classify_source_exception(exc)
                            if sc == 429:
                                sync_rate_limited = True
                                state_rate_limited = True
                                logger.warning(
                                    "ES finding state sync paused after HTTP 429 (%s): %s",
                                    inst_lbl,
                                    exc,
                                )
                            elif sc not in (401, 403):
                                logger.debug("ES finding state chunk skipped (%s): %s", inst_lbl, exc)
                    else:
                        with ThreadPoolExecutor(
                            max_workers=min(3, len(fid_chunks)),
                            thread_name_prefix="soclens-es-state-sync",
                        ) as es_pool:
                            futs = {es_pool.submit(_fetch_es_chunk, ch): ch for ch in fid_chunks}
                            for fut in as_completed(futs):
                                ch = futs[fut]
                                checked += len(ch)
                                try:
                                    rows = fut.result()
                                    if rows:
                                        _apply_es_rows(rows)
                                except Exception as exc:
                                    sc, _cat = self._classify_source_exception(exc)
                                    if sc == 429:
                                        es_abort.set()
                                        sync_rate_limited = True
                                        state_rate_limited = True
                                        logger.warning(
                                            "ES finding state sync paused after HTTP 429 (%s): %s",
                                            inst_lbl,
                                            exc,
                                        )
                                        for pend in futs:
                                            pend.cancel()
                                        break
                                    if sc in (401, 403):
                                        es_abort.set()
                                        for pend in futs:
                                            pend.cancel()
                                        break
                                    logger.debug("ES finding state chunk skipped (%s): %s", inst_lbl, exc)

                list_inv_fn = getattr(es_cli, "list_investigations", None)
                if (
                    inv_ids
                    and not state_rate_limited
                    and callable(list_inv_fn)
                    and _accepts_kwarg(list_inv_fn, "ids")
                ):
                    for chunk in self._chunk_ids(inv_ids, size=50):
                        checked += len(chunk)
                        try:
                            raw_inv_res = list_inv_fn(ids=chunk, limit=max(50, len(chunk)))
                            rows = extract_es_finding_rows(raw_inv_res)
                            if rows:
                                _apply_es_rows(rows)
                        except Exception as exc:
                            sc, _cat = self._classify_source_exception(exc)
                            if sc == 429:
                                sync_rate_limited = True
                                state_rate_limited = True
                                logger.warning(
                                    "ES investigation state sync paused after HTTP 429 (%s): %s",
                                    inst_lbl,
                                    exc,
                                )
                                break
                            if sc in (401, 403):
                                break
                            logger.debug("ES investigation state chunk skipped (%s): %s", inst_lbl, exc)

            list_notes_bulk_detailed_fn = (
                getattr(es_cli, "_list_notes_bulk_detailed", None) if fetch_notes else None
            )
            list_notes_bulk_fn = (
                getattr(es_cli, "list_notes_bulk", None) if fetch_notes else None
            )
            list_notes_fn = (
                (getattr(es_cli, "list_notes_hybrid", None) or getattr(es_cli, "list_notes", None))
                if fetch_notes
                else None
            )
            has_bulk_notes = callable(list_notes_bulk_detailed_fn) or callable(list_notes_bulk_fn)
            if (has_bulk_notes or callable(list_notes_fn)) and not (
                state_rate_limited and not has_bulk_notes
            ):
                note_items: list[dict[str, Any]] = []
                note_ids: list[str] = []
                for pos, it in enumerate(working_items):
                    if (str(it.get("_instance_id") or "primary").strip() or "primary") != inst_id:
                        continue
                    eid = cached_item_id(it)
                    if not eid:
                        continue
                    after_sig = str(
                        build_cached_item_current_state(it, source=CACHE_SOURCE_ES).get("signature")
                        or ""
                    )
                    if (
                        force_all_notes
                        or not before_hydrated[pos]
                        or after_sig != before_sigs[pos]
                    ):
                        note_items.append(it)
                        note_ids.append(eid)
                if note_ids:
                    checked += len(note_ids)
                    raw_notes_map: dict[str, list[Any]] = {}
                    if callable(list_notes_bulk_detailed_fn):
                        bulk_res, bulk_meta = list_notes_bulk_detailed_fn(note_items)
                        if isinstance(bulk_res, Mapping):
                            raw_notes_map = {
                                str(k): list(v.get("items") or [])
                                for k, v in bulk_res.items()
                                if isinstance(v, Mapping)
                            }
                        if isinstance(bulk_meta, Mapping) and bulk_meta.get("rate_limited"):
                            sync_rate_limited = True
                    elif callable(list_notes_bulk_fn):
                        bulk_res = list_notes_bulk_fn(note_items)
                        if isinstance(bulk_res, Mapping):
                            raw_notes_map = {
                                str(k): list(v.get("items") or [])
                                for k, v in bulk_res.items()
                                if isinstance(v, Mapping)
                            }
                    elif callable(list_notes_fn):
                        batch_status: dict[str, Any] = {}
                        accepts_ft = _accepts_kwarg(list_notes_fn, "finding_time")
                        ft_by_eid = {
                            eid_v: extract_es_finding_time(it_v)
                            for it_v, eid_v in zip(note_items, note_ids, strict=False)
                        }

                        def _sync_es_notes(
                            eid_val: str,
                            fn: Any = list_notes_fn,
                            use_ft: bool = accepts_ft,
                            ft_map: dict[str, str | None] = ft_by_eid,
                        ) -> Any:
                            ft_val = ft_map.get(eid_val) if use_ft else None
                            res = fn(eid_val, finding_time=ft_val) if (use_ft and ft_val) else fn(eid_val)
                            return res.get("items") if isinstance(res, Mapping) else []

                        raw_notes_map = self._fetch_notes_batch_concurrent(
                            note_ids,
                            _sync_es_notes,
                            thread_prefix="soclens-es-sync-notes",
                            max_workers=2,
                            status_out=batch_status,
                        )
                        if batch_status.get("rate_limited"):
                            sync_rate_limited = True
                    for eid_val, raw_notes in raw_notes_map.items():
                        found_pos = self._find_working_index(eid_val, inst_id, idx_by_skey, idx_by_id)
                        if found_pos is None:
                            continue
                        it = working_items[found_pos]
                        merged_notes = merge_normalized_notes(
                            raw_notes,
                            [],
                            default_source="splunk_es",
                            author_resolver=author_resolver,
                        )
                        cnt, latest = summarize_notes(merged_notes)
                        it["notes"] = merged_notes
                        it["notes_count"] = cnt
                        it["latest_note"] = latest
                        it["has_notes"] = bool(cnt > 0)
                        it["note_count"] = cnt
                        details_updates[eid_val] = {"notes": merged_notes, "items": list(raw_notes)}
                        auth_note_ids.add(eid_val)
                        auth_note_ids.add(item_state_key(eid_val, inst_id))
        if sync_rate_limited:
            with self._notes_hydrate_lock:
                self._notes_sync_backoff_until[CACHE_SOURCE_ES] = max(
                    self._notes_sync_backoff_until.get(CACHE_SOURCE_ES, 0.0),
                    time.time() + 60.0,
                )
        return checked

    def _sync_rf_classic_state_and_notes_items(
        self,
        working_items: list[dict[str, Any]],
        *,
        idx_by_skey: Mapping[str, int],
        idx_by_id: Mapping[str, int],
        before_sigs: Sequence[str],
        before_hydrated: Sequence[bool],
        sync_state: bool,
        fetch_notes: bool,
        force_all_notes: bool,
        allow_list_fallback: bool,
        author_resolver: Any,
        auth_note_ids: set[str],
        details_updates: dict[str, dict[str, Any]],
    ) -> int:
        del before_sigs, before_hydrated, sync_state, fetch_notes
        from soclens.connectors.recorded_future.formatters import (
            extract_alerts_v3,
            normalize_alert_v3,
        )

        client_rows = self.get_rf_clients(scope="global")
        if not client_rows:
            return 0
        rf_clients = {cid: cli for cid, _lbl, cli in client_rows}
        rf_labels = {cid: lbl for cid, lbl, _cli in client_rows}
        default_rf = next(iter(rf_clients.values()), None)
        checked = 0

        for inst_id, inst_rows in self._group_sync_items_by_instance(working_items).items():
            rf_cli = rf_clients.get(inst_id) or default_rf
            if rf_cli is None:
                continue
            inst_lbl = rf_labels.get(inst_id, inst_id)
            get_v3 = getattr(rf_cli, "get_alert_v3", None)
            if callable(get_v3):
                target_rows = inst_rows if force_all_notes else inst_rows[:40]
                detail_targets = [
                    (cached_item_id(r), cached_item_id(r)) for r in target_rows if cached_item_id(r)
                ]
                if not detail_targets:
                    continue
                checked += len(detail_targets)
                def _sync_rf_detail(aid_val: str, fn: Any = get_v3) -> Any:
                    return fn(aid_val)

                det_results = self._fetch_details_batch_concurrent(
                    detail_targets,
                    _sync_rf_detail,
                    thread_prefix="soclens-rf-sync",
                )
                for aid_val, det_payload in det_results.items():
                    pos = self._find_working_index(aid_val, inst_id, idx_by_skey, idx_by_id)
                    if pos is None:
                        continue
                    it = working_items[pos]
                    norm_v3 = dict(normalize_alert_v3(dict(det_payload)))
                    it["_instance_id"] = inst_id
                    it["_instance_label"] = inst_lbl
                    for fk in (
                        "status",
                        "review_status",
                        "priority",
                        "hits",
                        "hits_count",
                        "ai_insights",
                        "primary_entity",
                        "rule_name",
                        "org_name",
                        "portal_url",
                        "status_date",
                        "title",
                        "type",
                        "triggered",
                    ):
                        val = norm_v3.get(fk)
                        if val not in ("", None, "-", [], 0):
                            it[fk] = val
                    if "assignee" in norm_v3:
                        it["assignee"] = norm_v3["assignee"]
                    if "note" in norm_v3:
                        it["note"] = norm_v3["note"]
                    if isinstance(norm_v3.get("raw"), Mapping):
                        it["raw"] = dict(norm_v3["raw"])
                    it["_detail_loaded"] = True
                    it.pop("notes", None)
                    it.pop("notes_count", None)
                    it.pop("latest_note", None)
                    merged_notes = extract_item_notes(
                        it,
                        source_kind="rf_alert",
                        cached_detail=det_payload,
                        author_resolver=author_resolver,
                    )
                    cnt, latest = summarize_notes(merged_notes)
                    it["notes"] = merged_notes
                    it["notes_count"] = cnt
                    it["latest_note"] = latest
                    details_updates[aid_val] = dict(det_payload)
                    auth_note_ids.add(aid_val)
                    auth_note_ids.add(item_state_key(aid_val, inst_id))
            elif allow_list_fallback:
                search_v3 = getattr(rf_cli, "search_alerts_v3", None)
                if callable(search_v3):
                    with contextlib.suppress(Exception):
                        raw_resp = search_v3(limit=max(200, len(inst_rows)))
                        raw_v3, _tot = extract_alerts_v3(raw_resp)
                        checked += len(inst_rows)
                        for x in raw_v3:
                            norm_v3 = dict(normalize_alert_v3(x))
                            aid_val = cached_item_id(norm_v3)
                            pos = self._find_working_index(aid_val, inst_id, idx_by_skey, idx_by_id)
                            if pos is None:
                                continue
                            it = working_items[pos]
                            for fk in (
                                "status",
                                "review_status",
                                "priority",
                                "assignee",
                                "note",
                                "status_date",
                                "ai_insights",
                                "raw",
                            ):
                                if fk in norm_v3:
                                    it[fk] = norm_v3[fk]
                            merged_notes = extract_item_notes(
                                it, source_kind="rf_alert", author_resolver=author_resolver
                            )
                            cnt, latest = summarize_notes(merged_notes)
                            it["notes"] = merged_notes
                            it["notes_count"] = cnt
                            it["latest_note"] = latest
                            auth_note_ids.add(aid_val)
                            auth_note_ids.add(item_state_key(aid_val, inst_id))
        return checked

    def _sync_rf_playbook_state_and_notes_items(
        self,
        working_items: list[dict[str, Any]],
        *,
        idx_by_skey: Mapping[str, int],
        idx_by_id: Mapping[str, int],
        before_sigs: Sequence[str],
        before_hydrated: Sequence[bool],
        sync_state: bool,
        fetch_notes: bool,
        force_all_notes: bool,
        allow_list_fallback: bool,
        author_resolver: Any,
        auth_note_ids: set[str],
        details_updates: dict[str, dict[str, Any]],
        det_map: Mapping[str, Any] | None = None,
    ) -> int:
        del before_sigs, sync_state, fetch_notes, allow_list_fallback
        from soclens.connectors.recorded_future.formatters import (
            is_playbook_detail_stale,
            normalize_playbook_alert,
        )

        client_rows = self.get_rf_clients(scope="global")
        if not client_rows:
            return 0
        rf_clients = {cid: cli for cid, _lbl, cli in client_rows}
        rf_labels = {cid: lbl for cid, lbl, _cli in client_rows}
        default_rf = next(iter(rf_clients.values()), None)
        det_lookup = det_map if isinstance(det_map, Mapping) else {}
        checked = 0

        for inst_id, _inst_rows in self._group_sync_items_by_instance(working_items).items():
            rf_cli = rf_clients.get(inst_id) or default_rf
            if rf_cli is None:
                continue
            inst_lbl = rf_labels.get(inst_id, inst_id)
            get_pb = getattr(rf_cli, "get_playbook_alert", None)
            get_prev = getattr(rf_cli, "get_playbook_alert_preview", None)
            if not callable(get_pb) and not callable(get_prev):
                continue

            pb_targets: list[tuple[str, tuple[str, str]]] = []
            for pos, it in enumerate(working_items):
                if (str(it.get("_instance_id") or "primary").strip() or "primary") != inst_id:
                    continue
                pid = cached_item_id(it)
                if not pid:
                    continue
                cat = str(it.get("category") or "").strip()
                cached_pb_det = det_lookup.get(pid)
                stale_det = isinstance(cached_pb_det, Mapping) and is_playbook_detail_stale(
                    it, cached_pb_det
                )
                if force_all_notes or not before_hydrated[pos] or pid not in det_lookup or stale_det:
                    pb_targets.append((pid, (cat, pid)))
            if not pb_targets:
                continue

            def _fetch_one_pb(
                cat_pid: tuple[str, str],
                fn_pb: Any = get_pb,
                fn_prev: Any = get_prev,
            ) -> Any:
                cat_hint, pid_val = cat_pid
                resp: Any = None
                if callable(fn_pb) and cat_hint and cat_hint != "-":
                    try:
                        resp = fn_pb(cat_hint, pid_val)
                    except ValueError:
                        resp = None
                    except RecordedFutureError as exc:
                        if exc.status_code != 404:
                            raise
                        resp = None
                if resp is None and callable(fn_prev):
                    resp = fn_prev(pid_val)
                return resp

            checked += len(pb_targets)
            det_results = self._fetch_details_batch_concurrent(
                pb_targets,
                _fetch_one_pb,
                thread_prefix="soclens-rf-pb-sync",
            )
            for pid_val, det_payload in det_results.items():
                found_pos = self._find_working_index(pid_val, inst_id, idx_by_skey, idx_by_id)
                if found_pos is None:
                    continue
                it = working_items[found_pos]
                det_dict = dict(det_payload)
                cat_hint = str(it.get("category") or "").strip()
                if not det_dict.get("category") and cat_hint and cat_hint != "-":
                    det_dict["category"] = cat_hint
                norm_pb = dict(normalize_playbook_alert(det_dict))
                it["_instance_id"] = inst_id
                it["_instance_label"] = inst_lbl
                if norm_pb.get("category") == "-" and cat_hint and cat_hint != "-":
                    norm_pb["category"] = cat_hint
                if (not det_dict.get("title") or norm_pb.get("title") == pid_val) and it.get("title"):
                    norm_pb["title"] = it["title"]
                for fk in (
                    "category",
                    "title",
                    "status",
                    "priority",
                    "updated",
                    "created",
                    "owner_name",
                    "owner",
                    "screenshot_ids",
                    "image_keys",
                ):
                    if fk in norm_pb:
                        val = norm_pb[fk]
                        if val in ("", None, "-", []):
                            continue
                        it[fk] = val
                if "assignee" in norm_pb and (
                    isinstance(det_dict.get("panel_status"), Mapping) or norm_pb.get("assignee") not in ("", None, "-")
                ):
                    it["assignee"] = "" if norm_pb.get("assignee") in ("", None, "-") else norm_pb["assignee"]
                it["raw"] = dict(det_dict)
                it["_detail_loaded"] = True
                it.pop("notes", None)
                it.pop("notes_count", None)
                it.pop("latest_note", None)
                merged_notes = extract_item_notes(
                    it,
                    source_kind="rf_playbook",
                    cached_detail=det_dict,
                    author_resolver=author_resolver,
                )
                cnt, latest = summarize_notes(merged_notes)
                it["notes"] = merged_notes
                it["notes_count"] = cnt
                it["latest_note"] = latest
                details_updates[pid_val] = dict(det_dict)
                auth_note_ids.add(pid_val)
                auth_note_ids.add(item_state_key(pid_val, inst_id))
        return checked

    def _collect_source_state_and_note_updates(
        self,
        source: str,
        items: Sequence[Mapping[str, Any]],
        *,
        existing_details: Mapping[str, Any] | None = None,
        prev_states: Mapping[str, Any] | None = None,
        target_keys: set[str] | None = None,
        sync_state: bool = True,
        fetch_notes: bool = True,
        force_all_notes: bool = True,
        allow_list_fallback: bool = True,
        max_per_source: int | None = None,
        author_resolver: Any = None,
    ) -> dict[str, Any]:
        """Query end systems for live current state and notes across cached items."""
        empty_res = {
            "updates": [],
            "updated_items": [],
            "auth_note_ids": set(),
            "details_updates": {},
            "checked": 0,
            "updated": 0,
        }
        if not items or self.shutdown_event.is_set() or self._cleaned_up:
            return empty_res

        det_map = dict(existing_details) if isinstance(existing_details, Mapping) else {}
        prev_st_map = dict(prev_states) if isinstance(prev_states, Mapping) else {}
        working_items: list[dict[str, Any]] = []
        idx_by_skey: dict[str, int] = {}
        idx_by_id: dict[str, int] = {}
        for raw_it in items:
            copy_it = dict(raw_it)
            iid = cached_item_id(copy_it)
            inst = str(copy_it.get("_instance_id") or "").strip() or "primary"
            skey = item_state_key(iid, inst)
            if target_keys is not None and iid not in target_keys and skey not in target_keys:
                continue
            pos = len(working_items)
            working_items.append(copy_it)
            if skey:
                idx_by_skey[skey] = pos
            if iid and iid not in idx_by_id:
                idx_by_id[iid] = pos

        if max_per_source is not None and max_per_source >= 0 and len(working_items) > max_per_source:
            working_items = working_items[:max_per_source]
            idx_by_skey = {
                item_state_key(cached_item_id(it), str(it.get("_instance_id") or "").strip()): idx
                for idx, it in enumerate(working_items)
                if cached_item_id(it)
            }
            idx_by_id = {cached_item_id(it): idx for idx, it in enumerate(working_items) if cached_item_id(it)}

        if not working_items:
            return empty_res

        before_sigs: list[str] = []
        before_hydrated: list[bool] = []
        for it in working_items:
            iid = cached_item_id(it)
            inst = str(it.get("_instance_id") or "").strip() or "primary"
            skey = item_state_key(iid, inst)
            old_det = det_map.get(iid) if isinstance(det_map.get(iid), Mapping) else None
            old_st = prev_st_map.get(skey) or prev_st_map.get(iid)
            comp_old = build_cached_item_current_state(
                it,
                source=source,
                detail=old_det if (old_det and not it.get("notes")) else None,
                prev_state=old_st if isinstance(old_st, Mapping) else None,
            )
            before_sigs.append(str(comp_old.get("signature") or ""))
            before_hydrated.append(bool(comp_old.get("notes_hydrated")))

        auth_note_ids: set[str] = set()
        details_updates: dict[str, dict[str, Any]] = {}
        eff_resolver = author_resolver if author_resolver is not None else self.make_note_author_resolver()

        sync_kwargs: dict[str, Any] = {
            "idx_by_skey": idx_by_skey,
            "idx_by_id": idx_by_id,
            "before_sigs": before_sigs,
            "before_hydrated": before_hydrated,
            "sync_state": sync_state,
            "fetch_notes": fetch_notes,
            "force_all_notes": force_all_notes,
            "allow_list_fallback": allow_list_fallback,
            "author_resolver": eff_resolver,
            "auth_note_ids": auth_note_ids,
            "details_updates": details_updates,
        }
        handler_by_source = {
            CACHE_SOURCE_S1: self._sync_s1_state_and_notes_items,
            CACHE_SOURCE_ES: self._sync_es_state_and_notes_items,
            CACHE_SOURCE_RF: self._sync_rf_classic_state_and_notes_items,
            CACHE_SOURCE_RF_PLAYBOOK: self._sync_rf_playbook_state_and_notes_items,
        }
        handler = handler_by_source.get(source)
        if handler is None:
            return empty_res
        if source == CACHE_SOURCE_RF_PLAYBOOK:
            sync_kwargs["det_map"] = det_map
        checked = handler(working_items, **sync_kwargs)

        batch_updates: list[dict[str, Any]] = []
        updated_items: list[dict[str, Any]] = []
        semantic_updated = 0
        for pos, it in enumerate(working_items):
            iid = cached_item_id(it)
            if not iid:
                continue
            inst = str(it.get("_instance_id") or "").strip() or "primary"
            skey = item_state_key(iid, inst)
            new_det = details_updates.get(iid) or (
                det_map.get(iid) if isinstance(det_map.get(iid), Mapping) else None
            )
            after_st = build_cached_item_current_state(
                it,
                source=source,
                detail=new_det if (new_det and not it.get("notes") and iid not in auth_note_ids and skey not in auth_note_ids) else None,
            )
            sig_changed = str(after_st.get("signature") or "") != before_sigs[pos]
            notes_just_hydrated = (
                iid in auth_note_ids or skey in auth_note_ids
            ) and not before_hydrated[pos]
            if sig_changed or iid in details_updates or notes_just_hydrated:
                if sig_changed:
                    semantic_updated += 1
                updated_items.append(it)
                upd_entry: dict[str, Any] = {
                    "item_id": iid,
                    "instance_id": inst,
                    "item_updates": dict(it),
                    "notes_synced": (iid in auth_note_ids or skey in auth_note_ids),
                }
                if iid in details_updates:
                    upd_entry["detail"] = details_updates[iid]
                batch_updates.append(upd_entry)

        return {
            "updates": batch_updates,
            "updated_items": updated_items,
            "auth_note_ids": auth_note_ids,
            "details_updates": details_updates,
            "checked": checked,
            "updated": semantic_updated,
        }

    def _reconcile_cached_items_for_poll(
        self,
        source: str,
        *,
        fetched_items: list[dict[str, Any]],
        fetch_meta: dict[str, Any],
    ) -> None:
        """Reconcile existing cached items (including those outside the 15m poll window)."""
        cur_entry = self.alert_cache.get(source)
        if cur_entry is None or not cur_entry.items:
            return
        fetched_keys: set[str] = set()
        for x in fetched_items:
            iid = cached_item_id(x)
            if not iid:
                continue
            inst = str(x.get("_instance_id") or "").strip()
            fetched_keys.add(item_state_key(iid, inst))
            fetched_keys.add(iid)

        missing_keys = select_poll_reconcile_keys(
            cur_entry,
            fetched_keys=fetched_keys,
            now=time.time(),
        )
        if source == CACHE_SOURCE_RF_PLAYBOOK and missing_keys and not self._pb_updated_range_unsupported:
            raw_prev_st = (
                cur_entry.meta.get("item_states") if isinstance(cur_entry.meta, Mapping) else None
            )
            prev_st_map = raw_prev_st if isinstance(raw_prev_st, Mapping) else {}
            unhydrated_only: set[str] = set()
            for it in cur_entry.items:
                if not isinstance(it, Mapping):
                    continue
                iid = cached_item_id(it)
                if not iid:
                    continue
                skey = item_state_key(iid, str(it.get("_instance_id") or "").strip())
                if iid not in missing_keys and skey not in missing_keys:
                    continue
                st = prev_st_map.get(skey) or prev_st_map.get(iid)
                if not (isinstance(st, Mapping) and st.get("notes_hydrated")):
                    unhydrated_only.add(skey)
                    unhydrated_only.add(iid)
            missing_keys = unhydrated_only

        existing_details = (
            cur_entry.meta.get("details") if isinstance(cur_entry.meta, Mapping) else None
        )
        prev_states = (
            cur_entry.meta.get("item_states") if isinstance(cur_entry.meta, Mapping) else None
        )

        # For RF Playbook alerts returned by updated_range search, refresh full panel_status + panel_log_v2 notes
        if source == CACHE_SOURCE_RF_PLAYBOOK and fetched_items:
            pb_res = self._collect_source_state_and_note_updates(
                source,
                fetched_items,
                existing_details=existing_details,
                prev_states=prev_states,
                target_keys=None,
                sync_state=True,
                fetch_notes=True,
                force_all_notes=False,
                allow_list_fallback=False,
            )
            if pb_res["updated_items"]:
                by_skey = {
                    item_state_key(cached_item_id(x), str(x.get("_instance_id") or "").strip()): x
                    for x in pb_res["updated_items"]
                }
                for idx, fit in enumerate(fetched_items):
                    fk = item_state_key(cached_item_id(fit), str(fit.get("_instance_id") or "").strip())
                    if fk in by_skey:
                        fetched_items[idx] = dict(by_skey[fk])
            if pb_res["details_updates"]:
                det_out = dict(fetch_meta.get("details") or {}) if isinstance(fetch_meta.get("details"), Mapping) else {}
                det_out.update(pb_res["details_updates"])
                fetch_meta["details"] = det_out
            if pb_res["auth_note_ids"]:
                cur_auth = set(fetch_meta.get("_authoritative_note_ids") or [])
                cur_auth.update(pb_res["auth_note_ids"])
                fetch_meta["_authoritative_note_ids"] = sorted(cur_auth)

        # Flag explicit noteExists=False / has_notes=False clearing on freshly polled S1/ES items
        prev_by_skey: dict[str, Mapping[str, Any]] = {}
        for pit in cur_entry.items:
            pid = cached_item_id(pit)
            if pid:
                prev_by_skey[item_state_key(pid, str(pit.get("_instance_id") or "").strip())] = pit
        for fit in fetched_items:
            fid = cached_item_id(fit)
            if not fid:
                continue
            skey = item_state_key(fid, str(fit.get("_instance_id") or "").strip())
            prev_it = prev_by_skey.get(skey)
            if prev_it is None:
                continue
            try:
                had_notes = int(prev_it.get("notes_count") or 0) > 0 or bool(prev_it.get("notes"))
            except (TypeError, ValueError):
                had_notes = bool(prev_it.get("notes"))
            if not had_notes:
                continue
            if source == CACHE_SOURCE_S1:
                ti_val = fit.get("threatInfo")
                tinfo: Mapping[str, Any] = ti_val if isinstance(ti_val, Mapping) else {}
                if fit.get("noteExists") is False or tinfo.get("noteExists") is False:
                    fit["notes"] = []
                    fit["notes_count"] = 0
                    fit["latest_note"] = ""
                    cur_auth = set(fetch_meta.get("_authoritative_note_ids") or [])
                    cur_auth.add(fid)
                    cur_auth.add(skey)
                    fetch_meta["_authoritative_note_ids"] = sorted(cur_auth)
            elif source == CACHE_SOURCE_ES:
                rs_val = fit.get("raw")
                raw_sub_es: Mapping[str, Any] = rs_val if isinstance(rs_val, Mapping) else {}
                explicit_zero = (fit.get("has_notes") is False or raw_sub_es.get("has_notes") is False) and (
                    fit.get("note_count") in (0, "0") or raw_sub_es.get("note_count") in (0, "0")
                )
                if explicit_zero:
                    fit["notes"] = []
                    fit["notes_count"] = 0
                    fit["latest_note"] = ""
                    cur_auth = set(fetch_meta.get("_authoritative_note_ids") or [])
                    cur_auth.add(fid)
                    cur_auth.add(skey)
                    fetch_meta["_authoritative_note_ids"] = sorted(cur_auth)

        if not missing_keys:
            return
        res = self._collect_source_state_and_note_updates(
            source,
            cur_entry.items,
            existing_details=existing_details,
            prev_states=prev_states,
            target_keys=missing_keys,
            sync_state=True,
            fetch_notes=True,
            force_all_notes=False,
            allow_list_fallback=False,
        )
        if res["updated_items"]:
            fetched_items.extend([dict(x) for x in res["updated_items"]])
        if res["details_updates"]:
            det_out = dict(fetch_meta.get("details") or {}) if isinstance(fetch_meta.get("details"), Mapping) else {}
            det_out.update(res["details_updates"])
            fetch_meta["details"] = det_out
        if res["auth_note_ids"]:
            cur_auth = set(fetch_meta.get("_authoritative_note_ids") or [])
            cur_auth.update(res["auth_note_ids"])
            fetch_meta["_authoritative_note_ids"] = sorted(cur_auth)

    def hydrate_queue_notes(
        self,
        *,
        sources: Sequence[str] | None = None,
        max_per_source: int | None = None,
        sync_state: bool = True,
        force_all_notes: bool = True,
        min_interval_seconds: float = 0.0,
    ) -> dict[str, int]:
        """Synchronize current state and platform notes across ALL cached alerts (open and closed)."""
        allowed = {str(s).strip().lower() for s in (sources or ())} if sources else None
        checked = 0
        updated = 0
        author_resolver = self.make_note_author_resolver()

        def _want(key: str) -> bool:
            if not allowed:
                return True
            aliases = {
                CACHE_SOURCE_ES: {CACHE_SOURCE_ES, "splunk_es", "splunk", "es"},
                CACHE_SOURCE_S1: {CACHE_SOURCE_S1, "sentinelone", "s1"},
                CACHE_SOURCE_RF: {CACHE_SOURCE_RF, "recorded_future", "rf", "rf_alert"},
                CACHE_SOURCE_RF_PLAYBOOK: {
                    CACHE_SOURCE_RF_PLAYBOOK,
                    "recorded_future",
                    "rf",
                    "rf_playbook",
                },
            }.get(key, {key})
            return bool(allowed & aliases)

        target_sources = [
            key
            for key in (
                CACHE_SOURCE_S1,
                CACHE_SOURCE_ES,
                CACHE_SOURCE_RF,
                CACHE_SOURCE_RF_PLAYBOOK,
            )
            if _want(key)
        ]
        if target_sources:
            self._sync_hydrate_from_storage(target_sources, emit_sse=False)

        def _hyd_one(cache_key: str) -> tuple[int, int]:
            wait_ev: threading.Event | None = None
            own_ev: threading.Event | None = None
            now_ts = time.time()
            with self._notes_hydrate_lock:
                if now_ts < self._notes_sync_backoff_until.get(cache_key, 0.0):
                    return 0, 0
                if min_interval_seconds > 0.0:
                    last_ts = self._notes_hydrate_last_at.get(cache_key, 0.0)
                    if last_ts > 0.0 and (now_ts - last_ts) < float(min_interval_seconds):
                        return 0, 0
                existing_ev = self._notes_hydrate_inflight.get(cache_key)
                if existing_ev is not None:
                    wait_ev = existing_ev
                else:
                    own_ev = threading.Event()
                    self._notes_hydrate_inflight[cache_key] = own_ev

            if wait_ev is not None:
                wait_ev.wait(timeout=15.0)
                return 0, 0

            try:
                entry = self.alert_cache.get(cache_key)
                if entry is None or not entry.items:
                    return 0, 0
                existing_details = entry.meta.get("details") if isinstance(entry.meta, Mapping) else None
                prev_states = entry.meta.get("item_states") if isinstance(entry.meta, Mapping) else None
                target_keys_arg: set[str] | None = None
                if not force_all_notes and isinstance(prev_states, Mapping):
                    now_check = time.time()
                    needed_keys: set[str] = set()
                    for it in entry.items:
                        if not isinstance(it, Mapping):
                            continue
                        iid = cached_item_id(it)
                        if not iid:
                            continue
                        skey = item_state_key(iid, str(it.get("_instance_id") or "").strip())
                        st = prev_states.get(skey) or prev_states.get(iid)
                        if isinstance(st, Mapping) and st.get("notes_hydrated"):
                            try:
                                synced_at = float(st.get("state_synced_at") or 0.0)
                            except (TypeError, ValueError):
                                synced_at = 0.0
                            if synced_at > 0.0 and (now_check - synced_at) < 30.0:
                                continue
                        needed_keys.add(skey)
                        needed_keys.add(iid)
                    if not needed_keys:
                        return 0, 0
                    target_keys_arg = needed_keys
                res = self._collect_source_state_and_note_updates(
                    cache_key,
                    entry.items,
                    existing_details=existing_details,
                    prev_states=prev_states,
                    target_keys=target_keys_arg,
                    sync_state=sync_state,
                    fetch_notes=True,
                    force_all_notes=force_all_notes,
                    allow_list_fallback=True,
                    max_per_source=max_per_source,
                    author_resolver=author_resolver,
                )
                batch_updates = res["updates"]
                semantic_upd = int(res["updated"] or 0)
                if batch_updates:
                    self.alert_cache.update_cached_items_batch(
                        cache_key,
                        batch_updates,
                        touch_fetched_at=semantic_upd > 0,
                    )
                if semantic_upd > 0:
                    latest_entry = self.alert_cache.get(cache_key)
                    self._sync_existing_unique_events_from_items(
                        cache_key,
                        res["updated_items"],
                        prev_items=entry.items,
                    )
                    if latest_entry is not None and not self.shutdown_event.is_set():
                        self.sse_bus.publish(
                            "cache_updated",
                            {
                                "source": cache_key,
                                "count": len(latest_entry.items),
                                "timeframe": latest_entry.timeframe,
                                "covered_timeframe": entry_covered_timeframe(latest_entry),
                                "covered_seconds": entry_covered_seconds(latest_entry),
                                "poll": "sync",
                            },
                        )
                return int(res["checked"] or 0), semantic_upd
            finally:
                with self._notes_hydrate_lock:
                    self._notes_hydrate_last_at[cache_key] = time.time()
                    if self._notes_hydrate_inflight.get(cache_key) is own_ev:
                        self._notes_hydrate_inflight.pop(cache_key, None)
                if own_ev is not None:
                    own_ev.set()

        if len(target_sources) == 1:
            c_cnt, u_cnt = _hyd_one(target_sources[0])
            checked += c_cnt
            updated += u_cnt
        elif target_sources:
            with ThreadPoolExecutor(
                max_workers=len(target_sources),
                thread_name_prefix="soclens-hydrate-notes",
            ) as pool:
                futs = [pool.submit(_hyd_one, ck) for ck in target_sources]
                for fut in as_completed(futs):
                    with contextlib.suppress(Exception):
                        c_cnt, u_cnt = fut.result()
                        checked += c_cnt
                        updated += u_cnt

        return {"checked": checked, "updated": updated}

