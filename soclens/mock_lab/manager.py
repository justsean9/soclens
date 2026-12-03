"""In-process MockAPIManager lifecycle, profile isolation, and leak verification."""

from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import json
import os
import re
import secrets
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV

from soclens.connectors.recorded_future.formatters import (
    normalize_alert_v3,
    normalize_playbook_alert,
)
from soclens.events import (
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
)

from .pseudonymizer import (
    MockEndpointConfig,
    _EntityPseudonymizer,
    _is_safe_synthetic_ip,
    _make_synthetic_card_png,
    _now_iso,
    logger,
)
from .rf_server import MockRFHTTPServer
from .s1_server import MockS1HTTPServer
from .synthesizer import (
    MockDataSynthesizer,
    _safe_dict,
)


class MockAPIManager:
    """Coordinates sanitized dataset synthesis, fake RF/S1 HTTP servers, and profile isolation."""

    def __init__(self, workspace_dir: Path) -> None:
        self._lock = threading.RLock()
        self.workspace_dir = Path(workspace_dir)
        self.mock_dir = self.workspace_dir / ".soclens_cache" / "mock_api"
        self.config_path = self.mock_dir / "config.json"
        self.mock_key_path = self.mock_dir / ".mock_api.key"
        self.bundle_path = self.mock_dir / "bundle.json"
        self.isolated_db_path = self.mock_dir / "mock_soclens.db"

        self.rf_config = MockEndpointConfig(enabled=True, host="127.0.0.1", port=0).normalized(service="rf")
        self.s1_config = MockEndpointConfig(enabled=True, host="127.0.0.1", port=0).normalized(service="s1")
        self.shift_timestamps_to_now: bool = True
        self.force_open_statuses: bool = False
        self.source_mode: str = "active_db"
        self.source_profile: str = ""
        self.previous_profile_name: str = ""
        self.auto_start: bool = False
        self.isolated_pg_db_name: str = ""
        self.seed: str = secrets.token_hex(16)
        self.bundle: dict[str, Any] = {"meta": {}, "rf": {}, "s1": {}}

        self._load_persisted_state()

        self.rf_server = MockRFHTTPServer(self.rf_config, self.bundle.get("rf"))
        self.s1_server = MockS1HTTPServer(self.s1_config, self.bundle.get("s1"))

    def _get_or_create_mock_key_locked(self) -> bytes:
        self.mock_dir.mkdir(parents=True, exist_ok=True)
        if self.mock_key_path.is_file():
            try:
                raw_b64 = self.mock_key_path.read_text(encoding="utf-8").strip()
                key = base64.b64decode(raw_b64.encode("ascii"))
                if len(key) == 32:
                    return key
            except Exception:
                pass
        key = os.urandom(32)
        self.mock_key_path.write_text(base64.b64encode(key).decode("ascii") + "\n", encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(self.mock_key_path, 0o600)
            except OSError:
                pass
        return key

    def _decrypt_config_envelope(self, raw_cfg: Mapping[str, Any]) -> Mapping[str, Any] | None:
        if raw_cfg.get("format") != "soclens-mock-config-v1":
            return raw_cfg
        if not self.mock_key_path.is_file():
            return None
        key_b64 = self.mock_key_path.read_text(encoding="utf-8").strip()
        key = base64.b64decode(key_b64.encode("ascii"))
        nonce = base64.b64decode(str(raw_cfg.get("nonce") or "").encode("ascii"))
        ciphertext = base64.b64decode(str(raw_cfg.get("ciphertext") or "").encode("ascii"))
        if raw_cfg.get("cipher") == "AES-256-GCM-SIV":
            plaintext = AESGCMSIV(key).decrypt(nonce, ciphertext, b"soclens-mock-config-v2")
        else:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, b"soclens-mock-config-v1")
        parsed = json.loads(plaintext.decode("utf-8"))
        return parsed if isinstance(parsed, Mapping) else None

    def _load_persisted_state(self) -> None:
        if self.config_path.is_file():
            try:
                raw_outer = json.loads(self.config_path.read_text(encoding="utf-8"))
                raw_cfg = (
                    self._decrypt_config_envelope(raw_outer)
                    if isinstance(raw_outer, Mapping)
                    else None
                )
                if isinstance(raw_cfg, Mapping):
                    self.rf_config = MockEndpointConfig.from_mapping(raw_cfg.get("rf"), service="rf")
                    self.s1_config = MockEndpointConfig.from_mapping(raw_cfg.get("s1"), service="s1")
                    self.shift_timestamps_to_now = bool(raw_cfg.get("shift_timestamps_to_now", True))
                    self.force_open_statuses = bool(raw_cfg.get("force_open_statuses", False))
                    self.source_mode = str(raw_cfg.get("source_mode") or "active_db")
                    self.source_profile = str(raw_cfg.get("source_profile") or "")
                    self.previous_profile_name = str(raw_cfg.get("previous_profile_name") or "")
                    self.auto_start = bool(raw_cfg.get("auto_start", False))
                    self.isolated_pg_db_name = str(raw_cfg.get("isolated_pg_db_name") or "")
                    if str(raw_cfg.get("seed") or "").strip():
                        self.seed = str(raw_cfg["seed"]).strip()
            except Exception as exc:
                logger.warning("Unable to load mock API config cleanly: %s", exc)

        if self.bundle_path.is_file():
            try:
                raw_b = json.loads(self.bundle_path.read_text(encoding="utf-8"))
                if isinstance(raw_b, Mapping) and isinstance(raw_b.get("rf"), Mapping) and isinstance(raw_b.get("s1"), Mapping):
                    self.bundle = {
                        "meta": dict(raw_b.get("meta") or {}),
                        "rf": dict(raw_b["rf"]),
                        "s1": dict(raw_b["s1"]),
                    }
            except Exception as exc:
                logger.warning("Unable to load mock API bundle cleanly: %s", exc)

    def _persist_config_locked(self) -> None:
        self.mock_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "rf": self.rf_config.to_dict(),
            "s1": self.s1_config.to_dict(),
            "shift_timestamps_to_now": self.shift_timestamps_to_now,
            "force_open_statuses": self.force_open_statuses,
            "source_mode": self.source_mode,
            "source_profile": self.source_profile,
            "previous_profile_name": self.previous_profile_name,
            "auto_start": self.auto_start,
            "isolated_pg_db_name": self.isolated_pg_db_name,
            "seed": self.seed,
        }
        key = self._get_or_create_mock_key_locked()
        nonce = os.urandom(12)
        encrypted = AESGCMSIV(key).encrypt(
            nonce,
            json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            b"soclens-mock-config-v2",
        )
        envelope = {
            "format": "soclens-mock-config-v1",
            "cipher": "AES-256-GCM-SIV",
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(encrypted).decode("ascii"),
        }
        self.config_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(self.config_path, 0o600)
            except OSError:
                pass

    def _persist_bundle_locked(self) -> None:
        self.mock_dir.mkdir(parents=True, exist_ok=True)
        self.bundle_path.write_text(json.dumps(self.bundle, ensure_ascii=False), encoding="utf-8")

    def ensure_generated(self, storage: Any = None) -> dict[str, Any]:
        with self._lock:
            if not self.bundle.get("meta"):
                return self.generate_from_db(storage=storage)
            return self.get_status()

    def _resolve_source_storage(
        self,
        *,
        active_storage: Any,
        source_profile: str | None = None,
    ) -> tuple[Any, bool]:
        """Return (StorageManager, should_dispose_after_read)."""
        clean_prof = str(source_profile or "").strip()
        if not clean_prof:
            return active_storage, False
        from soclens.core_config.settings import get_profile_settings
        from soclens.storage_repos import DatabaseConfig, StorageManager

        prof_vals = get_profile_settings(profile=clean_prof)
        raw_port = str(prof_vals.get("db_port") or "").strip()
        cfg = DatabaseConfig(
            backend=str(prof_vals.get("db_backend") or ""),
            sqlite_path=prof_vals.get("db_sqlite_path") or (self.workspace_dir / ".soclens_cache" / "soclens.db"),
            dsn=prof_vals.get("db_dsn"),
            host=str(prof_vals.get("db_host") or ""),
            port=int(raw_port) if raw_port.isdigit() else None,
            database=str(prof_vals.get("db_name") or ""),
            username=str(prof_vals.get("db_user") or ""),
            password=str(prof_vals.get("db_password") or ""),
            ssl_mode=str(prof_vals.get("db_ssl_mode") or ""),
            ssl_ca=prof_vals.get("db_ssl_ca"),
            ssl_cert=prof_vals.get("db_ssl_cert"),
            ssl_key=prof_vals.get("db_ssl_key"),
            profile_name=clean_prof,
        )
        stor = StorageManager(cfg)
        return stor, True

    def generate_from_db(
        self,
        *,
        storage: Any = None,
        source_profile: str | None = None,
        shift_timestamps_to_now: bool | None = None,
        force_open_statuses: bool | None = None,
        include_baseline_if_empty: bool = True,
        new_seed: bool = True,
    ) -> dict[str, Any]:
        """Read DB data, pseudonymize into a sanitized mock dataset, and hot-reload servers."""
        with self._lock:
            if shift_timestamps_to_now is not None:
                self.shift_timestamps_to_now = bool(shift_timestamps_to_now)
            if force_open_statuses is not None:
                self.force_open_statuses = bool(force_open_statuses)
            if source_profile is not None:
                self.source_profile = str(source_profile).strip()
                self.source_mode = "profile_db" if self.source_profile else "active_db"
            if new_seed or not self.seed:
                self.seed = secrets.token_hex(16)
            eff_shift = self.shift_timestamps_to_now
            eff_open = self.force_open_statuses
            eff_prof = self.source_profile
            eff_seed = self.seed

        src_stor, owns_stor = self._resolve_source_storage(
            active_storage=storage,
            source_profile=eff_prof or None,
        )
        try:
            raw_source = MockDataSynthesizer.load_raw_source_from_storage(src_stor)
        finally:
            if owns_stor and src_stor is not None:
                try:
                    src_stor.dispose()
                except Exception:
                    pass

        synth = MockDataSynthesizer(seed=eff_seed)
        bundle = synth.synthesize_from_raw(
            raw_source,
            shift_timestamps_to_now=eff_shift,
            force_open_statuses=eff_open,
            include_baseline_if_empty=include_baseline_if_empty,
        )

        with self._lock:
            self.bundle = bundle
            self._persist_bundle_locked()
            self._persist_config_locked()
            self.rf_server.load_state(bundle["rf"])
            self.s1_server.load_state(bundle["s1"])
        return self.get_status()

    def configure_endpoints(
        self,
        *,
        rf: Mapping[str, Any] | None = None,
        s1: Mapping[str, Any] | None = None,
        shift_timestamps_to_now: bool | None = None,
        force_open_statuses: bool | None = None,
    ) -> dict[str, Any]:
        """Update endpoint configurations and restart/rebind active servers if needed."""
        with self._lock:
            if isinstance(rf, Mapping):
                merged_rf = {**self.rf_config.to_dict(), **dict(rf)}
                self.rf_config = MockEndpointConfig.from_mapping(merged_rf, service="rf")
                self.rf_server.update_config(self.rf_config)
            if isinstance(s1, Mapping):
                merged_s1 = {**self.s1_config.to_dict(), **dict(s1)}
                self.s1_config = MockEndpointConfig.from_mapping(merged_s1, service="s1")
                self.s1_server.update_config(self.s1_config)
            if shift_timestamps_to_now is not None:
                self.shift_timestamps_to_now = bool(shift_timestamps_to_now)
            if force_open_statuses is not None:
                self.force_open_statuses = bool(force_open_statuses)
            self._persist_config_locked()
        return self.get_status()

    def start(
        self,
        *,
        service: str = "both",
        storage: Any = None,
        include_tokens: bool = True,
    ) -> dict[str, Any]:
        """Start RF and/or S1 mock HTTP server(s)."""
        self.ensure_generated(storage=storage)
        svc = service.strip().lower()
        with self._lock:
            if svc in ("both", "rf") and self.rf_config.enabled:
                self.rf_server.load_state(self.bundle.get("rf") or {})
                self.rf_server.start()
            if svc in ("both", "s1") and self.s1_config.enabled:
                self.s1_server.load_state(self.bundle.get("s1") or {})
                self.s1_server.start()
            self._persist_config_locked()
        return self.get_status(include_tokens=include_tokens)

    def start_if_configured(self, *, service: str = "both", storage: Any = None) -> dict[str, Any] | None:
        """Auto-start configured mock HTTP server(s) when enabled, tolerating external listeners."""
        with self._lock:
            if not self.auto_start:
                return None
        self.ensure_generated(storage=storage)
        svc = service.strip().lower()
        with self._lock:
            for key, enabled, server, cfg in (
                ("rf", svc in ("both", "rf") and self.rf_config.enabled, self.rf_server, self.rf_config),
                ("s1", svc in ("both", "s1") and self.s1_config.enabled, self.s1_server, self.s1_config),
            ):
                if not enabled or server.is_running:
                    continue
                server.load_state(self.bundle.get(key) or {})
                try:
                    server.start()
                except OSError as exc:
                    logger.info(
                        "Mock %s endpoint %s:%d already bound or unavailable (%s); reusing external listener if running.",
                        key.upper(),
                        cfg.host,
                        cfg.port,
                        exc,
                    )
        return self.get_status()

    def stop(self, *, service: str = "both") -> dict[str, Any]:
        svc = service.strip().lower()
        with self._lock:
            if svc in ("both", "rf"):
                self.rf_server.stop()
            if svc in ("both", "s1"):
                self.s1_server.stop()
            self._persist_config_locked()
        return self.get_status()

    def inject_live_event(
        self,
        *,
        kind: str = "rf_v3",
        title: str | None = None,
        indicator: str | None = None,
        priority: str = "High",
        hostname: str | None = None,
    ) -> dict[str, Any]:
        """Inject a brand-new synthetic alert/threat at the current UTC time into running servers."""
        clean_kind = kind.strip().lower()
        now_s = _now_iso()
        suffix = secrets.token_hex(4)

        with self._lock:
            self.ensure_generated()
            if clean_kind in ("rf_v3", "rf", "rf_alert"):
                dom = self._sanitize_test_indicator(indicator, fallback=f"live-{suffix}.sim-threat.invalid")
                al_id = f"sim-rf-live-{suffix}"
                al_title = title.strip() if title and title.strip() else f"Live Synthetic RF Alert ({dom})"
                new_al = {
                    "id": al_id,
                    "type": "alert",
                    "title": al_title,
                    "url": {"portal": f"https://rf-mock.local/live/alerts/{al_id}", "api": f"/alert/v3/{al_id}"},
                    "rule": {"id": "sim-rule-live", "name": "Live Synthetic Detection Rule", "use_case_deprecation": {"is_deprecated": False}},
                    "review": {"status": "New", "statusInPortal": "New", "priority": priority or "High", "assignee": ""},
                    "log": {"triggered": now_s, "status_date": now_s},
                    "owner_organisation_details": {"organisations": [{"organisation_id": "uhash:simorg-live", "organisation_name": "Meridian Live Test Org"}]},
                    "enriched_entities": [{"entity": {"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"}, "risk": {"score": 88, "level": 4}}],
                    "hits": [{"id": f"sim-hit-{suffix}", "document": {"title": al_title, "url": f"https://{dom}/sim/{suffix}", "published": now_s, "fragment": f"Live injected synthetic indicator {dom}"}, "entities": [{"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"}]}],
                    "triggered_by": [{"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"}],
                    "ai_insights": {"text": f"Live injected RF synthetic alert for {dom}.", "status": "ok"},
                }
                for st in (self.bundle.setdefault("rf", {}), self.rf_server.state):
                    st.setdefault("alerts_v3", []).insert(0, copy.deepcopy(new_al))
                    st.setdefault("v2_entities", {})[f"domain::{dom.lower()}"] = {
                        "key": f"domain::{dom.lower()}",
                        "entity_type": "domain",
                        "value": dom,
                        "record": {
                            "entity": {"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"},
                            "risk": {"score": 88, "level": 4, "riskString": "4/5", "criticalityLabel": "Very Malicious", "evidenceDetails": [{"rule": "Live Synthetic Injection", "criticality": 4, "evidenceString": f"Injected at {now_s}"}]},
                        },
                    }
                    st.setdefault("analyst_notes", []).insert(
                        0,
                        {
                            "id": f"sim-note-live-{suffix}",
                            "attributes": {
                                "title": f"Live Synthetic Threat Brief: {dom}",
                                "text": f"Synthetic live-injected RF note covering indicator {dom} triggered at {now_s}.",
                                "published": now_s,
                                "topic": {"id": "sim-topic-live", "name": "Live Exercise"},
                                "note_entities": [{"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"}],
                                "labels": [{"id": "sim-lbl-live", "name": "Live-Injected"}],
                            },
                            "source": {"id": "sim-insikt", "name": "Simulated Exercise Feed"},
                        },
                    )
                self._persist_bundle_locked()
                return {"ok": True, "kind": "rf_v3", "id": al_id, "item": new_al}

            if clean_kind in ("rf_playbook", "playbook"):
                pb_id = f"sim-pb-live-{suffix}"
                dom = self._sanitize_test_indicator(indicator, fallback=f"brand-typo-{suffix}.sim-threat.invalid")
                pb_title = title.strip() if title and title.strip() else dom
                png_b64 = base64.b64encode(_make_synthetic_card_png(seed_hex=suffix.ljust(8, "0"))).decode("ascii")
                sc_id = f"sim-img-live-{suffix}"
                new_pb = {
                    "playbook_alert_id": pb_id,
                    "category": "domain_abuse",
                    "priority": priority or "High",
                    "status": "New",
                    "assignee": "",
                    "title": pb_title,
                    "created": now_s,
                    "updated": now_s,
                    "rule_id": "sim-pbrule-live",
                    "organisation_id": "sim-org-live",
                    "organisation_name": "Meridian Live Test Org",
                    "alert_rule": {"id": "sim-pbrule-live", "label": "Live Synthetic Domain Abuse"},
                    "actions_taken": [],
                    "panel_status": {
                        "entity_name": dom,
                        "category": "domain_abuse",
                        "status": "New",
                        "priority": priority or "High",
                        "risk_score": 85,
                        "case_rule_label": "Live Synthetic Domain Abuse",
                        "targets": ["brand-live.sim-corp.test"],
                        "attackers": [],
                        "created": now_s,
                        "updated": now_s,
                    },
                    "panel_evidence_summary": {
                        "targets": ["brand-live.sim-corp.test"],
                        "resolved_ips": ["198.51.100.99"],
                        "screenshots": [{"image_id": sc_id, "description": "Live synthetic capture", "created": now_s, "availability": "available", "tag": "live"}],
                    },
                    "images_b64": {sc_id: png_b64},
                }
                for st in (self.bundle.setdefault("rf", {}), self.rf_server.state):
                    st.setdefault("playbook_alerts", {})[pb_id] = copy.deepcopy(new_pb)
                self._persist_bundle_locked()
                det_view = {k: v for k, v in new_pb.items() if k != "images_b64"}
                return {"ok": True, "kind": "rf_playbook", "id": pb_id, "item": det_view}

            if clean_kind in ("s1_threat", "s1", "sentinelone"):
                thr_id = f"sim-s1-live-{suffix}"
                host = self._sanitize_test_host(hostname, fallback=f"wkstn-live-{suffix}.ad.sim-corp.test")
                ag_id = f"sim-ag-live-{suffix}"
                sha256_val = hashlib.sha256(thr_id.encode()).hexdigest()
                sha1_val = hashlib.sha1(thr_id.encode()).hexdigest()
                thr_title = title.strip() if title and title.strip() else "Live Synthetic Suspicious Binary"
                new_thr = {
                    "id": thr_id,
                    "agentDetectionInfo": {
                        "accountId": "980000000000009999",
                        "accountName": "Meridian Live Test Org",
                        "siteId": "990000000000009999",
                        "siteName": "SIM-SITE-LIVE",
                        "agentDomain": "ad.sim-corp.test",
                        "agentIpV4": "10.240.99.42",
                        "agentLastLoggedInUserName": "simuser_live",
                        "agentOsName": "Windows 11 Pro",
                        "agentUuid": ag_id,
                    },
                    "agentRealtimeInfo": {
                        "accountId": "980000000000009999",
                        "accountName": "Meridian Live Test Org",
                        "siteId": "990000000000009999",
                        "siteName": "SIM-SITE-LIVE",
                        "agentId": ag_id,
                        "agentComputerName": host,
                        "agentInfected": True,
                        "agentIsActive": True,
                        "agentOsType": "windows",
                        "agentOsName": "Windows 11 Pro",
                    },
                    "threatInfo": {
                        "threatId": thr_id,
                        "threatName": thr_title,
                        "classification": "Malware",
                        "confidenceLevel": "malicious",
                        "severity": (priority or "high").lower(),
                        "incidentStatus": "unresolved",
                        "analystVerdict": "undefined",
                        "mitigationStatus": "mitigated",
                        "filePath": "C:\\ProgramData\\SimCorp\\Downloads\\sim_beacon.exe",
                        "commandLine": "powershell.exe -NoProfile -Command Invoke-SimCheck",
                        "sha1": sha1_val,
                        "sha256": sha256_val,
                        "processUser": "SIMCORP\\simuser_live",
                        "originatorProcess": "explorer.exe",
                        "createdAt": now_s,
                        "updatedAt": now_s,
                    },
                    "indicators": [{"category": "Execution", "description": f"Live synthetic S1 indicator on {host}", "ids": [9001]}],
                    "mitigationStatus": [{"status": "success", "action": "kill"}],
                }
                new_agent = {
                    "id": ag_id,
                    "uuid": ag_id,
                    "computerName": host,
                    "osType": "windows",
                    "siteId": "990000000000009999",
                    "siteName": "SIM-SITE-LIVE",
                    "accountId": "980000000000009999",
                    "isActive": True,
                    "infected": True,
                    "networkStatus": "connected",
                    "lastActiveDate": now_s,
                }
                new_dv = {
                    "id": f"sim-dv-live-{suffix}",
                    "eventType": "Process Creation",
                    "processName": "sim_beacon.exe",
                    "processCmd": "powershell.exe -NoProfile -Command Invoke-SimCheck",
                    "processImageSha256": sha256_val,
                    "agentName": host,
                    "siteId": "990000000000009999",
                    "createdAt": now_s,
                }
                for st in (self.bundle.setdefault("s1", {}), self.s1_server.state):
                    st.setdefault("threats", []).insert(0, copy.deepcopy(new_thr))
                    st.setdefault("agents", []).insert(0, copy.deepcopy(new_agent))
                    st.setdefault("dv_events", []).insert(0, copy.deepcopy(new_dv))
                    st.setdefault("timelines", {})[thr_id] = [
                        {"id": f"sim-tl-live-{suffix}", "activityType": 4001, "primaryDescription": f"Live synthetic threat detected on {host}", "createdAt": now_s}
                    ]
                self._persist_bundle_locked()
                return {"ok": True, "kind": "s1_threat", "id": thr_id, "item": new_thr}

        raise ValueError(f"Unsupported mock event kind: {kind!r}")

    @staticmethod
    def _sanitize_test_indicator(raw: str | None, *, fallback: str) -> str:
        val = str(raw or "").strip().lower()
        if not val or " " in val:
            return fallback
        try:
            ipaddress.ip_address(val)
            return val if _is_safe_synthetic_ip(val) else _EntityPseudonymizer(seed=val).map_ip(val)
        except ValueError:
            pass
        if val.endswith((".test", ".invalid", ".local")):
            return val
        return _EntityPseudonymizer(seed=val).map_domain(val)

    @staticmethod
    def _sanitize_test_host(raw: str | None, *, fallback: str) -> str:
        val = str(raw or "").strip().lower()
        if not val or " " in val:
            return fallback
        if val.endswith((".sim-corp.test", ".example.test")):
            return val
        clean = re.sub(r"[^a-z0-9-]", "-", val).strip("-") or "sim-host"
        return f"{clean[:24]}.ad.sim-corp.test"

    def is_url_targeting_rf_mock(self, url: str | None) -> bool:
        clean = str(url or "").strip().rstrip("/").lower()
        if not clean:
            return False
        with self._lock:
            if self.rf_server.is_running:
                port = self.rf_server.port
                base = self.rf_server.base_url.rstrip("/").lower()
            elif self.auto_start and self.rf_config.port > 0:
                port = self.rf_config.port
                base = f"http://{self.rf_config.host}:{port}".lower()
            else:
                return False
            return clean in {
                base,
                f"http://127.0.0.1:{port}",
                f"http://localhost:{port}",
            }

    def is_url_targeting_s1_mock(self, url: str | None) -> bool:
        clean = str(url or "").strip().rstrip("/").lower()
        if not clean:
            return False
        with self._lock:
            if self.s1_server.is_running:
                port = self.s1_server.port
                base = self.s1_server.base_url.rstrip("/").lower()
            elif self.auto_start and self.s1_config.port > 0:
                port = self.s1_config.port
                base = f"http://{self.s1_config.host}:{port}".lower()
            else:
                return False
            return clean in {
                base,
                f"http://127.0.0.1:{port}",
                f"http://localhost:{port}",
            }

    def apply_to_profile(
        self,
        runtime: Any = None,
        *,
        profile_name: str = "mock-lab",
        isolate_db: bool = True,
        postgres_config: Mapping[str, Any] | None = None,
        switch_profile: bool = True,
        start_servers: bool = True,
        auto_start: bool | None = None,
        rf_url_override: str | None = None,
        s1_url_override: str | None = None,
        include_tokens: bool = True,
    ) -> dict[str, Any]:
        """Configure an isolated SOCLens profile pointing RF & S1 at the live fake endpoints."""
        from soclens.core_config.settings import (
            get_active_profile_name,
            get_profile_settings,
            save_profile_settings,
            set_active_profile,
            set_session_overrides,
        )

        if start_servers:
            self.start(service="both", storage=getattr(runtime, "storage", None))
        cur_active = get_active_profile_name()
        cur_settings = get_profile_settings(profile=cur_active)
        with self._lock:
            changed_cfg = False
            if cur_active != profile_name:
                self.previous_profile_name = cur_active
                changed_cfg = True
            if auto_start is not None:
                self.auto_start = bool(auto_start)
                changed_cfg = True
            if changed_cfg:
                self._persist_config_locked()

        rf_url = str(rf_url_override or self.rf_server.base_url or f"http://{self.rf_config.host}:{self.rf_config.port}").rstrip("/")
        s1_url = str(s1_url_override or self.s1_server.base_url or f"http://{self.s1_config.host}:{self.s1_config.port}").rstrip("/")
        rf_tok = self.rf_config.api_token
        s1_tok = self.s1_config.api_token

        raw_no_proxy = str(cur_settings.get("no_proxy") or "").strip()
        np_parts = [p.strip() for p in raw_no_proxy.split(",") if p.strip()]
        for host_item in ("127.0.0.1", "localhost", "::1"):
            if host_item not in np_parts:
                np_parts.append(host_item)
        eff_no_proxy = ",".join(np_parts)

        target_values: dict[str, str | None] = {
            "rf_base_url": rf_url,
            "rf_sandbox_base_url": rf_url,
            "rf_asi_base_url": rf_url,
            "rf_pfi_base_url": rf_url,
            "rf_riskrecon_base_url": rf_url,
            "rf_api_token": rf_tok,
            "rf_additional_tokens": "",
            "rf_verify_ssl": "false",
            "s1_console_url": s1_url,
            "s1_api_token": s1_tok,
            "s1_instances": "",
            "s1_verify_ssl": "false",
            "s1_site_tenant_map": "",
            "s1_tier_rules": "",
            # Clear external real SIEM sources on isolated profile
            "splunk_host": "",
            "splunk_token": "",
            "splunk_username": "",
            "splunk_password": "",
            "splunk_instances": "",
            "splunk_es_host": "",
            "splunk_es_token": "",
            "splunk_es_username": "",
            "splunk_es_password": "",
            "splunk_es_instances": "",
            # Enable strict AI real-data isolation & direct localhost bypass
            "mock_ai_real_data_isolation": "true",
            "no_proxy": eff_no_proxy,
        }
        # Preserve only non-data LLM, timezone, proxy bypass so AI search works seamlessly
        for keep_key in (
            "rf_llm_provider",
            "rf_llm_model",
            "rf_llm_base_url",
            "rf_llm_api_key",
            "rf_llm_verify_ssl",
            "rf_llm_timeout",
            "gemini_api_key",
            "soclens_timezone",
            "http_proxy",
            "https_proxy",
        ):
            if cur_settings.get(keep_key) not in (None, ""):
                target_values[keep_key] = cur_settings[keep_key]

        pg_cfg = dict(postgres_config) if isinstance(postgres_config, Mapping) else {}
        pg_db_name = str(pg_cfg.get("database") or pg_cfg.get("db_name") or "").strip()

        if pg_db_name and isolate_db:
            pg_host = str(pg_cfg.get("host") or cur_settings.get("db_host") or "127.0.0.1").strip() or "127.0.0.1"
            pg_port_raw = pg_cfg.get("port") or cur_settings.get("db_port") or 5433
            pg_port = str(int(pg_port_raw))
            pg_user = str(pg_cfg.get("username") or pg_cfg.get("user") or cur_settings.get("db_user") or "soclens").strip() or "soclens"
            pg_pass = str(pg_cfg.get("password") if pg_cfg.get("password") is not None else (cur_settings.get("db_password") or ""))
            pg_ssl = str(pg_cfg.get("ssl_mode") or cur_settings.get("db_ssl_mode") or "disable").strip() or "disable"
            with self._lock:
                self.isolated_pg_db_name = pg_db_name
                self._persist_config_locked()
            target_values.update(
                {
                    "db_backend": "postgres",
                    "db_sqlite_path": "",
                    "db_dsn": "",
                    "db_host": pg_host,
                    "db_port": pg_port,
                    "db_name": pg_db_name,
                    "db_user": pg_user,
                    "db_password": pg_pass,
                    "db_ssl_mode": pg_ssl,
                    "db_ssl_ca": str(pg_cfg.get("ssl_ca") or ""),
                    "db_ssl_cert": str(pg_cfg.get("ssl_cert") or ""),
                    "db_ssl_key": str(pg_cfg.get("ssl_key") or ""),
                }
            )
            pg_session_ovr: dict[str, str] = {
                "db_backend": "postgres",
                "db_host": pg_host,
                "db_port": pg_port,
                "db_name": pg_db_name,
                "db_user": pg_user,
                "db_ssl_mode": pg_ssl,
            }
            if pg_pass:
                pg_session_ovr["db_password"] = pg_pass
            from sqlalchemy.engine import URL as _SAUrl

            pg_session_ovr["db_dsn"] = _SAUrl.create(
                drivername="postgresql+pg8000",
                username=pg_user or None,
                password=pg_pass or None,
                host=pg_host,
                port=int(pg_port),
                database=pg_db_name,
            ).render_as_string(hide_password=False)
        elif isolate_db:
            with self._lock:
                self.isolated_pg_db_name = ""
                self._persist_config_locked()
            self.mock_dir.mkdir(parents=True, exist_ok=True)
            isolated_sqlite_str = str(self.isolated_db_path)
            isolated_dsn_str = f"sqlite:///{self.isolated_db_path.as_posix()}"
            target_values.update(
                {
                    "db_backend": "sqlite",
                    "db_sqlite_path": isolated_sqlite_str,
                    "db_dsn": isolated_dsn_str,
                    "db_host": "",
                    "db_port": "",
                    "db_name": "",
                    "db_user": "",
                    "db_password": "",
                    "db_ssl_mode": "",
                    "db_ssl_ca": "",
                    "db_ssl_cert": "",
                    "db_ssl_key": "",
                }
            )
            pg_session_ovr = {}
        else:
            with self._lock:
                self.isolated_pg_db_name = ""
                self._persist_config_locked()
            for keep_db_key in (
                "db_backend",
                "db_sqlite_path",
                "db_dsn",
                "db_host",
                "db_port",
                "db_name",
                "db_user",
                "db_password",
                "db_ssl_mode",
                "db_ssl_ca",
                "db_ssl_cert",
                "db_ssl_key",
            ):
                if cur_settings.get(keep_db_key) not in (None, ""):
                    target_values[keep_db_key] = cur_settings[keep_db_key]
            pg_session_ovr = {}

        save_profile_settings(target_values, profile=profile_name, replace=True)
        if switch_profile:
            set_active_profile(profile_name)
            if runtime is not None:
                session_ovr: dict[str, str] = {
                    "rf_base_url": rf_url,
                    "rf_api_token": rf_tok,
                    "rf_verify_ssl": "false",
                    "s1_console_url": s1_url,
                    "s1_api_token": s1_tok,
                    "s1_verify_ssl": "false",
                    "mock_ai_real_data_isolation": "true",
                    "no_proxy": eff_no_proxy,
                }
                if pg_session_ovr:
                    session_ovr.update(pg_session_ovr)
                elif isolate_db:
                    session_ovr.update(
                        {
                            "db_backend": "sqlite",
                            "db_sqlite_path": str(self.isolated_db_path),
                            "db_dsn": f"sqlite:///{self.isolated_db_path.as_posix()}",
                        }
                    )
                set_session_overrides(session_ovr)
                if isolate_db:
                    runtime.rebind_storage_from_settings()
                runtime.alert_cache.clear()
                runtime.clear_service_denials()
                runtime.reload_clients()
                runtime.start_alert_preloader(force=True)

        result: dict[str, Any] = {
            "ok": True,
            "profile_name": profile_name,
            "previous_profile_name": self.previous_profile_name,
            "isolated_db": isolate_db,
            "isolated_db_mode": ("postgres" if pg_db_name else ("sqlite" if isolate_db else "shared")),
            "isolated_db_path": str(self.isolated_db_path) if (isolate_db and not pg_db_name) else None,
            "isolated_pg_db_name": pg_db_name or None,
            "auto_start": self.auto_start,
            "rf_base_url": rf_url,
            "s1_console_url": s1_url,
            "rf_token_configured": bool(rf_tok),
            "s1_token_configured": bool(s1_tok),
            "status": self.get_status(runtime=runtime, include_tokens=include_tokens),
        }
        if include_tokens:
            result["rf_api_token"] = rf_tok
            result["s1_api_token"] = s1_tok
        return result

    def restore_previous_profile(self, runtime: Any = None, *, target_profile: str | None = None) -> dict[str, Any]:
        """Switch back from the isolated mock test profile and clear temporary session overrides."""
        from soclens.core_config.settings import (
            clear_session_overrides,
            list_profiles,
            set_active_profile,
        )

        with self._lock:
            chosen = str(target_profile or self.previous_profile_name or "default").strip() or "default"
        avail = set(list_profiles())
        if chosen not in avail:
            chosen = "default"

        clear_session_overrides(
            [
                "rf_base_url",
                "rf_api_token",
                "rf_verify_ssl",
                "s1_console_url",
                "s1_api_token",
                "s1_verify_ssl",
                "mock_ai_real_data_isolation",
                "no_proxy",
                "db_backend",
                "db_sqlite_path",
                "db_dsn",
                "db_host",
                "db_port",
                "db_name",
                "db_user",
                "db_password",
                "db_ssl_mode",
            ]
        )
        set_active_profile(chosen)
        if runtime is not None:
            runtime.rebind_storage_from_settings()
            runtime.alert_cache.clear()
            runtime.clear_service_denials()
            runtime.reload_clients()
        return {"ok": True, "profile_name": chosen, "status": self.get_status(runtime=runtime)}

    def lookup_isolated_local_alerts(
        self,
        query: str,
        *,
        source: str | None = None,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        """Search ONLY sanitized mock dataset items for AI local_search_alerts_history when isolated."""
        clean_q = str(query or "").strip().lower()
        clean_src = str(source or "").strip().lower()
        eff_limit = max(1, min(int(limit), 200))
        results: list[dict[str, Any]] = []

        with self._lock:
            rf_v3 = list(self.bundle.get("rf", {}).get("alerts_v3") or [])
            rf_pb = list((self.bundle.get("rf", {}).get("playbook_alerts") or {}).values())
            s1_thrs = list(self.bundle.get("s1", {}).get("threats") or [])

        def _append_if_match(src_name: str, norm_row: dict[str, Any], raw_obj: Any) -> None:
            if len(results) >= eff_limit:
                return
            if clean_src and clean_src not in src_name.lower():
                return
            if not clean_q or clean_q in json.dumps(raw_obj, ensure_ascii=False).lower():
                results.append(norm_row)

        for al in rf_v3:
            norm = normalize_alert_v3(al)
            norm["source"] = CACHE_SOURCE_RF
            norm["alert_id"] = norm["id"]
            _append_if_match(CACHE_SOURCE_RF, norm, al)

        for pb in rf_pb:
            norm = normalize_playbook_alert(pb)
            norm["source"] = CACHE_SOURCE_RF_PLAYBOOK
            norm["alert_id"] = norm["id"]
            _append_if_match(CACHE_SOURCE_RF_PLAYBOOK, norm, pb)

        for thr in s1_thrs:
            ti = _safe_dict(thr.get("threatInfo"))
            ari = _safe_dict(thr.get("agentRealtimeInfo"))
            norm = {
                "source": CACHE_SOURCE_S1,
                "id": thr.get("id"),
                "alert_id": thr.get("id"),
                "title": ti.get("threatName"),
                "severity": ti.get("severity"),
                "status": ti.get("incidentStatus"),
                "computerName": ari.get("agentComputerName"),
                "siteName": ari.get("siteName"),
                "sha256": ti.get("sha256"),
                "createdAt": ti.get("createdAt"),
            }
            _append_if_match(CACHE_SOURCE_S1, norm, thr)

        return results[:eff_limit]

    def lookup_isolated_local_iocs(self, indicator: str, *, limit: int = 50) -> list[dict[str, Any]]:
        """Search ONLY sanitized mock IOCs for AI local_lookup_ioc_sightings when isolated."""
        clean_ind = str(indicator or "").strip().lower()
        eff_limit = max(1, min(int(limit), 200))
        if not clean_ind:
            return []
        sightings: list[dict[str, Any]] = []
        with self._lock:
            v2_map = dict(self.bundle.get("rf", {}).get("v2_entities") or {})
        for item in v2_map.values():
            val = str(item.get("value") or "").strip()
            if clean_ind in val.lower():
                score = _safe_dict(_safe_dict(item.get("record")).get("risk")).get("score", 60)
                sightings.append(
                    {
                        "indicator": val,
                        "indicator_type": item.get("entity_type", "ioc"),
                        "sighting_count": 1,
                        "source": "mock_sanitized_bundle",
                        "event_key": f"mock::{item.get('entity_type')}::{val}",
                        "risk_score": score,
                    }
                )
                if len(sightings) >= eff_limit:
                    break
        return sightings

    def get_preview(self, *, limit: int = 15) -> dict[str, Any]:
        """Return sanitized sample records plus live HTTP request logs for UI inspection."""
        eff = max(1, min(int(limit), 100))
        with self._lock:
            rf_v3_raw = list(self.rf_server.state.get("alerts_v3") or self.bundle.get("rf", {}).get("alerts_v3") or [])
            pb_raw = list((self.rf_server.state.get("playbook_alerts") or self.bundle.get("rf", {}).get("playbook_alerts") or {}).values())
            s1_raw = list(self.s1_server.state.get("threats") or self.bundle.get("s1", {}).get("threats") or [])
            v2_raw = list((self.rf_server.state.get("v2_entities") or self.bundle.get("rf", {}).get("v2_entities") or {}).values())

            rf_v3_sample = [normalize_alert_v3(copy.deepcopy(dict(a))) for a in rf_v3_raw[:eff] if isinstance(a, Mapping)]
            pb_sample = [normalize_playbook_alert(copy.deepcopy(dict(p))) for p in pb_raw[:eff] if isinstance(p, Mapping)]
            s1_sample = [
                {
                    "id": t.get("id"),
                    "title": _safe_dict(t.get("threatInfo")).get("threatName"),
                    "severity": _safe_dict(t.get("threatInfo")).get("severity"),
                    "incidentStatus": _safe_dict(t.get("threatInfo")).get("incidentStatus"),
                    "analystVerdict": _safe_dict(t.get("threatInfo")).get("analystVerdict"),
                    "computerName": _safe_dict(t.get("agentRealtimeInfo")).get("agentComputerName"),
                    "siteId": _safe_dict(t.get("agentRealtimeInfo")).get("siteId"),
                    "siteName": _safe_dict(t.get("agentRealtimeInfo")).get("siteName"),
                    "sha256": _safe_dict(t.get("threatInfo")).get("sha256"),
                    "createdAt": _safe_dict(t.get("threatInfo")).get("createdAt"),
                }
                for t in s1_raw[:eff]
            ]
            # Strip nested raw objects to keep preview payload snappy
            for it in rf_v3_sample:
                it.pop("raw", None)
            for it in pb_sample:
                it.pop("raw", None)
            return {
                "ok": True,
                "meta": copy.deepcopy(self.bundle.get("meta") or {}),
                "rf_v3": rf_v3_sample,
                "rf_playbook": pb_sample,
                "s1_threats": s1_sample,
                "v2_iocs": [{"type": e.get("entity_type"), "value": e.get("value"), "score": _safe_dict(_safe_dict(e.get("record")).get("risk")).get("score")} for e in v2_raw[:eff]],
                "wire_logs": {
                    "rf": self.rf_server.get_wire_logs(limit=40),
                    "s1": self.s1_server.get_wire_logs(limit=40),
                },
            }

    def get_status(self, *, runtime: Any = None, include_tokens: bool = True) -> dict[str, Any]:
        from soclens.core_config.config import get_rf_base_url, get_sentinelone_config
        from soclens.core_config.settings import get_active_profile_name, get_effective_setting

        cur_rf_url = get_rf_base_url("core").rstrip("/")
        cur_s1_url = (get_sentinelone_config(required=False).console_url or "").rstrip("/")
        cur_profile = get_active_profile_name()

        with self._lock:
            rf_running = self.rf_server.is_running
            s1_running = self.s1_server.is_running
            rf_base = self.rf_server.base_url if rf_running else ""
            s1_base = self.s1_server.base_url if s1_running else ""
            rf_match = rf_running and self.is_url_targeting_rf_mock(cur_rf_url)
            s1_match = s1_running and self.is_url_targeting_s1_mock(cur_s1_url)
            meta = copy.deepcopy(self.bundle.get("meta") or {})

            rf_cfg = self.rf_config.to_dict(include_token=include_tokens)
            s1_cfg = self.s1_config.to_dict(include_token=include_tokens)

            return {
                "ok": True,
                "rf": {
                    **rf_cfg,
                    "configured_port": rf_cfg["port"],
                    "port": self.rf_server.port if rf_running else rf_cfg["port"],
                    "running": rf_running,
                    "base_url": rf_base,
                    "active_in_soclens": rf_match,
                    "requests_logged": len(self.rf_server.requests_log),
                },
                "s1": {
                    **s1_cfg,
                    "configured_port": s1_cfg["port"],
                    "port": self.s1_server.port if s1_running else s1_cfg["port"],
                    "running": s1_running,
                    "base_url": s1_base,
                    "api_v21_url": f"{s1_base}/web/api/v2.1" if s1_base else "",
                    "active_in_soclens": s1_match,
                    "requests_logged": len(self.s1_server.requests_log),
                },
                "settings": {
                    "shift_timestamps_to_now": self.shift_timestamps_to_now,
                    "force_open_statuses": self.force_open_statuses,
                    "source_mode": self.source_mode,
                    "source_profile": self.source_profile,
                    "previous_profile_name": self.previous_profile_name,
                    "auto_start": self.auto_start,
                    "isolated_pg_db_name": self.isolated_pg_db_name,
                    "isolated_db_path": str(self.isolated_db_path),
                },
                "active_profile": cur_profile,
                "mock_ai_real_data_isolation": (
                    str(get_effective_setting("mock_ai_real_data_isolation") or "").strip().lower()
                    in ("1", "true", "yes", "on")
                    or rf_match
                    or s1_match
                ),
                "is_db_isolated": (
                    runtime is not None
                    and callable(getattr(runtime, "is_mock_db_isolated", None))
                    and bool(runtime.is_mock_db_isolated())
                ),
                "meta": meta,
            }

    def cleanup(self) -> None:
        self.stop(service="both")
