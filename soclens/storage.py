"""Unified multi-dialect SQLAlchemy 2.0 storage backend for SOCLens.

Supports local embedded SQLite (WAL mode + FTS5 + JSON1) by default, as well as
optional shared external PostgreSQL (``pg8000``), MySQL/MariaDB (``PyMySQL``),
and custom SQLAlchemy DSNs with TLS/SSL and connection pooling.

Security invariant: ``settings.json``, API keys, DB passwords, and Vault
references are NEVER persisted in any database table. All alert payloads,
Event AI panels, audit entries, and SOC learnings pass ``redact_sensitive_data``
before persistence.
"""

from __future__ import annotations

import base64
import contextlib
import getpass
import hashlib
import json
import logging
import os
import random
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar, cast
from urllib.parse import quote, quote_plus

from sqlalchemy import (
    Boolean,
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    and_,
    bindparam,
    case,
    create_engine,
    delete,
    event,
    func,
    insert,
    inspect,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.dialects import postgresql as pg_dialect
from sqlalchemy.dialects import sqlite as sqlite_dialect
from sqlalchemy.engine import URL, CursorResult, Engine, RowMapping, make_url
from sqlalchemy.exc import DisconnectionError, IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from soclens.agent_audit import VALID_AUDIT_EVENT_TYPES, AuditEntry, redact_sensitive_data
from soclens.config import get_workspace_dir
from soclens.identity import analyst_ids_match, normalize_analyst_id, resolve_analyst_identity

_PyList = list
_T = TypeVar("_T")

logger = logging.getLogger("soclens.storage")

SUPPORTED_DB_BACKENDS: tuple[str, ...] = ("sqlite", "postgres", "mysql", "custom")
DEFAULT_RETENTION_DAYS: int = 90
SCHEMA_VERSION: int = 1

_BACKEND_ALIASES: dict[str, str] = {
    "sqlite": "sqlite",
    "sqlite3": "sqlite",
    "postgres": "postgres",
    "postgresql": "postgres",
    "pg": "postgres",
    "pg8000": "postgres",
    "mysql": "mysql",
    "mariadb": "mysql",
    "pymysql": "mysql",
    "custom": "custom",
}

_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_CIDR_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)/(?:3[0-2]|[12]?\d)\b"
)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24})\b"
)
_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]+")
_MYSQL_BOOL_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")
_NON_DOMAIN_TLDS: frozenset[str] = frozenset(
    {"exe", "dll", "ps1", "bat", "cmd", "sh", "py", "json", "jsonl", "log", "txt", "bin", "png", "jpg", "pdf", "zip", "csv"}
)

_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_DATA_IMAGE_URL_RE = re.compile(
    r"^data:image/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=\s]+$",
    re.IGNORECASE,
)
_MAX_BRAND_LOGO_DATA_URL_LEN: int = 350_000
_BRAND_BANNER_TONES: frozenset[str] = frozenset({"info", "ok", "warn", "danger"})

DEFAULT_UI_BRANDING: dict[str, Any] = {
    "app_title": "SOCLens",
    "subtitle": "SOC Triage, Hunt & Governance Workbench",
    "logo_text": "SL",
    "logo_data_url": "",
    "logo_url": "",
    "accent_color": "",
    "accent_secondary": "",
    "header_bg": "",
    "banner_text": "",
    "banner_tone": "info",
    "show_version_badge": True,
}


def _normalize_hex_color(value: Any, *, strict: bool = False, field_name: str = "color") -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if not _HEX_COLOR_RE.fullmatch(raw):
        if strict:
            raise ValueError(f"{field_name} must be a 6-digit hex color like #2f81f7.")
        return ""
    return raw.lower()


def _normalize_logo_data_url(value: Any, *, strict: bool = False) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if len(raw) > _MAX_BRAND_LOGO_DATA_URL_LEN:
        if strict:
            raise ValueError("logo_data_url exceeds maximum size (350,000 characters).")
        return ""
    compact = re.sub(r"\s+", "", raw)
    if not _DATA_IMAGE_URL_RE.fullmatch(compact):
        if strict:
            raise ValueError(
                "logo_data_url must be a base64 data URL for png, jpeg, webp, or gif."
            )
        return ""
    return compact


def _normalize_logo_url(value: Any, *, strict: bool = False) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if len(raw) > 512:
        if strict:
            raise ValueError("logo_url must be 512 characters or fewer.")
        return ""
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        if strict:
            raise ValueError("logo_url must be a valid http:// or https:// URL.")
        return ""
    return raw


def normalize_ui_branding(raw: Mapping[str, Any] | None = None, *, strict: bool = False) -> dict[str, Any]:
    """Normalize and validate an interface branding configuration dictionary."""
    src = dict(raw) if isinstance(raw, Mapping) else {}
    app_title = str(src.get("app_title") if "app_title" in src else DEFAULT_UI_BRANDING["app_title"]).strip()[:80]
    if not app_title:
        app_title = str(DEFAULT_UI_BRANDING["app_title"])
    if "subtitle" in src and src.get("subtitle") is not None:
        subtitle = str(src.get("subtitle") or "").strip()[:120]
    else:
        subtitle = str(DEFAULT_UI_BRANDING["subtitle"])
    logo_text = str(src.get("logo_text") if "logo_text" in src else DEFAULT_UI_BRANDING["logo_text"]).strip()[:8]
    if not logo_text:
        logo_text = str(DEFAULT_UI_BRANDING["logo_text"])
    logo_data_url = _normalize_logo_data_url(src.get("logo_data_url"), strict=strict)
    logo_url = _normalize_logo_url(src.get("logo_url"), strict=strict)
    accent_color = _normalize_hex_color(src.get("accent_color"), strict=strict, field_name="accent_color")
    accent_secondary = _normalize_hex_color(
        src.get("accent_secondary"), strict=strict, field_name="accent_secondary"
    )
    header_bg = _normalize_hex_color(src.get("header_bg"), strict=strict, field_name="header_bg")
    banner_text = str(src.get("banner_text") or "").strip()[:200]
    tone_raw = str(src.get("banner_tone") or "info").strip().lower()
    if tone_raw not in _BRAND_BANNER_TONES:
        if strict and str(src.get("banner_tone") or "").strip():
            raise ValueError("banner_tone must be one of: info, ok, warn, danger.")
        tone_raw = "info"
    raw_ver = src.get("show_version_badge", True)
    if isinstance(raw_ver, bool):
        show_version_badge = raw_ver
    elif isinstance(raw_ver, str):
        show_version_badge = raw_ver.strip().lower() not in ("0", "false", "no", "off")
    else:
        show_version_badge = bool(raw_ver)

    return {
        "app_title": app_title,
        "subtitle": subtitle,
        "logo_text": logo_text,
        "logo_data_url": logo_data_url,
        "logo_url": logo_url,
        "accent_color": accent_color,
        "accent_secondary": accent_secondary,
        "header_bg": header_bg,
        "banner_text": banner_text,
        "banner_tone": tone_raw,
        "show_version_badge": show_version_badge,
    }


def validate_ui_branding_input(raw: Mapping[str, Any] | None) -> dict[str, Any]:
    """Strictly validate user-supplied branding configuration, raising ValueError on invalid fields."""
    if raw is not None and not isinstance(raw, Mapping):
        raise ValueError("Branding payload must be a JSON object.")
    return normalize_ui_branding(raw, strict=True)


# ---------------------------------------------------------------------------
# SQLAlchemy Core Schema Definition
# ---------------------------------------------------------------------------

METADATA = MetaData()

schema_migrations_table = Table(
    "schema_migrations",
    METADATA,
    Column("version", Integer, primary_key=True),
    Column("name", String(128), nullable=False),
    Column("applied_at", Float, nullable=False),
)

alert_snapshots_table = Table(
    "alert_snapshots",
    METADATA,
    Column("profile_name", String(128), primary_key=True, default="default"),
    Column("source", String(64), primary_key=True),
    Column("timeframe", String(64), nullable=False, default="last_24h"),
    Column("fetched_at", Float, nullable=False),
    Column("meta_json", Text, nullable=False, default="{}"),
    Column("items_json", Text, nullable=False, default="[]"),
    Column("updated_at", Float, nullable=False),
)

alerts_history_table = Table(
    "alerts_history",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("source", String(64), nullable=False, index=True),
    Column("alert_id", String(256), nullable=False, index=True),
    Column("title", Text, nullable=False, default=""),
    Column("severity", String(64), nullable=False, default=""),
    Column("status", String(64), nullable=False, default=""),
    Column("occurred_at", Float, nullable=False, index=True),
    Column("fetched_at", Float, nullable=False, index=True),
    Column("payload_json", Text, nullable=False, default="{}"),
    Column("search_text", Text, nullable=False, default=""),
    UniqueConstraint("source", "alert_id", name="uq_alerts_history_source_alert_id"),
)

ioc_sightings_table = Table(
    "ioc_sightings",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("indicator_norm", String(512), nullable=False, index=True),
    Column("indicator_raw", String(512), nullable=False),
    Column("indicator_type", String(64), nullable=False, index=True),
    Column("source", String(64), nullable=False),
    Column("event_key", String(512), nullable=False),
    Column("sighting_count", Integer, nullable=False, default=1),
    Column("first_seen_at", Float, nullable=False),
    Column("last_seen_at", Float, nullable=False, index=True),
    Column("context_json", Text, nullable=False, default="{}"),
    UniqueConstraint("indicator_norm", "source", "event_key", name="uq_ioc_sighting_norm_src_ev"),
)

unique_events_table = Table(
    "unique_events",
    METADATA,
    Column("event_key", String(512), primary_key=True),
    Column("source_kind", String(64), nullable=False, index=True),
    Column("native_id", String(256), nullable=False, default=""),
    Column("scope", String(128), nullable=False, default="default"),
    Column("title", Text, nullable=False, default=""),
    Column("severity", String(64), nullable=False, default=""),
    Column("status", String(64), nullable=False, default=""),
    Column("event_timestamp", String(64), nullable=False, default=""),
    Column("summary", Text, nullable=False, default=""),
    Column("metadata_json", Text, nullable=False, default="{}"),
    Column("updated_at", Float, nullable=False, index=True),
)

event_ai_panels_table = Table(
    "event_ai_panels",
    METADATA,
    Column("entry_id", String(128), primary_key=True),
    Column("profile_name", String(128), nullable=False, default="default", index=True),
    Column("event_key", String(512), nullable=False, index=True),
    Column("run_id", String(128), nullable=False, default=""),
    Column("panel_timestamp", String(64), nullable=False, default=""),
    Column("created_at", Float, nullable=False, index=True),
    Column("mode", String(64), nullable=False, default="ask_only"),
    Column("provider", String(64), nullable=False, default=""),
    Column("model", String(128), nullable=False, default=""),
    Column("question", Text, nullable=False, default=""),
    Column("answer_markdown", Text, nullable=False, default=""),
    Column("tool_calls_json", Text, nullable=False, default="[]"),
    Column("blocked_actions_json", Text, nullable=False, default="[]"),
    Column("thinking_json", Text, nullable=False, default="[]"),
    Column("status", String(64), nullable=False, default="completed"),
    Column("auto_triggered", Boolean, nullable=False, default=False),
    Column("error", Text, nullable=False, default=""),
    Column("chat_id", String(128), nullable=False, default="", index=True),
    Column("chat_title", String(256), nullable=False, default=""),
    Column("analyst_id", String(128), nullable=False, default=""),
)

queue_item_chats_table = Table(
    "queue_item_chats",
    METADATA,
    Column("profile_name", String(128), primary_key=True, default="default"),
    Column("chat_id", String(128), primary_key=True),
    Column("event_key", String(512), primary_key=True),
    Column("title", String(256), nullable=False, default="Main Triage Chat"),
    Column("created_by", String(128), nullable=False, default=""),
    Column("created_at", String(64), nullable=False, default=""),
    Column("updated_at", String(64), nullable=False, default="", index=True),
)

audit_logs_table = Table(
    "audit_logs",
    METADATA,
    Column("entry_id", String(128), primary_key=True),
    Column("profile_name", String(128), nullable=False, default="default", index=True),
    Column("timestamp", String(64), nullable=False),
    Column("created_at", Float, nullable=False, index=True),
    Column("run_id", String(128), nullable=False, default="", index=True),
    Column("event_key", String(512), nullable=False, default="", index=True),
    Column("provider", String(64), nullable=False, default=""),
    Column("mode", String(64), nullable=False, default=""),
    Column("event_type", String(64), nullable=False, index=True),
    Column("tool_name", String(128), nullable=False, default=""),
    Column("allowed", Boolean, nullable=True),
    Column("reason", Text, nullable=False, default=""),
    Column("payload_json", Text, nullable=False, default="{}"),
    Column("ocsf_json", Text, nullable=False, default="{}"),
    Column("analyst_id", String(128), nullable=False, default=""),
    Column("workstation_id", String(128), nullable=False, default=""),
)

ai_policies_table = Table(
    "ai_policies",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("workstation_id", String(128), nullable=False),
    Column("profile_name", String(128), nullable=False),
    Column("policy_json", Text, nullable=False, default="{}"),
    Column("updated_at", Float, nullable=False),
    UniqueConstraint("workstation_id", "profile_name", name="uq_ai_policy_ws_prof"),
)

workspace_layouts_table = Table(
    "workspace_layouts",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("workstation_id", String(128), nullable=False),
    Column("profile_name", String(128), nullable=False),
    Column("mode", String(32), nullable=False, default="tabbed"),
    Column("state_json", Text, nullable=False, default="{}"),
    Column("updated_at", Float, nullable=False),
    UniqueConstraint("workstation_id", "profile_name", name="uq_workspace_layout_ws_prof"),
)

soc_learnings_table = Table(
    "soc_learnings",
    METADATA,
    Column("id", String(128), primary_key=True),
    Column("fingerprint", String(256), nullable=False, index=True),
    Column("category", String(64), nullable=False, default="environment_fact", index=True),
    Column("title", Text, nullable=False, default=""),
    Column("content", Text, nullable=False, default=""),
    Column("source", String(64), nullable=False, default="manual_learn", index=True),
    Column("status", String(32), nullable=False, default="active", index=True),
    Column("confidence", Float, nullable=False, default=1.0),
    Column("seen_count", Integer, nullable=False, default=1),
    Column("use_count", Integer, nullable=False, default=0),
    Column("pinned", Boolean, nullable=False, default=False),
    Column("tags_json", Text, nullable=False, default="[]"),
    Column("tags_text", Text, nullable=False, default=""),
    Column("tenant_id", String(256), nullable=False, default="", index=True),
    Column("tenant_field", String(128), nullable=False, default=""),
    Column("tenant_scope", String(32), nullable=False, default="unmapped", index=True),
    Column("created_by", String(128), nullable=False, default=""),
    Column("created_at", Float, nullable=False, index=True),
    Column("updated_at", Float, nullable=False, index=True),
)

soc_learning_revisions_table = Table(
    "soc_learning_revisions",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("learning_id", String(128), nullable=False, index=True),
    Column("revision_no", Integer, nullable=False, default=1),
    Column("action", String(64), nullable=False, default="create"),
    Column("actor", String(128), nullable=False, default=""),
    Column("previous_content", Text, nullable=False, default=""),
    Column("new_content", Text, nullable=False, default=""),
    Column("previous_status", String(32), nullable=False, default=""),
    Column("new_status", String(32), nullable=False, default=""),
    Column("snapshot_json", Text, nullable=False, default="{}"),
    Column("created_at", Float, nullable=False, index=True),
)

discovered_tenants_table = Table(
    "discovered_tenants",
    METADATA,
    Column("tenant_id", String(256), primary_key=True),
    Column("display_name", String(256), nullable=False, default=""),
    Column("tenant_field", String(128), nullable=False, default="tenant"),
    Column("aliases_json", Text, nullable=False, default="[]"),
    Column("sources_json", Text, nullable=False, default="[]"),
    Column("indexes_json", Text, nullable=False, default="[]"),
    Column("s1_sites_json", Text, nullable=False, default="[]"),
    Column("hosts_json", Text, nullable=False, default="[]"),
    Column("users_json", Text, nullable=False, default="[]"),
    Column("roles_json", Text, nullable=False, default="[]"),
    Column("first_seen_at", Float, nullable=False, index=True),
    Column("last_seen_at", Float, nullable=False, index=True),
    Column("updated_at", Float, nullable=False, index=True),
)

freeform_threads_table = Table(
    "freeform_threads",
    METADATA,
    Column("id", String(128), primary_key=True),
    Column("profile_name", String(128), nullable=False, default="default", index=True),
    Column("owner_id", String(128), nullable=False, default="", index=True),
    Column("owner_workstation", String(128), nullable=False, default=""),
    Column("is_shared", Boolean, nullable=False, default=False, index=True),
    Column("shared_at", String(64), nullable=False, default=""),
    Column("shared_with_json", Text, nullable=False, default="[]"),
    Column("title", Text, nullable=False, default="New Hunt"),
    Column("pinned", Boolean, nullable=False, default=False),
    Column("provider", String(64), nullable=False, default=""),
    Column("model", String(128), nullable=False, default=""),
    Column("created_at", String(64), nullable=False, default=""),
    Column("updated_at", String(64), nullable=False, default="", index=True),
)

freeform_messages_table = Table(
    "freeform_messages",
    METADATA,
    Column("id", String(128), primary_key=True),
    Column(
        "thread_id",
        String(128),
        ForeignKey("freeform_threads.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    Column("seq", Integer, nullable=False, default=0),
    Column("role", String(32), nullable=False, default="user"),
    Column("author_id", String(128), nullable=False, default=""),
    Column("content", Text, nullable=False, default=""),
    Column("thinking_json", Text, nullable=False, default="[]"),
    Column("tool_calls_json", Text, nullable=False, default="[]"),
    Column("matched_findings_json", Text, nullable=False, default="[]"),
    Column("short_note", Text, nullable=False, default=""),
    Column("created_at", String(64), nullable=False, default=""),
)

chat_live_states_table = Table(
    "chat_live_states",
    METADATA,
    Column("live_key", String(128), primary_key=True),
    Column("profile_name", String(128), nullable=False, default="default", index=True),
    Column("scope_type", String(24), nullable=False, default="freeform"),
    Column("scope_id", String(255), nullable=False, default=""),
    Column("sub_id", String(128), nullable=False, default=""),
    Column("actor_id", String(128), nullable=False, default=""),
    Column("client_id", String(64), nullable=False, default=""),
    Column("kind", String(24), nullable=False, default="typing"),
    Column("payload_json", Text, nullable=False, default="{}"),
    Column("updated_at", Float, nullable=False, default=0.0, index=True),
    Column("expires_at", Float, nullable=False, default=0.0, index=True),
)

ai_runs_table = Table(
    "ai_runs",
    METADATA,
    Column("run_id", String(128), primary_key=True),
    Column("profile_name", String(128), nullable=False, default="default", index=True),
    Column("scope_type", String(24), nullable=False, default="freeform", index=True),
    Column("scope_id", String(255), nullable=False, default="", index=True),
    Column("sub_id", String(128), nullable=False, default="default"),
    Column("actor_id", String(128), nullable=False, default="", index=True),
    Column("client_id", String(64), nullable=False, default=""),
    Column("provider", String(64), nullable=False, default=""),
    Column("model", String(160), nullable=False, default=""),
    Column("mode", String(64), nullable=False, default="ask_only"),
    Column("question", Text, nullable=False, default=""),
    Column("status", String(32), nullable=False, default="running", index=True),
    Column("phase", String(256), nullable=False, default=""),
    Column("active_tool", String(128), nullable=False, default=""),
    Column("thinking_json", Text, nullable=False, default="[]"),
    Column("tool_calls_json", Text, nullable=False, default="[]"),
    Column("partial_content", Text, nullable=False, default=""),
    Column("error", Text, nullable=False, default=""),
    Column("started_at", Float, nullable=False, default=0.0, index=True),
    Column("updated_at", Float, nullable=False, default=0.0, index=True),
    Column("completed_at", Float, nullable=False, default=0.0),
)

sync_leases_table = Table(
    "sync_leases",
    METADATA,
    Column("lease_key", String(128), primary_key=True),
    Column("scope", String(64), nullable=False, default="alert_refresh", index=True),
    Column("source", String(64), nullable=False, default="", index=True),
    Column("timeframe", String(64), nullable=False, default="last_24h"),
    Column("holder_id", String(128), nullable=False, default=""),
    Column("workstation_id", String(128), nullable=False, default=""),
    Column("instance_id", String(128), nullable=False, default=""),
    Column("status", String(32), nullable=False, default="idle"),
    Column("started_at", Float, nullable=False, default=0.0),
    Column("updated_at", Float, nullable=False, default=0.0, index=True),
    Column("expires_at", Float, nullable=False, default=0.0, index=True),
    Column("last_fetched_at", Float, nullable=False, default=0.0),
    Column("error_message", Text, nullable=False, default=""),
)

ui_branding_table = Table(
    "ui_branding",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("profile_name", String(128), nullable=False),
    Column("branding_json", Text, nullable=False, default="{}"),
    Column("updated_by", String(128), nullable=False, default=""),
    Column("updated_at", Float, nullable=False, default=0.0),
    UniqueConstraint("profile_name", name="uq_ui_branding_prof"),
)

admin_auth_table = Table(
    "admin_auth",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("scope", String(128), nullable=False),
    Column("password_hash", Text, nullable=False),
    Column("updated_by", String(128), nullable=False, default=""),
    Column("updated_at", Float, nullable=False, default=0.0),
    UniqueConstraint("scope", name="uq_admin_auth_scope"),
)

admin_controlled_settings_table = Table(
    "admin_controlled_settings",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("profile_name", String(128), nullable=False),
    Column("setting_key", String(128), nullable=False),
    Column("category", String(64), nullable=False, default="ai_control"),
    Column("value_text", Text, nullable=False, default=""),
    Column("is_sensitive", Boolean, nullable=False, default=False),
    Column("locked_for_analysts", Boolean, nullable=False, default=True),
    Column("updated_by", String(128), nullable=False, default=""),
    Column("updated_at", Float, nullable=False, default=0.0),
    UniqueConstraint("profile_name", "setting_key", name="uq_admin_ctrl_setting_prof_key"),
)

user_profiles_table = Table(
    "user_profiles",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("analyst_id", String(128), nullable=False),
    Column("display_name", String(128), nullable=False, default=""),
    Column("password_hash", Text, nullable=False, default=""),
    Column("kek_salt", String(64), nullable=False, default=""),
    Column("wrapped_dek", Text, nullable=False, default=""),
    Column("splunk_es_user", String(128), nullable=False, default=""),
    Column("rf_user", String(255), nullable=False, default="", server_default=text("''")),
    Column("token_expiry_warn_days", Integer, nullable=False, default=14),
    Column("created_at", Float, nullable=False, default=0.0),
    Column("updated_at", Float, nullable=False, default=0.0),
    UniqueConstraint("analyst_id", name="uq_user_profiles_analyst_id"),
)

user_credentials_table = Table(
    "user_credentials",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("analyst_id", String(128), nullable=False),
    Column("profile_name", String(128), nullable=False, default="default"),
    Column("service", String(32), nullable=False),
    Column("instance_id", String(128), nullable=False, default="primary"),
    Column("username", String(256), nullable=False, default=""),
    Column("secret_enc", Text, nullable=False, default=""),
    Column("input_at", Float, nullable=False, default=0.0),
    Column("expires_at", Float, nullable=True),
    Column("updated_at", Float, nullable=False, default=0.0),
    UniqueConstraint(
        "analyst_id",
        "profile_name",
        "service",
        "instance_id",
        name="uq_user_cred_analyst_prof_svc_inst",
    ),
)

s1_site_mappings_table = Table(
    "s1_site_mappings",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("instance_id", String(128), nullable=False, default="primary"),
    Column("site_id", String(128), nullable=False, index=True),
    Column("site_name", String(256), nullable=False, default=""),
    Column("tenant_id", String(256), nullable=False, default=""),
    Column("account_id", String(128), nullable=False, default=""),
    Column("account_name", String(256), nullable=False, default=""),
    Column("tier", String(64), nullable=False, default=""),
    Column("site_code", String(128), nullable=False, default=""),
    Column("source", String(64), nullable=False, default="auto"),
    Column("confidence", Float, nullable=False, default=0.0),
    Column("evidence_json", Text, nullable=False, default="{}"),
    Column("locked", Boolean, nullable=False, default=False),
    Column("first_seen_at", Float, nullable=False, default=0.0),
    Column("last_seen_at", Float, nullable=False, default=0.0),
    Column("updated_at", Float, nullable=False, default=0.0),
    UniqueConstraint("instance_id", "site_id", name="uq_s1_site_map_inst_site"),
)

rf_user_mappings_table = Table(
    "rf_user_mappings",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("analyst_id", String(128), nullable=False, index=True),
    Column("instance_id", String(128), nullable=False, default="primary"),
    Column("rf_user_id", String(256), nullable=False, default=""),
    Column("rf_username", String(256), nullable=False, default=""),
    Column("rf_email", String(256), nullable=False, default=""),
    Column("rf_display_name", String(256), nullable=False, default=""),
    Column("source", String(64), nullable=False, default="auto"),
    Column("confidence", Float, nullable=False, default=0.0),
    Column("locked", Boolean, nullable=False, default=False),
    Column("created_at", Float, nullable=False, default=0.0),
    Column("updated_at", Float, nullable=False, default=0.0),
    UniqueConstraint("analyst_id", "instance_id", name="uq_rf_user_map_analyst_inst"),
)

Index("ix_alerts_history_source_occ", alerts_history_table.c.source, alerts_history_table.c.occurred_at)
Index("ix_alert_snapshots_prof_upd", alert_snapshots_table.c.profile_name, alert_snapshots_table.c.updated_at)
Index("ix_audit_logs_created_seq", audit_logs_table.c.created_at, audit_logs_table.c.entry_id)
Index(
    "ix_audit_logs_prof_created",
    audit_logs_table.c.profile_name,
    audit_logs_table.c.created_at,
    audit_logs_table.c.entry_id,
)
Index(
    "ix_event_ai_panels_ev_chat_cr",
    event_ai_panels_table.c.profile_name,
    event_ai_panels_table.c.event_key,
    event_ai_panels_table.c.chat_id,
    event_ai_panels_table.c.created_at,
)
Index(
    "ix_queue_item_chats_ev_upd",
    queue_item_chats_table.c.profile_name,
    queue_item_chats_table.c.event_key,
    queue_item_chats_table.c.updated_at,
)
Index(
    "ix_freeform_threads_owner_upd",
    freeform_threads_table.c.owner_id,
    freeform_threads_table.c.is_shared,
    freeform_threads_table.c.updated_at,
)
Index(
    "ix_freeform_threads_prof_pin_upd",
    freeform_threads_table.c.profile_name,
    freeform_threads_table.c.pinned,
    freeform_threads_table.c.updated_at,
)
Index(
    "ix_freeform_messages_thread_seq",
    freeform_messages_table.c.thread_id,
    freeform_messages_table.c.seq,
    freeform_messages_table.c.created_at,
)
Index(
    "ix_chat_live_states_scope",
    chat_live_states_table.c.profile_name,
    chat_live_states_table.c.scope_type,
    chat_live_states_table.c.scope_id,
    chat_live_states_table.c.sub_id,
)
Index(
    "ix_ai_runs_scope",
    ai_runs_table.c.scope_type,
    ai_runs_table.c.scope_id,
    ai_runs_table.c.sub_id,
)
Index(
    "ix_ai_runs_prof_status",
    ai_runs_table.c.profile_name,
    ai_runs_table.c.status,
    ai_runs_table.c.updated_at,
)


# ---------------------------------------------------------------------------
# Helpers: Environment, Masking, Sanitization, Parsing & IOC Extraction
# ---------------------------------------------------------------------------


def _safe_getuser() -> str:
    try:
        return getpass.getuser() or "analyst"
    except Exception:
        return "analyst"


def _safe_hostname() -> str:
    try:
        return socket.gethostname() or "default-workstation"
    except Exception:
        return "default-workstation"


def _resolve_default_profile() -> str:
    env_prof = (os.environ.get("SOCLENS_PROFILE") or "").strip()
    if env_prof:
        return env_prof
    try:
        from soclens.settings import get_active_profile_name

        return get_active_profile_name() or "default"
    except Exception:
        return "default"


def _mask_dsn(raw_dsn: str | None) -> str:
    if not raw_dsn:
        return ""
    try:
        parsed = make_url(raw_dsn)
        return parsed.render_as_string(hide_password=True)
    except Exception:
        return str(redact_sensitive_data(raw_dsn))


def _sanitize_db_error(exc: BaseException | str, cfg: DatabaseConfig | None = None) -> str:
    text_err = str(exc or "Database connection error.")
    secrets_to_scrub: list[str] = []
    if cfg is not None:
        if cfg.password:
            secrets_to_scrub.extend(
                [cfg.password, quote(cfg.password, safe=""), quote_plus(cfg.password)]
            )
        if cfg.dsn:
            try:
                parsed = make_url(cfg.dsn)
                if parsed.password:
                    secrets_to_scrub.extend(
                        [
                            parsed.password,
                            quote(parsed.password, safe=""),
                            quote_plus(parsed.password),
                        ]
                    )
            except Exception:
                pass
    for sec in secrets_to_scrub:
        if sec:
            text_err = text_err.replace(sec, "<REDACTED>")
    return str(redact_sensitive_data(text_err))


def _escape_like_pattern(value: str, escape_char: str = "|") -> str:
    return (
        value.replace(escape_char, escape_char * 2)
        .replace("%", f"{escape_char}%")
        .replace("_", f"{escape_char}_")
    )


def _parse_timestamp_epoch(raw: Any, *, fallback: float) -> float:
    if isinstance(raw, datetime):
        dt = raw if raw.tzinfo is not None else raw.replace(tzinfo=UTC)
        ts_val = dt.timestamp()
        return ts_val if ts_val > 0 else fallback
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        if val > 1e12:
            val /= 1000.0
        return val if val > 0 else fallback
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            return fallback
        try:
            num = float(cleaned)
            if num > 1e12:
                num /= 1000.0
            return num if num > 0 else fallback
        except ValueError:
            pass
        iso = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
        try:
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.timestamp()
        except ValueError:
            return fallback
    return fallback


def _json_dumps_safe(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_json_list_safe(raw: Any) -> _PyList[Any]:
    if isinstance(raw, list):
        return list(raw)
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return []
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return parsed
        except ValueError:
            return []
    return []


def _flatten_search_strings(value: Any, *, _depth: int = 0) -> list[str]:
    if _depth > 8 or value is None:
        return []
    if isinstance(value, bool):
        return []
    if isinstance(value, (int, float)):
        return [str(value)]
    if isinstance(value, str):
        stripped = value.strip()
        return [stripped] if stripped else []
    if isinstance(value, Mapping):
        parts: list[str] = []
        for k, v in value.items():
            key_str = str(k).strip()
            if key_str:
                parts.append(key_str)
            parts.extend(_flatten_search_strings(v, _depth=_depth + 1))
        return parts
    if isinstance(value, (list, tuple, set)):
        parts = []
        for item in value:
            parts.extend(_flatten_search_strings(item, _depth=_depth + 1))
        return parts
    return [str(value)]


def _extract_iocs_from_value(
    value: Any,
    *,
    _depth: int = 0,
    _key_hint: str = "",
) -> list[tuple[str, str]]:
    """Extract ``[(indicator_raw, indicator_type), ...]`` deterministically."""
    if _depth > 8 or value is None:
        return []
    found: list[tuple[str, str]] = []
    if isinstance(value, str):
        text_val = value.strip()
        if not text_val:
            return []
        for cidr in _CIDR_RE.findall(text_val):
            found.append((cidr, "cidr"))
        for ip in _IPV4_RE.findall(text_val):
            found.append((ip, "ip"))
        for cve in _CVE_RE.findall(text_val):
            found.append((cve.upper(), "cve"))
        for sha256 in _SHA256_RE.findall(text_val):
            found.append((sha256.lower(), "hash"))
        low_hint = _key_hint.lower()
        if any(tok in low_hint for tok in ("domain", "host", "dest", "entity", "name", "url")):
            for dom in _DOMAIN_RE.findall(text_val):
                tld = dom.rsplit(".", 1)[-1].lower()
                if tld not in _NON_DOMAIN_TLDS:
                    found.append((dom.lower(), "domain"))
        return found
    if isinstance(value, Mapping):
        for raw_k, raw_v in value.items():
            found.extend(_extract_iocs_from_value(raw_v, _depth=_depth + 1, _key_hint=str(raw_k)))
        return found
    if isinstance(value, (list, tuple, set)):
        for item in value:
            found.extend(_extract_iocs_from_value(item, _depth=_depth + 1, _key_hint=_key_hint))
        return found
    return []


def _dedupe_iocs(pairs: Sequence[tuple[str, str]]) -> list[tuple[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    for raw, kind in pairs:
        norm = raw.strip().lower()
        if not norm:
            continue
        key = (norm, kind)
        if key not in seen:
            seen.add(key)
            out.append((raw.strip(), kind))
    return out


# ---------------------------------------------------------------------------
# Configuration & Connection Builder
# ---------------------------------------------------------------------------


@dataclass
class DatabaseConfig:
    """Multi-dialect database configuration (credentials masked in ``repr``)."""

    backend: str = ""
    sqlite_path: Path | str | None = None
    dsn: str | None = None
    host: str = ""
    port: int | None = None
    database: str = ""
    username: str = ""
    password: str = field(default="", repr=False)
    ssl_mode: str = ""
    ssl_ca: str | None = None
    ssl_cert: str | None = None
    ssl_key: str | None = None
    pool_size: int = 5
    max_overflow: int = 10
    pool_timeout: float = 30.0
    pool_recycle: int = 1800
    retention_days: int = DEFAULT_RETENTION_DAYS
    workstation_id: str = ""
    profile_name: str = ""
    analyst_id: str = ""

    def __post_init__(self) -> None:
        raw_backend_in = str(self.backend or "").strip().lower()
        raw_dsn = str(self.dsn).strip() if self.dsn is not None else ""
        if raw_backend_in:
            normalized_backend = _BACKEND_ALIASES.get(raw_backend_in)
            if normalized_backend is None:
                raise ValueError(
                    f"Unsupported database backend {raw_backend_in!r}. "
                    "Expected sqlite, postgres, mysql, or custom."
                )
            self.backend = normalized_backend
        elif raw_dsn:
            low_dsn = raw_dsn.lower()
            if low_dsn.startswith(("postgresql", "postgres")):
                self.backend = "postgres"
            elif low_dsn.startswith(("mysql", "mariadb")):
                self.backend = "mysql"
            elif low_dsn.startswith("sqlite"):
                self.backend = "sqlite"
            else:
                self.backend = "custom"
        else:
            self.backend = "sqlite"

        if self.sqlite_path is None or not str(self.sqlite_path).strip():
            resolved_sqlite = get_workspace_dir() / ".soclens_cache" / "soclens.db"
        else:
            raw_sp = str(self.sqlite_path).strip()
            resolved_sqlite = (
                Path(raw_sp) if raw_sp == ":memory:" else Path(raw_sp).expanduser()
            )
        self.sqlite_path = resolved_sqlite

        self.host = str(self.host or "").strip()
        if self.port is not None:
            if isinstance(self.port, bool):
                raise ValueError("Database port must be an integer.")
            self.port = int(self.port)
            if self.port <= 0 or self.port > 65535:
                raise ValueError(f"Database port out of range: {self.port}")
        self.database = str(self.database or "").strip()
        self.username = str(self.username or "").strip()
        self.password = "" if self.password is None else str(self.password)

        self.ssl_mode = str(self.ssl_mode or "").strip().lower()
        self.ssl_ca = str(self.ssl_ca).strip() if self.ssl_ca and str(self.ssl_ca).strip() else None
        self.ssl_cert = (
            str(self.ssl_cert).strip() if self.ssl_cert and str(self.ssl_cert).strip() else None
        )
        self.ssl_key = (
            str(self.ssl_key).strip() if self.ssl_key and str(self.ssl_key).strip() else None
        )

        self.pool_size = max(1, int(self.pool_size))
        self.max_overflow = max(0, int(self.max_overflow))
        self.pool_timeout = max(1.0, float(self.pool_timeout))
        self.pool_recycle = max(30, int(self.pool_recycle))
        self.retention_days = int(self.retention_days)

        self.workstation_id = (
            str(self.workstation_id or "").strip()
            or (os.environ.get("SOCLENS_WORKSTATION_ID") or "").strip()
            or _safe_hostname()
        )
        self.profile_name = (
            str(self.profile_name or "").strip()
            or _resolve_default_profile()
        )
        self.analyst_id = (
            str(self.analyst_id or "").strip()
            or (os.environ.get("SOCLENS_ANALYST_ID") or "").strip()
            or str(resolve_analyst_identity().get("auto_detected_id") or "")
            or _safe_getuser()
        )

        if self.backend == "custom":
            if not raw_dsn:
                raise ValueError("Custom database backend requires a non-empty SQLAlchemy DSN.")
            self.dsn = raw_dsn
        elif raw_dsn:
            self.dsn = self._normalize_driver_dsn(raw_dsn)
            if raw_backend_in:
                try:
                    dsn_backend = make_url(self.dsn).get_backend_name().strip().lower()
                except Exception as exc:
                    raise ValueError(
                        f"Invalid database DSN: {_sanitize_db_error(exc, self)}"
                    ) from exc
                if dsn_backend in {"postgresql", "postgres"}:
                    dsn_dialect = "postgres"
                elif dsn_backend in {"mysql", "mariadb"}:
                    dsn_dialect = "mysql"
                elif dsn_backend == "sqlite":
                    dsn_dialect = "sqlite"
                else:
                    dsn_dialect = dsn_backend
                if dsn_dialect != self.backend:
                    raise ValueError(
                        f"Database backend {self.backend!r} conflicts with DSN dialect {dsn_dialect!r}."
                    )
        elif self.backend == "sqlite":
            if str(self.sqlite_path) == ":memory:":
                self.dsn = "sqlite:///:memory:"
            else:
                self.dsn = f"sqlite:///{self.sqlite_path.as_posix()}"
        elif self.backend == "postgres":
            url_obj = URL.create(
                drivername="postgresql+pg8000",
                username=self.username or None,
                password=self.password or None,
                host=self.host or "127.0.0.1",
                port=self.port or 5432,
                database=self.database or "soclens",
            )
            self.dsn = url_obj.render_as_string(hide_password=False)
        elif self.backend == "mysql":
            url_obj = URL.create(
                drivername="mysql+pymysql",
                username=self.username or None,
                password=self.password or None,
                host=self.host or "127.0.0.1",
                port=self.port or 3306,
                database=self.database or "soclens",
            )
            self.dsn = url_obj.render_as_string(hide_password=False)

    @staticmethod
    def _normalize_driver_dsn(raw_dsn: str) -> str:
        low = raw_dsn.lower()
        if low.startswith("postgres://"):
            return "postgresql+pg8000://" + raw_dsn[len("postgres://") :]
        if low.startswith("postgresql://"):
            return "postgresql+pg8000://" + raw_dsn[len("postgresql://") :]
        if low.startswith("mysql://"):
            return "mysql+pymysql://" + raw_dsn[len("mysql://") :]
        if low.startswith("mariadb://"):
            return "mysql+pymysql://" + raw_dsn[len("mariadb://") :]
        return raw_dsn

    def effective_dialect(self) -> str:
        """Return normalized logical dialect: ``sqlite``, ``postgres``, or ``mysql``."""
        low = (self.dsn or "").strip().lower()
        if low.startswith(("postgresql", "postgres")):
            return "postgres"
        if low.startswith(("mysql", "mariadb")):
            return "mysql"
        if low.startswith("sqlite"):
            return "sqlite"
        if self.backend in {"sqlite", "postgres", "mysql"}:
            return self.backend
        return "sqlite"

    def __repr__(self) -> str:
        return (
            "DatabaseConfig("
            f"backend={self.backend!r}, "
            f"sqlite_path={self.sqlite_path!r}, "
            f"dsn={_mask_dsn(self.dsn)!r}, "
            f"ssl_mode={self.ssl_mode!r}, "
            f"pool_size={self.pool_size}, "
            f"max_overflow={self.max_overflow}, "
            f"retention_days={self.retention_days}, "
            f"workstation_id={self.workstation_id!r}, "
            f"profile_name={self.profile_name!r}, "
            f"analyst_id={self.analyst_id!r})"
        )


def _validate_pem_path(path_str: str | None, label: str) -> str | None:
    if not path_str:
        return None
    p = Path(path_str).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"{label} file not found: {p}")
    return str(p)


def _build_ssl_context(cfg: DatabaseConfig) -> ssl.SSLContext | None:
    ca_file = _validate_pem_path(cfg.ssl_ca, "TLS CA")
    cert_file = _validate_pem_path(cfg.ssl_cert, "TLS client certificate")
    key_file = _validate_pem_path(cfg.ssl_key, "TLS client key")
    mode = cfg.ssl_mode

    if not ca_file and not cert_file and mode not in {"require", "verify-ca", "verify-full"}:
        return None

    if ca_file:
        ctx = ssl.create_default_context(cafile=ca_file)
    else:
        ctx = ssl.create_default_context()

    if mode == "verify-full":
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    elif mode == "verify-ca":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
    elif mode == "require":
        if ca_file:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    elif ca_file:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED

    if cert_file:
        ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)

    return ctx


def _attach_idle_pre_ping(engine: Engine, *, idle_seconds: float = 15.0) -> None:
    """Ping pooled DB connections only after idle gaps to avoid extra WAN RTTs per query."""

    @event.listens_for(engine, "connect")
    def _mark_connected(_dbapi_conn: Any, conn_record: Any) -> None:
        conn_record.info["_soclens_last_ok_at"] = time.monotonic()

    @event.listens_for(engine, "checkin")
    def _mark_checked_in(_dbapi_conn: Any, conn_record: Any) -> None:
        conn_record.info["_soclens_last_ok_at"] = time.monotonic()

    @event.listens_for(engine, "checkout")
    def _ping_if_idle(dbapi_conn: Any, conn_record: Any, _conn_proxy: Any) -> None:
        now_mono = time.monotonic()
        last_ok = float(conn_record.info.get("_soclens_last_ok_at") or 0.0)
        if last_ok > 0.0 and (now_mono - last_ok) < idle_seconds:
            return
        try:
            ok = engine.dialect.do_ping(dbapi_conn)
        except Exception as exc:
            raise DisconnectionError() from exc
        if not ok:
            raise DisconnectionError()
        conn_record.info["_soclens_last_ok_at"] = now_mono


def _build_engine_for_config(cfg: DatabaseConfig) -> tuple[Engine, str]:
    raw_dsn = cfg.dsn or ""
    if not raw_dsn:
        raise ValueError("Database DSN is empty.")
    try:
        url_obj = make_url(raw_dsn)
    except Exception as exc:
        raise ValueError(f"Invalid database DSN: {_sanitize_db_error(exc, cfg)}") from exc

    dialect = cfg.effective_dialect()
    if dialect == "sqlite":
        db_name = url_obj.database or ""
        is_memory = db_name in {"", ":memory:"} or "mode=memory" in raw_dsn.lower()
        if not is_memory and db_name:
            Path(db_name).expanduser().parent.mkdir(parents=True, exist_ok=True)
        connect_args: dict[str, Any] = {"timeout": 10.0, "check_same_thread": False}
        if is_memory:
            engine = create_engine(url_obj, connect_args=connect_args, future=True)
        else:
            engine = create_engine(
                url_obj,
                connect_args=connect_args,
                pool_size=cfg.pool_size,
                max_overflow=cfg.max_overflow,
                pool_timeout=cfg.pool_timeout,
                pool_recycle=cfg.pool_recycle,
                pool_pre_ping=True,
                future=True,
            )

        @event.listens_for(engine, "connect")
        def _configure_sqlite_pragmas(dbapi_conn: Any, _conn_record: Any) -> None:
            cursor = dbapi_conn.cursor()
            try:
                cursor.execute("PRAGMA busy_timeout=5000")
                for attempt in range(6):
                    try:
                        cursor.execute("PRAGMA journal_mode=WAL")
                        break
                    except Exception as exc:
                        msg = str(exc).lower()
                        if ("locked" in msg or "busy" in msg) and attempt < 5:
                            time.sleep(0.015 * (attempt + 1))
                            continue
                        raise
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.execute("PRAGMA foreign_keys=ON")
            finally:
                cursor.close()

        return engine, "sqlite"

    if dialect == "postgres":
        ssl_ctx = _build_ssl_context(cfg)
        pg_connect_args: dict[str, Any] = {}
        driver_low = (url_obj.drivername or "").lower()
        connect_timeout = min(15.0, float(cfg.pool_timeout))
        if "pg8000" in driver_low:
            pg_connect_args["timeout"] = connect_timeout
        elif "psycopg" in driver_low:
            pg_connect_args["connect_timeout"] = max(1, int(connect_timeout))
        if ssl_ctx is not None:
            pg_connect_args["ssl_context"] = ssl_ctx
        engine = create_engine(
            url_obj,
            connect_args=pg_connect_args,
            pool_size=cfg.pool_size,
            max_overflow=cfg.max_overflow,
            pool_timeout=cfg.pool_timeout,
            pool_recycle=cfg.pool_recycle,
            pool_pre_ping=False,
            future=True,
        )
        _attach_idle_pre_ping(engine)
        return engine, "postgres"

    if dialect == "mysql":
        ssl_ctx = _build_ssl_context(cfg)
        mysql_connect_args: dict[str, Any] = {}
        driver_low = (url_obj.drivername or "").lower()
        if "pymysql" in driver_low:
            mysql_connect_args["connect_timeout"] = max(1, int(min(15.0, float(cfg.pool_timeout))))
        ssl_dict: dict[str, Any] = {}
        if cfg.ssl_ca:
            ssl_dict["ca"] = str(Path(cfg.ssl_ca).expanduser())
        if cfg.ssl_cert:
            ssl_dict["cert"] = str(Path(cfg.ssl_cert).expanduser())
        if cfg.ssl_key:
            ssl_dict["key"] = str(Path(cfg.ssl_key).expanduser())
        if cfg.ssl_mode in {"verify-ca", "verify-full"}:
            ssl_dict["check_hostname"] = cfg.ssl_mode == "verify-full"
        if ssl_dict:
            mysql_connect_args["ssl"] = ssl_dict
        elif ssl_ctx is not None:
            mysql_connect_args["ssl"] = {"check_hostname": False}
        engine = create_engine(
            url_obj,
            connect_args=mysql_connect_args,
            pool_size=cfg.pool_size,
            max_overflow=cfg.max_overflow,
            pool_timeout=cfg.pool_timeout,
            pool_recycle=cfg.pool_recycle,
            pool_pre_ping=False,
            future=True,
        )
        _attach_idle_pre_ping(engine)
        return engine, "mysql"

    engine = create_engine(
        url_obj,
        pool_size=cfg.pool_size,
        max_overflow=cfg.max_overflow,
        pool_timeout=cfg.pool_timeout,
        pool_recycle=cfg.pool_recycle,
        pool_pre_ping=False,
        future=True,
    )
    _attach_idle_pre_ping(engine)
    return engine, dialect


def test_db_connection(cfg: DatabaseConfig) -> dict[str, Any]:
    """Validate database configuration and execute a live connection/version probe."""
    dialect = cfg.effective_dialect() if isinstance(cfg, DatabaseConfig) else "unknown"
    engine: Engine | None = None
    try:
        engine, dialect = _build_engine_for_config(cfg)
        with engine.connect() as conn:
            if dialect == "sqlite":
                ver = str(conn.execute(text("SELECT sqlite_version()")).scalar_one() or "")
            elif dialect == "postgres":
                ver = str(conn.execute(text("SELECT version()")).scalar_one() or "")
            elif dialect == "mysql":
                ver = str(conn.execute(text("SELECT @@version")).scalar_one() or "")
            else:
                conn.execute(text("SELECT 1"))
                ver = "connected"
        return {
            "ok": True,
            "dialect": dialect,
            "version": ver,
            "error": None,
        }
    except Exception as exc:
        return {
            "ok": False,
            "dialect": dialect,
            "version": "",
            "error": _sanitize_db_error(exc, cfg),
        }
    finally:
        if engine is not None:
            try:
                engine.dispose()
            except Exception:
                pass


setattr(test_db_connection, "__test__", False)


class _TestConnectionDescriptor:
    """Allow ``StorageManager.test_connection(cfg)`` as static AND ``stor.test_connection([cfg])``."""

    def __get__(
        self,
        instance: StorageManager | None,
        owner: type[StorageManager] | None = None,
    ) -> Callable[..., dict[str, Any]]:
        if instance is None:
            return test_db_connection

        def _bound(cfg: DatabaseConfig | None = None) -> dict[str, Any]:
            return test_db_connection(instance.config if cfg is None else cfg)

        return _bound


# ---------------------------------------------------------------------------
# StorageManager & SOCLearningStore
# ---------------------------------------------------------------------------


_SQLITE_LOCKS_GUARD = threading.Lock()
_SQLITE_FILE_LOCKS: dict[str, threading.RLock] = {}


def _get_sqlite_file_lock(dsn: str | None) -> threading.RLock | None:
    """Return a process-wide reentrant lock for file-backed SQLite databases."""
    if not dsn:
        return None
    low = dsn.lower()
    if ":memory:" in low or "mode=memory" in low:
        return None
    try:
        url_obj = make_url(dsn)
        if url_obj.get_backend_name().lower() != "sqlite":
            return None
        db_name = (url_obj.database or "").strip()
        if not db_name or db_name == ":memory:":
            return None
        key = str(Path(db_name).expanduser().resolve())
    except Exception:
        return None
    with _SQLITE_LOCKS_GUARD:
        lock = _SQLITE_FILE_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _SQLITE_FILE_LOCKS[key] = lock
        return lock


def _is_retryable_sqlite_exc(exc: BaseException) -> bool:
    if not isinstance(exc, (OperationalError, IntegrityError)):
        return False
    msg = str(exc).lower()
    if isinstance(exc, OperationalError):
        return any(
            tok in msg
            for tok in (
                "database is locked",
                "database table is locked",
                "table is locked",
                "locked",
                "busy",
                "already exists",
            )
        )
    return "unique constraint failed" in msg or "constraint failed" in msg


def _dialect_insert(dialect: str, table: Table) -> Any | None:
    """Return dialect-specific INSERT supporting ``on_conflict_do_*`` when available."""
    if dialect == "postgres":
        return pg_dialect.insert(table)
    if dialect == "sqlite":
        return sqlite_dialect.insert(table)
    return None


def _upsert_chunk_size(col_count: int) -> int:
    """Choose a multi-row VALUES batch size safely under SQLite/Postgres bind limits."""
    return max(1, min(150, 900 // max(1, int(col_count))))


class StorageManager:
    """Unified multi-dialect persistence manager for SOCLens."""

    test_connection = _TestConnectionDescriptor()

    def __init__(self, config: DatabaseConfig | None = None) -> None:
        self._config = config if config is not None else DatabaseConfig()
        self._lock = threading.RLock()
        self._write_lock = threading.RLock()
        self._wal_ckpt_lock = threading.Lock()
        self._last_wal_ckpt_at: float = 0.0
        self._wal_ckpt_interval_seconds: float = 10.0
        self._engine: Engine | None = None
        self._dialect: str = self._config.effective_dialect()
        self._session_factory: sessionmaker[Session] | None = None
        self._schema_initialized: bool = False
        self._last_live_state_purge_at: float = 0.0

    @property
    def config(self) -> DatabaseConfig:
        return self._config

    @property
    def dialect(self) -> str:
        return self._dialect

    def get_engine(self) -> Engine:
        """Lazily build and return the underlying SQLAlchemy ``Engine``."""
        with self._lock:
            if self._engine is None:
                engine, dialect = _build_engine_for_config(self._config)
                self._engine = engine
                self._dialect = dialect
                self._session_factory = sessionmaker(
                    bind=engine,
                    expire_on_commit=False,
                    future=True,
                )
            return self._engine

    def checkpoint_wal(self, *, force: bool = False) -> bool:
        """Run a non-blocking passive SQLite WAL checkpoint, throttled unless ``force=True``."""
        with self._lock:
            engine = self._engine
            is_sqlite = self._dialect == "sqlite"
        if engine is None or not is_sqlite:
            return False
        now_mono = time.monotonic()
        with self._wal_ckpt_lock:
            if not force and (now_mono - self._last_wal_ckpt_at) < self._wal_ckpt_interval_seconds:
                return False
            self._last_wal_ckpt_at = now_mono
        try:
            with engine.connect() as ckpt_conn:
                ckpt_conn.exec_driver_sql("PRAGMA wal_checkpoint(PASSIVE)")
            return True
        except SQLAlchemyError:
            return False

    def dispose(self) -> None:
        """Dispose the SQLAlchemy connection pool safely."""
        self.checkpoint_wal(force=True)
        with self._lock:
            if self._engine is not None:
                try:
                    self._engine.dispose()
                finally:
                    self._engine = None
                    self._session_factory = None
                    self._schema_initialized = False

    def rebind_config(self, config: DatabaseConfig) -> None:
        """Rebind storage configuration in-place, disposing old engine if DSN changed."""
        with self._lock:
            dsn_changed = (
                config.dsn != self._config.dsn
                or config.backend != self._config.backend
                or config.ssl_mode != self._config.ssl_mode
                or config.ssl_ca != self._config.ssl_ca
            )
            self._config = config
            self._dialect = config.effective_dialect()
            if dsn_changed and self._engine is not None:
                self.dispose()

    def _effective_profile(self, profile_name: str | None = None) -> str:
        """Return sanitized active settings profile name (defaults to ``'default'``)."""
        raw = (
            profile_name
            if (profile_name is not None and str(profile_name).strip())
            else getattr(self._config, "profile_name", "default")
        )
        clean = str(raw or "").strip()[:128]
        return clean or "default"

    def _sqlite_path_lock(self) -> contextlib.AbstractContextManager[Any]:
        if self._dialect != "sqlite":
            return contextlib.nullcontext()
        lock = _get_sqlite_file_lock(self._config.dsn)
        return lock if lock is not None else contextlib.nullcontext()

    @contextmanager
    def session(self, *, immediate: bool = False) -> Iterator[Session]:
        """Yield a transactional SQLAlchemy ``Session`` (commits on exit, rolls back on error)."""
        engine = self.get_engine()
        with self._lock:
            factory = self._session_factory
        assert factory is not None
        is_sqlite = engine.dialect.name == "sqlite"
        path_ctx = self._sqlite_path_lock() if (immediate and is_sqlite) else contextlib.nullcontext()
        with path_ctx:
            sess = factory()
            committed = False
            try:
                if immediate and is_sqlite:
                    sess.connection().exec_driver_sql("BEGIN IMMEDIATE")
                yield sess
                sess.commit()
                committed = True
            except Exception:
                sess.rollback()
                raise
            finally:
                sess.close()
            if committed and is_sqlite and immediate:
                self.checkpoint_wal(force=False)

    def _run_read_op(self, fn: Callable[[Session], _T]) -> _T:
        """Execute a read-only session with short SQLite busy retry resilience."""
        self.get_engine()
        if self._dialect != "sqlite":
            with self.session(immediate=False) as sess:
                return fn(sess)
        max_attempts = 4
        for attempt in range(max_attempts):
            try:
                with self.session(immediate=False) as sess:
                    return fn(sess)
            except OperationalError as exc:
                if _is_retryable_sqlite_exc(exc) and attempt < max_attempts - 1:
                    time.sleep(0.01 * (attempt + 1) + random.uniform(0.0, 0.015))
                    continue
                raise
        raise RuntimeError("Unreachable read transaction loop exit")

    def _run_write_tx(self, fn: Callable[[Session], _T]) -> _T:
        """Execute a write transaction (serialized with ``BEGIN IMMEDIATE`` + retry on SQLite)."""
        self.get_engine()
        is_sqlite = self._dialect == "sqlite"
        if not is_sqlite:
            with self.session(immediate=False) as sess:
                return fn(sess)
        max_attempts = 6
        with self._sqlite_path_lock():
            with self._write_lock:
                for attempt in range(max_attempts):
                    try:
                        with self.session(immediate=True) as sess:
                            return fn(sess)
                    except (OperationalError, IntegrityError) as exc:
                        if _is_retryable_sqlite_exc(exc) and attempt < max_attempts - 1:
                            time.sleep(0.01 * (attempt + 1) + random.uniform(0.0, 0.015))
                            continue
                        raise
        raise RuntimeError("Unreachable write transaction loop exit")

    def _ensure_multiuser_columns(self, conn: Any) -> None:
        """Idempotently add backward-compatible columns to pre-existing databases."""
        insp = inspect(conn)
        migrations: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
            (
                "audit_logs",
                (
                    ("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),
                    ("ocsf_json", "TEXT NOT NULL DEFAULT '{}'"),
                ),
            ),
            (
                "alert_snapshots",
                (("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),),
            ),
            (
                "event_ai_panels",
                (
                    ("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),
                    ("chat_id", "VARCHAR(128) NOT NULL DEFAULT ''"),
                    ("chat_title", "VARCHAR(256) NOT NULL DEFAULT ''"),
                    ("analyst_id", "VARCHAR(128) NOT NULL DEFAULT ''"),
                    ("thinking_json", "TEXT NOT NULL DEFAULT '[]'"),
                ),
            ),
            (
                "queue_item_chats",
                (("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),),
            ),
            (
                "chat_live_states",
                (("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),),
            ),
            (
                "freeform_threads",
                (
                    ("owner_id", "VARCHAR(128) NOT NULL DEFAULT ''"),
                    ("owner_workstation", "VARCHAR(128) NOT NULL DEFAULT ''"),
                    ("is_shared", "BOOLEAN NOT NULL DEFAULT FALSE"),
                    ("shared_at", "VARCHAR(64) NOT NULL DEFAULT ''"),
                    ("shared_with_json", "TEXT NOT NULL DEFAULT '[]'"),
                ),
            ),
            (
                "user_credentials",
                (("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),),
            ),
            (
                "user_profiles",
                (("rf_user", "VARCHAR(255) NOT NULL DEFAULT ''"),),
            ),
            (
                "freeform_messages",
                (("author_id", "VARCHAR(128) NOT NULL DEFAULT ''"),),
            ),
            (
                "soc_learnings",
                (
                    ("tenant_id", "VARCHAR(256) NOT NULL DEFAULT ''"),
                    ("tenant_field", "VARCHAR(128) NOT NULL DEFAULT ''"),
                    ("tenant_scope", "VARCHAR(32) NOT NULL DEFAULT 'unmapped'"),
                ),
            ),
        )
        for tbl_name, col_defs in migrations:
            try:
                cols = {str(c.get("name") or "") for c in insp.get_columns(tbl_name)}
            except SQLAlchemyError:
                continue
            for col_name, col_ddl in col_defs:
                if col_name not in cols:
                    conn.execute(text(f"ALTER TABLE {tbl_name} ADD COLUMN {col_name} {col_ddl}"))
        if self._dialect == "sqlite" and self._config.analyst_id:
            with contextlib.suppress(SQLAlchemyError):
                conn.execute(
                    text("UPDATE freeform_threads SET owner_id = :aid WHERE owner_id = ''"),
                    {"aid": str(self._config.analyst_id)[:128]},
                )
        with contextlib.suppress(SQLAlchemyError):
            snap_pk_info = insp.get_pk_constraint("alert_snapshots") or {}
            snap_pk_cols = [str(c) for c in (snap_pk_info.get("constrained_columns") or [])]
            if snap_pk_cols and "profile_name" not in snap_pk_cols:
                if self._dialect == "sqlite":
                    conn.execute(
                        text(
                            "CREATE TABLE IF NOT EXISTS alert_snapshots__v2 ("
                            "profile_name VARCHAR(128) NOT NULL DEFAULT 'default', "
                            "source VARCHAR(64) NOT NULL, "
                            "timeframe VARCHAR(64) NOT NULL DEFAULT 'last_24h', "
                            "fetched_at FLOAT NOT NULL, "
                            "meta_json TEXT NOT NULL DEFAULT '{}', "
                            "items_json TEXT NOT NULL DEFAULT '[]', "
                            "updated_at FLOAT NOT NULL, "
                            "PRIMARY KEY (profile_name, source))"
                        )
                    )
                    conn.execute(
                        text(
                            "INSERT OR IGNORE INTO alert_snapshots__v2 "
                            "(profile_name, source, timeframe, fetched_at, meta_json, items_json, updated_at) "
                            "SELECT CASE WHEN COALESCE(profile_name, '') = '' THEN 'default' ELSE profile_name END, "
                            "source, timeframe, fetched_at, meta_json, items_json, updated_at "
                            "FROM alert_snapshots"
                        )
                    )
                    conn.execute(text("DROP TABLE alert_snapshots"))
                    conn.execute(text("ALTER TABLE alert_snapshots__v2 RENAME TO alert_snapshots"))
                    conn.execute(
                        text(
                            "CREATE INDEX IF NOT EXISTS ix_alert_snapshots_prof_upd "
                            "ON alert_snapshots (profile_name, updated_at)"
                        )
                    )
                elif self._dialect == "postgresql":
                    pk_name = str(snap_pk_info.get("name") or "alert_snapshots_pkey").replace('"', '""')
                    conn.execute(text(f'ALTER TABLE alert_snapshots DROP CONSTRAINT "{pk_name}"'))
                    conn.execute(
                        text("ALTER TABLE alert_snapshots ADD PRIMARY KEY (profile_name, source)")
                    )
                elif self._dialect == "mysql":
                    conn.execute(
                        text(
                            "ALTER TABLE alert_snapshots DROP PRIMARY KEY, "
                            "ADD PRIMARY KEY (profile_name, source)"
                        )
                    )
        with contextlib.suppress(SQLAlchemyError):
            pk_info = insp.get_pk_constraint("queue_item_chats") or {}
            pk_cols = [str(c) for c in (pk_info.get("constrained_columns") or [])]
            if pk_cols and ("event_key" not in pk_cols or "profile_name" not in pk_cols):
                if self._dialect == "sqlite":
                    conn.execute(
                        text(
                            "CREATE TABLE IF NOT EXISTS queue_item_chats__v2 ("
                            "profile_name VARCHAR(128) NOT NULL DEFAULT 'default', "
                            "chat_id VARCHAR(128) NOT NULL, "
                            "event_key VARCHAR(512) NOT NULL, "
                            "title VARCHAR(256) NOT NULL DEFAULT 'Main Triage Chat', "
                            "created_by VARCHAR(128) NOT NULL DEFAULT '', "
                            "created_at VARCHAR(64) NOT NULL DEFAULT '', "
                            "updated_at VARCHAR(64) NOT NULL DEFAULT '', "
                            "PRIMARY KEY (profile_name, chat_id, event_key))"
                        )
                    )
                    conn.execute(
                        text(
                            "INSERT OR IGNORE INTO queue_item_chats__v2 "
                            "(profile_name, chat_id, event_key, title, created_by, created_at, updated_at) "
                            "SELECT CASE WHEN COALESCE(profile_name, '') = '' THEN 'default' ELSE profile_name END, "
                            "chat_id, event_key, title, created_by, created_at, updated_at "
                            "FROM queue_item_chats"
                        )
                    )
                    conn.execute(text("DROP TABLE queue_item_chats"))
                    conn.execute(text("ALTER TABLE queue_item_chats__v2 RENAME TO queue_item_chats"))
                    conn.execute(
                        text(
                            "CREATE INDEX IF NOT EXISTS ix_queue_item_chats_ev_upd "
                            "ON queue_item_chats (profile_name, event_key, updated_at)"
                        )
                    )
                elif self._dialect == "postgresql":
                    pk_name = str(pk_info.get("name") or "queue_item_chats_pkey").replace('"', '""')
                    conn.execute(text(f'ALTER TABLE queue_item_chats DROP CONSTRAINT "{pk_name}"'))
                    conn.execute(
                        text("ALTER TABLE queue_item_chats ADD PRIMARY KEY (profile_name, chat_id, event_key)")
                    )
                elif self._dialect == "mysql":
                    conn.execute(
                        text(
                            "ALTER TABLE queue_item_chats DROP PRIMARY KEY, "
                            "ADD PRIMARY KEY (profile_name, chat_id, event_key)"
                        )
                    )
        if self._dialect in ("sqlite", "postgresql"):
            for idx_sql in (
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_prof_created ON audit_logs (profile_name, created_at, entry_id)",
                "CREATE INDEX IF NOT EXISTS ix_event_ai_panels_profile_name ON event_ai_panels (profile_name)",
                "CREATE INDEX IF NOT EXISTS ix_chat_live_states_profile_name ON chat_live_states (profile_name)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_profile_name ON audit_logs (profile_name)",
                "CREATE INDEX IF NOT EXISTS ix_alert_snapshots_prof_upd ON alert_snapshots (profile_name, updated_at)",
            ):
                with contextlib.suppress(SQLAlchemyError):
                    conn.execute(text(idx_sql))

    def ensure_schema(self) -> None:
        """Idempotently create core tables, dialect FTS/FULLTEXT indexes, and migration row."""
        with self._sqlite_path_lock():
            with self._lock:
                engine = self.get_engine()
                if self._dialect == "sqlite":
                    max_attempts = 6
                    for attempt in range(max_attempts):
                        try:
                            with engine.connect() as conn:
                                conn.exec_driver_sql("BEGIN IMMEDIATE")
                                try:
                                    METADATA.create_all(conn)
                                    self._ensure_multiuser_columns(conn)
                                    conn.execute(
                                        text(
                                            "CREATE VIRTUAL TABLE IF NOT EXISTS alerts_history_fts USING fts5("
                                            "alert_row_id UNINDEXED, "
                                            "source UNINDEXED, "
                                            "alert_id UNINDEXED, "
                                            "title, "
                                            "search_text)"
                                        )
                                    )
                                    conn.execute(
                                        text(
                                            "CREATE VIRTUAL TABLE IF NOT EXISTS soc_learnings_fts USING fts5("
                                            "learning_id UNINDEXED, "
                                            "title, "
                                            "content, "
                                            "tags_text)"
                                        )
                                    )
                                    existing_ver = conn.execute(
                                        select(schema_migrations_table.c.version).where(
                                            schema_migrations_table.c.version == SCHEMA_VERSION
                                        )
                                    ).first()
                                    if existing_ver is None:
                                        conn.execute(
                                            insert(schema_migrations_table).values(
                                                version=SCHEMA_VERSION,
                                                name="initial_schema_v1",
                                                applied_at=time.time(),
                                            )
                                        )
                                    conn.commit()
                                except Exception:
                                    conn.rollback()
                                    raise
                            break
                        except (OperationalError, IntegrityError) as exc:
                            if _is_retryable_sqlite_exc(exc) and attempt < max_attempts - 1:
                                time.sleep(0.01 * (attempt + 1) + random.uniform(0.0, 0.015))
                                continue
                            raise
                else:
                    METADATA.create_all(engine)
                    with engine.begin() as conn:
                        self._ensure_multiuser_columns(conn)
                        if self._dialect == "mysql":
                            for ddl in (
                                "CREATE FULLTEXT INDEX idx_alerts_history_ft ON alerts_history (title, search_text)",
                                "CREATE FULLTEXT INDEX idx_soc_learnings_ft ON soc_learnings (title, content)",
                            ):
                                try:
                                    conn.execute(text(ddl))
                                except SQLAlchemyError:
                                    pass

                        existing_ver = conn.execute(
                            select(schema_migrations_table.c.version).where(
                                schema_migrations_table.c.version == SCHEMA_VERSION
                            )
                        ).first()
                        if existing_ver is None:
                            try:
                                conn.execute(
                                    insert(schema_migrations_table).values(
                                        version=SCHEMA_VERSION,
                                        name="initial_schema_v1",
                                        applied_at=time.time(),
                                    )
                                )
                            except SQLAlchemyError:
                                pass
                self._schema_initialized = True

    def _ensure_ready(self) -> None:
        if not self._schema_initialized:
            self.ensure_schema()

    # ------------------------------------------------------------------
    # Alert Snapshots, Historical Alerts & IOC/CVE Sightings
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_alert_id(item: Mapping[str, Any], index: int) -> str:
        for key in ("id", "finding_id", "event_id", "playbook_alert_id", "alert_id", "threat_id"):
            val = item.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()[:256]
        digest = hashlib.sha256(_json_dumps_safe(item).encode("utf-8", errors="ignore")).hexdigest()[:24]
        return f"item-{index}-{digest}"

    @staticmethod
    def _extract_alert_title(item: Mapping[str, Any]) -> str:
        for key in ("title", "rule_name", "rule_title", "threatName", "name", "summary"):
            val = item.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return ""

    @staticmethod
    def _extract_alert_severity(item: Mapping[str, Any]) -> str:
        for key in ("severity", "priority", "urgency", "confidenceLevel", "risk_score"):
            val = item.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()[:64]
        return ""

    @staticmethod
    def _extract_alert_status(item: Mapping[str, Any]) -> str:
        for key in ("status", "incidentStatus", "state"):
            val = item.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()[:64]
        return ""

    @staticmethod
    def _extract_alert_occurred_at(item: Mapping[str, Any], *, fetched_at: float) -> float:
        for key in ("triggered", "created", "createdAt", "time", "_time", "timestamp", "updated"):
            if key in item and item.get(key) is not None:
                parsed = _parse_timestamp_epoch(item.get(key), fallback=-1.0)
                if parsed > 0:
                    return parsed
        return fetched_at

    @staticmethod
    def _row_to_alert_snapshot(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            items = json.loads(row["items_json"] or "[]")
        except ValueError:
            items = []
        try:
            meta = json.loads(row["meta_json"] or "{}")
        except ValueError:
            meta = {}
        return {
            "source": row["source"],
            "timeframe": row["timeframe"],
            "fetched_at": float(row["fetched_at"]),
            "meta": meta if isinstance(meta, dict) else {},
            "items": items if isinstance(items, list) else [],
        }

    def list_alert_snapshot_versions(
        self,
        sources: Sequence[str] | None = None,
        *,
        profile_name: str | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Return lightweight ``{source: {timeframe, fetched_at, updated_at}}`` without payload JSON."""
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        stmt = select(
            alert_snapshots_table.c.source,
            alert_snapshots_table.c.timeframe,
            alert_snapshots_table.c.fetched_at,
            alert_snapshots_table.c.updated_at,
        ).where(alert_snapshots_table.c.profile_name == clean_prof)
        if sources is not None:
            clean_srcs = [str(s or "").strip() for s in sources if str(s or "").strip()]
            if not clean_srcs:
                return {}
            stmt = stmt.where(alert_snapshots_table.c.source.in_(clean_srcs))
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return {
            str(r["source"]): {
                "source": str(r["source"]),
                "timeframe": str(r.get("timeframe") or "last_24h"),
                "fetched_at": float(r.get("fetched_at") or 0.0),
                "updated_at": str(r.get("updated_at") or ""),
            }
            for r in rows
            if str(r.get("source") or "").strip()
        }

    def get_alerts_snapshots(
        self,
        sources: Sequence[str],
        *,
        profile_name: str | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Fetch full cached snapshot dicts for ``sources`` in a single session."""
        clean_srcs = [str(s or "").strip() for s in sources if str(s or "").strip()]
        if not clean_srcs:
            return {}
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            rows = (
                sess.execute(
                    select(alert_snapshots_table).where(
                        and_(
                            alert_snapshots_table.c.profile_name == clean_prof,
                            alert_snapshots_table.c.source.in_(clean_srcs),
                        )
                    )
                )
                .mappings()
                .all()
            )
        return {
            str(r["source"]): self._row_to_alert_snapshot(r)
            for r in rows
            if str(r.get("source") or "").strip()
        }

    def get_alerts_snapshot(
        self,
        source: str,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Return latest snapshot dict for ``source`` or ``None`` if absent."""
        self._ensure_ready()
        clean_src = str(source or "").strip()
        if not clean_src:
            return None
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            row = sess.execute(
                select(alert_snapshots_table).where(
                    and_(
                        alert_snapshots_table.c.profile_name == clean_prof,
                        alert_snapshots_table.c.source == clean_src,
                    )
                )
            ).mappings().first()
        if row is None:
            return None
        return self._row_to_alert_snapshot(row)

    def _bulk_upsert_alerts_history(
        self,
        sess: Session,
        clean_src: str,
        history_rows: Sequence[dict[str, Any]],
    ) -> None:
        if not history_rows:
            return
        if self._dialect in ("postgres", "sqlite"):
            chunk_sz = _upsert_chunk_size(9)
            for start in range(0, len(history_rows), chunk_sz):
                ins = _dialect_insert(self._dialect, alerts_history_table)
                if ins is None:
                    break
                chunk = list(history_rows[start : start + chunk_sz])
                stmt = ins.values(chunk)
                sess.execute(
                    stmt.on_conflict_do_update(
                        index_elements=["source", "alert_id"],
                        set_={
                            "title": stmt.excluded.title,
                            "severity": stmt.excluded.severity,
                            "status": stmt.excluded.status,
                            "occurred_at": stmt.excluded.occurred_at,
                            "fetched_at": stmt.excluded.fetched_at,
                            "payload_json": stmt.excluded.payload_json,
                            "search_text": stmt.excluded.search_text,
                        },
                    )
                )
            if self._dialect == "sqlite":
                row_by_aid: dict[str, dict[str, Any]] = {
                    str(r["alert_id"]): r for r in history_rows
                }
                aids = list(row_by_aid.keys())
                id_lookup = text(
                    "SELECT id, alert_id FROM alerts_history "
                    "WHERE source = :src AND alert_id IN :aids"
                ).bindparams(bindparam("aids", expanding=True))
                fts_rows: list[dict[str, Any]] = []
                rids: list[int] = []
                for start in range(0, len(aids), 400):
                    found = sess.execute(
                        id_lookup, {"src": clean_src, "aids": aids[start : start + 400]}
                    ).all()
                    for rid_raw, aid_raw in found:
                        rid = int(rid_raw)
                        aid_s = str(aid_raw)
                        src_row = row_by_aid.get(aid_s)
                        if src_row is None:
                            continue
                        rids.append(rid)
                        fts_rows.append(
                            {
                                "rid": rid,
                                "src": clean_src,
                                "aid": aid_s,
                                "title": src_row["title"],
                                "stext": src_row["search_text"],
                            }
                        )
                if rids:
                    del_stmt = text(
                        "DELETE FROM alerts_history_fts WHERE alert_row_id IN :rids"
                    ).bindparams(bindparam("rids", expanding=True))
                    for start in range(0, len(rids), 400):
                        sess.execute(del_stmt, {"rids": rids[start : start + 400]})
                    sess.execute(
                        text(
                            "INSERT INTO alerts_history_fts "
                            "(alert_row_id, source, alert_id, title, search_text) "
                            "VALUES (:rid, :src, :aid, :title, :stext)"
                        ),
                        fts_rows,
                    )
            return

        for row_vals in history_rows:
            existing_row = sess.execute(
                select(alerts_history_table.c.id).where(
                    and_(
                        alerts_history_table.c.source == clean_src,
                        alerts_history_table.c.alert_id == row_vals["alert_id"],
                    )
                )
            ).first()
            if existing_row is None:
                sess.execute(insert(alerts_history_table).values(**row_vals))
            else:
                sess.execute(
                    update(alerts_history_table)
                    .where(alerts_history_table.c.id == int(existing_row[0]))
                    .values(
                        title=row_vals["title"],
                        severity=row_vals["severity"],
                        status=row_vals["status"],
                        occurred_at=row_vals["occurred_at"],
                        fetched_at=row_vals["fetched_at"],
                        payload_json=row_vals["payload_json"],
                        search_text=row_vals["search_text"],
                    )
                )

    def _bulk_upsert_ioc_sightings(
        self,
        sess: Session,
        clean_src: str,
        deduped_iocs: Sequence[tuple[str, str, str, str]],
        ts: float,
        is_same_fetched_at: bool,
    ) -> None:
        if not deduped_iocs:
            return
        if self._dialect in ("postgres", "sqlite"):
            min_fn, max_fn = (
                (func.least, func.greatest)
                if self._dialect == "postgres"
                else (func.min, func.max)
            )
            payloads = [
                {
                    "indicator_norm": norm_ind,
                    "indicator_raw": raw_ind,
                    "indicator_type": clean_type,
                    "source": clean_src,
                    "event_key": ev_key,
                    "sighting_count": 1,
                    "first_seen_at": ts,
                    "last_seen_at": ts,
                    "context_json": "{}",
                }
                for norm_ind, raw_ind, clean_type, ev_key in deduped_iocs
            ]
            chunk_sz = _upsert_chunk_size(9)
            for start in range(0, len(payloads), chunk_sz):
                ins = _dialect_insert(self._dialect, ioc_sightings_table)
                if ins is None:
                    break
                chunk = payloads[start : start + chunk_sz]
                stmt = ins.values(chunk)
                sighting_expr = (
                    case(
                        (
                            and_(
                                ioc_sightings_table.c.last_seen_at.is_not(None),
                                func.abs(ioc_sightings_table.c.last_seen_at - ts) < 1e-6,
                            ),
                            ioc_sightings_table.c.sighting_count,
                        ),
                        else_=ioc_sightings_table.c.sighting_count + 1,
                    )
                    if is_same_fetched_at
                    else (ioc_sightings_table.c.sighting_count + 1)
                )
                sess.execute(
                    stmt.on_conflict_do_update(
                        index_elements=["indicator_norm", "source", "event_key"],
                        set_={
                            "indicator_raw": stmt.excluded.indicator_raw,
                            "indicator_type": stmt.excluded.indicator_type,
                            "sighting_count": sighting_expr,
                            "first_seen_at": min_fn(
                                func.coalesce(ioc_sightings_table.c.first_seen_at, ts),
                                stmt.excluded.first_seen_at,
                            ),
                            "last_seen_at": max_fn(
                                func.coalesce(ioc_sightings_table.c.last_seen_at, ts),
                                stmt.excluded.last_seen_at,
                            ),
                        },
                    )
                )
            return

        norm_inds = sorted({entry[0] for entry in deduped_iocs})
        existing_by_key: dict[tuple[str, str], RowMapping] = {}
        ioc_select_stmt = text(
            "SELECT id, indicator_norm, event_key, sighting_count, first_seen_at, last_seen_at "
            "FROM ioc_sightings WHERE source = :src AND indicator_norm IN :inds"
        ).bindparams(bindparam("inds", expanding=True))
        for chunk_start in range(0, len(norm_inds), 400):
            ind_chunk = norm_inds[chunk_start : chunk_start + 400]
            existing_rows = sess.execute(
                ioc_select_stmt,
                {"src": clean_src, "inds": ind_chunk},
            ).mappings().all()
            for r in existing_rows:
                existing_by_key[(str(r["indicator_norm"]), str(r["event_key"]))] = r

        to_insert: list[dict[str, Any]] = []
        for norm_ind, raw_ind, clean_type, ev_key in deduped_iocs:
            existing_ioc = existing_by_key.get((norm_ind, ev_key))
            if existing_ioc is None:
                to_insert.append(
                    {
                        "indicator_norm": norm_ind,
                        "indicator_raw": raw_ind,
                        "indicator_type": clean_type,
                        "source": clean_src,
                        "event_key": ev_key,
                        "sighting_count": 1,
                        "first_seen_at": ts,
                        "last_seen_at": ts,
                        "context_json": "{}",
                    }
                )
            else:
                raw_prev_last = existing_ioc.get("last_seen_at")
                prev_last = (
                    _parse_timestamp_epoch(raw_prev_last, fallback=ts)
                    if raw_prev_last is not None
                    else ts
                )
                if (
                    is_same_fetched_at
                    and raw_prev_last is not None
                    and abs(prev_last - ts) < 1e-6
                ):
                    continue
                new_count = int(existing_ioc["sighting_count"] or 0) + 1
                raw_first = existing_ioc.get("first_seen_at")
                first_seen = (
                    min(_parse_timestamp_epoch(raw_first, fallback=ts), ts)
                    if raw_first is not None
                    else ts
                )
                last_seen = max(prev_last, ts)
                update_vals: dict[str, Any] = {
                    "indicator_raw": raw_ind,
                    "indicator_type": clean_type,
                    "sighting_count": new_count,
                    "last_seen_at": last_seen,
                }
                if raw_first is not None:
                    update_vals["first_seen_at"] = first_seen
                sess.execute(
                    update(ioc_sightings_table)
                    .where(ioc_sightings_table.c.id == existing_ioc["id"])
                    .values(**update_vals)
                )
        if to_insert:
            sess.execute(insert(ioc_sightings_table), to_insert)

    def upsert_alerts_snapshot(
        self,
        source: str,
        items: Sequence[Mapping[str, Any]],
        *,
        timeframe: str = "last_24h",
        meta: Mapping[str, Any] | None = None,
        fetched_at: float | None = None,
    ) -> int:
        """Persist redacted alert snapshot, rolling historical records, and IOC/CVE sightings."""
        self._ensure_ready()
        clean_src = str(source or "").strip()
        if not clean_src:
            return 0
        ts = float(fetched_at) if fetched_at is not None else time.time()
        now = time.time()

        redacted_items_raw = redact_sensitive_data([dict(it) for it in items if isinstance(it, Mapping)])
        redacted_items: list[dict[str, Any]] = (
            [dict(it) for it in redacted_items_raw if isinstance(it, Mapping)]
            if isinstance(redacted_items_raw, list)
            else []
        )
        redacted_meta_raw = redact_sensitive_data(dict(meta) if meta else {})
        redacted_meta: dict[str, Any] = (
            dict(redacted_meta_raw) if isinstance(redacted_meta_raw, Mapping) else {}
        )

        items_json = _json_dumps_safe(redacted_items)
        meta_json = _json_dumps_safe(redacted_meta)

        history_by_id: dict[str, dict[str, Any]] = {}
        deduped_iocs: list[tuple[str, str, str, str]] = []
        seen_ioc_keys: set[tuple[str, str]] = set()
        for idx, item in enumerate(redacted_items):
            alert_id = self._extract_alert_id(item, idx)
            history_by_id[alert_id] = {
                "source": clean_src,
                "alert_id": alert_id,
                "title": self._extract_alert_title(item),
                "severity": self._extract_alert_severity(item),
                "status": self._extract_alert_status(item),
                "occurred_at": self._extract_alert_occurred_at(item, fetched_at=ts),
                "fetched_at": ts,
                "payload_json": _json_dumps_safe(item),
                "search_text": " ".join(_flatten_search_strings(item)),
            }
            ev_key = f"{clean_src}::{alert_id}"
            for ind_raw, ind_type in _dedupe_iocs(_extract_iocs_from_value(item)):
                raw_ind = str(ind_raw or "").strip()
                norm_ind = raw_ind.lower()
                if not norm_ind:
                    continue
                dedup_key = (norm_ind, ev_key)
                if dedup_key in seen_ioc_keys:
                    continue
                seen_ioc_keys.add(dedup_key)
                clean_type = str(ind_type or "").strip().lower() or "ioc"
                deduped_iocs.append((norm_ind, raw_ind, clean_type, ev_key))
        history_rows = list(history_by_id.values())

        clean_prof = self._effective_profile()

        def _tx(sess: Session) -> None:
            existing_snap = sess.execute(
                text(
                    "SELECT source, fetched_at FROM alert_snapshots "
                    "WHERE profile_name = :prof AND source = :src"
                ),
                {"prof": clean_prof, "src": clean_src},
            ).first()
            snap_prev_ts = (
                _parse_timestamp_epoch(existing_snap[1], fallback=-1.0)
                if existing_snap is not None and existing_snap[1] is not None
                else -1.0
            )
            is_same_fetched_at = snap_prev_ts > 0 and abs(snap_prev_ts - ts) < 1e-6
            snap_values = {
                "profile_name": clean_prof,
                "source": clean_src,
                "timeframe": str(timeframe or "last_24h"),
                "fetched_at": ts,
                "meta_json": meta_json,
                "items_json": items_json,
                "updated_at": now,
            }
            snap_ins = _dialect_insert(self._dialect, alert_snapshots_table)
            if snap_ins is not None:
                stmt_snap = snap_ins.values(**snap_values)
                sess.execute(
                    stmt_snap.on_conflict_do_update(
                        index_elements=["profile_name", "source"],
                        set_={
                            "timeframe": stmt_snap.excluded.timeframe,
                            "fetched_at": stmt_snap.excluded.fetched_at,
                            "meta_json": stmt_snap.excluded.meta_json,
                            "items_json": stmt_snap.excluded.items_json,
                            "updated_at": stmt_snap.excluded.updated_at,
                        },
                    )
                )
            elif existing_snap is None:
                sess.execute(insert(alert_snapshots_table).values(**snap_values))
            else:
                sess.execute(
                    update(alert_snapshots_table)
                    .where(
                        and_(
                            alert_snapshots_table.c.profile_name == clean_prof,
                            alert_snapshots_table.c.source == clean_src,
                        )
                    )
                    .values(
                        timeframe=snap_values["timeframe"],
                        fetched_at=ts,
                        meta_json=meta_json,
                        items_json=items_json,
                        updated_at=now,
                    )
                )

            self._bulk_upsert_alerts_history(sess, clean_src, history_rows)
            self._bulk_upsert_ioc_sightings(sess, clean_src, deduped_iocs, ts, is_same_fetched_at)

        self._run_write_tx(_tx)

        return len(redacted_items)

    def delete_alerts_snapshot(
        self,
        source: str | None = None,
        *,
        profile_name: str | None = None,
    ) -> None:
        """Delete cached snapshot rows for ``source`` or all sources (history remains)."""
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)

        def _tx(sess: Session) -> None:
            if source is None:
                sess.execute(
                    delete(alert_snapshots_table).where(
                        alert_snapshots_table.c.profile_name == clean_prof
                    )
                )
            else:
                sess.execute(
                    delete(alert_snapshots_table).where(
                        and_(
                            alert_snapshots_table.c.profile_name == clean_prof,
                            alert_snapshots_table.c.source == str(source).strip(),
                        )
                    )
                )

        self._run_write_tx(_tx)

    @staticmethod
    def _row_to_alert_result(row: Mapping[Any, Any]) -> dict[str, Any]:
        payload: dict[str, Any]
        try:
            loaded = json.loads(row.get("payload_json") or "{}")
            payload = dict(loaded) if isinstance(loaded, Mapping) else {}
        except ValueError:
            payload = {}
        result: dict[str, Any] = dict(payload)
        result.setdefault("id", row.get("alert_id"))
        result["source"] = row.get("source")
        result["alert_id"] = row.get("alert_id")
        if row.get("title"):
            result.setdefault("title", row.get("title"))
        if row.get("severity"):
            result.setdefault("severity", row.get("severity"))
        if row.get("status"):
            result.setdefault("status", row.get("status"))
        result["occurred_at"] = float(row.get("occurred_at") or 0.0)
        result["fetched_at"] = float(row.get("fetched_at") or 0.0)
        return result

    def search_alerts_history(
        self,
        query: str,
        *,
        source: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Dialect-aware FTS/keyword search across historical alerts."""
        clean_q = (query or "").strip()
        if not clean_q:
            return []
        eff_limit = max(1, min(int(limit), 500))
        clean_src = str(source).strip() if source and str(source).strip() else None
        self._ensure_ready()

        rows: list[RowMapping] = []
        with self.session() as sess:
            if self._dialect == "sqlite":
                tokens = _FTS_TOKEN_RE.findall(clean_q)
                if tokens:
                    fts_expr = " AND ".join(f'"{tok}"' for tok in tokens[:8])
                    sql_str = (
                        "SELECT h.id, h.source, h.alert_id, h.title, h.severity, h.status, "
                        "h.occurred_at, h.fetched_at, h.payload_json "
                        "FROM alerts_history h "
                        "JOIN alerts_history_fts f ON f.alert_row_id = h.id "
                        "WHERE alerts_history_fts MATCH :fts_q "
                    )
                    params: dict[str, Any] = {"fts_q": fts_expr, "lim": eff_limit}
                    if clean_src is not None:
                        sql_str += "AND h.source = :src "
                        params["src"] = clean_src
                    sql_str += "ORDER BY h.occurred_at DESC LIMIT :lim"
                    try:
                        rows = list(sess.execute(text(sql_str), params).mappings().all())
                    except SQLAlchemyError:
                        rows = []
                if not rows:
                    like_pat = f"%{_escape_like_pattern(clean_q)}%"
                    stmt = select(alerts_history_table).where(
                        or_(
                            alerts_history_table.c.title.like(like_pat, escape="|"),
                            alerts_history_table.c.search_text.like(like_pat, escape="|"),
                            alerts_history_table.c.alert_id.like(like_pat, escape="|"),
                        )
                    )
                    if clean_src is not None:
                        stmt = stmt.where(alerts_history_table.c.source == clean_src)
                    stmt = stmt.order_by(alerts_history_table.c.occurred_at.desc()).limit(eff_limit)
                    rows = list(sess.execute(stmt).mappings().all())

            elif self._dialect == "postgres":
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                sql_pg = (
                    "SELECT id, source, alert_id, title, severity, status, "
                    "occurred_at, fetched_at, payload_json "
                    "FROM alerts_history "
                    "WHERE (to_tsvector('english', coalesce(title, '') || ' ' || coalesce(search_text, '')) "
                    "@@ plainto_tsquery('english', :q) "
                    "OR title ILIKE :like_pat ESCAPE '|' "
                    "OR search_text ILIKE :like_pat ESCAPE '|') "
                )
                params_pg: dict[str, Any] = {
                    "q": clean_q,
                    "like_pat": like_pat,
                    "lim": eff_limit,
                }
                if clean_src is not None:
                    sql_pg += "AND source = :src "
                    params_pg["src"] = clean_src
                sql_pg += "ORDER BY occurred_at DESC LIMIT :lim"
                rows = list(sess.execute(text(sql_pg), params_pg).mappings().all())

            elif self._dialect == "mysql":
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                bool_tokens = _MYSQL_BOOL_TOKEN_RE.findall(clean_q)
                if bool_tokens:
                    bool_q = " ".join(f"+{tok}*" for tok in bool_tokens[:8])
                    sql_mysql = (
                        "SELECT id, source, alert_id, title, severity, status, "
                        "occurred_at, fetched_at, payload_json "
                        "FROM alerts_history "
                        "WHERE (MATCH(title, search_text) AGAINST (:mq IN BOOLEAN MODE) "
                        "OR title LIKE :like_pat ESCAPE '|' "
                        "OR search_text LIKE :like_pat ESCAPE '|') "
                    )
                    params_mysql: dict[str, Any] = {
                        "mq": bool_q,
                        "like_pat": like_pat,
                        "lim": eff_limit,
                    }
                else:
                    sql_mysql = (
                        "SELECT id, source, alert_id, title, severity, status, "
                        "occurred_at, fetched_at, payload_json "
                        "FROM alerts_history "
                        "WHERE (title LIKE :like_pat ESCAPE '|' "
                        "OR search_text LIKE :like_pat ESCAPE '|') "
                    )
                    params_mysql = {
                        "like_pat": like_pat,
                        "lim": eff_limit,
                    }
                if clean_src is not None:
                    sql_mysql += "AND source = :src "
                    params_mysql["src"] = clean_src
                sql_mysql += "ORDER BY occurred_at DESC LIMIT :lim"
                rows = list(sess.execute(text(sql_mysql), params_mysql).mappings().all())

            else:
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                stmt = select(alerts_history_table).where(
                    or_(
                        alerts_history_table.c.title.like(like_pat, escape="|"),
                        alerts_history_table.c.search_text.like(like_pat, escape="|"),
                    )
                )
                if clean_src is not None:
                    stmt = stmt.where(alerts_history_table.c.source == clean_src)
                stmt = stmt.order_by(alerts_history_table.c.occurred_at.desc()).limit(eff_limit)
                rows = list(sess.execute(stmt).mappings().all())

        return [self._row_to_alert_result(r) for r in rows]

    def list_recent_alerts_history(
        self,
        *,
        source: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Return most recent historical alert records across dialects."""
        eff_limit = max(1, min(int(limit), 2000))
        clean_src = str(source).strip() if source and str(source).strip() else None
        self._ensure_ready()
        stmt = select(alerts_history_table)
        if clean_src is not None:
            stmt = stmt.where(alerts_history_table.c.source == clean_src)
        stmt = stmt.order_by(
            alerts_history_table.c.occurred_at.desc(),
            alerts_history_table.c.id.desc(),
        ).limit(eff_limit)
        with self.session() as sess:
            rows = list(sess.execute(stmt).mappings().all())
        return [self._row_to_alert_result(r) for r in rows]

    _S1_SITE_MAP_SOURCE_RANK: dict[str, int] = {
        "manual_override": 100,
        "settings_map": 95,
        "s1_sites_api": 90,
        "s1_agent_api": 85,
        "s1_alert_self": 80,
        "splunk_es_site_id": 75,
        "splunk_es_asset": 70,
        "splunk_es_host": 65,
        "splunk_es_ip": 55,
        "splunk_es_domain": 50,
        "auto": 40,
    }

    @staticmethod
    def _row_to_s1_site_mapping(row: Mapping[Any, Any]) -> dict[str, Any]:
        evidence: dict[str, Any] = {}
        try:
            loaded = json.loads(row.get("evidence_json") or "{}")
            if isinstance(loaded, Mapping):
                evidence = dict(loaded)
        except ValueError:
            evidence = {}
        return {
            "id": int(row.get("id") or 0),
            "instance_id": str(row.get("instance_id") or "primary"),
            "site_id": str(row.get("site_id") or ""),
            "site_name": str(row.get("site_name") or ""),
            "tenant_id": str(row.get("tenant_id") or ""),
            "account_id": str(row.get("account_id") or ""),
            "account_name": str(row.get("account_name") or ""),
            "tier": str(row.get("tier") or ""),
            "site_code": str(row.get("site_code") or ""),
            "source": str(row.get("source") or "auto"),
            "confidence": float(row.get("confidence") or 0.0),
            "evidence": evidence,
            "locked": bool(row.get("locked", False)),
            "first_seen_at": float(row.get("first_seen_at") or 0.0),
            "last_seen_at": float(row.get("last_seen_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
        }

    def list_s1_site_mappings(
        self,
        *,
        instance_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List persisted SentinelOne site-to-tenant/name mappings."""
        self._ensure_ready()
        stmt = select(s1_site_mappings_table)
        clean_inst = str(instance_id or "").strip()
        if clean_inst:
            stmt = stmt.where(s1_site_mappings_table.c.instance_id == clean_inst)
        stmt = stmt.order_by(
            s1_site_mappings_table.c.locked.desc(),
            s1_site_mappings_table.c.updated_at.desc(),
            s1_site_mappings_table.c.site_id.asc(),
        )
        with self.session() as sess:
            rows = list(sess.execute(stmt).mappings().all())
        return [self._row_to_s1_site_mapping(r) for r in rows]

    def get_s1_site_mapping(
        self,
        site_id: str,
        *,
        instance_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Return a single persisted S1 site mapping by ``site_id`` (and optional ``instance_id``)."""
        clean_sid = str(site_id or "").strip()
        if not clean_sid:
            return None
        self._ensure_ready()
        clean_inst = str(instance_id or "").strip()
        with self.session() as sess:
            if clean_inst:
                row = sess.execute(
                    select(s1_site_mappings_table).where(
                        and_(
                            s1_site_mappings_table.c.instance_id == clean_inst,
                            s1_site_mappings_table.c.site_id == clean_sid,
                        )
                    )
                ).mappings().first()
                if row is not None:
                    return self._row_to_s1_site_mapping(row)
            rows = list(
                sess.execute(
                    select(s1_site_mappings_table)
                    .where(s1_site_mappings_table.c.site_id == clean_sid)
                    .order_by(
                        s1_site_mappings_table.c.locked.desc(),
                        s1_site_mappings_table.c.updated_at.desc(),
                    )
                )
                .mappings()
                .all()
            )
        if not rows:
            return None
        if clean_inst and clean_inst != "primary":
            # Do not leak another instance's non-unique site_id unless only one exists
            if len(rows) > 1:
                return None
        return self._row_to_s1_site_mapping(rows[0])

    def _upsert_s1_site_mapping_in_sess(
        self,
        sess: Session,
        entry: Mapping[str, Any],
        *,
        now: float,
    ) -> dict[str, Any] | None:
        clean_sid = str(entry.get("site_id") or "").strip()[:128]
        if not clean_sid:
            return None
        clean_inst = str(entry.get("instance_id") or "primary").strip()[:128] or "primary"
        clean_name = str(entry.get("site_name") or "").strip()[:256]
        if clean_name == clean_sid:
            clean_name = ""
        clean_tenant = str(entry.get("tenant_id") or "").strip()[:256]
        clean_acc_id = str(entry.get("account_id") or "").strip()[:128]
        clean_acc_name = str(entry.get("account_name") or "").strip()[:256]
        clean_tier = str(entry.get("tier") or "").strip()[:64]
        clean_code = str(entry.get("site_code") or "").strip()[:128]
        clean_src = str(entry.get("source") or "auto").strip()[:64] or "auto"
        raw_conf = entry.get("confidence", 0.0)
        try:
            conf = max(0.0, min(1.0, float(raw_conf)))
        except (TypeError, ValueError):
            conf = 0.0
        in_locked = bool(entry.get("locked", False))
        raw_ev = entry.get("evidence")
        clean_ev_raw = redact_sensitive_data(dict(raw_ev) if isinstance(raw_ev, Mapping) else {})
        clean_ev = dict(clean_ev_raw) if isinstance(clean_ev_raw, Mapping) else {}
        ev_json = _json_dumps_safe(clean_ev)

        existing = sess.execute(
            select(s1_site_mappings_table).where(
                and_(
                    s1_site_mappings_table.c.instance_id == clean_inst,
                    s1_site_mappings_table.c.site_id == clean_sid,
                )
            )
        ).mappings().first()

        if existing is None:
            values = {
                "instance_id": clean_inst,
                "site_id": clean_sid,
                "site_name": clean_name,
                "tenant_id": clean_tenant,
                "account_id": clean_acc_id,
                "account_name": clean_acc_name,
                "tier": clean_tier,
                "site_code": clean_code,
                "source": clean_src,
                "confidence": conf,
                "evidence_json": ev_json,
                "locked": in_locked,
                "first_seen_at": now,
                "last_seen_at": now,
                "updated_at": now,
            }
            res = cast(
                CursorResult[Any],
                sess.execute(insert(s1_site_mappings_table).values(**values)),
            )
            row_id = int(res.inserted_primary_key[0]) if res.inserted_primary_key else 0
            return self._row_to_s1_site_mapping({"id": row_id, **values})

        ex_dict = self._row_to_s1_site_mapping(existing)
        ex_locked = bool(ex_dict["locked"])
        allow_unlock = bool(entry.get("unlock"))
        ex_rank = self._S1_SITE_MAP_SOURCE_RANK.get(ex_dict["source"], 40)
        in_rank = self._S1_SITE_MAP_SOURCE_RANK.get(clean_src, 40)

        if ex_locked and not in_locked and not allow_unlock:
            # Preserve manually pinned values; only backfill missing secondary fields
            updates: dict[str, Any] = {
                "last_seen_at": now,
            }
            if not ex_dict["account_id"] and clean_acc_id:
                updates["account_id"] = clean_acc_id
            if not ex_dict["account_name"] and clean_acc_name:
                updates["account_name"] = clean_acc_name
            if not ex_dict["site_name"] and clean_name:
                updates["site_name"] = clean_name
            sess.execute(
                update(s1_site_mappings_table)
                .where(s1_site_mappings_table.c.id == ex_dict["id"])
                .values(**updates)
            )
            merged = {**ex_dict, **updates}
            return merged

        if in_locked:
            # Explicit manual override/pin
            next_name = clean_name if clean_name or entry.get("clear_empty") else ex_dict["site_name"]
            next_tenant = clean_tenant if clean_tenant or entry.get("clear_empty") else ex_dict["tenant_id"]
            next_tier = clean_tier or ex_dict["tier"]
            next_code = clean_code or ex_dict["site_code"]
            next_acc_id = clean_acc_id or ex_dict["account_id"]
            next_acc_name = clean_acc_name or ex_dict["account_name"]
            next_src = clean_src
            next_conf = conf or 1.0
            next_ev_json = ev_json if clean_ev else existing["evidence_json"]
            next_locked = False if allow_unlock else True
        else:
            stronger = (in_rank > ex_rank) or (in_rank == ex_rank and conf >= ex_dict["confidence"])
            next_name = (
                clean_name
                if clean_name and (not ex_dict["site_name"] or stronger)
                else ex_dict["site_name"]
            )
            next_tenant = (
                clean_tenant
                if clean_tenant and (not ex_dict["tenant_id"] or stronger)
                else ex_dict["tenant_id"]
            )
            next_tier = clean_tier if clean_tier and (not ex_dict["tier"] or stronger) else ex_dict["tier"]
            next_code = clean_code if clean_code and (not ex_dict["site_code"] or stronger) else ex_dict["site_code"]
            next_acc_id = clean_acc_id or ex_dict["account_id"]
            next_acc_name = clean_acc_name or ex_dict["account_name"]
            if stronger and (clean_name or clean_tenant):
                next_src = clean_src
                next_conf = conf
                merged_ev = dict(ex_dict["evidence"])
                merged_ev.update(clean_ev)
                next_ev_json = _json_dumps_safe(merged_ev)
            else:
                next_src = ex_dict["source"]
                next_conf = max(ex_dict["confidence"], conf) if (clean_name or clean_tenant) else ex_dict["confidence"]
                merged_ev = dict(ex_dict["evidence"])
                merged_ev.update(clean_ev)
                next_ev_json = _json_dumps_safe(merged_ev)
            next_locked = False if allow_unlock else ex_locked

        updates = {
            "site_name": next_name,
            "tenant_id": next_tenant,
            "account_id": next_acc_id,
            "account_name": next_acc_name,
            "tier": next_tier,
            "site_code": next_code,
            "source": next_src,
            "confidence": next_conf,
            "evidence_json": next_ev_json,
            "locked": next_locked,
            "last_seen_at": now,
            "updated_at": now,
        }
        sess.execute(
            update(s1_site_mappings_table)
            .where(s1_site_mappings_table.c.id == ex_dict["id"])
            .values(**updates)
        )
        return self._row_to_s1_site_mapping(
            {
                "id": ex_dict["id"],
                "instance_id": clean_inst,
                "site_id": clean_sid,
                "first_seen_at": ex_dict["first_seen_at"],
                **updates,
            }
        )

    def upsert_s1_site_mapping(
        self,
        *,
        site_id: str,
        instance_id: str = "primary",
        site_name: str = "",
        tenant_id: str = "",
        account_id: str = "",
        account_name: str = "",
        tier: str = "",
        site_code: str = "",
        source: str = "auto",
        confidence: float = 0.0,
        evidence: Mapping[str, Any] | None = None,
        locked: bool = False,
        unlock: bool = False,
        clear_empty: bool = False,
    ) -> dict[str, Any] | None:
        """Insert or merge-update a SentinelOne site/tenant mapping in the DB."""
        self._ensure_ready()
        now = time.time()
        entry = {
            "site_id": site_id,
            "instance_id": instance_id,
            "site_name": site_name,
            "tenant_id": tenant_id,
            "account_id": account_id,
            "account_name": account_name,
            "tier": tier,
            "site_code": site_code,
            "source": source,
            "confidence": confidence,
            "evidence": dict(evidence) if isinstance(evidence, Mapping) else {},
            "locked": locked,
            "unlock": unlock,
            "clear_empty": clear_empty,
        }

        def _tx(sess: Session) -> dict[str, Any] | None:
            return self._upsert_s1_site_mapping_in_sess(sess, entry, now=now)

        return self._run_write_tx(_tx)

    def upsert_s1_site_mappings_batch(
        self,
        entries: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        """Batch-upsert SentinelOne site/tenant mappings in a single transaction."""
        if not entries:
            return []
        self._ensure_ready()
        now = time.time()

        def _tx(sess: Session) -> list[dict[str, Any]]:
            saved: list[dict[str, Any]] = []
            for entry in entries:
                if not isinstance(entry, Mapping):
                    continue
                res = self._upsert_s1_site_mapping_in_sess(sess, entry, now=now)
                if res is not None:
                    saved.append(res)
            return saved

        return self._run_write_tx(_tx)

    def delete_s1_site_mapping(
        self,
        site_id: str,
        *,
        instance_id: str | None = None,
    ) -> bool:
        """Delete a persisted SentinelOne site mapping by ``site_id`` (and optional ``instance_id``)."""
        clean_sid = str(site_id or "").strip()
        if not clean_sid:
            return False
        self._ensure_ready()
        clean_inst = str(instance_id or "").strip()

        def _tx(sess: Session) -> bool:
            cond = (
                and_(
                    s1_site_mappings_table.c.instance_id == clean_inst,
                    s1_site_mappings_table.c.site_id == clean_sid,
                )
                if clean_inst
                else (s1_site_mappings_table.c.site_id == clean_sid)
            )
            res = cast(
                CursorResult[Any],
                sess.execute(delete(s1_site_mappings_table).where(cond)),
            )
            return int(res.rowcount or 0) > 0

        return self._run_write_tx(_tx)

    @staticmethod
    def _row_to_rf_user_mapping(row: Mapping[Any, Any]) -> dict[str, Any]:
        return {
            "id": int(row.get("id") or 0),
            "analyst_id": str(row.get("analyst_id") or ""),
            "instance_id": str(row.get("instance_id") or "primary"),
            "rf_user_id": str(row.get("rf_user_id") or ""),
            "rf_username": str(row.get("rf_username") or ""),
            "rf_email": str(row.get("rf_email") or ""),
            "rf_display_name": str(row.get("rf_display_name") or ""),
            "source": str(row.get("source") or "auto"),
            "confidence": float(row.get("confidence") or 0.0),
            "locked": bool(row.get("locked", False)),
            "created_at": float(row.get("created_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
        }

    def list_rf_user_mappings(
        self,
        *,
        instance_id: str | None = None,
        analyst_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List persisted Recorded Future user-to-analyst mappings."""
        self._ensure_ready()
        stmt = select(rf_user_mappings_table)
        clean_inst = str(instance_id or "").strip()
        if clean_inst:
            stmt = stmt.where(rf_user_mappings_table.c.instance_id == clean_inst)
        clean_analyst = normalize_analyst_id(analyst_id or "") if analyst_id else ""
        if clean_analyst:
            stmt = stmt.where(rf_user_mappings_table.c.analyst_id == clean_analyst)
        stmt = stmt.order_by(
            rf_user_mappings_table.c.analyst_id.asc(),
            rf_user_mappings_table.c.instance_id.asc(),
        )
        with self.session() as sess:
            rows = list(sess.execute(stmt).mappings().all())
        return [self._row_to_rf_user_mapping(r) for r in rows]

    def get_rf_user_mapping(
        self,
        analyst_id: str,
        *,
        instance_id: str = "primary",
    ) -> dict[str, Any] | None:
        """Return persisted Recorded Future mapping for an analyst (with primary fallback)."""
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            return None
        clean_inst = str(instance_id or "").strip() or "primary"
        self._ensure_ready()
        with self.session() as sess:
            row = sess.execute(
                select(rf_user_mappings_table).where(
                    and_(
                        rf_user_mappings_table.c.analyst_id == clean_id,
                        rf_user_mappings_table.c.instance_id == clean_inst,
                    )
                )
            ).mappings().first()
            if row is not None:
                return self._row_to_rf_user_mapping(row)
            if clean_inst != "primary":
                primary_row = sess.execute(
                    select(rf_user_mappings_table).where(
                        and_(
                            rf_user_mappings_table.c.analyst_id == clean_id,
                            rf_user_mappings_table.c.instance_id == "primary",
                        )
                    )
                ).mappings().first()
                if primary_row is not None:
                    return self._row_to_rf_user_mapping(primary_row)
        return None

    def resolve_rf_user_for_analyst(
        self,
        analyst_id: str,
        *,
        instance_id: str = "primary",
    ) -> str:
        """Return preferred Recorded Future assignee identifier for ``analyst_id``."""
        mapping = self.get_rf_user_mapping(analyst_id, instance_id=instance_id)
        if mapping:
            for val in (
                mapping.get("rf_user_id"),
                mapping.get("rf_email"),
                mapping.get("rf_username"),
                mapping.get("rf_display_name"),
            ):
                cleaned = str(val or "").strip()
                if cleaned:
                    return cleaned
        prof = self.get_user_profile(analyst_id)
        if prof:
            cleaned = str(prof.get("rf_user") or "").strip()
            if cleaned:
                return cleaned
        return ""

    def upsert_rf_user_mapping(
        self,
        analyst_id: str,
        *,
        instance_id: str = "primary",
        rf_user_id: str = "",
        rf_username: str = "",
        rf_email: str = "",
        rf_display_name: str = "",
        source: str = "manual",
        confidence: float = 1.0,
        locked: bool = True,
        respect_locked: bool = False,
    ) -> dict[str, Any]:
        """Insert or update a Recorded Future user mapping for an analyst."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            raise ValueError("analyst_id is required.")
        clean_inst = str(instance_id or "").strip() or "primary"
        clean_rf_id = str(rf_user_id or "").strip()[:256]
        clean_rf_user = str(rf_username or "").strip()[:256]
        clean_rf_email = str(rf_email or "").strip()[:256]
        clean_rf_disp = str(rf_display_name or "").strip()[:256]
        if not (clean_rf_id or clean_rf_user or clean_rf_email or clean_rf_disp):
            raise ValueError("At least one Recorded Future user identifier is required.")
        now = time.time()
        preferred = clean_rf_id or clean_rf_email or clean_rf_user or clean_rf_disp

        def _tx(sess: Session) -> dict[str, Any]:
            existing = sess.execute(
                select(rf_user_mappings_table).where(
                    and_(
                        rf_user_mappings_table.c.analyst_id == clean_id,
                        rf_user_mappings_table.c.instance_id == clean_inst,
                    )
                )
            ).mappings().first()
            if existing is not None:
                if respect_locked and bool(existing.get("locked", False)):
                    return self._row_to_rf_user_mapping(existing)
                sess.execute(
                    update(rf_user_mappings_table)
                    .where(rf_user_mappings_table.c.id == existing["id"])
                    .values(
                        rf_user_id=clean_rf_id,
                        rf_username=clean_rf_user,
                        rf_email=clean_rf_email,
                        rf_display_name=clean_rf_disp,
                        source=str(source or "manual").strip()[:64] or "manual",
                        confidence=float(confidence or 0.0),
                        locked=bool(locked),
                        updated_at=now,
                    )
                )
                row_id = existing["id"]
            else:
                res = cast(
                    CursorResult[Any],
                    sess.execute(
                        insert(rf_user_mappings_table).values(
                            analyst_id=clean_id,
                            instance_id=clean_inst,
                            rf_user_id=clean_rf_id,
                            rf_username=clean_rf_user,
                            rf_email=clean_rf_email,
                            rf_display_name=clean_rf_disp,
                            source=str(source or "manual").strip()[:64] or "manual",
                            confidence=float(confidence or 0.0),
                            locked=bool(locked),
                            created_at=now,
                            updated_at=now,
                        )
                    ),
                )
                row_id = int(res.inserted_primary_key[0]) if res.inserted_primary_key else 0

            if clean_inst == "primary":
                sess.execute(
                    update(user_profiles_table)
                    .where(user_profiles_table.c.analyst_id == clean_id)
                    .values(rf_user=preferred[:255], updated_at=now)
                )

            out_row = sess.execute(
                select(rf_user_mappings_table).where(
                    rf_user_mappings_table.c.id == row_id
                    if row_id
                    else and_(
                        rf_user_mappings_table.c.analyst_id == clean_id,
                        rf_user_mappings_table.c.instance_id == clean_inst,
                    )
                )
            ).mappings().first()
            assert out_row is not None
            return self._row_to_rf_user_mapping(out_row)

        return self._run_write_tx(_tx)

    def delete_rf_user_mapping(
        self,
        analyst_id: str,
        *,
        instance_id: str = "primary",
    ) -> bool:
        """Delete a Recorded Future user mapping for an analyst."""
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            return False
        clean_inst = str(instance_id or "").strip() or "primary"
        self._ensure_ready()
        now = time.time()

        def _tx(sess: Session) -> bool:
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(rf_user_mappings_table).where(
                        and_(
                            rf_user_mappings_table.c.analyst_id == clean_id,
                            rf_user_mappings_table.c.instance_id == clean_inst,
                        )
                    )
                ),
            )
            if clean_inst == "primary":
                sess.execute(
                    update(user_profiles_table)
                    .where(user_profiles_table.c.analyst_id == clean_id)
                    .values(rf_user="", updated_at=now)
                )
            return int(res.rowcount or 0) > 0

        return self._run_write_tx(_tx)

    def upsert_ioc_sighting(
        self,
        *,
        indicator: str,
        indicator_type: str = "",
        source: str = "",
        event_key: str = "",
        context: Mapping[str, Any] | None = None,
        seen_at: float | None = None,
    ) -> dict[str, Any]:
        """Record or increment an extracted IOC/CVE sighting (case-normalized)."""
        self._ensure_ready()
        raw_ind = str(indicator or "").strip()
        norm_ind = raw_ind.lower()
        if not norm_ind:
            return {}
        clean_type = str(indicator_type or "").strip().lower() or "ioc"
        clean_src = str(source or "").strip() or "unknown"
        clean_ev = str(event_key or "").strip() or ""
        ts = float(seen_at) if seen_at is not None else time.time()

        redacted_ctx_raw = redact_sensitive_data(dict(context) if context else {})
        redacted_ctx: dict[str, Any] = (
            dict(redacted_ctx_raw) if isinstance(redacted_ctx_raw, Mapping) else {}
        )
        ctx_json = _json_dumps_safe(redacted_ctx)

        def _tx(sess: Session) -> tuple[int, float, float]:
            ins_factory = _dialect_insert(self._dialect, ioc_sightings_table)
            if ins_factory is not None:
                min_fn, max_fn = (
                    (func.least, func.greatest)
                    if self._dialect == "postgres"
                    else (func.min, func.max)
                )
                stmt = ins_factory.values(
                    indicator_norm=norm_ind,
                    indicator_raw=raw_ind,
                    indicator_type=clean_type,
                    source=clean_src,
                    event_key=clean_ev,
                    sighting_count=1,
                    first_seen_at=ts,
                    last_seen_at=ts,
                    context_json=ctx_json,
                )
                set_vals: dict[str, Any] = {
                    "indicator_raw": stmt.excluded.indicator_raw,
                    "indicator_type": stmt.excluded.indicator_type,
                    "sighting_count": ioc_sightings_table.c.sighting_count + 1,
                    "first_seen_at": min_fn(
                        func.coalesce(ioc_sightings_table.c.first_seen_at, ts),
                        stmt.excluded.first_seen_at,
                    ),
                    "last_seen_at": max_fn(
                        func.coalesce(ioc_sightings_table.c.last_seen_at, ts),
                        stmt.excluded.last_seen_at,
                    ),
                }
                if redacted_ctx:
                    set_vals["context_json"] = stmt.excluded.context_json
                res_row = sess.execute(
                    stmt.on_conflict_do_update(
                        index_elements=["indicator_norm", "source", "event_key"],
                        set_=set_vals,
                    ).returning(
                        ioc_sightings_table.c.sighting_count,
                        ioc_sightings_table.c.first_seen_at,
                        ioc_sightings_table.c.last_seen_at,
                    )
                ).one()
                return (
                    int(res_row[0] or 1),
                    _parse_timestamp_epoch(res_row[1], fallback=ts),
                    _parse_timestamp_epoch(res_row[2], fallback=ts),
                )

            existing = sess.execute(
                select(ioc_sightings_table).where(
                    and_(
                        ioc_sightings_table.c.indicator_norm == norm_ind,
                        ioc_sightings_table.c.source == clean_src,
                        ioc_sightings_table.c.event_key == clean_ev,
                    )
                )
            ).mappings().first()
            if existing is None:
                sess.execute(
                    insert(ioc_sightings_table).values(
                        indicator_norm=norm_ind,
                        indicator_raw=raw_ind,
                        indicator_type=clean_type,
                        source=clean_src,
                        event_key=clean_ev,
                        sighting_count=1,
                        first_seen_at=ts,
                        last_seen_at=ts,
                        context_json=ctx_json,
                    )
                )
                return 1, ts, ts
            next_count = int(existing["sighting_count"] or 0) + 1
            f_seen = min(_parse_timestamp_epoch(existing["first_seen_at"], fallback=ts), ts)
            l_seen = max(_parse_timestamp_epoch(existing["last_seen_at"], fallback=ts), ts)
            sess.execute(
                update(ioc_sightings_table)
                .where(ioc_sightings_table.c.id == existing["id"])
                .values(
                    indicator_raw=raw_ind,
                    indicator_type=clean_type,
                    sighting_count=next_count,
                    first_seen_at=f_seen,
                    last_seen_at=l_seen,
                    context_json=ctx_json if redacted_ctx else existing["context_json"],
                )
            )
            return next_count, f_seen, l_seen

        count, first_seen, last_seen = self._run_write_tx(_tx)
        return {
            "indicator": raw_ind,
            "indicator_norm": norm_ind,
            "indicator_type": clean_type,
            "source": clean_src,
            "event_key": clean_ev,
            "sighting_count": count,
            "count": count,
            "first_seen_at": first_seen,
            "last_seen_at": last_seen,
            "context": redacted_ctx,
        }

    def lookup_ioc_sightings(
        self,
        indicator: str,
        *,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Case-insensitive lookup of IOC/CVE sightings."""
        clean_ind = (indicator or "").strip().lower()
        if not clean_ind:
            return []
        eff_limit = max(1, min(int(limit), 500))
        self._ensure_ready()

        with self.session() as sess:
            rows = sess.execute(
                select(ioc_sightings_table)
                .where(ioc_sightings_table.c.indicator_norm == clean_ind)
                .order_by(ioc_sightings_table.c.last_seen_at.desc())
                .limit(eff_limit)
            ).mappings().all()

        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                ctx = json.loads(row.get("context_json") or "{}")
            except ValueError:
                ctx = {}
            cnt = int(row.get("sighting_count") or 1)
            results.append(
                {
                    "indicator": row["indicator_raw"],
                    "indicator_norm": row["indicator_norm"],
                    "indicator_type": row["indicator_type"],
                    "source": row["source"],
                    "event_key": row["event_key"],
                    "sighting_count": cnt,
                    "count": cnt,
                    "first_seen_at": float(row["first_seen_at"]),
                    "last_seen_at": float(row["last_seen_at"]),
                    "context": ctx if isinstance(ctx, dict) else {},
                }
            )
        return results

    # ------------------------------------------------------------------
    # Unique Events & Event AI Panels
    # ------------------------------------------------------------------

    @staticmethod
    def _sanitize_event_payload(event_dict: Mapping[str, Any]) -> dict[str, Any]:
        redacted_raw = redact_sensitive_data(dict(event_dict))
        return dict(redacted_raw) if isinstance(redacted_raw, Mapping) else {}

    def upsert_unique_event(
        self,
        event_dict: Mapping[str, Any],
        *,
        updated_at: float | None = None,
    ) -> bool:
        """Upsert a ``UniqueEvent`` dictionary. Returns ``True`` if newly inserted."""
        self._ensure_ready()
        clean = self._sanitize_event_payload(event_dict)
        ev_key = str(clean.get("event_key") or "").strip()
        if not ev_key:
            return False
        now = float(updated_at) if updated_at is not None else time.time()
        meta_raw = clean.get("metadata")
        meta = dict(meta_raw) if isinstance(meta_raw, Mapping) else {}
        meta.pop("images", None)

        def _tx(sess: Session) -> bool:
            existing = sess.execute(
                select(unique_events_table.c.event_key).where(
                    unique_events_table.c.event_key == ev_key
                )
            ).first()
            values = {
                "source_kind": str(clean.get("source_kind") or "")[:64],
                "native_id": str(clean.get("native_id") or "")[:256],
                "scope": str(clean.get("scope") or "default")[:128],
                "title": str(clean.get("title") or ""),
                "severity": str(clean.get("severity") or "")[:64],
                "status": str(clean.get("status") or "")[:64],
                "event_timestamp": str(clean.get("timestamp") or "")[:64],
                "summary": str(clean.get("summary") or ""),
                "metadata_json": _json_dumps_safe(meta),
                "updated_at": now,
            }
            if existing is None:
                sess.execute(insert(unique_events_table).values(event_key=ev_key, **values))
                return True
            sess.execute(
                update(unique_events_table)
                .where(unique_events_table.c.event_key == ev_key)
                .values(**values)
            )
            return False

        is_new = self._run_write_tx(_tx)

        for ind_raw, ind_type in _dedupe_iocs(_extract_iocs_from_value(clean)):
            self.upsert_ioc_sighting(
                indicator=ind_raw,
                indicator_type=ind_type,
                source=str(clean.get("source_kind") or "event"),
                event_key=ev_key,
                seen_at=now,
            )
        return is_new

    def mark_events_seen_batch(self, events: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """Insert unseen events in batch; return newly inserted event dicts."""
        self._ensure_ready()
        if not events:
            return []
        now = time.time()

        def _tx(sess: Session) -> list[dict[str, Any]]:
            newly_seen: list[dict[str, Any]] = []
            seen_in_batch: set[str] = set()
            existing_keys = {
                str(r[0])
                for r in sess.execute(select(unique_events_table.c.event_key)).all()
            }
            for raw_ev in events:
                clean = self._sanitize_event_payload(raw_ev)
                ev_key = str(clean.get("event_key") or "").strip()
                if not ev_key or ev_key in seen_in_batch or ev_key in existing_keys:
                    continue
                seen_in_batch.add(ev_key)
                existing_keys.add(ev_key)
                meta_raw = clean.get("metadata")
                meta = dict(meta_raw) if isinstance(meta_raw, Mapping) else {}
                meta.pop("images", None)
                sess.execute(
                    insert(unique_events_table).values(
                        event_key=ev_key,
                        source_kind=str(clean.get("source_kind") or "")[:64],
                        native_id=str(clean.get("native_id") or "")[:256],
                        scope=str(clean.get("scope") or "default")[:128],
                        title=str(clean.get("title") or ""),
                        severity=str(clean.get("severity") or "")[:64],
                        status=str(clean.get("status") or "")[:64],
                        event_timestamp=str(clean.get("timestamp") or "")[:64],
                        summary=str(clean.get("summary") or ""),
                        metadata_json=_json_dumps_safe(meta),
                        updated_at=now,
                    )
                )
                newly_seen.append(clean)
            return newly_seen

        return self._run_write_tx(_tx)

    def add_event_panel(
        self,
        event_key: str,
        panel_dict: Mapping[str, Any],
        *,
        event_dict: Mapping[str, Any] | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Insert or update an Event AI panel entry (idempotent by ``entry_id``)."""
        self._ensure_ready()
        clean_key = str(event_key or "").strip()
        if not clean_key:
            raise ValueError("event_key must be non-empty.")
        if event_dict is not None:
            self.upsert_unique_event(event_dict)

        redacted_raw = redact_sensitive_data(dict(panel_dict))
        clean = dict(redacted_raw) if isinstance(redacted_raw, Mapping) else {}
        entry_id = str(clean.get("entry_id") or "").strip() or uuid.uuid4().hex[:16]
        panel_ts = str(clean.get("timestamp") or "").strip() or datetime.now(UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        created_at = _parse_timestamp_epoch(panel_ts, fallback=time.time())
        tool_calls = clean.get("tool_calls")
        blocked_actions = clean.get("blocked_actions")
        raw_thinking = clean.get("thinking_steps")
        thinking_steps = (
            [str(item) for item in raw_thinking if isinstance(item, str) and item.strip()]
            if isinstance(raw_thinking, list)
            else []
        )

        chat_id = str(clean.get("chat_id") or "").strip()[:128]
        chat_title = str(clean.get("chat_title") or "").strip()[:256]
        analyst_id = (
            str(clean.get("analyst_id") or "").strip() or str(self._config.analyst_id or "").strip()
        )[:128]
        clean_prof = self._effective_profile(profile_name)
        now_iso = _now_iso()

        row_values = {
            "profile_name": clean_prof,
            "event_key": clean_key,
            "run_id": str(clean.get("run_id") or "")[:128],
            "panel_timestamp": panel_ts[:64],
            "created_at": created_at,
            "mode": str(clean.get("mode") or "ask_only")[:64],
            "provider": str(clean.get("provider") or "")[:64],
            "model": str(clean.get("model") or "")[:128],
            "question": str(clean.get("question") or ""),
            "answer_markdown": str(clean.get("answer_markdown") or ""),
            "tool_calls_json": _json_dumps_safe(
                list(tool_calls) if isinstance(tool_calls, list) else []
            ),
            "blocked_actions_json": _json_dumps_safe(
                list(blocked_actions) if isinstance(blocked_actions, list) else []
            ),
            "thinking_json": _json_dumps_safe(thinking_steps),
            "status": str(clean.get("status") or "completed")[:64],
            "auto_triggered": bool(clean.get("auto_triggered", False)),
            "error": str(clean.get("error") or ""),
            "chat_id": chat_id,
            "chat_title": chat_title,
            "analyst_id": analyst_id,
        }
        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(event_ai_panels_table.c.entry_id).where(
                    event_ai_panels_table.c.entry_id == entry_id
                )
            ).first()
            if existing is None:
                # Ensure deterministic insertion ordering when multiple panels are
                # recorded within the same 1-second ISO timestamp window.
                same_sec_rows = sess.execute(
                    select(event_ai_panels_table.c.created_at)
                    .where(
                        and_(
                            event_ai_panels_table.c.profile_name == clean_prof,
                            event_ai_panels_table.c.event_key == clean_key,
                            event_ai_panels_table.c.created_at >= created_at,
                            event_ai_panels_table.c.created_at < created_at + 0.999,
                        )
                    )
                    .order_by(event_ai_panels_table.c.created_at.desc())
                    .limit(1)
                ).first()
                if same_sec_rows is not None and same_sec_rows[0] is not None:
                    row_values["created_at"] = min(
                        created_at + 0.999,
                        max(created_at, float(same_sec_rows[0]) + 1e-4),
                    )
                sess.execute(
                    insert(event_ai_panels_table).values(entry_id=entry_id, **row_values)
                )
            else:
                sess.execute(
                    update(event_ai_panels_table)
                    .where(
                        and_(
                            event_ai_panels_table.c.entry_id == entry_id,
                            event_ai_panels_table.c.profile_name == clean_prof,
                        )
                    )
                    .values(**row_values)
                )
            if chat_id:
                existing_chat = sess.execute(
                    select(queue_item_chats_table.c.chat_id).where(
                        and_(
                            queue_item_chats_table.c.profile_name == clean_prof,
                            queue_item_chats_table.c.event_key == clean_key,
                            queue_item_chats_table.c.chat_id == chat_id,
                        )
                    )
                ).first()
                eff_title = chat_title or (
                    "Main Triage Chat" if chat_id == "default" else f"Chat {chat_id[:8]}"
                )
                if existing_chat is None:
                    sess.execute(
                        insert(queue_item_chats_table).values(
                            profile_name=clean_prof,
                            chat_id=chat_id,
                            event_key=clean_key,
                            title=eff_title,
                            created_by=analyst_id,
                            created_at=now_iso,
                            updated_at=now_iso,
                        )
                    )
                else:
                    chat_upd: dict[str, Any] = {"updated_at": now_iso}
                    if chat_title:
                        chat_upd["title"] = chat_title
                    sess.execute(
                        update(queue_item_chats_table)
                        .where(
                            and_(
                                queue_item_chats_table.c.profile_name == clean_prof,
                                queue_item_chats_table.c.event_key == clean_key,
                                queue_item_chats_table.c.chat_id == chat_id,
                            )
                        )
                        .values(**chat_upd)
                    )

        self._run_write_tx(_tx)
        return {
            "entry_id": entry_id,
            "run_id": row_values["run_id"],
            "timestamp": panel_ts,
            "mode": row_values["mode"],
            "provider": row_values["provider"],
            "model": row_values["model"],
            "question": row_values["question"],
            "answer_markdown": row_values["answer_markdown"],
            "tool_calls": list(tool_calls) if isinstance(tool_calls, list) else [],
            "blocked_actions": list(blocked_actions) if isinstance(blocked_actions, list) else [],
            "thinking_steps": thinking_steps,
            "status": row_values["status"],
            "auto_triggered": row_values["auto_triggered"],
            "error": row_values["error"],
            "chat_id": chat_id,
            "chat_title": chat_title,
            "analyst_id": analyst_id,
        }

    @staticmethod
    def _row_to_event_panel(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            tcs = json.loads(row.get("tool_calls_json") or "[]")
        except ValueError:
            tcs = []
        try:
            blks = json.loads(row.get("blocked_actions_json") or "[]")
        except ValueError:
            blks = []
        th_steps = _parse_json_list_safe(row.get("thinking_json") or "[]")
        return {
            "entry_id": row["entry_id"],
            "run_id": row["run_id"],
            "timestamp": row["panel_timestamp"],
            "mode": row["mode"],
            "provider": row["provider"],
            "model": row["model"],
            "question": row["question"],
            "answer_markdown": row["answer_markdown"],
            "tool_calls": tcs if isinstance(tcs, list) else [],
            "blocked_actions": blks if isinstance(blks, list) else [],
            "thinking_steps": [str(item) for item in th_steps if isinstance(item, str) and item.strip()],
            "status": row["status"],
            "auto_triggered": bool(row["auto_triggered"]),
            "error": row["error"],
            "chat_id": str(row.get("chat_id") or ""),
            "chat_title": str(row.get("chat_title") or ""),
            "analyst_id": str(row.get("analyst_id") or ""),
        }

    def get_event_panels_map(
        self,
        event_keys: Sequence[str],
        *,
        chat_id: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Batch-fetch persisted Event AI panels keyed by ``event_key`` in one session."""
        clean_keys = list(dict.fromkeys(str(k or "").strip() for k in event_keys if str(k or "").strip()))
        out: dict[str, list[dict[str, Any]]] = {k: [] for k in clean_keys}
        if not clean_keys:
            return out
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        all_rows: list[Mapping[Any, Any]] = []
        with self.session() as sess:
            for start in range(0, len(clean_keys), 400):
                chunk = clean_keys[start : start + 400]
                stmt = select(event_ai_panels_table).where(
                    and_(
                        event_ai_panels_table.c.profile_name == clean_prof,
                        event_ai_panels_table.c.event_key.in_(chunk),
                    )
                )
                if chat_id is not None:
                    clean_cid = str(chat_id or "").strip()
                    if clean_cid in ("", "default"):
                        stmt = stmt.where(
                            or_(
                                event_ai_panels_table.c.chat_id == "",
                                event_ai_panels_table.c.chat_id == "default",
                            )
                        )
                    else:
                        stmt = stmt.where(event_ai_panels_table.c.chat_id == clean_cid)
                stmt = stmt.order_by(
                    event_ai_panels_table.c.created_at.asc(),
                    event_ai_panels_table.c.entry_id.asc(),
                )
                all_rows.extend(sess.execute(stmt).mappings().all())
        for row in all_rows:
            ek = str(row.get("event_key") or "").strip()
            if ek in out:
                out[ek].append(self._row_to_event_panel(row))
        return out

    def get_event_panels(
        self,
        event_key: str,
        *,
        chat_id: str | None = None,
        profile_name: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return persisted Event AI panels for ``event_key`` (optionally scoped to ``chat_id``)."""
        clean_key = str(event_key or "").strip()
        if not clean_key:
            return []
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        stmt = select(event_ai_panels_table).where(
            and_(
                event_ai_panels_table.c.profile_name == clean_prof,
                event_ai_panels_table.c.event_key == clean_key,
            )
        )
        if chat_id is not None:
            clean_cid = str(chat_id or "").strip()
            if clean_cid in ("", "default"):
                stmt = stmt.where(
                    or_(
                        event_ai_panels_table.c.chat_id == "",
                        event_ai_panels_table.c.chat_id == "default",
                    )
                )
            else:
                stmt = stmt.where(event_ai_panels_table.c.chat_id == clean_cid)
        stmt = stmt.order_by(
            event_ai_panels_table.c.created_at.asc(),
            event_ai_panels_table.c.entry_id.asc(),
        )
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_event_panel(row) for row in rows]

    def list_queue_item_chats(
        self,
        event_key: str,
        *,
        profile_name: str | None = None,
    ) -> list[dict[str, Any]]:
        """List unified team chats attached to a queue item ``event_key``."""
        clean_key = str(event_key or "").strip()
        if not clean_key:
            return []
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            chat_rows = list(
                sess.execute(
                    select(queue_item_chats_table)
                    .where(
                        and_(
                            queue_item_chats_table.c.profile_name == clean_prof,
                            queue_item_chats_table.c.event_key == clean_key,
                        )
                    )
                    .order_by(
                        queue_item_chats_table.c.created_at.asc(),
                        queue_item_chats_table.c.chat_id.asc(),
                    )
                )
                .mappings()
                .all()
            )
            panel_rows = list(
                sess.execute(
                    select(
                        event_ai_panels_table.c.chat_id,
                        event_ai_panels_table.c.chat_title,
                        event_ai_panels_table.c.analyst_id,
                        event_ai_panels_table.c.panel_timestamp,
                    ).where(
                        and_(
                            event_ai_panels_table.c.profile_name == clean_prof,
                            event_ai_panels_table.c.event_key == clean_key,
                        )
                    )
                )
                .mappings()
                .all()
            )

        counts_by_cid: dict[str, int] = {}
        last_ts_by_cid: dict[str, str] = {}
        first_author_by_cid: dict[str, str] = {}
        inferred_title_by_cid: dict[str, str] = {}
        for pr in panel_rows:
            raw_cid = str(pr.get("chat_id") or "").strip()
            norm_cid = raw_cid if raw_cid else "default"
            counts_by_cid[norm_cid] = counts_by_cid.get(norm_cid, 0) + 1
            ts_str = str(pr.get("panel_timestamp") or "")
            if ts_str > last_ts_by_cid.get(norm_cid, ""):
                last_ts_by_cid[norm_cid] = ts_str
            if norm_cid not in first_author_by_cid and pr.get("analyst_id"):
                first_author_by_cid[norm_cid] = str(pr["analyst_id"])
            if norm_cid not in inferred_title_by_cid and pr.get("chat_title"):
                inferred_title_by_cid[norm_cid] = str(pr["chat_title"])

        out: list[dict[str, Any]] = []
        seen_cids: set[str] = set()
        for cr in chat_rows:
            cid = str(cr["chat_id"])
            seen_cids.add(cid)
            out.append(
                {
                    "chat_id": cid,
                    "event_key": str(cr["event_key"]),
                    "title": str(cr["title"] or "Main Triage Chat"),
                    "created_by": str(cr["created_by"] or ""),
                    "created_at": str(cr["created_at"] or ""),
                    "updated_at": str(cr["updated_at"] or last_ts_by_cid.get(cid, "")),
                    "panel_count": counts_by_cid.get(cid, 0),
                }
            )
        # Ensure legacy panels with empty chat_id or missing metadata rows appear as chat tabs
        for cid, cnt in counts_by_cid.items():
            if cid in seen_cids:
                continue
            default_title = "Main Triage Chat" if cid == "default" else (inferred_title_by_cid.get(cid) or f"Chat {cid[:8]}")
            item = {
                "chat_id": cid,
                "event_key": clean_key,
                "title": default_title,
                "created_by": first_author_by_cid.get(cid, ""),
                "created_at": "",
                "updated_at": last_ts_by_cid.get(cid, ""),
                "panel_count": cnt,
            }
            if cid == "default":
                out.insert(0, item)
            else:
                out.append(item)
        return out

    def create_queue_item_chat(
        self,
        event_key: str,
        *,
        chat_id: str | None = None,
        title: str = "",
        created_by: str = "",
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Create a named unified queue chat thread attached to ``event_key``."""
        clean_key = str(event_key or "").strip()
        if not clean_key:
            raise ValueError("event_key must be non-empty.")
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        clean_cid = (
            str(chat_id).strip()[:128]
            if chat_id is not None and str(chat_id).strip()
            else f"qchat-{uuid.uuid4().hex[:14]}"
        )
        eff_title = str(
            redact_sensitive_data(str(title or "").strip(), preserve_env_var_refs=True)
        )[:256]
        if not eff_title:
            existing_chats = self.list_queue_item_chats(clean_key, profile_name=clean_prof)
            eff_title = "Main Triage Chat" if len(existing_chats) == 0 else f"Chat #{len(existing_chats) + 1}"
        eff_actor = (
            str(redact_sensitive_data(str(created_by or self._config.analyst_id or "").strip()))[:128]
        )
        now_iso = _now_iso()
        row = {
            "chat_id": clean_cid,
            "event_key": clean_key,
            "title": eff_title,
            "created_by": eff_actor,
            "created_at": now_iso,
            "updated_at": now_iso,
        }

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(queue_item_chats_table.c.chat_id).where(
                    and_(
                        queue_item_chats_table.c.profile_name == clean_prof,
                        queue_item_chats_table.c.event_key == clean_key,
                        queue_item_chats_table.c.chat_id == clean_cid,
                    )
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(queue_item_chats_table).values(profile_name=clean_prof, **row)
                )
            else:
                sess.execute(
                    update(queue_item_chats_table)
                    .where(
                        and_(
                            queue_item_chats_table.c.profile_name == clean_prof,
                            queue_item_chats_table.c.event_key == clean_key,
                            queue_item_chats_table.c.chat_id == clean_cid,
                        )
                    )
                    .values(title=eff_title, updated_at=now_iso)
                )

        self._run_write_tx(_tx)
        return {**row, "panel_count": 0}

    def rename_queue_item_chat(
        self,
        chat_id: str,
        *,
        title: str,
        event_key: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Rename a unified queue item chat and sync child panel metadata."""
        clean_cid = str(chat_id or "").strip()
        clean_ev = str(event_key or "").strip() if event_key is not None else ""
        clean_title = str(
            redact_sensitive_data(str(title or "").strip(), preserve_env_var_refs=True)
        )[:256]
        if not clean_cid or not clean_title:
            return None
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        now_iso = _now_iso()

        def _tx(sess: Session) -> dict[str, Any] | None:
            lookup_stmt = select(queue_item_chats_table).where(
                and_(
                    queue_item_chats_table.c.profile_name == clean_prof,
                    queue_item_chats_table.c.chat_id == clean_cid,
                )
            )
            if clean_ev:
                lookup_stmt = lookup_stmt.where(
                    queue_item_chats_table.c.event_key == clean_ev
                )
            existing = sess.execute(lookup_stmt).mappings().first()
            if existing is None:
                return None
            target_ev = str(existing["event_key"])
            chat_match = and_(
                queue_item_chats_table.c.profile_name == clean_prof,
                queue_item_chats_table.c.event_key == target_ev,
                queue_item_chats_table.c.chat_id == clean_cid,
            )
            panel_match = (
                and_(
                    event_ai_panels_table.c.profile_name == clean_prof,
                    event_ai_panels_table.c.event_key == target_ev,
                    or_(
                        event_ai_panels_table.c.chat_id == "",
                        event_ai_panels_table.c.chat_id == "default",
                    ),
                )
                if clean_cid == "default"
                else and_(
                    event_ai_panels_table.c.profile_name == clean_prof,
                    event_ai_panels_table.c.event_key == target_ev,
                    event_ai_panels_table.c.chat_id == clean_cid,
                )
            )
            sess.execute(
                update(queue_item_chats_table)
                .where(chat_match)
                .values(title=clean_title, updated_at=now_iso)
            )
            sess.execute(
                update(event_ai_panels_table)
                .where(panel_match)
                .values(chat_title=clean_title)
            )
            updated = sess.execute(
                select(queue_item_chats_table).where(chat_match)
            ).mappings().one()
            cnt = sess.execute(
                select(func.count(event_ai_panels_table.c.entry_id)).where(panel_match)
            ).scalar()
            return {
                "chat_id": str(updated["chat_id"]),
                "event_key": str(updated["event_key"]),
                "title": str(updated["title"]),
                "created_by": str(updated["created_by"] or ""),
                "created_at": str(updated["created_at"] or ""),
                "updated_at": str(updated["updated_at"] or ""),
                "panel_count": int(cnt or 0),
            }

        return self._run_write_tx(_tx)

    def delete_queue_item_chat(
        self,
        chat_id: str,
        *,
        event_key: str | None = None,
        profile_name: str | None = None,
    ) -> bool:
        """Delete a unified queue item chat and its attached panels."""
        clean_cid = str(chat_id or "").strip()
        clean_ev = str(event_key or "").strip() if event_key is not None else ""
        if not clean_cid:
            return False
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)

        def _tx(sess: Session) -> bool:
            if clean_cid == "default" and clean_ev:
                res_p = cast(
                    CursorResult[Any],
                    sess.execute(
                        delete(event_ai_panels_table).where(
                            and_(
                                event_ai_panels_table.c.profile_name == clean_prof,
                                event_ai_panels_table.c.event_key == clean_ev,
                                or_(
                                    event_ai_panels_table.c.chat_id == "",
                                    event_ai_panels_table.c.chat_id == "default",
                                ),
                            )
                        )
                    ),
                )
                res_c = cast(
                    CursorResult[Any],
                    sess.execute(
                        delete(queue_item_chats_table).where(
                            and_(
                                queue_item_chats_table.c.profile_name == clean_prof,
                                queue_item_chats_table.c.event_key == clean_ev,
                                queue_item_chats_table.c.chat_id == "default",
                            )
                        )
                    ),
                )
                return bool((res_p.rowcount or 0) > 0 or (res_c.rowcount or 0) > 0)

            p_stmt = delete(event_ai_panels_table).where(
                and_(
                    event_ai_panels_table.c.profile_name == clean_prof,
                    event_ai_panels_table.c.chat_id == clean_cid,
                )
            )
            c_stmt = delete(queue_item_chats_table).where(
                and_(
                    queue_item_chats_table.c.profile_name == clean_prof,
                    queue_item_chats_table.c.chat_id == clean_cid,
                )
            )
            if clean_ev:
                p_stmt = p_stmt.where(event_ai_panels_table.c.event_key == clean_ev)
                c_stmt = c_stmt.where(queue_item_chats_table.c.event_key == clean_ev)
            res_p = cast(CursorResult[Any], sess.execute(p_stmt))
            res_c = cast(CursorResult[Any], sess.execute(c_stmt))
            return bool((res_p.rowcount or 0) > 0 or (res_c.rowcount or 0) > 0)

        return self._run_write_tx(_tx)

    def has_investigation(
        self,
        event_key: str,
        *,
        profile_name: str | None = None,
    ) -> bool:
        clean_key = str(event_key or "").strip()
        if not clean_key:
            return False
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            row = sess.execute(
                select(event_ai_panels_table.c.entry_id)
                .where(
                    and_(
                        event_ai_panels_table.c.profile_name == clean_prof,
                        event_ai_panels_table.c.event_key == clean_key,
                    )
                )
                .limit(1)
            ).first()
        return row is not None

    def query_investigated_keys(self, *, profile_name: str | None = None) -> list[str]:
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            rows = sess.execute(
                select(event_ai_panels_table.c.event_key)
                .where(event_ai_panels_table.c.profile_name == clean_prof)
                .distinct()
            ).all()
        return [str(r[0]) for r in rows if r[0]]

    def get_unique_event(self, event_key: str) -> dict[str, Any] | None:
        clean_key = str(event_key or "").strip()
        if not clean_key:
            return None
        self._ensure_ready()
        with self.session() as sess:
            row = sess.execute(
                select(unique_events_table).where(unique_events_table.c.event_key == clean_key)
            ).mappings().first()
        if row is None:
            return None
        return self._row_to_unique_event_dict(row)

    @staticmethod
    def _row_to_unique_event_dict(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            meta = json.loads(row.get("metadata_json") or "{}")
        except ValueError:
            meta = {}
        return {
            "event_key": row["event_key"],
            "source_kind": row["source_kind"],
            "native_id": row["native_id"],
            "scope": row["scope"],
            "title": row["title"],
            "severity": row["severity"],
            "status": row["status"],
            "timestamp": row["event_timestamp"],
            "summary": row["summary"],
            "metadata": meta if isinstance(meta, dict) else {},
        }

    def list_unique_events(
        self,
        *,
        investigated_only: bool = False,
        profile_name: str | None = None,
    ) -> list[dict[str, Any]]:
        self._ensure_ready()
        with self.session() as sess:
            if not investigated_only:
                rows = sess.execute(
                    select(unique_events_table).order_by(unique_events_table.c.updated_at.asc())
                ).mappings().all()
            else:
                investigated = set(self.query_investigated_keys(profile_name=profile_name))
                if not investigated:
                    return []
                rows = sess.execute(
                    select(unique_events_table)
                    .where(unique_events_table.c.event_key.in_(investigated))
                    .order_by(unique_events_table.c.updated_at.asc())
                ).mappings().all()
        return [self._row_to_unique_event_dict(r) for r in rows]

    def unmark_unique_event(self, event_key: str) -> bool:
        clean_key = str(event_key or "").strip()
        if not clean_key:
            return False
        self._ensure_ready()
        def _tx(sess: Session) -> bool:
            has_panels = sess.execute(
                select(event_ai_panels_table.c.entry_id)
                .where(event_ai_panels_table.c.event_key == clean_key)
                .limit(1)
            ).first()
            if has_panels is not None:
                return False
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(unique_events_table).where(unique_events_table.c.event_key == clean_key)
                ),
            )
            return bool(res.rowcount and res.rowcount > 0)

        return self._run_write_tx(_tx)

    def clear_events_and_panels(
        self,
        event_key: str | None = None,
        *,
        profile_name: str | None = None,
    ) -> None:
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)

        def _tx(sess: Session) -> None:
            if event_key is None:
                sess.execute(
                    delete(event_ai_panels_table).where(
                        event_ai_panels_table.c.profile_name == clean_prof
                    )
                )
                sess.execute(
                    delete(queue_item_chats_table).where(
                        queue_item_chats_table.c.profile_name == clean_prof
                    )
                )
                remaining_keys = select(event_ai_panels_table.c.event_key).distinct()
                sess.execute(
                    delete(unique_events_table).where(
                        ~unique_events_table.c.event_key.in_(remaining_keys)
                    )
                )
            else:
                clean_key = str(event_key).strip()
                sess.execute(
                    delete(event_ai_panels_table).where(
                        and_(
                            event_ai_panels_table.c.profile_name == clean_prof,
                            event_ai_panels_table.c.event_key == clean_key,
                        )
                    )
                )
                sess.execute(
                    delete(queue_item_chats_table).where(
                        and_(
                            queue_item_chats_table.c.profile_name == clean_prof,
                            queue_item_chats_table.c.event_key == clean_key,
                        )
                    )
                )
                other_panel = sess.execute(
                    select(event_ai_panels_table.c.entry_id)
                    .where(event_ai_panels_table.c.event_key == clean_key)
                    .limit(1)
                ).first()
                if other_panel is None:
                    sess.execute(
                        delete(unique_events_table).where(
                            unique_events_table.c.event_key == clean_key
                        )
                    )

        self._run_write_tx(_tx)

    # ------------------------------------------------------------------
    # Audit Log Persistence (Tagged with analyst_id & workstation_id)
    # ------------------------------------------------------------------

    def _prepare_audit_row(self, entry: AuditEntry) -> tuple[AuditEntry, dict[str, Any]]:
        entry_id = entry.entry_id.strip() if isinstance(entry.entry_id, str) else ""
        if not entry_id:
            entry_id = uuid.uuid4().hex[:16]

        timestamp = entry.timestamp.strip() if isinstance(entry.timestamp, str) else ""
        if not timestamp:
            timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        created_at = _parse_timestamp_epoch(timestamp, fallback=time.time())

        raw_payload = dict(entry.payload) if isinstance(entry.payload, Mapping) else {}
        redacted_payload_obj = redact_sensitive_data(raw_payload)
        redacted_payload: dict[str, Any] = (
            dict(redacted_payload_obj) if isinstance(redacted_payload_obj, Mapping) else {}
        )

        analyst_id = (
            getattr(entry, "analyst_id", "") or ""
        ).strip() or self._config.analyst_id
        workstation_id = (
            getattr(entry, "workstation_id", "") or ""
        ).strip() or self._config.workstation_id

        sanitized = AuditEntry(
            entry_id=entry_id,
            timestamp=timestamp,
            run_id=str(entry.run_id or ""),
            event_key=str(redact_sensitive_data(entry.event_key or "")),
            provider=str(redact_sensitive_data(entry.provider or "")),
            mode=str(entry.mode or ""),
            event_type=entry.event_type,
            tool_name=str(redact_sensitive_data(entry.tool_name or "")),
            allowed=entry.allowed,
            reason=str(redact_sensitive_data(entry.reason or "")),
            payload=redacted_payload,
            analyst_id=str(redact_sensitive_data(analyst_id)),
            workstation_id=str(redact_sensitive_data(workstation_id)),
        )
        row = {
            "entry_id": sanitized.entry_id,
            "profile_name": self._effective_profile(),
            "timestamp": sanitized.timestamp,
            "created_at": created_at,
            "run_id": sanitized.run_id[:128],
            "event_key": sanitized.event_key[:512],
            "provider": sanitized.provider[:64],
            "mode": sanitized.mode[:64],
            "event_type": sanitized.event_type[:64],
            "tool_name": sanitized.tool_name[:128],
            "allowed": sanitized.allowed,
            "reason": sanitized.reason,
            "payload_json": _json_dumps_safe(sanitized.payload),
            "ocsf_json": _json_dumps_safe(sanitized.to_ocsf()),
            "analyst_id": sanitized.analyst_id[:128],
            "workstation_id": sanitized.workstation_id[:128],
        }
        return sanitized, row

    def _insert_audit_rows(self, sess: Session, rows: Sequence[dict[str, Any]]) -> None:
        if not rows:
            return
        deduped = list({str(r["entry_id"]): r for r in rows}.values())
        ins_factory = _dialect_insert(self._dialect, audit_logs_table)
        if ins_factory is not None:
            chunk_sz = _upsert_chunk_size(16)
            for start in range(0, len(deduped), chunk_sz):
                chunk = deduped[start : start + chunk_sz]
                sess.execute(
                    ins_factory.values(chunk).on_conflict_do_nothing(
                        index_elements=["entry_id"]
                    )
                )
            return
        for row_vals in deduped:
            existing = sess.execute(
                select(audit_logs_table.c.entry_id).where(
                    audit_logs_table.c.entry_id == row_vals["entry_id"]
                )
            ).first()
            if existing is None:
                sess.execute(insert(audit_logs_table).values(**row_vals))

    def append_audit_entry(self, entry: AuditEntry) -> AuditEntry:
        """Redact sensitive values, tag analyst/workstation, and insert idempotently."""
        self._ensure_ready()
        sanitized, row = self._prepare_audit_row(entry)

        def _tx(sess: Session) -> None:
            self._insert_audit_rows(sess, [row])

        self._run_write_tx(_tx)
        return sanitized

    def append_audit_entries(self, entries: Sequence[AuditEntry]) -> list[AuditEntry]:
        """Redact and insert a batch of audit entries in a single transaction."""
        if not entries:
            return []
        self._ensure_ready()
        prepared = [self._prepare_audit_row(e) for e in entries]
        sanitized_list = [s for s, _ in prepared]
        rows = [r for _, r in prepared]

        def _tx(sess: Session) -> None:
            self._insert_audit_rows(sess, rows)

        self._run_write_tx(_tx)
        return sanitized_list

    def count_audit_entries(
        self,
        *,
        limit: int = 500,
        profile_name: str | None = None,
    ) -> int:
        """Return bounded count of audit rows without loading large JSON columns."""
        if limit <= 0:
            return 0
        self._ensure_ready()
        stmt = select(audit_logs_table.c.entry_id)
        if profile_name != "*":
            stmt = stmt.where(
                audit_logs_table.c.profile_name == self._effective_profile(profile_name)
            )
        subq = stmt.limit(int(limit)).subquery()
        with self.session() as sess:
            cnt = sess.execute(select(func.count()).select_from(subq)).scalar_one()
        return int(cnt or 0)

    def query_audit_entries(
        self,
        *,
        event_key: str | None = None,
        run_id: str | None = None,
        event_type: str | None = None,
        event_types: Sequence[str] | set[str] | frozenset[str] | None = None,
        exclude_event_types: Sequence[str] | set[str] | frozenset[str] | None = None,
        blocked_only: bool = False,
        limit: int = 500,
        profile_name: str | None = None,
    ) -> list[AuditEntry]:
        """Query persisted audit log entries with optional filters."""
        if limit <= 0:
            return []
        self._ensure_ready()

        stmt = select(audit_logs_table)
        if profile_name != "*":
            stmt = stmt.where(
                audit_logs_table.c.profile_name == self._effective_profile(profile_name)
            )
        if event_key is not None:
            stmt = stmt.where(audit_logs_table.c.event_key == event_key)
        if run_id is not None:
            stmt = stmt.where(audit_logs_table.c.run_id == run_id)
        if event_type is not None:
            stmt = stmt.where(audit_logs_table.c.event_type == event_type)
        if event_types is not None:
            inc = list(event_types)
            if not inc:
                return []
            stmt = stmt.where(audit_logs_table.c.event_type.in_(inc))
        if exclude_event_types is not None:
            exc = list(exclude_event_types)
            if exc:
                stmt = stmt.where(~audit_logs_table.c.event_type.in_(exc))
        if blocked_only:
            stmt = stmt.where(
                or_(
                    audit_logs_table.c.event_type == "blocked_action",
                    audit_logs_table.c.allowed.is_(False),
                )
            )
        stmt = stmt.order_by(
            audit_logs_table.c.created_at.desc(),
            audit_logs_table.c.entry_id.desc(),
        ).limit(int(limit))

        with self.session() as sess:
            rows = list(sess.execute(stmt).mappings().all())

        rows.reverse()
        entries: list[AuditEntry] = []
        for row in rows:
            ev_type_raw = str(row.get("event_type") or "")
            if ev_type_raw not in VALID_AUDIT_EVENT_TYPES:
                continue
            try:
                payload = json.loads(row.get("payload_json") or "{}")
            except ValueError:
                payload = {}
            entry = AuditEntry.from_dict(
                {
                    "entry_id": row["entry_id"],
                    "timestamp": row["timestamp"],
                    "run_id": row["run_id"],
                    "event_key": row["event_key"],
                    "provider": row["provider"],
                    "mode": row["mode"],
                    "event_type": ev_type_raw,
                    "tool_name": row["tool_name"],
                    "allowed": row["allowed"],
                    "reason": row["reason"],
                    "payload": payload if isinstance(payload, dict) else {},
                    "analyst_id": row.get("analyst_id") or "",
                    "workstation_id": row.get("workstation_id") or "",
                }
            )
            if entry is not None:
                entries.append(entry)
        return entries

    # ------------------------------------------------------------------
    # Workstation + Profile Scoped AI Policy & Workspace Layouts
    # ------------------------------------------------------------------

    ADMIN_POLICY_WORKSTATION_ID = "__admin__"

    def load_ai_policy(
        self,
        *,
        workstation_id: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Load AI policy dict, preferring the Admin DB source of record."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        ws = (workstation_id or self._config.workstation_id).strip() or "default-workstation"
        with self.session() as sess:
            row = None
            if workstation_id is None:
                row = sess.execute(
                    select(ai_policies_table.c.policy_json).where(
                        and_(
                            ai_policies_table.c.workstation_id == self.ADMIN_POLICY_WORKSTATION_ID,
                            ai_policies_table.c.profile_name == prof,
                        )
                    )
                ).first()
            if row is None or not row[0]:
                row = sess.execute(
                    select(ai_policies_table.c.policy_json).where(
                        and_(
                            ai_policies_table.c.workstation_id == ws,
                            ai_policies_table.c.profile_name == prof,
                        )
                    )
                ).first()
        if row is None or not row[0]:
            return None
        try:
            loaded = json.loads(row[0])
            return dict(loaded) if isinstance(loaded, Mapping) else None
        except ValueError:
            return None

    def load_ai_policy_meta(
        self,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Return metadata about the DB-stored AI policy source of record."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        with self.session() as sess:
            admin_row = sess.execute(
                select(ai_policies_table.c.updated_at).where(
                    and_(
                        ai_policies_table.c.workstation_id == self.ADMIN_POLICY_WORKSTATION_ID,
                        ai_policies_table.c.profile_name == prof,
                    )
                )
            ).first()
            if admin_row is not None:
                return {
                    "exists": True,
                    "scope": "admin_global",
                    "source_of_record": "database",
                    "profile_name": prof,
                    "updated_at": float(admin_row[0] or 0.0),
                }
            ws = self._config.workstation_id.strip() or "default-workstation"
            ws_row = sess.execute(
                select(ai_policies_table.c.updated_at).where(
                    and_(
                        ai_policies_table.c.workstation_id == ws,
                        ai_policies_table.c.profile_name == prof,
                    )
                )
            ).first()
            if ws_row is not None:
                return {
                    "exists": True,
                    "scope": "workstation",
                    "source_of_record": "database",
                    "profile_name": prof,
                    "updated_at": float(ws_row[0] or 0.0),
                }
        return {
            "exists": False,
            "scope": "default",
            "source_of_record": "default",
            "profile_name": prof,
            "updated_at": 0.0,
        }

    def save_ai_policy(
        self,
        policy_dict: Mapping[str, Any],
        *,
        workstation_id: str | None = None,
        profile_name: str | None = None,
    ) -> None:
        """Persist AI policy dict scoped to ``(workstation_id, profile_name)``."""
        self._ensure_ready()
        ws = (workstation_id or self._config.workstation_id).strip() or "default-workstation"
        prof = (profile_name or self._config.profile_name).strip() or "default"
        redacted_raw = redact_sensitive_data(dict(policy_dict))
        clean = dict(redacted_raw) if isinstance(redacted_raw, Mapping) else {}
        policy_json = _json_dumps_safe(clean)
        now = time.time()

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(ai_policies_table.c.id).where(
                    and_(
                        ai_policies_table.c.workstation_id == ws,
                        ai_policies_table.c.profile_name == prof,
                    )
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(ai_policies_table).values(
                        workstation_id=ws,
                        profile_name=prof,
                        policy_json=policy_json,
                        updated_at=now,
                    )
                )
            else:
                sess.execute(
                    update(ai_policies_table)
                    .where(ai_policies_table.c.id == existing[0])
                    .values(policy_json=policy_json, updated_at=now)
                )

        self._run_write_tx(_tx)

    def save_admin_ai_policy(
        self,
        policy_dict: Mapping[str, Any],
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Persist AI policy as the profile-wide Admin DB source of record."""
        self.save_ai_policy(
            policy_dict,
            workstation_id=self.ADMIN_POLICY_WORKSTATION_ID,
            profile_name=profile_name,
        )
        return self.load_ai_policy_meta(profile_name=profile_name)

    def save_workspace_layout(
        self,
        *,
        mode: str = "tabbed",
        state: Mapping[str, Any] | None = None,
        workstation_id: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Persist TUI/Web BSP workspace mode & layout scoped to ``(workstation_id, profile_name)``."""
        self._ensure_ready()
        ws = (workstation_id or self._config.workstation_id).strip() or "default-workstation"
        prof = (profile_name or self._config.profile_name).strip() or "default"
        clean_mode = "tiling" if str(mode or "").strip().lower() == "tiling" else "tabbed"
        redacted_state_raw = redact_sensitive_data(dict(state) if state else {})
        clean_state: dict[str, Any] = (
            dict(redacted_state_raw) if isinstance(redacted_state_raw, Mapping) else {}
        )
        state_json = _json_dumps_safe(clean_state)
        now = time.time()

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(workspace_layouts_table.c.id).where(
                    and_(
                        workspace_layouts_table.c.workstation_id == ws,
                        workspace_layouts_table.c.profile_name == prof,
                    )
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(workspace_layouts_table).values(
                        workstation_id=ws,
                        profile_name=prof,
                        mode=clean_mode,
                        state_json=state_json,
                        updated_at=now,
                    )
                )
            else:
                sess.execute(
                    update(workspace_layouts_table)
                    .where(workspace_layouts_table.c.id == existing[0])
                    .values(mode=clean_mode, state_json=state_json, updated_at=now)
                )

        self._run_write_tx(_tx)
        return {
            "mode": clean_mode,
            "state": clean_state,
            "workstation_id": ws,
            "profile_name": prof,
            "updated_at": now,
        }

    def load_workspace_layout(
        self,
        *,
        workstation_id: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Load workspace mode & layout scoped to ``(workstation_id, profile_name)``."""
        self._ensure_ready()
        ws = (workstation_id or self._config.workstation_id).strip() or "default-workstation"
        prof = (profile_name or self._config.profile_name).strip() or "default"
        with self.session() as sess:
            row = sess.execute(
                select(workspace_layouts_table).where(
                    and_(
                        workspace_layouts_table.c.workstation_id == ws,
                        workspace_layouts_table.c.profile_name == prof,
                    )
                )
            ).mappings().first()
        if row is None:
            return {
                "mode": "tabbed",
                "state": {},
                "workstation_id": ws,
                "profile_name": prof,
                "updated_at": 0.0,
            }
        try:
            state = json.loads(row["state_json"] or "{}")
        except ValueError:
            state = {}
        return {
            "mode": "tiling" if str(row["mode"]).strip().lower() == "tiling" else "tabbed",
            "state": state if isinstance(state, dict) else {},
            "workstation_id": ws,
            "profile_name": prof,
            "updated_at": float(row["updated_at"]),
        }

    # ------------------------------------------------------------------
    # Interface Branding (DB-backed, shared per profile)
    # ------------------------------------------------------------------

    @staticmethod
    def _decode_ui_branding_row(prof: str, row: Any) -> dict[str, Any]:
        if row is None or not row[0]:
            out = normalize_ui_branding(None)
            out.update(
                {
                    "profile_name": prof,
                    "customized": False,
                    "updated_by": "",
                    "updated_at": 0.0,
                }
            )
            return out
        try:
            loaded = json.loads(row[0])
        except ValueError:
            loaded = {}
        out = normalize_ui_branding(loaded if isinstance(loaded, Mapping) else {})
        out.update(
            {
                "profile_name": prof,
                "customized": True,
                "updated_by": str(row[1] or ""),
                "updated_at": float(row[2] or 0.0),
            }
        )
        return out

    def get_ui_branding(self, *, profile_name: str | None = None) -> dict[str, Any]:
        """Load interface branding configuration for ``profile_name`` from the DB."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        with self.session() as sess:
            row = sess.execute(
                select(
                    ui_branding_table.c.branding_json,
                    ui_branding_table.c.updated_by,
                    ui_branding_table.c.updated_at,
                ).where(ui_branding_table.c.profile_name == prof)
            ).first()
        return self._decode_ui_branding_row(prof, row)

    def save_ui_branding(
        self,
        branding_dict: Mapping[str, Any],
        *,
        profile_name: str | None = None,
        updated_by: str = "",
    ) -> dict[str, Any]:
        """Validate and persist interface branding configuration in the DB."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        clean = validate_ui_branding_input(branding_dict)
        branding_json = _json_dumps_safe(clean)
        actor = str(updated_by or "").strip()[:128]
        now = time.time()

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(ui_branding_table.c.id).where(
                    ui_branding_table.c.profile_name == prof
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(ui_branding_table).values(
                        profile_name=prof,
                        branding_json=branding_json,
                        updated_by=actor,
                        updated_at=now,
                    )
                )
            else:
                sess.execute(
                    update(ui_branding_table)
                    .where(ui_branding_table.c.id == existing[0])
                    .values(
                        branding_json=branding_json,
                        updated_by=actor,
                        updated_at=now,
                    )
                )

        self._run_write_tx(_tx)
        out = dict(clean)
        out.update(
            {
                "profile_name": prof,
                "customized": True,
                "updated_by": actor,
                "updated_at": now,
            }
        )
        return out

    def reset_ui_branding(self, *, profile_name: str | None = None) -> dict[str, Any]:
        """Reset interface branding for ``profile_name`` back to defaults."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"

        def _tx(sess: Session) -> None:
            sess.execute(
                delete(ui_branding_table).where(ui_branding_table.c.profile_name == prof)
            )

        self._run_write_tx(_tx)
        out = normalize_ui_branding(None)
        out.update(
            {
                "profile_name": prof,
                "customized": False,
                "updated_by": "",
                "updated_at": 0.0,
            }
        )
        return out

    # ------------------------------------------------------------------
    # Admin Password Auth & Controlled DB Settings (Source of Record)
    # ------------------------------------------------------------------

    _SCRYPT_N = 16384
    _SCRYPT_R = 8
    _SCRYPT_P = 1
    _SCRYPT_DKLEN = 32
    MIN_ADMIN_PASSWORD_LENGTH = 20

    @classmethod
    def _hash_admin_password(cls, password: str) -> str:
        salt = os.urandom(16)
        digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=cls._SCRYPT_N,
            r=cls._SCRYPT_R,
            p=cls._SCRYPT_P,
            dklen=cls._SCRYPT_DKLEN,
        )
        salt_b64 = base64.b64encode(salt).decode("ascii")
        dig_b64 = base64.b64encode(digest).decode("ascii")
        return f"scrypt${cls._SCRYPT_N}${cls._SCRYPT_R}${cls._SCRYPT_P}${salt_b64}${dig_b64}"

    @staticmethod
    def _verify_admin_password_hash(password: str, stored_hash: str) -> bool:
        if not password or not stored_hash:
            return False
        parts = stored_hash.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        try:
            n_val = int(parts[1])
            r_val = int(parts[2])
            p_val = int(parts[3])
            salt = base64.b64decode(parts[4].encode("ascii"))
            expected = base64.b64decode(parts[5].encode("ascii"))
        except Exception:
            return False
        if not salt or not expected:
            return False
        try:
            candidate = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=n_val,
                r=r_val,
                p=p_val,
                dklen=len(expected),
            )
        except Exception:
            return False
        return secrets.compare_digest(candidate, expected)

    def has_admin_password(self, *, scope: str = "global") -> bool:
        """Return ``True`` if an Admin password hash is configured in the DB."""
        self._ensure_ready()
        clean_scope = (scope or "global").strip() or "global"
        with self.session() as sess:
            row = sess.execute(
                select(admin_auth_table.c.password_hash).where(
                    admin_auth_table.c.scope == clean_scope
                )
            ).first()
        return bool(row is not None and str(row[0] or "").strip())

    def set_admin_password(
        self,
        password: str,
        *,
        updated_by: str = "",
        scope: str = "global",
        min_length: int | None = None,
    ) -> dict[str, Any]:
        """Set or rotate the DB-backed Admin or Tier 2 password using Scrypt."""
        self._ensure_ready()
        raw_pw = str(password or "")
        req_len = self.MIN_ADMIN_PASSWORD_LENGTH if min_length is None else int(min_length)
        if len(raw_pw.strip()) < req_len:
            label = "Tier 2 password" if scope == "tier2" else "Admin password"
            raise ValueError(
                f"{label} must be at least {req_len} characters."
            )
        clean_scope = (scope or "global").strip() or "global"
        actor = str(updated_by or "").strip()[:128]
        pw_hash = self._hash_admin_password(raw_pw)
        now = time.time()

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(admin_auth_table.c.id).where(
                    admin_auth_table.c.scope == clean_scope
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(admin_auth_table).values(
                        scope=clean_scope,
                        password_hash=pw_hash,
                        updated_by=actor,
                        updated_at=now,
                    )
                )
            else:
                sess.execute(
                    update(admin_auth_table)
                    .where(admin_auth_table.c.id == existing[0])
                    .values(
                        password_hash=pw_hash,
                        updated_by=actor,
                        updated_at=now,
                    )
                )

        self._run_write_tx(_tx)
        return {
            "scope": clean_scope,
            "password_configured": True,
            "updated_by": actor,
            "updated_at": now,
        }

    def verify_admin_password(self, password: str, *, scope: str = "global") -> bool:
        """Verify ``password`` against the DB-stored Scrypt hash in constant time."""
        self._ensure_ready()
        clean_scope = (scope or "global").strip() or "global"
        with self.session() as sess:
            row = sess.execute(
                select(admin_auth_table.c.password_hash).where(
                    admin_auth_table.c.scope == clean_scope
                )
            ).first()
        if row is None or not row[0]:
            return False
        return self._verify_admin_password_hash(str(password or ""), str(row[0]))

    def clear_admin_password(self, *, scope: str = "global") -> bool:
        """Remove the configured Admin password from the DB."""
        self._ensure_ready()
        clean_scope = (scope or "global").strip() or "global"
        deleted = False

        def _tx(sess: Session) -> None:
            nonlocal deleted
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(admin_auth_table).where(admin_auth_table.c.scope == clean_scope)
                ),
            )
            deleted = bool(res.rowcount)

        self._run_write_tx(_tx)
        return deleted

    MIN_TIER2_PASSWORD_LENGTH = 20

    def has_tier2_password(self) -> bool:
        """Return ``True`` if a Tier 2 shared password is configured in the DB."""
        return self.has_admin_password(scope="tier2")

    def set_tier2_password(self, password: str, *, updated_by: str = "") -> dict[str, Any]:
        """Set or rotate the DB-backed Tier 2 shared password (min 20 chars)."""
        return self.set_admin_password(
            password,
            updated_by=updated_by,
            scope="tier2",
            min_length=self.MIN_TIER2_PASSWORD_LENGTH,
        )

    def verify_tier2_password(self, password: str) -> bool:
        """Verify ``password`` against the DB-stored Tier 2 Scrypt hash."""
        return self.verify_admin_password(password, scope="tier2")

    MIN_USER_PASSWORD_LENGTH = 12

    @staticmethod
    def _derive_user_kek(password: str, salt_b64: str) -> bytes:
        salt = base64.b64decode(salt_b64.encode("ascii"))
        return hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=16384,
            r=8,
            p=1,
            dklen=32,
        )

    @staticmethod
    def _wrap_user_dek(dek: bytes, kek: bytes) -> str:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = os.urandom(12)
        ct = AESGCM(kek).encrypt(nonce, dek, b"soclens-user-dek-v1")
        return "v1:" + base64.b64encode(nonce + ct).decode("ascii")

    @staticmethod
    def _unwrap_user_dek(wrapped: str, kek: bytes) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        raw = str(wrapped or "").strip()
        if not raw.startswith("v1:"):
            raise ValueError("Unsupported wrapped DEK format.")
        blob = base64.b64decode(raw[3:].encode("ascii"))
        if len(blob) < 13:
            raise ValueError("Corrupted wrapped DEK.")
        return AESGCM(kek).decrypt(blob[:12], blob[12:], b"soclens-user-dek-v1")

    @staticmethod
    def _encrypt_user_secret(secrets_dict: dict[str, str], dek: bytes) -> str:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        clean = {str(k): str(v) for k, v in secrets_dict.items() if v is not None and str(v).strip()}
        if not clean:
            return ""
        nonce = os.urandom(12)
        plaintext = json.dumps(clean, separators=(",", ":")).encode("utf-8")
        ct = AESGCM(dek).encrypt(nonce, plaintext, b"soclens-user-cred-v1")
        return "v1:" + base64.b64encode(nonce + ct).decode("ascii")

    @staticmethod
    def _decrypt_user_secret(secret_enc: str, dek: bytes) -> dict[str, str]:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        raw = str(secret_enc or "").strip()
        if not raw:
            return {}
        if not raw.startswith("v1:"):
            return {}
        blob = base64.b64decode(raw[3:].encode("ascii"))
        if len(blob) < 13:
            return {}
        plaintext = AESGCM(dek).decrypt(blob[:12], blob[12:], b"soclens-user-cred-v1")
        parsed = json.loads(plaintext.decode("utf-8"))
        return {str(k): str(v) for k, v in parsed.items() if isinstance(v, str)} if isinstance(parsed, dict) else {}

    def has_user_profile(self, analyst_id: str | None = None) -> bool:
        """Return ``True`` if the specified (or any) user profile has a password configured."""
        self._ensure_ready()
        with self.session() as sess:
            q = select(user_profiles_table.c.id).where(user_profiles_table.c.password_hash != "")
            if analyst_id is not None:
                clean_id = normalize_analyst_id(analyst_id)
                q = q.where(user_profiles_table.c.analyst_id == clean_id)
            row = sess.execute(q.limit(1)).first()
        return row is not None

    def get_user_profile(self, analyst_id: str) -> dict[str, Any] | None:
        """Return non-secret user profile metadata for ``analyst_id``."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            return None
        with self.session() as sess:
            row = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.splunk_es_user,
                    user_profiles_table.c.rf_user,
                    user_profiles_table.c.token_expiry_warn_days,
                    user_profiles_table.c.created_at,
                    user_profiles_table.c.updated_at,
                ).where(user_profiles_table.c.analyst_id == clean_id)
            ).first()
        if row is None:
            return None
        return {
            "analyst_id": str(row[0]),
            "display_name": str(row[1] or ""),
            "password_configured": bool(str(row[2] or "").strip()),
            "splunk_es_user": str(row[3] or ""),
            "rf_user": str(row[4] or ""),
            "token_expiry_warn_days": int(row[5] if row[5] is not None else 14),
            "created_at": float(row[6] or 0.0),
            "updated_at": float(row[7] or 0.0),
        }

    def list_user_profiles(self) -> list[dict[str, Any]]:
        """List all non-secret user profiles stored in the DB."""
        self._ensure_ready()
        with self.session() as sess:
            rows = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.splunk_es_user,
                    user_profiles_table.c.rf_user,
                    user_profiles_table.c.token_expiry_warn_days,
                    user_profiles_table.c.updated_at,
                ).order_by(user_profiles_table.c.analyst_id)
            ).all()
        return [
            {
                "analyst_id": str(r[0]),
                "display_name": str(r[1] or ""),
                "password_configured": bool(str(r[2] or "").strip()),
                "splunk_es_user": str(r[3] or ""),
                "rf_user": str(r[4] or ""),
                "token_expiry_warn_days": int(r[5] if r[5] is not None else 14),
                "updated_at": float(r[6] or 0.0),
            }
            for r in rows
        ]

    def get_queue_alias_bundle(
        self,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Load user profiles, RF mappings, and credential usernames in a single session."""
        self._ensure_ready()
        clean_prof = str(profile_name or "").strip()
        cred_stmt = select(
            user_credentials_table.c.analyst_id,
            user_credentials_table.c.profile_name,
            user_credentials_table.c.service,
            user_credentials_table.c.instance_id,
            user_credentials_table.c.username,
        )
        if clean_prof:
            cred_stmt = cred_stmt.where(user_credentials_table.c.profile_name == clean_prof)
        with self.session() as sess:
            prof_rows = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.splunk_es_user,
                    user_profiles_table.c.rf_user,
                    user_profiles_table.c.token_expiry_warn_days,
                    user_profiles_table.c.updated_at,
                ).order_by(user_profiles_table.c.analyst_id)
            ).all()
            rf_rows = list(
                sess.execute(
                    select(rf_user_mappings_table).order_by(
                        rf_user_mappings_table.c.analyst_id.asc(),
                        rf_user_mappings_table.c.instance_id.asc(),
                    )
                )
                .mappings()
                .all()
            )
            cred_rows = sess.execute(cred_stmt).all()

        profiles = [
            {
                "analyst_id": str(r[0]),
                "display_name": str(r[1] or ""),
                "password_configured": bool(str(r[2] or "").strip()),
                "splunk_es_user": str(r[3] or ""),
                "rf_user": str(r[4] or ""),
                "token_expiry_warn_days": int(r[5] if r[5] is not None else 14),
                "updated_at": float(r[6] or 0.0),
            }
            for r in prof_rows
        ]
        cred_usernames: list[dict[str, str]] = []
        for r in cred_rows:
            uname = str(r[4] or "").strip()
            if not uname or uname.lower() in {"__token__", "token"}:
                continue
            cred_usernames.append(
                {
                    "analyst_id": str(r[0] or "").strip(),
                    "profile_name": str(r[1] or "default").strip() or "default",
                    "service": str(r[2] or "").strip(),
                    "instance_id": str(r[3] or "primary").strip() or "primary",
                    "username": uname,
                }
            )
        return {
            "user_profiles": profiles,
            "rf_user_mappings": [self._row_to_rf_user_mapping(r) for r in rf_rows],
            "user_credential_usernames": cred_usernames,
        }

    def create_or_update_user_profile(
        self,
        analyst_id: str,
        *,
        password: str | None = None,
        display_name: str | None = None,
        splunk_es_user: str | None = None,
        rf_user: str | None = None,
        token_expiry_warn_days: int | None = None,
    ) -> tuple[dict[str, Any], bytes | None]:
        """Create or update a user profile in DB, optionally setting an initial password & DEK."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            raise ValueError("analyst_id is required.")
        now = time.time()
        dek_out: bytes | None = None

        pw_hash: str | None = None
        kek_salt: str | None = None
        wrapped_dek: str | None = None
        if password is not None:
            raw_pw = str(password)
            if len(raw_pw.strip()) < self.MIN_USER_PASSWORD_LENGTH:
                raise ValueError(
                    f"User password must be at least {self.MIN_USER_PASSWORD_LENGTH} characters."
                )
            pw_hash = self._hash_admin_password(raw_pw)
            kek_salt = base64.b64encode(os.urandom(16)).decode("ascii")
            dek_out = os.urandom(32)
            kek = self._derive_user_kek(raw_pw, kek_salt)
            wrapped_dek = self._wrap_user_dek(dek_out, kek)

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(user_profiles_table.c.id, user_profiles_table.c.password_hash).where(
                    user_profiles_table.c.analyst_id == clean_id
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(user_profiles_table).values(
                        analyst_id=clean_id,
                        display_name=str(display_name or "").strip()[:128],
                        password_hash=pw_hash or "",
                        kek_salt=kek_salt or "",
                        wrapped_dek=wrapped_dek or "",
                        splunk_es_user=str(splunk_es_user or "").strip()[:128],
                        rf_user=str(rf_user or "").strip()[:255],
                        token_expiry_warn_days=max(1, int(token_expiry_warn_days))
                        if token_expiry_warn_days is not None
                        else 14,
                        created_at=now,
                        updated_at=now,
                    )
                )
            else:
                vals: dict[str, Any] = {"updated_at": now}
                if display_name is not None:
                    vals["display_name"] = str(display_name).strip()[:128]
                if splunk_es_user is not None:
                    vals["splunk_es_user"] = str(splunk_es_user).strip()[:128]
                if rf_user is not None:
                    vals["rf_user"] = str(rf_user).strip()[:255]
                if token_expiry_warn_days is not None:
                    vals["token_expiry_warn_days"] = max(1, int(token_expiry_warn_days))
                if pw_hash is not None:
                    if str(existing[1] or "").strip():
                        raise ValueError("User password is already set; use password rotation.")
                    vals["password_hash"] = pw_hash
                    vals["kek_salt"] = kek_salt
                    vals["wrapped_dek"] = wrapped_dek
                sess.execute(
                    update(user_profiles_table)
                    .where(user_profiles_table.c.id == existing[0])
                    .values(**vals)
                )

        self._run_write_tx(_tx)
        prof = self.get_user_profile(clean_id)
        assert prof is not None
        return prof, dek_out

    def verify_and_unlock_user(
        self, analyst_id: str, password: str
    ) -> tuple[dict[str, Any], bytes] | None:
        """Verify user password and unwrap their per-user DEK."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id or not password:
            return None
        with self.session() as sess:
            row = sess.execute(
                select(
                    user_profiles_table.c.id,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.kek_salt,
                    user_profiles_table.c.wrapped_dek,
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.splunk_es_user,
                    user_profiles_table.c.rf_user,
                    user_profiles_table.c.token_expiry_warn_days,
                    user_profiles_table.c.created_at,
                    user_profiles_table.c.updated_at,
                ).where(user_profiles_table.c.analyst_id == clean_id)
            ).first()
        if row is None or not row[1]:
            return None
        if not self._verify_admin_password_hash(str(password), str(row[1])):
            return None
        kek_salt = str(row[2] or "")
        wrapped_dek = str(row[3] or "")
        updated_at_val = float(row[10] or 0.0)
        if not kek_salt or not wrapped_dek:
            kek_salt = base64.b64encode(os.urandom(16)).decode("ascii")
            dek = os.urandom(32)
            kek = self._derive_user_kek(str(password), kek_salt)
            new_wrapped = self._wrap_user_dek(dek, kek)
            updated_at_val = time.time()
            self._run_write_tx(
                lambda s: s.execute(
                    update(user_profiles_table)
                    .where(user_profiles_table.c.id == row[0])
                    .values(kek_salt=kek_salt, wrapped_dek=new_wrapped, updated_at=updated_at_val)
                )
            )
        else:
            kek = self._derive_user_kek(str(password), kek_salt)
            dek = self._unwrap_user_dek(wrapped_dek, kek)
        prof = {
            "analyst_id": str(row[4]),
            "display_name": str(row[5] or ""),
            "password_configured": True,
            "splunk_es_user": str(row[6] or ""),
            "rf_user": str(row[7] or ""),
            "token_expiry_warn_days": int(row[8] if row[8] is not None else 14),
            "created_at": float(row[9] or 0.0),
            "updated_at": updated_at_val,
        }
        return prof, dek

    def rotate_user_password(
        self,
        analyst_id: str,
        current_password: str | None,
        new_password: str,
    ) -> tuple[dict[str, Any], bytes]:
        """Set or rotate a user's password while preserving their wrapped DEK."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            raise ValueError("analyst_id is required.")
        raw_new = str(new_password or "")
        if len(raw_new.strip()) < self.MIN_USER_PASSWORD_LENGTH:
            raise ValueError(
                f"User password must be at least {self.MIN_USER_PASSWORD_LENGTH} characters."
            )
        with self.session() as sess:
            row = sess.execute(
                select(
                    user_profiles_table.c.id,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.kek_salt,
                    user_profiles_table.c.wrapped_dek,
                ).where(user_profiles_table.c.analyst_id == clean_id)
            ).first()
        if row is None:
            created_prof, new_dek = self.create_or_update_user_profile(clean_id, password=raw_new)
            assert new_dek is not None
            return created_prof, new_dek
        existing_hash = str(row[1] or "").strip()
        if existing_hash:
            if not current_password or not self._verify_admin_password_hash(str(current_password), existing_hash):
                raise ValueError("Current user password is incorrect.")
            old_kek = self._derive_user_kek(str(current_password), str(row[2] or ""))
            dek = self._unwrap_user_dek(str(row[3] or ""), old_kek) if row[3] else os.urandom(32)
        else:
            dek = os.urandom(32)
        new_hash = self._hash_admin_password(raw_new)
        new_salt = base64.b64encode(os.urandom(16)).decode("ascii")
        new_kek = self._derive_user_kek(raw_new, new_salt)
        new_wrapped = self._wrap_user_dek(dek, new_kek)
        self._run_write_tx(
            lambda s: s.execute(
                update(user_profiles_table)
                .where(user_profiles_table.c.id == row[0])
                .values(
                    password_hash=new_hash,
                    kek_salt=new_salt,
                    wrapped_dek=new_wrapped,
                    updated_at=time.time(),
                )
            )
        )
        prof = self.get_user_profile(clean_id)
        assert prof is not None
        return prof, dek

    def list_controlled_profiles(self) -> list[str]:
        """Return distinct profile names present in ``admin_controlled_settings``."""
        self._ensure_ready()
        with self.session() as sess:
            rows = sess.execute(
                select(admin_controlled_settings_table.c.profile_name).distinct()
            ).all()
        names = {str(r[0]).strip() for r in rows if r[0] and str(r[0]).strip()}
        names.add("default")
        return sorted(names)

    def set_user_credential(
        self,
        analyst_id: str,
        *,
        profile_name: str | None = None,
        service: str,
        instance_id: str = "primary",
        username: str | None = None,
        secrets_dict: dict[str, str] | None = None,
        dek: bytes | None = None,
        expires_at: float | None = None,
        clear_expires_at: bool = False,
        clear_fields: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Upsert a personal service credential (encrypted with ``dek``) for ``analyst_id`` and ``profile_name``."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        clean_prof = str(profile_name or self.config.profile_name or "default").strip() or "default"
        clean_svc = str(service or "").strip().lower()
        clean_inst = str(instance_id or "").strip() or "primary"
        if not clean_id or clean_svc not in {"sentinelone", "splunk", "recorded_future"}:
            raise ValueError("Invalid analyst_id or service for user credential.")
        clear_set = {str(f).strip() for f in (clear_fields or ()) if str(f).strip()}
        if "username" in clear_set and username is None:
            username = ""
        if "expires_at" in clear_set:
            clear_expires_at = True
        secret_clear = clear_set & {"api_token", "token", "password", "sandbox_token"}
        now = time.time()

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(
                    user_credentials_table.c.id,
                    user_credentials_table.c.username,
                    user_credentials_table.c.secret_enc,
                    user_credentials_table.c.input_at,
                    user_credentials_table.c.expires_at,
                ).where(
                    and_(
                        user_credentials_table.c.analyst_id == clean_id,
                        user_credentials_table.c.profile_name == clean_prof,
                        user_credentials_table.c.service == clean_svc,
                        user_credentials_table.c.instance_id == clean_inst,
                    )
                )
            ).first()

            new_secret_enc = str(existing[2] or "") if existing else ""
            new_input_at = float(existing[3] or 0.0) if existing else 0.0
            new_username = (
                str(username).strip()[:256]
                if username is not None
                else (str(existing[1] or "") if existing else "")
            )
            if secrets_dict is not None or secret_clear:
                clean_secrets = {
                    str(k): str(v).strip()
                    for k, v in (secrets_dict or {}).items()
                    if v is not None and str(v).strip()
                }
                if clean_secrets:
                    if dek is None:
                        raise ValueError("User session must be unlocked to store encrypted secrets.")
                    merged_secrets = (
                        self._decrypt_user_secret(new_secret_enc, dek) if new_secret_enc else {}
                    )
                    for cf in secret_clear:
                        merged_secrets.pop(cf, None)
                    merged_secrets.update(clean_secrets)
                    new_secret_enc = self._encrypt_user_secret(merged_secrets, dek)
                    new_input_at = now
                elif secret_clear and new_secret_enc:
                    if dek is None:
                        raise ValueError("User session must be unlocked to update encrypted secrets.")
                    merged_secrets = self._decrypt_user_secret(new_secret_enc, dek)
                    for cf in secret_clear:
                        merged_secrets.pop(cf, None)
                    if merged_secrets:
                        new_secret_enc = self._encrypt_user_secret(merged_secrets, dek)
                        new_input_at = now
                    else:
                        new_secret_enc = ""
                        new_input_at = now if new_username else 0.0
                else:
                    new_secret_enc = ""
                    new_input_at = now if new_username else 0.0
            elif username is not None and username.strip() and new_input_at == 0.0:
                new_input_at = now

            if clear_expires_at:
                new_expires: float | None = None
            elif expires_at is not None:
                new_expires = float(expires_at)
            else:
                new_expires = existing[4] if existing else None

            if existing is None:
                if new_username or new_secret_enc or new_expires is not None:
                    sess.execute(
                        insert(user_credentials_table).values(
                            analyst_id=clean_id,
                            profile_name=clean_prof,
                            service=clean_svc,
                            instance_id=clean_inst,
                            username=new_username,
                            secret_enc=new_secret_enc,
                            input_at=new_input_at,
                            expires_at=new_expires,
                            updated_at=now,
                        )
                    )
            else:
                if not new_username and not new_secret_enc and new_expires is None:
                    sess.execute(
                        delete(user_credentials_table).where(user_credentials_table.c.id == existing[0])
                    )
                else:
                    sess.execute(
                        update(user_credentials_table)
                        .where(user_credentials_table.c.id == existing[0])
                        .values(
                            username=new_username,
                            secret_enc=new_secret_enc,
                            input_at=new_input_at,
                            expires_at=new_expires,
                            updated_at=now,
                        )
                    )

        self._run_write_tx(_tx)
        creds = self.get_user_credentials(clean_id, profile_name=clean_prof, dek=None)
        for c in creds:
            if c["service"] == clean_svc and c["instance_id"] == clean_inst:
                return c
        return {"profile_name": clean_prof, "service": clean_svc, "instance_id": clean_inst}

    def clear_user_credential_field(
        self,
        analyst_id: str,
        *,
        profile_name: str | None = None,
        service: str,
        instance_id: str = "primary",
        field: str,
        dek: bytes | None = None,
    ) -> bool:
        """Clear a single field (token, password, username, expires_at) on a personal credential."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        clean_prof = str(profile_name or self.config.profile_name or "default").strip() or "default"
        clean_svc = str(service or "").strip().lower()
        clean_inst = str(instance_id or "").strip() or "primary"
        clean_field = str(field or "").strip()
        allowed_fields = {"api_token", "token", "password", "sandbox_token", "username", "expires_at"}
        if not clean_id or clean_svc not in {"sentinelone", "splunk", "recorded_future"}:
            raise ValueError("Invalid analyst_id or service for user credential.")
        if clean_field not in allowed_fields:
            raise ValueError(f"Unsupported user credential field: {field!r}")
        changed = False
        now = time.time()

        def _tx(sess: Session) -> None:
            nonlocal changed
            existing = sess.execute(
                select(
                    user_credentials_table.c.id,
                    user_credentials_table.c.username,
                    user_credentials_table.c.secret_enc,
                    user_credentials_table.c.input_at,
                    user_credentials_table.c.expires_at,
                ).where(
                    and_(
                        user_credentials_table.c.analyst_id == clean_id,
                        user_credentials_table.c.profile_name == clean_prof,
                        user_credentials_table.c.service == clean_svc,
                        user_credentials_table.c.instance_id == clean_inst,
                    )
                )
            ).first()
            if existing is None:
                return

            new_username = str(existing[1] or "")
            new_secret_enc = str(existing[2] or "")
            new_input_at = float(existing[3] or 0.0)
            new_expires = existing[4]

            if clean_field == "username":
                if new_username:
                    changed = True
                new_username = ""
            elif clean_field == "expires_at":
                if new_expires is not None:
                    changed = True
                new_expires = None
            else:
                if new_secret_enc:
                    if dek is None:
                        raise ValueError("User session must be unlocked to update encrypted secrets.")
                    merged = self._decrypt_user_secret(new_secret_enc, dek)
                    if clean_field in merged:
                        merged.pop(clean_field, None)
                        changed = True
                    if merged:
                        new_secret_enc = self._encrypt_user_secret(merged, dek)
                    else:
                        new_secret_enc = ""
                        if not new_username:
                            new_input_at = 0.0

            if not new_username and not new_secret_enc and new_expires is None:
                sess.execute(
                    delete(user_credentials_table).where(user_credentials_table.c.id == existing[0])
                )
                changed = True
            elif changed:
                sess.execute(
                    update(user_credentials_table)
                    .where(user_credentials_table.c.id == existing[0])
                    .values(
                        username=new_username,
                        secret_enc=new_secret_enc,
                        input_at=new_input_at,
                        expires_at=new_expires,
                        updated_at=now,
                    )
                )

        self._run_write_tx(_tx)
        return changed

    def delete_user_credential(
        self,
        analyst_id: str,
        *,
        profile_name: str | None = None,
        service: str,
        instance_id: str = "primary",
    ) -> bool:
        """Delete a personal credential entry for ``analyst_id`` and ``profile_name``."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        clean_prof = str(profile_name or self.config.profile_name or "default").strip() or "default"
        clean_svc = str(service or "").strip().lower()
        clean_inst = str(instance_id or "").strip() or "primary"
        deleted = False

        def _tx(sess: Session) -> None:
            nonlocal deleted
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(user_credentials_table).where(
                        and_(
                            user_credentials_table.c.analyst_id == clean_id,
                            user_credentials_table.c.profile_name == clean_prof,
                            user_credentials_table.c.service == clean_svc,
                            user_credentials_table.c.instance_id == clean_inst,
                        )
                    )
                ),
            )
            deleted = bool(res.rowcount)

        self._run_write_tx(_tx)
        return deleted

    def get_user_credentials(
        self,
        analyst_id: str,
        *,
        profile_name: str | None = None,
        dek: bytes | None = None,
    ) -> list[dict[str, Any]]:
        """List personal credentials for ``analyst_id`` and ``profile_name``."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        clean_prof = str(profile_name or self.config.profile_name or "default").strip() or "default"
        if not clean_id:
            return []
        with self.session() as sess:
            rows = sess.execute(
                select(
                    user_credentials_table.c.service,
                    user_credentials_table.c.instance_id,
                    user_credentials_table.c.username,
                    user_credentials_table.c.secret_enc,
                    user_credentials_table.c.input_at,
                    user_credentials_table.c.expires_at,
                    user_credentials_table.c.updated_at,
                )
                .where(
                    and_(
                        user_credentials_table.c.analyst_id == clean_id,
                        user_credentials_table.c.profile_name == clean_prof,
                    )
                )
                .order_by(user_credentials_table.c.service, user_credentials_table.c.instance_id)
            ).all()
        out: list[dict[str, Any]] = []
        for r in rows:
            enc = str(r[3] or "")
            item: dict[str, Any] = {
                "profile_name": clean_prof,
                "service": str(r[0]),
                "instance_id": str(r[1]),
                "username": str(r[2] or ""),
                "cred_configured": bool(enc),
                "api_token_configured": False,
                "sandbox_token_configured": False,
                "token_configured": False,
                "password_configured": False,
                "input_at": float(r[4] or 0.0),
                "expires_at": float(r[5]) if r[5] is not None else None,
                "updated_at": float(r[6] or 0.0),
            }
            if dek is not None and enc:
                try:
                    dec = self._decrypt_user_secret(enc, dek)
                    item["secrets"] = dec
                    item["api_token_configured"] = bool(dec.get("api_token"))
                    item["sandbox_token_configured"] = bool(dec.get("sandbox_token"))
                    item["token_configured"] = bool(dec.get("token"))
                    item["password_configured"] = bool(dec.get("password"))
                except Exception:
                    item["secrets"] = {}
            out.append(item)
        return out

    def list_user_credential_profiles(self, analyst_id: str) -> list[dict[str, Any]]:
        """List profile names where ``analyst_id`` has stored encrypted personal credentials."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            return []
        with self.session() as sess:
            rows = sess.execute(
                select(
                    user_credentials_table.c.profile_name,
                    user_credentials_table.c.service,
                    user_credentials_table.c.instance_id,
                    user_credentials_table.c.secret_enc,
                )
                .where(user_credentials_table.c.analyst_id == clean_id)
                .order_by(user_credentials_table.c.profile_name, user_credentials_table.c.service)
            ).all()
        by_prof: dict[str, dict[str, Any]] = {}
        for r in rows:
            if not str(r[3] or "").strip():
                continue
            pname = str(r[0] or "default").strip() or "default"
            rec = by_prof.setdefault(
                pname,
                {"profile_name": pname, "count": 0, "services": []},
            )
            rec["count"] = int(rec["count"]) + 1
            svc = str(r[1] or "").strip()
            if svc and svc not in rec["services"]:
                rec["services"].append(svc)
        return list(by_prof.values())

    def list_user_credential_usernames(
        self,
        *,
        profile_name: str | None = None,
    ) -> list[dict[str, str]]:
        """List non-secret ``(analyst_id, profile_name, service, instance_id, username)`` rows."""
        self._ensure_ready()
        clean_prof = str(profile_name or "").strip()
        stmt = select(
            user_credentials_table.c.analyst_id,
            user_credentials_table.c.profile_name,
            user_credentials_table.c.service,
            user_credentials_table.c.instance_id,
            user_credentials_table.c.username,
        )
        if clean_prof:
            stmt = stmt.where(user_credentials_table.c.profile_name == clean_prof)
        with self.session() as sess:
            rows = sess.execute(stmt).all()
        out: list[dict[str, str]] = []
        for r in rows:
            uname = str(r[4] or "").strip()
            if not uname or uname.lower() in {"__token__", "token"}:
                continue
            out.append(
                {
                    "analyst_id": str(r[0] or "").strip(),
                    "profile_name": str(r[1] or "default").strip() or "default",
                    "service": str(r[2] or "").strip(),
                    "instance_id": str(r[3] or "primary").strip() or "primary",
                    "username": uname,
                }
            )
        return out

    _FORBIDDEN_DB_CONTROLLED_KEYS: frozenset[str] = frozenset(
        {
            "db_password",
            "db_dsn",
            "vault_secret_map",
            "secret_store_password",
            "secret_store_token",
        }
    )

    def get_admin_controlled_settings(
        self,
        *,
        profile_name: str | None = None,
        include_secrets: bool = False,
    ) -> list[dict[str, Any]]:
        """Return Admin-controlled settings pushed to the DB, masking sensitive values by default."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        with self.session() as sess:
            rows = sess.execute(
                select(
                    admin_controlled_settings_table.c.setting_key,
                    admin_controlled_settings_table.c.category,
                    admin_controlled_settings_table.c.value_text,
                    admin_controlled_settings_table.c.is_sensitive,
                    admin_controlled_settings_table.c.locked_for_analysts,
                    admin_controlled_settings_table.c.updated_by,
                    admin_controlled_settings_table.c.updated_at,
                )
                .where(admin_controlled_settings_table.c.profile_name == prof)
                .order_by(
                    admin_controlled_settings_table.c.category,
                    admin_controlled_settings_table.c.setting_key,
                )
            ).all()
        out: list[dict[str, Any]] = []
        for row in rows:
            key = str(row[0] or "")
            cat = str(row[1] or "ai_control")
            raw_val = str(row[2] or "")
            is_sens = bool(row[3])
            locked = bool(row[4])
            configured = bool(raw_val.strip())
            display_val = "********" if (is_sens and configured and not include_secrets) else raw_val
            item: dict[str, Any] = {
                "key": key,
                "category": cat,
                "value_display": display_val,
                "is_sensitive": is_sens,
                "locked_for_analysts": locked,
                "configured": configured,
                "updated_by": str(row[5] or ""),
                "updated_at": float(row[6] or 0.0),
            }
            if include_secrets:
                item["value"] = raw_val
            out.append(item)
        return out

    def get_admin_controlled_setting_map(
        self,
        *,
        profile_name: str | None = None,
    ) -> dict[str, str]:
        """Return raw key -> value mapping for runtime hydration from DB."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        with self.session() as sess:
            rows = sess.execute(
                select(
                    admin_controlled_settings_table.c.setting_key,
                    admin_controlled_settings_table.c.value_text,
                ).where(admin_controlled_settings_table.c.profile_name == prof)
            ).all()
        return {str(r[0]): str(r[1] or "") for r in rows if r[0]}

    def push_admin_controlled_settings(
        self,
        items: Mapping[str, Any],
        *,
        profile_name: str | None = None,
        updated_by: str = "",
        category: str = "ai_control",
        locked_for_analysts: bool = True,
        sensitive_keys: Collection[str] = (),
    ) -> list[dict[str, Any]]:
        """Push controlled settings (e.g. AI control) to the DB source of record."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        actor = str(updated_by or "").strip()[:128]
        cat = str(category or "ai_control").strip()[:64] or "ai_control"
        sens_set = {str(k).strip() for k in sensitive_keys if str(k).strip()}
        now = time.time()

        cleaned: list[tuple[str, str, str, bool, bool]] = []
        for raw_key, raw_entry in items.items():
            key = str(raw_key or "").strip()
            if not key:
                continue
            if key in self._FORBIDDEN_DB_CONTROLLED_KEYS:
                raise ValueError(
                    f"Setting {key!r} is forbidden in the database controlled store."
                )
            item_cat = cat
            item_locked = bool(locked_for_analysts)
            item_sens = key in sens_set or any(
                tok in key.lower() for tok in ("secret", "token", "password", "passphrase", "api_key")
            )
            if isinstance(raw_entry, Mapping):
                val_str = "" if raw_entry.get("value") is None else str(raw_entry.get("value"))
                if raw_entry.get("category"):
                    item_cat = str(raw_entry["category"]).strip()[:64] or cat
                if "locked_for_analysts" in raw_entry:
                    item_locked = bool(raw_entry["locked_for_analysts"])
                if "is_sensitive" in raw_entry:
                    item_sens = bool(raw_entry["is_sensitive"]) or item_sens
            else:
                val_str = "" if raw_entry is None else str(raw_entry)
            cleaned.append((key, item_cat, val_str, item_sens, item_locked))

        if not cleaned:
            return self.get_admin_controlled_settings(profile_name=prof, include_secrets=False)

        def _tx(sess: Session) -> None:
            dedup_map = {
                key: {
                    "profile_name": prof,
                    "setting_key": key,
                    "category": item_cat,
                    "value_text": val_str,
                    "is_sensitive": item_sens,
                    "locked_for_analysts": item_locked,
                    "updated_by": actor,
                    "updated_at": now,
                }
                for key, item_cat, val_str, item_sens, item_locked in cleaned
            }
            payloads = list(dedup_map.values())
            ins_factory = _dialect_insert(self._dialect, admin_controlled_settings_table)
            if ins_factory is not None:
                chunk_sz = _upsert_chunk_size(8)
                for start in range(0, len(payloads), chunk_sz):
                    chunk = payloads[start : start + chunk_sz]
                    stmt = ins_factory.values(chunk)
                    sess.execute(
                        stmt.on_conflict_do_update(
                            index_elements=["profile_name", "setting_key"],
                            set_={
                                "category": stmt.excluded.category,
                                "value_text": stmt.excluded.value_text,
                                "is_sensitive": stmt.excluded.is_sensitive,
                                "locked_for_analysts": stmt.excluded.locked_for_analysts,
                                "updated_by": stmt.excluded.updated_by,
                                "updated_at": stmt.excluded.updated_at,
                            },
                        )
                    )
                return

            for vals in payloads:
                existing = sess.execute(
                    select(admin_controlled_settings_table.c.id).where(
                        and_(
                            admin_controlled_settings_table.c.profile_name == prof,
                            admin_controlled_settings_table.c.setting_key == vals["setting_key"],
                        )
                    )
                ).first()
                if existing is None:
                    sess.execute(insert(admin_controlled_settings_table).values(**vals))
                else:
                    sess.execute(
                        update(admin_controlled_settings_table)
                        .where(admin_controlled_settings_table.c.id == existing[0])
                        .values(
                            category=vals["category"],
                            value_text=vals["value_text"],
                            is_sensitive=vals["is_sensitive"],
                            locked_for_analysts=vals["locked_for_analysts"],
                            updated_by=actor,
                            updated_at=now,
                        )
                    )

        self._run_write_tx(_tx)
        return self.get_admin_controlled_settings(profile_name=prof, include_secrets=False)

    def delete_admin_controlled_setting(
        self,
        setting_key: str,
        *,
        profile_name: str | None = None,
    ) -> bool:
        """Delete an Admin-controlled setting override from the DB."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        key = str(setting_key or "").strip()
        if not key:
            return False
        deleted = False

        def _tx(sess: Session) -> None:
            nonlocal deleted
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(admin_controlled_settings_table).where(
                        and_(
                            admin_controlled_settings_table.c.profile_name == prof,
                            admin_controlled_settings_table.c.setting_key == key,
                        )
                    )
                ),
            )
            deleted = bool(res.rowcount)

        self._run_write_tx(_tx)
        return deleted

    # ------------------------------------------------------------------
    # Global SOC Learnings Repository (M2/M3 Compatible)
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_learning_dict(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            tags = json.loads(row.get("tags_json") or "[]")
        except ValueError:
            tags = []
        raw_tid = str(row.get("tenant_id") or "").strip()
        raw_tfield = str(row.get("tenant_field") or "").strip()
        raw_tscope = str(row.get("tenant_scope") or "").strip().lower()
        if raw_tid:
            eff_scope = "tenant"
        elif raw_tscope in ("global", "tenant", "unmapped"):
            eff_scope = raw_tscope
        else:
            eff_scope = "unmapped"
        return {
            "id": row["id"],
            "fingerprint": row["fingerprint"],
            "category": row["category"],
            "title": row["title"],
            "content": row["content"],
            "source": row["source"],
            "status": row["status"],
            "confidence": float(row["confidence"]),
            "seen_count": int(row["seen_count"]),
            "use_count": int(row["use_count"]),
            "pinned": bool(row["pinned"]),
            "tags": [str(t) for t in tags] if isinstance(tags, list) else [],
            "tenant_id": raw_tid,
            "tenant_field": raw_tfield,
            "tenant_scope": eff_scope,
            "created_by": row["created_by"],
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
        }

    def upsert_learning(
        self,
        *,
        entry_id: str | None = None,
        fingerprint: str | None = None,
        category: str = "environment_fact",
        title: str = "",
        content: str = "",
        source: str = "manual_learn",
        status: str = "active",
        confidence: float = 1.0,
        seen_count: int = 1,
        use_count: int = 0,
        pinned: bool = False,
        tags: Sequence[str] | None = None,
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_scope: str | None = None,
        created_by: str = "",
        created_at: float | None = None,
        updated_at: float | None = None,
        dedupe_by_fingerprint: bool = False,
    ) -> dict[str, Any]:
        """Insert or update a SOC learning entry (globally shared, redacted)."""
        self._ensure_ready()
        now = time.time()
        clean_title = str(
            redact_sensitive_data(title or "", preserve_env_var_refs=True)
        ).strip()
        clean_content = str(
            redact_sensitive_data(content or "", preserve_env_var_refs=True)
        ).strip()
        clean_tags_raw = redact_sensitive_data(
            list(tags) if tags else [],
            preserve_env_var_refs=True,
        )
        clean_tags = (
            [str(t).strip() for t in clean_tags_raw if str(t).strip()]
            if isinstance(clean_tags_raw, list)
            else []
        )
        tags_text = " ".join(clean_tags)
        explicit_eid = (entry_id or "").strip()
        fp = (fingerprint or "").strip() or hashlib.sha256(
            f"{category}:{clean_title.lower()}:{clean_content.lower()}".encode()
        ).hexdigest()[:32]
        c_at = float(created_at) if created_at is not None else now
        u_at = float(updated_at) if updated_at is not None else now

        def _tx(sess: Session) -> dict[str, Any]:
            existing = None
            eid = explicit_eid
            if eid:
                existing = sess.execute(
                    select(soc_learnings_table).where(soc_learnings_table.c.id == eid)
                ).mappings().first()
            elif dedupe_by_fingerprint:
                existing = sess.execute(
                    select(soc_learnings_table).where(
                        soc_learnings_table.c.fingerprint == fp[:256]
                    )
                ).mappings().first()
                if existing is not None:
                    eid = str(existing["id"])
            if not eid:
                eid = uuid.uuid4().hex[:16]

            if tenant_id is not None:
                eff_tid = str(
                    redact_sensitive_data(str(tenant_id).strip(), preserve_env_var_refs=True)
                ).strip()[:256]
            elif existing is not None:
                eff_tid = str(existing.get("tenant_id") or "").strip()[:256]
            else:
                eff_tid = ""

            if tenant_field is not None:
                eff_tfield = str(
                    redact_sensitive_data(str(tenant_field).strip(), preserve_env_var_refs=True)
                ).strip()[:128]
            elif existing is not None:
                eff_tfield = str(existing.get("tenant_field") or "").strip()[:128]
            else:
                eff_tfield = ""

            if eff_tid:
                eff_tscope = "tenant"
            elif tenant_scope is not None:
                cand_scope = str(tenant_scope).strip().lower()
                eff_tscope = cand_scope if cand_scope in ("global", "unmapped", "tenant") else "unmapped"
                if eff_tscope == "tenant":
                    eff_tscope = "unmapped"
            elif existing is not None:
                prev_scope = str(existing.get("tenant_scope") or "unmapped").strip().lower()
                eff_tscope = prev_scope if prev_scope in ("global", "unmapped") else "unmapped"
            else:
                eff_tscope = "unmapped"

            values = {
                "fingerprint": fp[:256],
                "category": str(category or "environment_fact")[:64],
                "title": clean_title,
                "content": clean_content,
                "source": str(source or "manual_learn")[:64],
                "status": str(status or "active")[:32],
                "confidence": float(confidence),
                "seen_count": max(1, int(seen_count)),
                "use_count": max(0, int(use_count)),
                "pinned": bool(pinned),
                "tags_json": _json_dumps_safe(clean_tags),
                "tags_text": tags_text,
                "tenant_id": eff_tid,
                "tenant_field": eff_tfield if eff_tid else "",
                "tenant_scope": eff_tscope,
                "created_by": str(redact_sensitive_data(created_by or self._config.analyst_id))[:128],
                "updated_at": u_at,
            }
            if existing is None:
                sess.execute(
                    insert(soc_learnings_table).values(
                        id=eid,
                        created_at=c_at,
                        **values,
                    )
                )
            else:
                sess.execute(
                    update(soc_learnings_table)
                    .where(soc_learnings_table.c.id == eid)
                    .values(**values)
                )

            if self._dialect == "sqlite":
                sess.execute(
                    text("DELETE FROM soc_learnings_fts WHERE learning_id = :lid"),
                    {"lid": eid},
                )
                sess.execute(
                    text(
                        "INSERT INTO soc_learnings_fts (learning_id, title, content, tags_text) "
                        "VALUES (:lid, :title, :content, :tags)"
                    ),
                    {
                        "lid": eid,
                        "title": clean_title,
                        "content": clean_content,
                        "tags": tags_text,
                    },
                )
            saved = sess.execute(
                select(soc_learnings_table).where(soc_learnings_table.c.id == eid)
            ).mappings().one()
            return self._row_to_learning_dict(saved)

        return self._run_write_tx(_tx)

    def get_learning(self, learning_id: str) -> dict[str, Any] | None:
        clean_id = str(learning_id or "").strip()
        if not clean_id:
            return None
        self._ensure_ready()
        with self.session() as sess:
            row = sess.execute(
                select(soc_learnings_table).where(soc_learnings_table.c.id == clean_id)
            ).mappings().first()
        return self._row_to_learning_dict(row) if row is not None else None

    def get_learning_by_fingerprint(self, fingerprint: str) -> dict[str, Any] | None:
        clean_fp = str(fingerprint or "").strip()
        if not clean_fp:
            return None
        self._ensure_ready()
        with self.session() as sess:
            row = sess.execute(
                select(soc_learnings_table).where(soc_learnings_table.c.fingerprint == clean_fp)
            ).mappings().first()
        return self._row_to_learning_dict(row) if row is not None else None

    def list_learnings(
        self,
        *,
        status: str | None = None,
        category: str | None = None,
        source: str | None = None,
        tenant_id: str | None = None,
        tenant_scope: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        self._ensure_ready()
        stmt = select(soc_learnings_table)
        if status is not None:
            stmt = stmt.where(soc_learnings_table.c.status == str(status).strip())
        if category is not None:
            stmt = stmt.where(soc_learnings_table.c.category == str(category).strip())
        if source is not None:
            stmt = stmt.where(soc_learnings_table.c.source == str(source).strip())
        if tenant_id is not None and str(tenant_id).strip():
            stmt = stmt.where(
                func.lower(soc_learnings_table.c.tenant_id) == str(tenant_id).strip().lower()
            )
        if tenant_scope is not None and str(tenant_scope).strip():
            stmt = stmt.where(
                soc_learnings_table.c.tenant_scope == str(tenant_scope).strip().lower()
            )
        stmt = stmt.order_by(
            soc_learnings_table.c.pinned.desc(),
            soc_learnings_table.c.confidence.desc(),
            soc_learnings_table.c.updated_at.desc(),
        ).limit(int(limit))
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_learning_dict(r) for r in rows]

    def search_learnings(
        self,
        query: str,
        *,
        status: str | None = "active",
        category: str | None = None,
        tenant_id: str | None = None,
        include_global: bool = True,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Dialect-aware FTS/keyword search over global or tenant-isolated SOC learnings."""
        clean_q = (query or "").strip()
        if not clean_q:
            return []
        eff_limit = max(1, min(int(limit), 200))
        clean_status = str(status).strip() if status is not None and str(status).strip() else None
        clean_cat = str(category).strip() if category is not None and str(category).strip() else None
        clean_tid = str(tenant_id).strip().lower() if tenant_id is not None and str(tenant_id).strip() else None
        self._ensure_ready()

        rows: list[RowMapping] = []
        with self.session() as sess:
            if self._dialect == "sqlite":
                tokens = _FTS_TOKEN_RE.findall(clean_q)
                if tokens:
                    fts_expr = " AND ".join(f'"{tok}"' for tok in tokens[:8])
                    sql_str = (
                        "SELECT l.* FROM soc_learnings l "
                        "JOIN soc_learnings_fts f ON f.learning_id = l.id "
                        "WHERE soc_learnings_fts MATCH :fts_q "
                    )
                    params: dict[str, Any] = {"fts_q": fts_expr, "lim": eff_limit}
                    if clean_status is not None:
                        sql_str += "AND l.status = :st "
                        params["st"] = clean_status
                    if clean_cat is not None:
                        sql_str += "AND l.category = :cat "
                        params["cat"] = clean_cat
                    if clean_tid is not None:
                        if include_global:
                            sql_str += "AND (LOWER(l.tenant_id) = :tid OR l.tenant_scope = 'global') "
                        else:
                            sql_str += "AND LOWER(l.tenant_id) = :tid "
                        params["tid"] = clean_tid
                    sql_str += "ORDER BY l.pinned DESC, l.confidence DESC, l.updated_at DESC LIMIT :lim"
                    try:
                        rows = list(sess.execute(text(sql_str), params).mappings().all())
                    except SQLAlchemyError:
                        rows = []
                if not rows:
                    like_pat = f"%{_escape_like_pattern(clean_q)}%"
                    stmt = select(soc_learnings_table).where(
                        or_(
                            soc_learnings_table.c.title.like(like_pat, escape="|"),
                            soc_learnings_table.c.content.like(like_pat, escape="|"),
                            soc_learnings_table.c.tags_text.like(like_pat, escape="|"),
                        )
                    )
                    if clean_status is not None:
                        stmt = stmt.where(soc_learnings_table.c.status == clean_status)
                    if clean_cat is not None:
                        stmt = stmt.where(soc_learnings_table.c.category == clean_cat)
                    if clean_tid is not None:
                        if include_global:
                            stmt = stmt.where(
                                or_(
                                    func.lower(soc_learnings_table.c.tenant_id) == clean_tid,
                                    soc_learnings_table.c.tenant_scope == "global",
                                )
                            )
                        else:
                            stmt = stmt.where(func.lower(soc_learnings_table.c.tenant_id) == clean_tid)
                    stmt = stmt.order_by(
                        soc_learnings_table.c.pinned.desc(),
                        soc_learnings_table.c.confidence.desc(),
                        soc_learnings_table.c.updated_at.desc(),
                    ).limit(eff_limit)
                    rows = list(sess.execute(stmt).mappings().all())

            elif self._dialect == "postgres":
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                sql_pg = (
                    "SELECT * FROM soc_learnings "
                    "WHERE (to_tsvector('english', coalesce(title, '') || ' ' || coalesce(content, '') || ' ' || coalesce(tags_text, '')) "
                    "@@ plainto_tsquery('english', :q) "
                    "OR title ILIKE :like_pat ESCAPE '|' "
                    "OR content ILIKE :like_pat ESCAPE '|' "
                    "OR tags_text ILIKE :like_pat ESCAPE '|') "
                )
                params_pg: dict[str, Any] = {"q": clean_q, "like_pat": like_pat, "lim": eff_limit}
                if clean_status is not None:
                    sql_pg += "AND status = :st "
                    params_pg["st"] = clean_status
                if clean_cat is not None:
                    sql_pg += "AND category = :cat "
                    params_pg["cat"] = clean_cat
                if clean_tid is not None:
                    if include_global:
                        sql_pg += "AND (LOWER(tenant_id) = :tid OR tenant_scope = 'global') "
                    else:
                        sql_pg += "AND LOWER(tenant_id) = :tid "
                    params_pg["tid"] = clean_tid
                sql_pg += "ORDER BY pinned DESC, confidence DESC, updated_at DESC LIMIT :lim"
                rows = list(sess.execute(text(sql_pg), params_pg).mappings().all())

            elif self._dialect == "mysql":
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                bool_tokens = _MYSQL_BOOL_TOKEN_RE.findall(clean_q)
                if bool_tokens:
                    bool_q = " ".join(f"+{tok}*" for tok in bool_tokens[:8])
                    sql_mysql = (
                        "SELECT * FROM soc_learnings "
                        "WHERE (MATCH(title, content) AGAINST (:mq IN BOOLEAN MODE) "
                        "OR title LIKE :like_pat ESCAPE '|' "
                        "OR content LIKE :like_pat ESCAPE '|' "
                        "OR tags_text LIKE :like_pat ESCAPE '|') "
                    )
                    params_mysql: dict[str, Any] = {"mq": bool_q, "like_pat": like_pat, "lim": eff_limit}
                else:
                    sql_mysql = (
                        "SELECT * FROM soc_learnings "
                        "WHERE (title LIKE :like_pat ESCAPE '|' "
                        "OR content LIKE :like_pat ESCAPE '|' "
                        "OR tags_text LIKE :like_pat ESCAPE '|') "
                    )
                    params_mysql = {"like_pat": like_pat, "lim": eff_limit}
                if clean_status is not None:
                    sql_mysql += "AND status = :st "
                    params_mysql["st"] = clean_status
                if clean_cat is not None:
                    sql_mysql += "AND category = :cat "
                    params_mysql["cat"] = clean_cat
                if clean_tid is not None:
                    if include_global:
                        sql_mysql += "AND (LOWER(tenant_id) = :tid OR tenant_scope = 'global') "
                    else:
                        sql_mysql += "AND LOWER(tenant_id) = :tid "
                    params_mysql["tid"] = clean_tid
                sql_mysql += "ORDER BY pinned DESC, confidence DESC, updated_at DESC LIMIT :lim"
                rows = list(sess.execute(text(sql_mysql), params_mysql).mappings().all())

            else:
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                stmt = select(soc_learnings_table).where(
                    or_(
                        soc_learnings_table.c.title.like(like_pat, escape="|"),
                        soc_learnings_table.c.content.like(like_pat, escape="|"),
                        soc_learnings_table.c.tags_text.like(like_pat, escape="|"),
                    )
                )
                if clean_status is not None:
                    stmt = stmt.where(soc_learnings_table.c.status == clean_status)
                if clean_cat is not None:
                    stmt = stmt.where(soc_learnings_table.c.category == clean_cat)
                if clean_tid is not None:
                    if include_global:
                        stmt = stmt.where(
                            or_(
                                func.lower(soc_learnings_table.c.tenant_id) == clean_tid,
                                soc_learnings_table.c.tenant_scope == "global",
                            )
                        )
                    else:
                        stmt = stmt.where(func.lower(soc_learnings_table.c.tenant_id) == clean_tid)
                stmt = stmt.order_by(
                    soc_learnings_table.c.pinned.desc(),
                    soc_learnings_table.c.confidence.desc(),
                    soc_learnings_table.c.updated_at.desc(),
                ).limit(eff_limit)
                rows = list(sess.execute(stmt).mappings().all())

        return [self._row_to_learning_dict(r) for r in rows]

    def increment_learning_use(self, learning_id: str, delta: int = 1) -> bool:
        """Increment ``use_count`` on a SOC learning entry without altering its content."""
        clean_id = str(learning_id or "").strip()
        step = max(1, int(delta))
        if not clean_id:
            return False
        self._ensure_ready()
        def _tx(sess: Session) -> bool:
            res = cast(
                CursorResult[Any],
                sess.execute(
                    update(soc_learnings_table)
                    .where(soc_learnings_table.c.id == clean_id)
                    .values(use_count=soc_learnings_table.c.use_count + step)
                ),
            )
            return bool(res.rowcount and res.rowcount > 0)

        return self._run_write_tx(_tx)

    def delete_learning(self, learning_id: str) -> bool:
        clean_id = str(learning_id or "").strip()
        if not clean_id:
            return False
        self._ensure_ready()

        def _tx(sess: Session) -> bool:
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(soc_learnings_table).where(soc_learnings_table.c.id == clean_id)
                ),
            )
            if self._dialect == "sqlite":
                sess.execute(
                    text("DELETE FROM soc_learnings_fts WHERE learning_id = :lid"),
                    {"lid": clean_id},
                )
            return bool(res.rowcount and res.rowcount > 0)

        return self._run_write_tx(_tx)

    # ------------------------------------------------------------------
    # Discovered Tenants Registry
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_discovered_tenant(row: Mapping[Any, Any]) -> dict[str, Any]:
        def _parse_list(key: str) -> list[str]:
            try:
                parsed = json.loads(row.get(key) or "[]")
            except ValueError:
                parsed = []
            if not isinstance(parsed, list):
                return []
            return [str(x).strip() for x in parsed if str(x).strip()]

        return {
            "tenant_id": str(row.get("tenant_id") or "").strip(),
            "display_name": str(row.get("display_name") or "").strip(),
            "tenant_field": str(row.get("tenant_field") or "tenant").strip() or "tenant",
            "aliases": _parse_list("aliases_json"),
            "sources": _parse_list("sources_json"),
            "indexes": _parse_list("indexes_json"),
            "s1_sites": _parse_list("s1_sites_json"),
            "hosts": _parse_list("hosts_json"),
            "users": _parse_list("users_json"),
            "roles": _parse_list("roles_json"),
            "first_seen_at": float(row.get("first_seen_at") or 0.0),
            "last_seen_at": float(row.get("last_seen_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
        }

    def upsert_discovered_tenant(
        self,
        *,
        tenant_id: str,
        display_name: str = "",
        tenant_field: str = "",
        aliases: Sequence[str] = (),
        sources: Sequence[str] = (),
        indexes: Sequence[str] = (),
        s1_sites: Sequence[str] = (),
        hosts: Sequence[str] = (),
        users: Sequence[str] = (),
        roles: Sequence[str] = (),
        seen_at: float | None = None,
    ) -> dict[str, Any] | None:
        """Insert or merge-update a discovered tenant record in ``discovered_tenants``."""
        raw_tid = str(redact_sensitive_data(str(tenant_id or "").strip(), preserve_env_var_refs=True)).strip()
        if not raw_tid:
            return None
        clean_tid = raw_tid[:256]
        clean_disp = str(redact_sensitive_data(str(display_name or "").strip(), preserve_env_var_refs=True)).strip()[:256]
        clean_tfield = str(redact_sensitive_data(str(tenant_field or "").strip(), preserve_env_var_refs=True)).strip()[:128]
        now = float(seen_at) if seen_at is not None else time.time()
        self._ensure_ready()

        def _merge_unique(existing_vals: Sequence[str], new_vals: Sequence[str], cap: int = 50) -> list[str]:
            out: list[str] = []
            seen_low: set[str] = set()
            for item in (*existing_vals, *new_vals):
                s = str(redact_sensitive_data(str(item or "").strip(), preserve_env_var_refs=True)).strip()
                if not s:
                    continue
                low = s.lower()
                if low in seen_low:
                    continue
                seen_low.add(low)
                out.append(s[:160])
                if len(out) >= cap:
                    break
            return out

        def _tx(sess: Session) -> dict[str, Any]:
            existing = sess.execute(
                select(discovered_tenants_table).where(
                    func.lower(discovered_tenants_table.c.tenant_id) == clean_tid.lower()
                )
            ).mappings().first()

            if existing is None:
                values = {
                    "tenant_id": clean_tid,
                    "display_name": clean_disp or clean_tid,
                    "tenant_field": clean_tfield or "tenant",
                    "aliases_json": _json_dumps_safe(_merge_unique((), aliases)),
                    "sources_json": _json_dumps_safe(_merge_unique((), sources)),
                    "indexes_json": _json_dumps_safe(_merge_unique((), indexes)),
                    "s1_sites_json": _json_dumps_safe(_merge_unique((), s1_sites)),
                    "hosts_json": _json_dumps_safe(_merge_unique((), hosts)),
                    "users_json": _json_dumps_safe(_merge_unique((), users)),
                    "roles_json": _json_dumps_safe(_merge_unique((), roles)),
                    "first_seen_at": now,
                    "last_seen_at": now,
                    "updated_at": time.time(),
                }
                sess.execute(insert(discovered_tenants_table).values(**values))
                saved = sess.execute(
                    select(discovered_tenants_table).where(discovered_tenants_table.c.tenant_id == clean_tid)
                ).mappings().one()
                return self._row_to_discovered_tenant(saved)

            ex = self._row_to_discovered_tenant(existing)
            canonical_tid = ex["tenant_id"]
            next_disp = clean_disp if (clean_disp and (not ex["display_name"] or ex["display_name"] == canonical_tid)) else ex["display_name"]
            next_tfield = clean_tfield if (clean_tfield and (not ex["tenant_field"] or ex["tenant_field"] == "tenant")) else ex["tenant_field"]
            values = {
                "display_name": next_disp or canonical_tid,
                "tenant_field": next_tfield or "tenant",
                "aliases_json": _json_dumps_safe(_merge_unique(ex["aliases"], aliases)),
                "sources_json": _json_dumps_safe(_merge_unique(ex["sources"], sources)),
                "indexes_json": _json_dumps_safe(_merge_unique(ex["indexes"], indexes)),
                "s1_sites_json": _json_dumps_safe(_merge_unique(ex["s1_sites"], s1_sites)),
                "hosts_json": _json_dumps_safe(_merge_unique(ex["hosts"], hosts)),
                "users_json": _json_dumps_safe(_merge_unique(ex["users"], users)),
                "roles_json": _json_dumps_safe(_merge_unique(ex["roles"], roles)),
                "last_seen_at": max(float(ex["last_seen_at"] or 0.0), now),
                "updated_at": time.time(),
            }
            sess.execute(
                update(discovered_tenants_table)
                .where(discovered_tenants_table.c.tenant_id == canonical_tid)
                .values(**values)
            )
            saved = sess.execute(
                select(discovered_tenants_table).where(discovered_tenants_table.c.tenant_id == canonical_tid)
            ).mappings().one()
            return self._row_to_discovered_tenant(saved)

        return self._run_write_tx(_tx)

    def list_discovered_tenants(self, *, limit: int = 500) -> list[dict[str, Any]]:
        """List discovered tenants ordered by most recently seen."""
        if limit <= 0:
            return []
        self._ensure_ready()
        stmt = (
            select(discovered_tenants_table)
            .order_by(
                discovered_tenants_table.c.last_seen_at.desc(),
                discovered_tenants_table.c.tenant_id.asc(),
            )
            .limit(int(limit))
        )
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_discovered_tenant(r) for r in rows]

    def get_discovered_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        """Fetch a discovered tenant by ``tenant_id`` (case-insensitive)."""
        clean_tid = str(tenant_id or "").strip()
        if not clean_tid:
            return None
        self._ensure_ready()
        with self.session() as sess:
            row = sess.execute(
                select(discovered_tenants_table).where(
                    func.lower(discovered_tenants_table.c.tenant_id) == clean_tid.lower()
                )
            ).mappings().first()
        return self._row_to_discovered_tenant(row) if row is not None else None

    def clear_all_knowledge(self) -> dict[str, int]:
        """Delete all rows from ``soc_learning_revisions``, ``soc_learnings``, and ``discovered_tenants``."""
        self._ensure_ready()

        def _tx(sess: Session) -> dict[str, int]:
            revs = cast(CursorResult[Any], sess.execute(delete(soc_learning_revisions_table))).rowcount or 0
            learns = cast(CursorResult[Any], sess.execute(delete(soc_learnings_table))).rowcount or 0
            tenants = cast(CursorResult[Any], sess.execute(delete(discovered_tenants_table))).rowcount or 0
            if self._dialect == "sqlite":
                sess.execute(text("DELETE FROM soc_learnings_fts"))
            return {
                "soc_learning_revisions": int(revs),
                "soc_learnings": int(learns),
                "discovered_tenants": int(tenants),
            }

        return self._run_write_tx(_tx)

    def record_learning_revision(
        self,
        *,
        learning_id: str,
        action: str,
        actor: str = "",
        previous_content: str = "",
        new_content: str = "",
        previous_status: str = "",
        new_status: str = "",
        snapshot: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append an immutable revision entry for learning rollback & auditability."""
        self._ensure_ready()
        clean_id = str(learning_id or "").strip()
        now = time.time()
        redacted_snap_raw = redact_sensitive_data(
            dict(snapshot) if snapshot else {},
            preserve_env_var_refs=True,
        )
        redacted_snap = dict(redacted_snap_raw) if isinstance(redacted_snap_raw, Mapping) else {}

        def _tx(sess: Session) -> int:
            prev_rev = sess.execute(
                select(soc_learning_revisions_table.c.revision_no)
                .where(soc_learning_revisions_table.c.learning_id == clean_id)
                .order_by(soc_learning_revisions_table.c.revision_no.desc())
                .limit(1)
            ).first()
            n_rev = int(prev_rev[0]) + 1 if prev_rev is not None else 1
            sess.execute(
                insert(soc_learning_revisions_table).values(
                    learning_id=clean_id,
                    revision_no=n_rev,
                    action=str(action or "edit")[:64],
                    actor=str(redact_sensitive_data(actor or self._config.analyst_id))[:128],
                    previous_content=str(
                        redact_sensitive_data(previous_content or "", preserve_env_var_refs=True)
                    ),
                    new_content=str(
                        redact_sensitive_data(new_content or "", preserve_env_var_refs=True)
                    ),
                    previous_status=str(previous_status or "")[:32],
                    new_status=str(new_status or "")[:32],
                    snapshot_json=_json_dumps_safe(redacted_snap),
                    created_at=now,
                )
            )
            return n_rev

        next_rev = self._run_write_tx(_tx)
        return {
            "learning_id": clean_id,
            "revision_no": next_rev,
            "action": action,
            "created_at": now,
        }

    def get_learning_revisions(self, learning_id: str) -> list[dict[str, Any]]:
        clean_id = str(learning_id or "").strip()
        if not clean_id:
            return []
        self._ensure_ready()
        with self.session() as sess:
            rows = sess.execute(
                select(soc_learning_revisions_table)
                .where(soc_learning_revisions_table.c.learning_id == clean_id)
                .order_by(soc_learning_revisions_table.c.revision_no.desc())
            ).mappings().all()
        out: list[dict[str, Any]] = []
        for row in rows:
            try:
                snap = json.loads(row.get("snapshot_json") or "{}")
            except ValueError:
                snap = {}
            out.append(
                {
                    "learning_id": row["learning_id"],
                    "revision_no": int(row["revision_no"]),
                    "action": row["action"],
                    "actor": row["actor"],
                    "previous_content": row["previous_content"],
                    "new_content": row["new_content"],
                    "previous_status": row["previous_status"],
                    "new_status": row["new_status"],
                    "snapshot": snap if isinstance(snap, dict) else {},
                    "created_at": float(row["created_at"]),
                }
            )
        return out

    # ------------------------------------------------------------------
    # Idempotent Legacy File Migration & Rolling Retention Pruning
    # ------------------------------------------------------------------

    def migrate_legacy_files(self, cache_dir: Path | str) -> dict[str, int]:
        """Idempotently import ``alerts/*.json``, ``event_ai_panels.json``, ``ai_policy.json``, ``ai_audit.jsonl``."""
        self._ensure_ready()
        root = Path(cache_dir).expanduser()
        counts: dict[str, int] = {
            "alerts_sources": 0,
            "alert_items": 0,
            "events": 0,
            "panels": 0,
            "policies": 0,
            "audits": 0,
        }
        if not root.exists():
            return counts

        alerts_dir = root if root.name == "alerts" else (root / "alerts")
        if alerts_dir.is_dir():
            for json_path in sorted(alerts_dir.glob("*.json")):
                if json_path.name == "unavailable_images.json":
                    continue
                try:
                    raw_text = json_path.read_text(encoding="utf-8", errors="replace").strip()
                    if not raw_text:
                        continue
                    parsed = json.loads(raw_text)
                except Exception as exc:
                    logger.debug("Skipping unreadable legacy alert cache %s: %s", json_path, exc)
                    continue
                if not isinstance(parsed, Mapping):
                    continue
                raw_items = parsed.get("items")
                if not isinstance(raw_items, list):
                    continue
                source_name = str(parsed.get("source") or json_path.stem).strip() or json_path.stem
                timeframe = str(parsed.get("timeframe") or "last_24h").strip() or "last_24h"
                meta = parsed.get("meta")
                try:
                    fetched_at = float(parsed.get("fetched_at") or json_path.stat().st_mtime)
                except (TypeError, ValueError, OSError):
                    fetched_at = time.time()
                valid_items = [it for it in raw_items if isinstance(it, Mapping)]
                if self.get_alerts_snapshot(source_name) is None:
                    self.upsert_alerts_snapshot(
                        source_name,
                        valid_items,
                        timeframe=timeframe,
                        meta=meta if isinstance(meta, Mapping) else None,
                        fetched_at=fetched_at,
                    )
                    counts["alerts_sources"] += 1
                    counts["alert_items"] += len(valid_items)

        panels_path = root / "event_ai_panels.json"
        if panels_path.is_file():
            try:
                raw_text = panels_path.read_text(encoding="utf-8", errors="replace").strip()
                parsed_panels = json.loads(raw_text) if raw_text else None
            except Exception as exc:
                logger.debug("Skipping corrupt legacy event_ai_panels.json %s: %s", panels_path, exc)
                parsed_panels = None
            if isinstance(parsed_panels, Mapping):
                events_raw = parsed_panels.get("events")
                if isinstance(events_raw, Mapping):
                    for map_key, rec in events_raw.items():
                        if not isinstance(rec, Mapping):
                            continue
                        ev_candidate = rec.get("event")
                        ev_raw: Mapping[str, Any] = (
                            ev_candidate if isinstance(ev_candidate, Mapping) else rec
                        )
                        ev_dict = dict(ev_raw)
                        ev_key = str(ev_dict.get("event_key") or map_key or "").strip()
                        if not ev_key:
                            continue
                        ev_dict["event_key"] = ev_key
                        if self.get_unique_event(ev_key) is None:
                            if self.upsert_unique_event(ev_dict):
                                counts["events"] += 1
                        panels_raw = rec.get("panels")
                        if isinstance(panels_raw, list):
                            existing_ids = {
                                str(p.get("entry_id") or "")
                                for p in self.get_event_panels(ev_key)
                            }
                            for p_raw in panels_raw:
                                if not isinstance(p_raw, Mapping):
                                    continue
                                pid = str(p_raw.get("entry_id") or "").strip()
                                if pid and pid in existing_ids:
                                    continue
                                self.add_event_panel(ev_key, p_raw)
                                if pid:
                                    existing_ids.add(pid)
                                counts["panels"] += 1

        policy_path = root / "ai_policy.json"
        if policy_path.is_file():
            try:
                raw_text = policy_path.read_text(encoding="utf-8", errors="replace").strip()
                parsed_policy = json.loads(raw_text) if raw_text else None
            except Exception as exc:
                logger.debug("Skipping corrupt legacy ai_policy.json %s: %s", policy_path, exc)
                parsed_policy = None
            if isinstance(parsed_policy, Mapping) and self.load_ai_policy() is None:
                from soclens.agent_policy import AIPolicyConfig

                normalized_pol = AIPolicyConfig.from_dict(parsed_policy)
                self.save_ai_policy(normalized_pol.to_dict())
                counts["policies"] += 1

        audit_path = root / "ai_audit.jsonl"
        if audit_path.is_file():
            try:
                lines = audit_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError as exc:
                logger.debug("Skipping unreadable legacy ai_audit.jsonl %s: %s", audit_path, exc)
                lines = []
            parsed_entries: list[AuditEntry] = []
            seen_file_ids: set[str] = set()
            for line in lines:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    raw_obj = json.loads(stripped)
                except ValueError:
                    continue
                if not isinstance(raw_obj, Mapping):
                    continue
                entry = AuditEntry.from_dict(raw_obj)
                if entry is None:
                    continue
                eid = entry.entry_id.strip() if isinstance(entry.entry_id, str) else ""
                if not eid:
                    eid = uuid.uuid4().hex[:16]
                if eid in seen_file_ids:
                    continue
                seen_file_ids.add(eid)
                parsed_entries.append(
                    AuditEntry(
                        entry_id=eid,
                        timestamp=entry.timestamp,
                        run_id=entry.run_id,
                        event_key=entry.event_key,
                        provider=entry.provider,
                        mode=entry.mode,
                        event_type=entry.event_type,
                        tool_name=entry.tool_name,
                        allowed=entry.allowed,
                        reason=entry.reason,
                        payload=entry.payload,
                        analyst_id=entry.analyst_id,
                        workstation_id=entry.workstation_id,
                    )
                )
            if parsed_entries:
                def _audit_tx(sess: Session) -> int:
                    existing_audit_ids = {
                        str(r[0])
                        for r in sess.execute(select(audit_logs_table.c.entry_id)).all()
                    }
                    audit_rows: list[dict[str, Any]] = []
                    for entry in parsed_entries:
                        if entry.entry_id in existing_audit_ids:
                            continue
                        existing_audit_ids.add(entry.entry_id)
                        ts_str = (
                            entry.timestamp.strip()
                            if isinstance(entry.timestamp, str)
                            else ""
                        )
                        if not ts_str:
                            ts_str = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                        created_at = _parse_timestamp_epoch(ts_str, fallback=time.time())
                        raw_payload = (
                            dict(entry.payload)
                            if isinstance(entry.payload, Mapping)
                            else {}
                        )
                        redacted_payload_obj = redact_sensitive_data(raw_payload)
                        redacted_payload: dict[str, Any] = (
                            dict(redacted_payload_obj)
                            if isinstance(redacted_payload_obj, Mapping)
                            else {}
                        )
                        analyst_id = (
                            getattr(entry, "analyst_id", "") or ""
                        ).strip() or self._config.analyst_id
                        workstation_id = (
                            getattr(entry, "workstation_id", "") or ""
                        ).strip() or self._config.workstation_id
                        sanitized_entry = AuditEntry(
                            entry_id=entry.entry_id,
                            timestamp=ts_str,
                            run_id=str(entry.run_id or "")[:128],
                            event_key=str(redact_sensitive_data(entry.event_key or ""))[:512],
                            provider=str(redact_sensitive_data(entry.provider or ""))[:64],
                            mode=str(entry.mode or "")[:64],
                            event_type=entry.event_type,
                            tool_name=str(redact_sensitive_data(entry.tool_name or ""))[:128],
                            allowed=entry.allowed,
                            reason=str(redact_sensitive_data(entry.reason or "")),
                            payload=redacted_payload,
                            analyst_id=str(redact_sensitive_data(analyst_id))[:128],
                            workstation_id=str(redact_sensitive_data(workstation_id))[:128],
                        )
                        audit_rows.append(
                            {
                                "entry_id": sanitized_entry.entry_id,
                                "profile_name": self._effective_profile(),
                                "timestamp": sanitized_entry.timestamp,
                                "created_at": created_at,
                                "run_id": sanitized_entry.run_id,
                                "event_key": sanitized_entry.event_key,
                                "provider": sanitized_entry.provider,
                                "mode": sanitized_entry.mode,
                                "event_type": sanitized_entry.event_type[:64],
                                "tool_name": sanitized_entry.tool_name,
                                "allowed": sanitized_entry.allowed,
                                "reason": sanitized_entry.reason,
                                "payload_json": _json_dumps_safe(sanitized_entry.payload),
                                "ocsf_json": _json_dumps_safe(sanitized_entry.to_ocsf()),
                                "analyst_id": sanitized_entry.analyst_id,
                                "workstation_id": sanitized_entry.workstation_id,
                            }
                        )
                    if audit_rows:
                        self._insert_audit_rows(sess, audit_rows)
                    return len(audit_rows)

                counts["audits"] += self._run_write_tx(_audit_tx)

        return counts

    def prune_expired(
        self,
        *,
        retention_days: int | None = None,
        alert_max_days: int | None = None,
    ) -> dict[str, int]:
        """Prune historical alerts, IOC sightings, panels, and audit logs older than ``retention_days``.

        When ``alert_max_days`` is provided (e.g. 30 days max DB alert cache), alert history and
        cached ``alert_snapshots`` items are capped at ``min(retention_days, alert_max_days)``.
        Never deletes ``soc_learnings`` with ``source == "base_seed"`` or ``pinned == True``.
        """
        eff_days = self._config.retention_days if retention_days is None else int(retention_days)
        if eff_days <= 0:
            return {
                "alerts_history": 0,
                "alert_snapshots_items_pruned": 0,
                "ioc_sightings": 0,
                "event_ai_panels": 0,
                "unique_events": 0,
                "audit_logs": 0,
            }
        self._ensure_ready()
        now_ts = time.time()
        cutoff = now_ts - (eff_days * 86400.0)
        if alert_max_days is not None and int(alert_max_days) > 0:
            eff_alert_days = min(eff_days, int(alert_max_days))
            alert_cutoff = now_ts - (eff_alert_days * 86400.0)
            alert_filter = or_(
                alerts_history_table.c.fetched_at < alert_cutoff,
                alerts_history_table.c.occurred_at < alert_cutoff,
            )
        else:
            eff_alert_days = eff_days
            alert_cutoff = cutoff
            alert_filter = alerts_history_table.c.fetched_at < alert_cutoff

        def _tx(sess: Session) -> dict[str, int]:
            counts_out: dict[str, int] = {}
            if self._dialect == "sqlite":
                expired_alert_ids = [
                    int(r[0])
                    for r in sess.execute(
                        select(alerts_history_table.c.id).where(alert_filter)
                    ).all()
                ]
                if expired_alert_ids:
                    for rid in expired_alert_ids:
                        sess.execute(
                            text("DELETE FROM alerts_history_fts WHERE alert_row_id = :rid"),
                            {"rid": rid},
                        )
            res_alerts = cast(
                CursorResult[Any],
                sess.execute(delete(alerts_history_table).where(alert_filter)),
            )
            counts_out["alerts_history"] = int(res_alerts.rowcount or 0)

            snap_items_pruned = 0
            if alert_max_days is not None and int(alert_max_days) > 0:
                from soclens.alert_cache import (
                    canonical_timeframe_for_seconds,
                    filter_items_within_max_age,
                    normalize_covered_ranges,
                    timeframe_window_seconds,
                )

                max_alert_secs = float(eff_alert_days * 86400.0)
                snap_rows = (
                    sess.execute(
                        select(
                            alert_snapshots_table.c.profile_name,
                            alert_snapshots_table.c.source,
                            alert_snapshots_table.c.timeframe,
                            alert_snapshots_table.c.meta_json,
                            alert_snapshots_table.c.items_json,
                        )
                    )
                    .mappings()
                    .all()
                )
                for srow in snap_rows:
                    try:
                        raw_items = json.loads(srow["items_json"] or "[]")
                    except ValueError:
                        continue
                    if not isinstance(raw_items, list):
                        continue
                    kept_items = filter_items_within_max_age(
                        raw_items, max_age_seconds=max_alert_secs, now=now_ts
                    )
                    try:
                        meta_obj = json.loads(srow["meta_json"] or "{}")
                        if not isinstance(meta_obj, dict):
                            meta_obj = {}
                    except ValueError:
                        meta_obj = {}
                    meta_changed = False
                    if "covered_seconds" in meta_obj and meta_obj["covered_seconds"] is not None:
                        try:
                            cov_s = float(meta_obj["covered_seconds"])
                            if cov_s > max_alert_secs:
                                meta_obj["covered_seconds"] = max_alert_secs
                                meta_obj["covered_timeframe"] = canonical_timeframe_for_seconds(max_alert_secs)
                                meta_changed = True
                        except (TypeError, ValueError):
                            pass
                    if "covered_ranges" in meta_obj:
                        norm_ranges = normalize_covered_ranges(
                            meta_obj["covered_ranges"],
                            min_epoch=alert_cutoff,
                            max_epoch=now_ts,
                        )
                        if norm_ranges != meta_obj["covered_ranges"]:
                            meta_obj["covered_ranges"] = norm_ranges
                            meta_changed = True
                    trimmed_cnt = max(0, len(raw_items) - len(kept_items))
                    cur_tf_str = str(srow.get("timeframe") or "")
                    cur_tf_secs = timeframe_window_seconds(cur_tf_str)
                    if (
                        not meta_obj.get("covered_timeframe")
                        and ((cur_tf_secs is not None and cur_tf_secs > max_alert_secs) or cur_tf_str == "any")
                    ):
                        meta_obj["covered_seconds"] = max_alert_secs
                        meta_obj["covered_timeframe"] = canonical_timeframe_for_seconds(max_alert_secs)
                        meta_changed = True
                    if trimmed_cnt > 0 or meta_changed:
                        snap_items_pruned += trimmed_cnt
                        upd_vals: dict[str, Any] = {
                            "items_json": _json_dumps_safe(kept_items),
                            "meta_json": _json_dumps_safe(meta_obj),
                            "updated_at": now_ts,
                        }
                        if meta_obj.get("covered_timeframe"):
                            upd_vals["timeframe"] = str(meta_obj["covered_timeframe"])
                        sess.execute(
                            update(alert_snapshots_table)
                            .where(
                                and_(
                                    alert_snapshots_table.c.profile_name
                                    == str(srow.get("profile_name") or "default"),
                                    alert_snapshots_table.c.source == srow["source"],
                                )
                            )
                            .values(**upd_vals)
                        )
            counts_out["alert_snapshots_items_pruned"] = snap_items_pruned

            res_iocs = cast(
                CursorResult[Any],
                sess.execute(
                    delete(ioc_sightings_table).where(ioc_sightings_table.c.last_seen_at < cutoff)
                ),
            )
            counts_out["ioc_sightings"] = int(res_iocs.rowcount or 0)

            res_panels = cast(
                CursorResult[Any],
                sess.execute(
                    delete(event_ai_panels_table).where(event_ai_panels_table.c.created_at < cutoff)
                ),
            )
            counts_out["event_ai_panels"] = int(res_panels.rowcount or 0)

            remaining_panel_keys = select(event_ai_panels_table.c.event_key).distinct()
            res_events = cast(
                CursorResult[Any],
                sess.execute(
                    delete(unique_events_table).where(
                        and_(
                            unique_events_table.c.updated_at < cutoff,
                            ~unique_events_table.c.event_key.in_(remaining_panel_keys),
                        )
                    )
                ),
            )
            counts_out["unique_events"] = int(res_events.rowcount or 0)

            res_audits = cast(
                CursorResult[Any],
                sess.execute(
                    delete(audit_logs_table).where(audit_logs_table.c.created_at < cutoff)
                ),
            )
            counts_out["audit_logs"] = int(res_audits.rowcount or 0)
            return counts_out

        return self._run_write_tx(_tx)

    # ------------------------------------------------------------------
    # Free-Form Hunt & Research Chat Threads Persistence
    # ------------------------------------------------------------------

    @staticmethod
    @staticmethod
    def _parse_shared_with(raw: Any) -> _PyList[str]:
        if raw is None:
            return []
        items: Any = raw
        if isinstance(raw, str):
            txt = raw.strip()
            if not txt:
                return []
            try:
                items = json.loads(txt)
            except ValueError:
                items = [p.strip() for p in txt.split(",") if p.strip()]
        if not isinstance(items, (list, tuple, set)):
            return []
        seen: set[str] = set()
        out: _PyList[str] = []
        for entry in items:
            norm = normalize_analyst_id(str(entry or "").strip())
            if norm and norm not in seen:
                seen.add(norm)
                out.append(norm)
        return out

    @classmethod
    def _thread_visible_to(cls, row: Mapping[Any, Any], viewer_id: str | None) -> bool:
        owner_id = str(row.get("owner_id") or "")
        if viewer_id and analyst_ids_match(owner_id, viewer_id):
            return True
        if not bool(row.get("is_shared", False)):
            return False
        shared_with = cls._parse_shared_with(row.get("shared_with_json"))
        if not shared_with:
            return True
        norm_viewer = normalize_analyst_id(viewer_id)
        return bool(norm_viewer and norm_viewer in shared_with)

    @staticmethod
    def _row_to_freeform_thread(
        row: Mapping[Any, Any],
        *,
        message_count: int = 0,
        viewer_id: str | None = None,
    ) -> dict[str, Any]:
        owner_id = str(row.get("owner_id") or "")
        is_shared = bool(row.get("is_shared", False))
        shared_with = StorageManager._parse_shared_with(row.get("shared_with_json"))
        has_viewer = viewer_id is not None and bool(str(viewer_id).strip())
        is_owner = analyst_ids_match(owner_id, viewer_id) if has_viewer else True
        return {
            "id": str(row["id"]),
            "profile_name": str(row["profile_name"]),
            "owner_id": owner_id,
            "owner_workstation": str(row.get("owner_workstation") or ""),
            "is_shared": is_shared,
            "shared_at": str(row.get("shared_at") or ""),
            "shared_with": shared_with,
            "is_owner": is_owner,
            "can_unshare": is_owner,
            "can_delete": is_owner,
            "title": str(row["title"]),
            "pinned": bool(row["pinned"]),
            "provider": str(row["provider"]),
            "model": str(row["model"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "message_count": int(message_count),
        }

    @staticmethod
    def _row_to_freeform_message(row: Mapping[Any, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "thread_id": str(row["thread_id"]),
            "seq": int(row["seq"]),
            "role": str(row["role"]),
            "author_id": str(row.get("author_id") or ""),
            "content": str(row["content"]),
            "thinking_steps": _parse_json_list_safe(row["thinking_json"]),
            "tool_calls": _parse_json_list_safe(row["tool_calls_json"]),
            "matched_findings": _parse_json_list_safe(row["matched_findings_json"]),
            "short_note": str(row["short_note"]),
            "created_at": str(row["created_at"]),
        }

    def list_freeform_threads(
        self,
        *,
        profile_name: str | None = None,
        limit: int = 200,
        viewer_id: str | None = None,
        scope: str = "all",
    ) -> _PyList[dict[str, Any]]:
        """List free-form threads visible to ``viewer_id`` (owned + shared)."""
        self._ensure_ready()
        eff_limit = max(1, min(int(limit), 1000))
        clean_profile = (
            ""
            if profile_name == "*"
            else self._effective_profile(profile_name)
        )
        eff_viewer = (
            str(viewer_id).strip()[:128]
            if viewer_id is not None and str(viewer_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )
        norm_viewer = normalize_analyst_id(eff_viewer)
        clean_scope = str(scope or "all").strip().lower()

        with self.session() as sess:
            stmt = select(freeform_threads_table)
            if clean_profile:
                stmt = stmt.where(freeform_threads_table.c.profile_name == clean_profile)
            if clean_scope == "mine":
                if norm_viewer:
                    stmt = stmt.where(func.lower(freeform_threads_table.c.owner_id) == norm_viewer)
                else:
                    stmt = stmt.where(freeform_threads_table.c.owner_id == "")
            elif clean_scope == "shared":
                stmt = stmt.where(freeform_threads_table.c.is_shared.is_(True))
            else:
                if norm_viewer:
                    stmt = stmt.where(
                        or_(
                            func.lower(freeform_threads_table.c.owner_id) == norm_viewer,
                            freeform_threads_table.c.is_shared.is_(True),
                        )
                    )
                else:
                    stmt = stmt.where(freeform_threads_table.c.is_shared.is_(True))
            stmt = stmt.order_by(
                freeform_threads_table.c.pinned.desc(),
                freeform_threads_table.c.updated_at.desc(),
                freeform_threads_table.c.id.desc(),
            ).limit(eff_limit)
            rows = list(sess.execute(stmt).mappings().all())
            if clean_scope != "mine":
                rows = [r for r in rows if self._thread_visible_to(r, eff_viewer)]

            counts_by_id: dict[str, int] = {}
            thread_ids = [str(r["id"]) for r in rows]
            if thread_ids:
                count_rows = sess.execute(
                    select(
                        freeform_messages_table.c.thread_id,
                        func.count(freeform_messages_table.c.id),
                    )
                    .where(freeform_messages_table.c.thread_id.in_(thread_ids))
                    .group_by(freeform_messages_table.c.thread_id)
                ).all()
                counts_by_id = {str(tid): int(cnt) for tid, cnt in count_rows}

        return [
            self._row_to_freeform_thread(
                r,
                message_count=counts_by_id.get(str(r["id"]), 0),
                viewer_id=eff_viewer,
            )
            for r in rows
        ]

    def create_freeform_thread(
        self,
        *,
        thread_id: str | None = None,
        title: str = "New Hunt",
        profile_name: str | None = None,
        pinned: bool = False,
        provider: str = "",
        model: str = "",
        owner_id: str | None = None,
        owner_workstation: str | None = None,
        is_shared: bool = False,
        shared_with: _PyList[str] | None = None,
    ) -> dict[str, Any]:
        """Create and persist a new free-form hunt chat thread owned by ``owner_id``."""
        self._ensure_ready()
        clean_id = (
            str(thread_id).strip()[:128]
            if thread_id is not None and str(thread_id).strip()
            else f"ff-{uuid.uuid4().hex[:16]}"
        )
        eff_profile = (
            str(profile_name).strip()[:128]
            if profile_name is not None and str(profile_name).strip()
            else (self._config.profile_name or "default")[:128]
        )
        eff_owner = (
            str(owner_id).strip()[:128]
            if owner_id is not None and str(owner_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )
        eff_ws = (
            str(owner_workstation).strip()[:128]
            if owner_workstation is not None and str(owner_workstation).strip()
            else str(self._config.workstation_id or "").strip()[:128]
        )
        safe_owner = str(redact_sensitive_data(eff_owner))[:128]
        safe_ws = str(redact_sensitive_data(eff_ws))[:128]
        safe_title = str(
            redact_sensitive_data(str(title or "New Hunt").strip() or "New Hunt", preserve_env_var_refs=True)
        )
        safe_provider = str(redact_sensitive_data(str(provider or "").strip()))[:64]
        safe_model = str(redact_sensitive_data(str(model or "").strip()))[:128]
        now_iso = _now_iso()
        shared_with_list = self._parse_shared_with(shared_with)
        shared_flag = bool(is_shared) or bool(shared_with_list)

        row_values = {
            "id": clean_id,
            "profile_name": eff_profile,
            "owner_id": safe_owner,
            "owner_workstation": safe_ws,
            "is_shared": shared_flag,
            "shared_at": now_iso if shared_flag else "",
            "shared_with_json": json.dumps(shared_with_list if shared_flag else [], separators=(",", ":")),
            "title": safe_title,
            "pinned": bool(pinned),
            "provider": safe_provider,
            "model": safe_model,
            "created_at": now_iso,
            "updated_at": now_iso,
        }

        def _tx(sess: Session) -> None:
            sess.execute(insert(freeform_threads_table).values(**row_values))

        self._run_write_tx(_tx)
        out = {
            **row_values,
            "shared_with": shared_with_list if shared_flag else [],
            "is_owner": True,
            "can_unshare": True,
            "can_delete": True,
            "message_count": 0,
            "messages": [],
        }
        out.pop("shared_with_json", None)
        return out

    def get_freeform_thread(
        self,
        thread_id: str,
        *,
        viewer_id: str | None = None,
        enforce_access: bool = False,
        include_messages: bool = True,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Fetch a free-form thread with ordered messages, enforcing privacy when requested."""
        clean_id = str(thread_id or "").strip()
        if not clean_id:
            return None
        self._ensure_ready()
        eff_viewer = (
            str(viewer_id).strip()[:128]
            if viewer_id is not None and str(viewer_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )
        msg_rows: list[Any] = []
        with self.session() as sess:
            t_stmt = select(freeform_threads_table).where(
                freeform_threads_table.c.id == clean_id
            )
            if profile_name != "*":
                t_stmt = t_stmt.where(
                    freeform_threads_table.c.profile_name
                    == self._effective_profile(profile_name)
                )
            t_row = sess.execute(t_stmt).mappings().first()
            if t_row is None:
                return None
            row_owner = str(t_row.get("owner_id") or "")
            if enforce_access and not self._thread_visible_to(t_row, eff_viewer):
                raise PermissionError(
                    f"Thread {clean_id} is private to owner {row_owner or 'another analyst'}."
                )
            if include_messages:
                msg_rows = list(
                    sess.execute(
                        select(freeform_messages_table)
                        .where(freeform_messages_table.c.thread_id == clean_id)
                        .order_by(
                            freeform_messages_table.c.seq.asc(),
                            freeform_messages_table.c.created_at.asc(),
                            freeform_messages_table.c.id.asc(),
                        )
                    )
                    .mappings()
                    .all()
                )
        messages = [self._row_to_freeform_message(m) for m in msg_rows] if include_messages else []
        out = self._row_to_freeform_thread(t_row, message_count=len(messages), viewer_id=eff_viewer)
        out["messages"] = messages
        return out

    def update_freeform_thread(
        self,
        thread_id: str,
        *,
        title: str | None = None,
        pinned: bool | None = None,
        provider: str | None = None,
        model: str | None = None,
        is_shared: bool | None = None,
        shared_with: _PyList[str] | None = None,
        actor_id: str | None = None,
        enforce_ownership: bool = False,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Update mutable metadata or sharing state on a free-form thread."""
        clean_id = str(thread_id or "").strip()
        if not clean_id:
            return None
        self._ensure_ready()
        eff_prof = "" if profile_name == "*" else self._effective_profile(profile_name)
        eff_actor = (
            str(actor_id).strip()[:128]
            if actor_id is not None and str(actor_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )

        now_iso = _now_iso()
        updates: dict[str, Any] = {"updated_at": now_iso}
        if title is not None:
            cleaned_title = str(title).strip() or "New Hunt"
            updates["title"] = str(
                redact_sensitive_data(cleaned_title, preserve_env_var_refs=True)
            )
        if pinned is not None:
            updates["pinned"] = bool(pinned)
        if provider is not None:
            updates["provider"] = str(redact_sensitive_data(str(provider).strip()))[:64]
        if model is not None:
            updates["model"] = str(redact_sensitive_data(str(model).strip()))[:128]
        if shared_with is not None:
            sw_list = self._parse_shared_with(shared_with)
            updates["shared_with_json"] = json.dumps(sw_list, separators=(",", ":"))
            if sw_list and is_shared is None:
                is_shared = True
        if is_shared is not None:
            updates["is_shared"] = bool(is_shared)
            updates["shared_at"] = now_iso if is_shared else ""
            if not is_shared:
                updates["shared_with_json"] = "[]"

        def _tx(sess: Session) -> dict[str, Any] | None:
            ex_stmt = select(freeform_threads_table).where(
                freeform_threads_table.c.id == clean_id
            )
            if eff_prof:
                ex_stmt = ex_stmt.where(freeform_threads_table.c.profile_name == eff_prof)
            existing = sess.execute(ex_stmt).mappings().first()
            if existing is None:
                return None
            row_owner = str(existing.get("owner_id") or "")
            is_owner = analyst_ids_match(row_owner, eff_actor)
            if enforce_ownership and not is_owner:
                if is_shared is False:
                    raise PermissionError(
                        f"Only the original thread owner ({row_owner or 'creator'}) can unshare this chat."
                    )
                raise PermissionError(
                    f"Only the original thread owner ({row_owner or 'creator'}) can modify thread settings."
                )
            upd_stmt = (
                update(freeform_threads_table)
                .where(freeform_threads_table.c.id == clean_id)
                .values(**updates)
            )
            if eff_prof:
                upd_stmt = upd_stmt.where(freeform_threads_table.c.profile_name == eff_prof)
            sess.execute(upd_stmt)
            updated_row = (
                sess.execute(
                    select(freeform_threads_table).where(freeform_threads_table.c.id == clean_id)
                )
                .mappings()
                .first()
            )
            msg_count_row = sess.execute(
                select(func.count(freeform_messages_table.c.id)).where(
                    freeform_messages_table.c.thread_id == clean_id
                )
            ).scalar()
            if updated_row is None:
                return None
            return self._row_to_freeform_thread(
                updated_row,
                message_count=int(msg_count_row or 0),
                viewer_id=eff_actor,
            )

        return self._run_write_tx(_tx)

    def delete_freeform_thread(
        self,
        thread_id: str,
        *,
        actor_id: str | None = None,
        enforce_ownership: bool = False,
        profile_name: str | None = None,
    ) -> bool:
        """Delete a free-form thread and explicitly remove all child messages."""
        clean_id = str(thread_id or "").strip()
        if not clean_id:
            return False
        self._ensure_ready()
        eff_prof = "" if profile_name == "*" else self._effective_profile(profile_name)
        eff_actor = (
            str(actor_id).strip()[:128]
            if actor_id is not None and str(actor_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )

        def _tx(sess: Session) -> bool:
            ex_stmt = select(freeform_threads_table.c.owner_id).where(
                freeform_threads_table.c.id == clean_id
            )
            if eff_prof:
                ex_stmt = ex_stmt.where(freeform_threads_table.c.profile_name == eff_prof)
            existing = sess.execute(ex_stmt).mappings().first()
            if existing is None:
                return False
            row_owner = str(existing.get("owner_id") or "")
            if enforce_ownership and row_owner and not analyst_ids_match(row_owner, eff_actor):
                raise PermissionError(
                    f"Only the original thread owner ({row_owner}) can delete this chat."
                )
            sess.execute(
                delete(freeform_messages_table).where(
                    freeform_messages_table.c.thread_id == clean_id
                )
            )
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(freeform_threads_table).where(freeform_threads_table.c.id == clean_id)
                ),
            )
            return bool(res.rowcount and res.rowcount > 0)

        return self._run_write_tx(_tx)

    def append_freeform_message(
        self,
        thread_id: str,
        *,
        message_id: str | None = None,
        role: str = "user",
        author_id: str | None = None,
        content: str = "",
        thinking_steps: Sequence[Any] | None = None,
        tool_calls: Sequence[Any] | None = None,
        matched_findings: Sequence[Any] | None = None,
        short_note: str = "",
        created_at: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Append a redacted message with deterministic ``seq`` to an existing thread."""
        clean_thread_id = str(thread_id or "").strip()
        if not clean_thread_id:
            raise ValueError("thread_id cannot be empty.")
        clean_role = str(role or "").strip().lower()
        if clean_role not in ("user", "assistant", "system"):
            raise ValueError(f"Unsupported freeform message role: {role!r}")

        self._ensure_ready()
        clean_msg_id = (
            str(message_id).strip()[:128]
            if message_id is not None and str(message_id).strip()
            else f"ffm-{uuid.uuid4().hex[:16]}"
        )
        now_iso = _now_iso()
        msg_created_at = (
            str(created_at).strip()[:64]
            if created_at is not None and str(created_at).strip()
            else now_iso
        )
        eff_author = str(
            redact_sensitive_data(
                str(author_id or self._config.analyst_id or "").strip()
            )
        )[:128]

        safe_content = str(
            redact_sensitive_data(str(content or ""), preserve_env_var_refs=True)
        )
        safe_short_note = str(
            redact_sensitive_data(str(short_note or ""), preserve_env_var_refs=True)
        )
        safe_thinking = redact_sensitive_data(
            list(thinking_steps) if thinking_steps is not None else [],
            preserve_env_var_refs=True,
        )
        safe_tool_calls = redact_sensitive_data(
            list(tool_calls) if tool_calls is not None else [],
            preserve_env_var_refs=True,
        )
        safe_matched = redact_sensitive_data(
            list(matched_findings) if matched_findings is not None else [],
            preserve_env_var_refs=True,
        )
        if not isinstance(safe_thinking, list):
            safe_thinking = []
        if not isinstance(safe_tool_calls, list):
            safe_tool_calls = []
        if not isinstance(safe_matched, list):
            safe_matched = []

        thinking_json = _json_dumps_safe(safe_thinking)
        tool_calls_json = _json_dumps_safe(safe_tool_calls)
        matched_json = _json_dumps_safe(safe_matched)

        eff_prof = "" if profile_name == "*" else self._effective_profile(profile_name)

        def _tx(sess: Session) -> int:
            p_stmt = select(freeform_threads_table.c.id).where(
                freeform_threads_table.c.id == clean_thread_id
            )
            if eff_prof:
                p_stmt = p_stmt.where(freeform_threads_table.c.profile_name == eff_prof)
            parent = sess.execute(p_stmt).first()
            if parent is None:
                raise KeyError(f"Free-form thread not found: {clean_thread_id}")

            max_seq = sess.execute(
                select(func.max(freeform_messages_table.c.seq)).where(
                    freeform_messages_table.c.thread_id == clean_thread_id
                )
            ).scalar()
            next_seq = (int(max_seq) + 1) if max_seq is not None else 1

            sess.execute(
                insert(freeform_messages_table).values(
                    id=clean_msg_id,
                    thread_id=clean_thread_id,
                    seq=next_seq,
                    role=clean_role,
                    author_id=eff_author,
                    content=safe_content,
                    thinking_json=thinking_json,
                    tool_calls_json=tool_calls_json,
                    matched_findings_json=matched_json,
                    short_note=safe_short_note,
                    created_at=msg_created_at,
                )
            )
            sess.execute(
                update(freeform_threads_table)
                .where(freeform_threads_table.c.id == clean_thread_id)
                .values(updated_at=now_iso)
            )
            return next_seq

        assigned_seq = self._run_write_tx(_tx)
        return {
            "id": clean_msg_id,
            "thread_id": clean_thread_id,
            "seq": assigned_seq,
            "role": clean_role,
            "author_id": eff_author,
            "content": safe_content,
            "thinking_steps": safe_thinking,
            "tool_calls": safe_tool_calls,
            "matched_findings": safe_matched,
            "short_note": safe_short_note,
            "created_at": msg_created_at,
        }

    # ------------------------------------------------------------------
    # Live Collaborative Typing / Streaming Presence & Multi-Instance Sync
    # ------------------------------------------------------------------

    @staticmethod
    def _live_state_key(
        scope_type: str,
        scope_id: str,
        sub_id: str,
        actor_id: str,
        client_id: str,
        kind: str,
        *,
        profile_name: str = "default",
    ) -> str:
        clean_prof = (str(profile_name or "default").strip()[:128] or "default")
        clean_type = (str(scope_type or "freeform").strip().lower() or "freeform")[:16]
        clean_kind = (str(kind or "typing").strip().lower() or "typing")[:16]
        raw = "|".join(
            [
                clean_prof,
                clean_type,
                str(scope_id or "").strip(),
                str(sub_id or "").strip(),
                str(actor_id or "").strip().lower(),
                str(client_id or "").strip(),
                clean_kind,
            ]
        )
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:48]
        return f"{clean_type}:{digest}:{clean_kind}"

    @staticmethod
    def _row_to_live_state(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            payload = json.loads(str(row.get("payload_json") or "{}"))
            if not isinstance(payload, dict):
                payload = {}
        except ValueError:
            payload = {}
        return {
            "live_key": str(row.get("live_key") or ""),
            "profile_name": str(row.get("profile_name") or "default"),
            "scope_type": str(row.get("scope_type") or ""),
            "scope_id": str(row.get("scope_id") or ""),
            "sub_id": str(row.get("sub_id") or ""),
            "actor_id": str(row.get("actor_id") or ""),
            "client_id": str(row.get("client_id") or ""),
            "kind": str(row.get("kind") or "typing"),
            "payload": payload,
            "updated_at": float(row.get("updated_at") or 0.0),
            "expires_at": float(row.get("expires_at") or 0.0),
        }

    def upsert_live_chat_state(
        self,
        *,
        scope_type: str,
        scope_id: str,
        sub_id: str = "",
        actor_id: str = "",
        client_id: str = "",
        kind: str = "typing",
        payload: Mapping[str, Any] | None = None,
        ttl_seconds: float = 14.0,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Upsert an ephemeral collaborative typing or AI-streaming state row."""
        clean_prof = self._effective_profile(profile_name)
        clean_type = str(scope_type or "freeform").strip().lower()[:24] or "freeform"
        clean_scope = str(scope_id or "").strip()[:255]
        clean_sub = str(sub_id or "").strip()[:128]
        clean_actor = str(actor_id or self._config.analyst_id or "").strip()[:128]
        clean_client = str(client_id or "").strip()[:64]
        clean_kind = str(kind or "typing").strip().lower()[:24] or "typing"
        if not clean_scope:
            return {}

        now = time.time()
        expires = now + max(3.0, min(float(ttl_seconds), 300.0))
        safe_payload = redact_sensitive_data(dict(payload or {}))
        if not isinstance(safe_payload, dict):
            safe_payload = {}
        # Cap large streaming content smoothly before JSON serialization
        if isinstance(safe_payload.get("content"), str) and len(safe_payload["content"]) > 32000:
            safe_payload["content"] = safe_payload["content"][-32000:]
        payload_str = json.dumps(safe_payload, ensure_ascii=False, default=str)[:48000]
        live_key = self._live_state_key(
            clean_type,
            clean_scope,
            clean_sub,
            clean_actor,
            clean_client,
            clean_kind,
            profile_name=clean_prof,
        )
        row_values = {
            "profile_name": clean_prof,
            "scope_type": clean_type,
            "scope_id": clean_scope,
            "sub_id": clean_sub,
            "actor_id": clean_actor,
            "client_id": clean_client,
            "kind": clean_kind,
            "payload_json": payload_str,
            "updated_at": now,
            "expires_at": expires,
        }
        self._ensure_ready()

        should_purge = (now - float(getattr(self, "_last_live_state_purge_at", 0.0))) >= 15.0

        def _tx(sess: Session) -> None:
            if should_purge:
                sess.execute(
                    delete(chat_live_states_table).where(
                        chat_live_states_table.c.expires_at < (now - 30.0)
                    )
                )
                self._last_live_state_purge_at = now
            ins_factory = _dialect_insert(self._dialect, chat_live_states_table)
            if ins_factory is not None:
                stmt = ins_factory.values(live_key=live_key, **row_values)
                sess.execute(
                    stmt.on_conflict_do_update(
                        index_elements=["live_key"],
                        set_={k: getattr(stmt.excluded, k) for k in row_values},
                    )
                )
                return

            exists = (
                sess.execute(
                    select(chat_live_states_table.c.live_key).where(
                        chat_live_states_table.c.live_key == live_key
                    )
                ).first()
                is not None
            )
            if exists:
                sess.execute(
                    update(chat_live_states_table)
                    .where(chat_live_states_table.c.live_key == live_key)
                    .values(**row_values)
                )
            else:
                sess.execute(
                    insert(chat_live_states_table).values(live_key=live_key, **row_values)
                )

        self._run_write_tx(_tx)
        return {
            "live_key": live_key,
            **row_values,
            "payload": safe_payload,
        }

    def clear_live_chat_state(
        self,
        *,
        scope_type: str,
        scope_id: str,
        sub_id: str = "",
        actor_id: str = "",
        client_id: str = "",
        kind: str | None = None,
        all_actors: bool = False,
        profile_name: str | None = None,
    ) -> int:
        """Delete matching ephemeral typing/streaming live state row(s)."""
        clean_prof = self._effective_profile(profile_name)
        clean_type = str(scope_type or "freeform").strip().lower()[:24]
        clean_scope = str(scope_id or "").strip()[:255]
        clean_sub = str(sub_id or "").strip()[:128]
        clean_actor = (
            ""
            if all_actors
            else str(actor_id or self._config.analyst_id or "").strip()[:128]
        )
        clean_client = str(client_id or "").strip()[:64]
        if not clean_scope:
            return 0
        self._ensure_ready()

        def _tx(sess: Session) -> int:
            stmt = delete(chat_live_states_table).where(
                and_(
                    chat_live_states_table.c.profile_name == clean_prof,
                    chat_live_states_table.c.scope_type == clean_type,
                    chat_live_states_table.c.scope_id == clean_scope,
                    chat_live_states_table.c.sub_id == clean_sub,
                )
            )
            if clean_actor:
                stmt = stmt.where(
                    func.lower(chat_live_states_table.c.actor_id) == clean_actor.lower()
                )
            if clean_client:
                stmt = stmt.where(chat_live_states_table.c.client_id == clean_client)
            if kind is not None:
                stmt = stmt.where(chat_live_states_table.c.kind == str(kind).strip().lower())
            res = cast(CursorResult[Any], sess.execute(stmt))
            return int(res.rowcount or 0)

        return self._run_write_tx(_tx)

    def list_live_chat_states(
        self,
        *,
        scope_type: str | None = None,
        scope_id: str | None = None,
        sub_id: str | None = None,
        profile_name: str | None = None,
    ) -> _PyList[dict[str, Any]]:
        """List active non-expired typing/streaming states across instances."""
        now = time.time()
        self._ensure_ready()
        stmt = select(chat_live_states_table).where(
            chat_live_states_table.c.expires_at > now
        )
        if profile_name != "*":
            stmt = stmt.where(
                chat_live_states_table.c.profile_name
                == self._effective_profile(profile_name)
            )
        if scope_type is not None:
            stmt = stmt.where(
                chat_live_states_table.c.scope_type == str(scope_type).strip().lower()
            )
        if scope_id is not None:
            stmt = stmt.where(chat_live_states_table.c.scope_id == str(scope_id).strip())
        if sub_id is not None:
            stmt = stmt.where(chat_live_states_table.c.sub_id == str(sub_id).strip())
        stmt = stmt.order_by(chat_live_states_table.c.updated_at.asc())
        rows = self._run_read_op(lambda sess: list(sess.execute(stmt).mappings().all()))
        return [self._row_to_live_state(r) for r in rows]

    @staticmethod
    def _row_to_ai_run(
        row: Mapping[Any, Any],
        *,
        include_details: bool = True,
        preview_chars: int = 1200,
    ) -> dict[str, Any]:
        try:
            thinking = json.loads(str(row.get("thinking_json") or "[]"))
            if not isinstance(thinking, list):
                thinking = []
        except ValueError:
            thinking = []
        try:
            tool_calls = json.loads(str(row.get("tool_calls_json") or "[]"))
            if not isinstance(tool_calls, list):
                tool_calls = []
        except ValueError:
            tool_calls = []
        status = str(row.get("status") or "running")
        is_active = status in ("queued", "running", "cancelling")
        started_at = float(row.get("started_at") or 0.0)
        completed_at = float(row.get("completed_at") or 0.0)
        now = time.time()
        elapsed = (
            max(0.0, completed_at - started_at)
            if completed_at > 0 and started_at > 0
            else (max(0.0, now - started_at) if started_at > 0 else 0.0)
        )
        step_count = len(thinking) + len(tool_calls)
        partial_raw = str(row.get("partial_content") or "")
        if include_details:
            thinking_out = thinking
            tools_out = tool_calls
            partial_out = partial_raw
        else:
            thinking_out = []
            tools_out = []
            if is_active:
                partial_out = (
                    partial_raw[-preview_chars:]
                    if preview_chars > 0 and len(partial_raw) > preview_chars
                    else partial_raw
                )
            else:
                partial_out = ""
        return {
            "run_id": str(row.get("run_id") or ""),
            "profile_name": str(row.get("profile_name") or "default"),
            "scope_type": str(row.get("scope_type") or "freeform"),
            "scope_id": str(row.get("scope_id") or ""),
            "sub_id": str(row.get("sub_id") or "default"),
            "actor_id": str(row.get("actor_id") or ""),
            "client_id": str(row.get("client_id") or ""),
            "provider": str(row.get("provider") or ""),
            "model": str(row.get("model") or ""),
            "mode": str(row.get("mode") or "ask_only"),
            "question": str(row.get("question") or ""),
            "status": status,
            "is_active": is_active,
            "phase": str(row.get("phase") or ""),
            "active_tool": str(row.get("active_tool") or ""),
            "thinking_steps": thinking_out,
            "tool_calls": tools_out,
            "step_count": step_count,
            "partial_content": partial_out,
            "error": str(row.get("error") or ""),
            "started_at": started_at,
            "updated_at": float(row.get("updated_at") or 0.0),
            "completed_at": completed_at,
            "elapsed_seconds": round(elapsed, 1),
        }

    def upsert_ai_run(
        self,
        *,
        run_id: str,
        scope_type: str = "freeform",
        scope_id: str = "",
        sub_id: str = "default",
        actor_id: str = "",
        client_id: str = "",
        profile_name: str | None = None,
        provider: str | None = None,
        model: str | None = None,
        mode: str | None = None,
        question: str | None = None,
        status: str = "running",
        phase: str | None = None,
        active_tool: str | None = None,
        thinking_steps: Sequence[str] | None = None,
        tool_calls: Sequence[Mapping[str, Any]] | None = None,
        partial_content: str | None = None,
        error: str | None = None,
        started_at: float | None = None,
        completed_at: float | None = None,
    ) -> dict[str, Any]:
        """Persist or update a tracked AI run across Free-Form Chat and Queue Triage."""
        clean_run = str(run_id or "").strip()[:128]
        if not clean_run:
            raise ValueError("run_id is required")
        clean_type = (str(scope_type or "freeform").strip().lower() or "freeform")[:24]
        clean_scope = str(scope_id or "").strip()[:255]
        clean_sub = (str(sub_id or "default").strip() or "default")[:128]
        clean_actor = str(actor_id or self._config.analyst_id or "").strip()[:128]
        clean_client = str(client_id or "").strip()[:64]
        clean_prof = self._effective_profile(profile_name)
        clean_status = (str(status or "running").strip().lower() or "running")[:32]
        now = time.time()
        self._ensure_ready()

        safe_question = (
            str(redact_sensitive_data(str(question or ""))).strip()[:4000]
            if question is not None
            else None
        )
        safe_partial = (
            str(redact_sensitive_data(str(partial_content or "")))[-64000:]
            if partial_content is not None
            else None
        )
        safe_error = (
            str(redact_sensitive_data(str(error or ""))).strip()[:4000]
            if error is not None
            else None
        )
        safe_phase = (
            str(redact_sensitive_data(str(phase or ""))).strip()[:256]
            if phase is not None
            else None
        )
        safe_tool = (
            str(redact_sensitive_data(str(active_tool or ""))).strip()[:128]
            if active_tool is not None
            else None
        )
        thinking_json: str | None = None
        if thinking_steps is not None:
            safe_th = redact_sensitive_data([str(s) for s in thinking_steps if str(s or "").strip()])
            thinking_json = json.dumps(safe_th if isinstance(safe_th, list) else [], ensure_ascii=False)[:48000]
        tool_calls_json: str | None = None
        if tool_calls is not None:
            safe_tc = redact_sensitive_data([dict(t) for t in tool_calls if isinstance(t, Mapping)])
            tool_calls_json = json.dumps(safe_tc if isinstance(safe_tc, list) else [], ensure_ascii=False, default=str)[:48000]

        def _tx(sess: Session) -> dict[str, Any]:
            existing = sess.execute(
                select(ai_runs_table).where(ai_runs_table.c.run_id == clean_run)
            ).mappings().first()
            eff_started = (
                float(started_at)
                if started_at is not None and started_at > 0
                else (float(existing["started_at"]) if existing and float(existing["started_at"] or 0.0) > 0 else now)
            )
            eff_completed = (
                float(completed_at)
                if completed_at is not None
                else (
                    now
                    if clean_status in ("completed", "cancelled", "error")
                    else float(existing["completed_at"]) if existing else 0.0
                )
            )
            vals: dict[str, Any] = {
                "profile_name": clean_prof,
                "scope_type": clean_type,
                "scope_id": clean_scope or (str(existing["scope_id"]) if existing else ""),
                "sub_id": clean_sub,
                "actor_id": clean_actor or (str(existing["actor_id"]) if existing else ""),
                "client_id": clean_client or (str(existing["client_id"]) if existing else ""),
                "provider": (
                    str(provider).strip()[:64]
                    if provider is not None
                    else (str(existing["provider"]) if existing else "")
                ),
                "model": (
                    str(model).strip()[:160]
                    if model is not None
                    else (str(existing["model"]) if existing else "")
                ),
                "mode": (
                    str(mode).strip()[:64]
                    if mode is not None
                    else (str(existing["mode"]) if existing else "ask_only")
                ),
                "question": (
                    safe_question
                    if safe_question is not None
                    else (str(existing["question"]) if existing else "")
                ),
                "status": clean_status,
                "phase": (
                    safe_phase
                    if safe_phase is not None
                    else (str(existing["phase"]) if existing else "")
                ),
                "active_tool": (
                    safe_tool
                    if safe_tool is not None
                    else (str(existing["active_tool"]) if existing else "")
                ),
                "thinking_json": (
                    thinking_json
                    if thinking_json is not None
                    else (str(existing["thinking_json"]) if existing else "[]")
                ),
                "tool_calls_json": (
                    tool_calls_json
                    if tool_calls_json is not None
                    else (str(existing["tool_calls_json"]) if existing else "[]")
                ),
                "partial_content": (
                    safe_partial
                    if safe_partial is not None
                    else (str(existing["partial_content"]) if existing else "")
                ),
                "error": (
                    safe_error
                    if safe_error is not None
                    else (str(existing["error"]) if existing else "")
                ),
                "started_at": eff_started,
                "updated_at": now,
                "completed_at": eff_completed,
            }
            if existing is not None:
                sess.execute(
                    update(ai_runs_table)
                    .where(ai_runs_table.c.run_id == clean_run)
                    .values(**vals)
                )
            else:
                sess.execute(insert(ai_runs_table).values(run_id=clean_run, **vals))
            return self._row_to_ai_run({"run_id": clean_run, **vals})

        return self._run_write_tx(_tx)

    def get_ai_run(
        self,
        run_id: str,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        clean_run = str(run_id or "").strip()
        if not clean_run:
            return None
        self._ensure_ready()
        stmt = select(ai_runs_table).where(ai_runs_table.c.run_id == clean_run)
        if profile_name != "*":
            stmt = stmt.where(
                ai_runs_table.c.profile_name == self._effective_profile(profile_name)
            )
        row = self._run_read_op(lambda sess: sess.execute(stmt).mappings().first())
        return self._row_to_ai_run(row) if row is not None else None

    def get_ai_run_status(
        self,
        run_id: str,
        *,
        profile_name: str | None = None,
    ) -> str:
        """Return only the status column for ``run_id`` (avoids parsing large JSON payloads)."""
        clean_run = str(run_id or "").strip()
        if not clean_run:
            return ""
        self._ensure_ready()
        stmt = select(ai_runs_table.c.status).where(ai_runs_table.c.run_id == clean_run)
        if profile_name != "*":
            stmt = stmt.where(
                ai_runs_table.c.profile_name == self._effective_profile(profile_name)
            )
        val = self._run_read_op(lambda sess: sess.execute(stmt).scalar_one_or_none())
        return str(val or "").strip().lower()

    def list_ai_runs(
        self,
        *,
        scope_type: str | None = None,
        scope_id: str | None = None,
        sub_id: str | None = None,
        status: str | None = None,
        active_only: bool = False,
        include_recent_seconds: float | None = 300.0,
        limit: int = 100,
        include_details: bool = True,
    ) -> _PyList[dict[str, Any]]:
        """List active and optionally recently finished AI runs."""
        self._ensure_ready()
        clean_prof = (self._config.profile_name or "").strip() or "default"
        now = time.time()
        if include_details:
            stmt = select(ai_runs_table)
        else:
            stmt = select(
                ai_runs_table.c.run_id,
                ai_runs_table.c.profile_name,
                ai_runs_table.c.scope_type,
                ai_runs_table.c.scope_id,
                ai_runs_table.c.sub_id,
                ai_runs_table.c.actor_id,
                ai_runs_table.c.client_id,
                ai_runs_table.c.provider,
                ai_runs_table.c.model,
                ai_runs_table.c.mode,
                ai_runs_table.c.question,
                ai_runs_table.c.status,
                ai_runs_table.c.phase,
                ai_runs_table.c.active_tool,
                ai_runs_table.c.error,
                ai_runs_table.c.started_at,
                ai_runs_table.c.updated_at,
                ai_runs_table.c.completed_at,
            )
        stmt = stmt.where(ai_runs_table.c.profile_name == clean_prof)
        if scope_type is not None:
            stmt = stmt.where(ai_runs_table.c.scope_type == str(scope_type).strip().lower())
        if scope_id is not None:
            stmt = stmt.where(ai_runs_table.c.scope_id == str(scope_id).strip())
        if sub_id is not None:
            stmt = stmt.where(ai_runs_table.c.sub_id == (str(sub_id).strip() or "default"))
        if status is not None:
            stmt = stmt.where(ai_runs_table.c.status == str(status).strip().lower())
        elif active_only:
            stmt = stmt.where(ai_runs_table.c.status.in_(("queued", "running", "cancelling")))
        elif include_recent_seconds is not None and include_recent_seconds > 0:
            cutoff = now - float(include_recent_seconds)
            stmt = stmt.where(
                or_(
                    ai_runs_table.c.status.in_(("queued", "running", "cancelling")),
                    ai_runs_table.c.updated_at >= cutoff,
                )
            )
        stmt = stmt.order_by(ai_runs_table.c.started_at.desc(), ai_runs_table.c.updated_at.desc()).limit(
            max(1, min(int(limit), 500))
        )

        def _read(sess: Session) -> _PyList[dict[str, Any]]:
            rows = [dict(r) for r in sess.execute(stmt).mappings().all()]
            if not include_details and rows:
                active_ids = [
                    str(r["run_id"])
                    for r in rows
                    if str(r.get("status") or "") in ("queued", "running", "cancelling")
                    and str(r.get("run_id") or "")
                ]
                if active_ids:
                    det_rows = (
                        sess.execute(
                            select(
                                ai_runs_table.c.run_id,
                                ai_runs_table.c.thinking_json,
                                ai_runs_table.c.tool_calls_json,
                                ai_runs_table.c.partial_content,
                            ).where(ai_runs_table.c.run_id.in_(active_ids))
                        )
                        .mappings()
                        .all()
                    )
                    by_id = {str(dr["run_id"]): dr for dr in det_rows}
                    for r in rows:
                        dr = by_id.get(str(r.get("run_id") or ""))
                        if dr is not None:
                            r["thinking_json"] = dr["thinking_json"]
                            r["tool_calls_json"] = dr["tool_calls_json"]
                            r["partial_content"] = dr["partial_content"]
            return [self._row_to_ai_run(r, include_details=include_details) for r in rows]

        return self._run_read_op(_read)

    def resolve_ai_run_scopes(
        self,
        runs: Sequence[Mapping[str, Any]],
        *,
        viewer_id: str | None = None,
        profile_name: str | None = None,
    ) -> _PyList[tuple[bool, str]]:
        """Batch-resolve ``(allowed, scope_title)`` for ``runs`` in a single read session."""
        if not runs:
            return []
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        eff_viewer = (
            str(viewer_id).strip()[:128]
            if viewer_id is not None and str(viewer_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )
        norm_viewer = eff_viewer.lower()
        freeform_ids = sorted(
            {
                str(r.get("scope_id") or "").strip()
                for r in runs
                if str(r.get("scope_type") or "freeform") == "freeform"
                and str(r.get("scope_id") or "").strip()
            }
        )
        queue_keys = sorted(
            {
                str(r.get("scope_id") or "").strip()
                for r in runs
                if str(r.get("scope_type") or "freeform") != "freeform"
                and str(r.get("scope_id") or "").strip()
            }
        )
        thread_rows_by_id: dict[str, Mapping[Any, Any]] = {}
        queue_titles: dict[tuple[str, str], str] = {}
        panel_titles: dict[tuple[str, str], str] = {}

        def _read(sess: Session) -> None:
            if freeform_ids:
                for row in (
                    sess.execute(
                        select(
                            freeform_threads_table.c.id,
                            freeform_threads_table.c.owner_id,
                            freeform_threads_table.c.is_shared,
                            freeform_threads_table.c.shared_with_json,
                            freeform_threads_table.c.title,
                        ).where(
                            and_(
                                freeform_threads_table.c.profile_name == clean_prof,
                                freeform_threads_table.c.id.in_(freeform_ids),
                            )
                        )
                    )
                    .mappings()
                    .all()
                ):
                    thread_rows_by_id[str(row["id"])] = row
            if queue_keys:
                for row in (
                    sess.execute(
                        select(
                            queue_item_chats_table.c.event_key,
                            queue_item_chats_table.c.chat_id,
                            queue_item_chats_table.c.title,
                        ).where(
                            and_(
                                queue_item_chats_table.c.profile_name == clean_prof,
                                queue_item_chats_table.c.event_key.in_(queue_keys),
                            )
                        )
                    )
                    .mappings()
                    .all()
                ):
                    ek = str(row["event_key"] or "")
                    cid = str(row["chat_id"] or "") or "default"
                    title = str(row.get("title") or "").strip()
                    if title:
                        queue_titles[(ek, cid)] = title
                missing_eks = sorted(
                    {
                        str(r.get("scope_id") or "").strip()
                        for r in runs
                        if str(r.get("scope_type") or "freeform") != "freeform"
                        and str(r.get("scope_id") or "").strip()
                        and (
                            str(r.get("scope_id") or "").strip(),
                            str(r.get("sub_id") or "default") or "default",
                        )
                        not in queue_titles
                    }
                )
                if missing_eks:
                    for row in (
                        sess.execute(
                            select(
                                event_ai_panels_table.c.event_key,
                                event_ai_panels_table.c.chat_id,
                                event_ai_panels_table.c.chat_title,
                            ).where(
                                and_(
                                    event_ai_panels_table.c.profile_name == clean_prof,
                                    event_ai_panels_table.c.event_key.in_(missing_eks),
                                )
                            )
                        )
                        .mappings()
                        .all()
                    ):
                        ek = str(row["event_key"] or "")
                        cid = str(row.get("chat_id") or "").strip() or "default"
                        ctitle = str(row.get("chat_title") or "").strip()
                        if ctitle and (ek, cid) not in panel_titles:
                            panel_titles[(ek, cid)] = ctitle

        self._run_read_op(_read)
        out: list[tuple[bool, str]] = []
        for r in runs:
            scope_type = str(r.get("scope_type") or "freeform")
            scope_id = str(r.get("scope_id") or "").strip()
            sub_id = str(r.get("sub_id") or "default") or "default"
            if scope_type == "freeform":
                t_row = thread_rows_by_id.get(scope_id) if scope_id else None
                if t_row is not None:
                    if not self._thread_visible_to(t_row, eff_viewer):
                        out.append((False, ""))
                    else:
                        out.append((True, str(t_row.get("title") or "AI Threat Hunt")))
                    continue
                owner = str(r.get("actor_id") or "").strip().lower()
                if owner and norm_viewer and owner != norm_viewer:
                    out.append((False, ""))
                else:
                    out.append((True, scope_id or "Free-Form Chat"))
                continue
            default_title = "Main Triage Chat" if sub_id == "default" else f"Chat {sub_id[:8]}"
            title = (
                queue_titles.get((scope_id, sub_id))
                or panel_titles.get((scope_id, sub_id))
                or default_title
            )
            out.append((True, title))
        return out

    def delete_ai_runs_for_scope(
        self,
        *,
        scope_type: str,
        scope_id: str,
        sub_id: str | None = None,
        profile_name: str | None = None,
    ) -> int:
        clean_type = str(scope_type or "").strip().lower()
        clean_scope = str(scope_id or "").strip()
        if not clean_type or not clean_scope:
            return 0
        self._ensure_ready()
        clean_prof = "" if profile_name == "*" else self._effective_profile(profile_name)

        def _tx(sess: Session) -> int:
            stmt = delete(ai_runs_table).where(
                and_(
                    ai_runs_table.c.scope_type == clean_type,
                    ai_runs_table.c.scope_id == clean_scope,
                )
            )
            if clean_prof:
                stmt = stmt.where(ai_runs_table.c.profile_name == clean_prof)
            if sub_id is not None:
                stmt = stmt.where(ai_runs_table.c.sub_id == (str(sub_id).strip() or "default"))
            res = cast(CursorResult[Any], sess.execute(stmt))
            return int(res.rowcount or 0)

        return self._run_write_tx(_tx)

    def list_profile_share_users(self, profile_name: str | None = None) -> _PyList[dict[str, str]]:
        """Return known analysts/users in the given profile for targeted chat sharing."""
        self._ensure_ready()
        clean_prof = str(profile_name or self.config.profile_name or "default").strip() or "default"
        by_id: dict[str, dict[str, str]] = {}
        with self.session() as sess:
            for r in sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                )
            ).all():
                aid = normalize_analyst_id(str(r[0] or ""))
                if aid:
                    by_id[aid] = {"analyst_id": aid, "display_name": str(r[1] or "")}
            for r in sess.execute(
                select(user_credentials_table.c.analyst_id)
                .where(user_credentials_table.c.profile_name == clean_prof)
                .distinct()
            ).all():
                aid = normalize_analyst_id(str(r[0] or ""))
                if aid and aid not in by_id:
                    by_id[aid] = {"analyst_id": aid, "display_name": ""}
            for r in sess.execute(
                select(freeform_threads_table.c.owner_id)
                .where(freeform_threads_table.c.profile_name == clean_prof)
                .distinct()
            ).all():
                aid = normalize_analyst_id(str(r[0] or ""))
                if aid and aid not in by_id:
                    by_id[aid] = {"analyst_id": aid, "display_name": ""}
        return sorted(by_id.values(), key=lambda x: x["analyst_id"])

    def get_live_sync_watermark(
        self,
        *,
        viewer_id: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Return compact change signatures for multi-instance PostgreSQL/SQLite live sync."""
        self._ensure_ready()
        prof = self._effective_profile(profile_name)
        eff_viewer = (
            str(viewer_id).strip()
            if viewer_id is not None
            else str(self._config.analyst_id or "").strip()
        )
        norm_viewer = eff_viewer.lower()
        now = time.time()

        def _read(sess: Session) -> dict[str, Any]:
            t_stmt = select(
                freeform_threads_table.c.id,
                freeform_threads_table.c.updated_at,
                freeform_threads_table.c.is_shared,
                freeform_threads_table.c.shared_with_json,
                freeform_threads_table.c.owner_id,
                freeform_threads_table.c.title,
            ).where(freeform_threads_table.c.profile_name == prof)
            if norm_viewer:
                t_stmt = t_stmt.where(
                    or_(
                        func.lower(freeform_threads_table.c.owner_id) == norm_viewer,
                        freeform_threads_table.c.is_shared.is_(True),
                    )
                )
            else:
                t_stmt = t_stmt.where(freeform_threads_table.c.is_shared.is_(True))
            t_stmt = t_stmt.order_by(freeform_threads_table.c.updated_at.desc()).limit(100)
            t_rows = [
                r
                for r in sess.execute(t_stmt).mappings().all()
                if self._thread_visible_to(r, eff_viewer)
            ]

            thread_ids = [str(r["id"]) for r in t_rows]
            msg_counts: dict[str, int] = {}
            if thread_ids:
                cnt_rows = sess.execute(
                    select(
                        freeform_messages_table.c.thread_id,
                        func.count(freeform_messages_table.c.id),
                    )
                    .where(freeform_messages_table.c.thread_id.in_(thread_ids))
                    .group_by(freeform_messages_table.c.thread_id)
                ).all()
                msg_counts = {str(tid): int(cnt) for tid, cnt in cnt_rows}

            qc_rows = (
                sess.execute(
                    select(
                        queue_item_chats_table.c.chat_id,
                        queue_item_chats_table.c.event_key,
                        queue_item_chats_table.c.title,
                        queue_item_chats_table.c.updated_at,
                    )
                    .where(queue_item_chats_table.c.profile_name == prof)
                    .order_by(queue_item_chats_table.c.updated_at.desc())
                    .limit(100)
                )
                .mappings()
                .all()
            )

            panel_rows = sess.execute(
                select(
                    event_ai_panels_table.c.event_key,
                    func.count(event_ai_panels_table.c.entry_id).label("cnt"),
                    func.max(event_ai_panels_table.c.created_at).label("max_cr"),
                )
                .where(event_ai_panels_table.c.profile_name == prof)
                .group_by(event_ai_panels_table.c.event_key)
                .order_by(func.max(event_ai_panels_table.c.created_at).desc())
                .limit(100)
            ).all()

            live_rows = (
                sess.execute(
                    select(chat_live_states_table)
                    .where(
                        and_(
                            chat_live_states_table.c.profile_name == prof,
                            chat_live_states_table.c.expires_at > now,
                        )
                    )
                    .order_by(chat_live_states_table.c.updated_at.asc())
                )
                .mappings()
                .all()
            )

            snap_rows = (
                sess.execute(
                    select(
                        alert_snapshots_table.c.source,
                        alert_snapshots_table.c.timeframe,
                        alert_snapshots_table.c.fetched_at,
                        alert_snapshots_table.c.updated_at,
                    ).where(alert_snapshots_table.c.profile_name == prof)
                )
                .mappings()
                .all()
            )

            lease_rows = (
                sess.execute(
                    select(sync_leases_table).where(
                        and_(
                            sync_leases_table.c.scope == "alert_refresh",
                            sync_leases_table.c.status == "running",
                            sync_leases_table.c.expires_at > now,
                        )
                    )
                )
                .mappings()
                .all()
            )

            fast_poll_rows = (
                sess.execute(
                    select(sync_leases_table).where(
                        sync_leases_table.c.scope == "alert_15m_poll"
                    )
                )
                .mappings()
                .all()
            )

            branding_row = sess.execute(
                select(
                    ui_branding_table.c.updated_at,
                    ui_branding_table.c.updated_by,
                ).where(ui_branding_table.c.profile_name == prof)
            ).first()
            ai_run_rows = (
                sess.execute(
                    select(
                        ai_runs_table.c.run_id,
                        ai_runs_table.c.scope_type,
                        ai_runs_table.c.scope_id,
                        ai_runs_table.c.sub_id,
                        ai_runs_table.c.status,
                        ai_runs_table.c.phase,
                        ai_runs_table.c.active_tool,
                        ai_runs_table.c.updated_at,
                    )
                    .where(
                        and_(
                            ai_runs_table.c.profile_name == prof,
                            or_(
                                ai_runs_table.c.status.in_(("queued", "running", "cancelling")),
                                ai_runs_table.c.updated_at >= (now - 180.0),
                            ),
                        )
                    )
                    .order_by(ai_runs_table.c.updated_at.desc())
                    .limit(100)
                )
                .mappings()
                .all()
            )
            return {
                "threads": {
                    str(r["id"]): (
                        str(r["updated_at"] or ""),
                        bool(r.get("is_shared")),
                        str(r.get("title") or ""),
                        msg_counts.get(str(r["id"]), 0),
                    )
                    for r in t_rows
                },
                "queue_chats": {
                    f"{str(r['event_key'] or '')}::{str(r['chat_id'])}": (
                        str(r["event_key"] or ""),
                        str(r["chat_id"] or ""),
                        str(r["title"] or ""),
                        str(r["updated_at"] or ""),
                    )
                    for r in qc_rows
                },
                "panels": {
                    str(ev_key): (int(cnt or 0), float(max_cr or 0.0))
                    for ev_key, cnt, max_cr in panel_rows
                },
                "live_states": {
                    str(r["live_key"]): self._row_to_live_state(r) for r in live_rows
                },
                "alert_snapshots": {
                    str(r["source"]): (
                        str(r.get("timeframe") or "last_24h"),
                        float(r.get("fetched_at") or 0.0),
                        float(r.get("updated_at") or 0.0),
                    )
                    for r in snap_rows
                },
                "sync_leases": {
                    str(r["lease_key"]): self._row_to_sync_lease(r) for r in lease_rows
                },
                "fast_poll_leases": {
                    str(r["lease_key"]): self._row_to_sync_lease(r) for r in fast_poll_rows
                },
                "ui_branding": (
                    (float(branding_row[0] or 0.0), str(branding_row[1] or ""))
                    if branding_row is not None
                    else None
                ),
                "ai_runs": {
                    str(r["run_id"]): (
                        str(r["scope_type"] or ""),
                        str(r["scope_id"] or ""),
                        str(r["sub_id"] or ""),
                        str(r["status"] or ""),
                        str(r["phase"] or ""),
                        str(r["active_tool"] or ""),
                        float(r["updated_at"] or 0.0),
                    )
                    for r in ai_run_rows
                },
            }

        return self._run_read_op(_read)

    def get_runtime_status_metadata(
        self,
        analyst_id: str | None = None,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Fetch branding, profile summaries, credential count, and tenant count in one DB session."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        clean_id = normalize_analyst_id(analyst_id or "")
        def _read(sess: Session) -> dict[str, Any]:
            branding_row = sess.execute(
                select(
                    ui_branding_table.c.branding_json,
                    ui_branding_table.c.updated_by,
                    ui_branding_table.c.updated_at,
                ).where(ui_branding_table.c.profile_name == prof)
            ).first()
            profile_rows = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                ).order_by(user_profiles_table.c.analyst_id)
            ).all()
            cred_count = 0
            if clean_id:
                cred_count = int(
                    sess.execute(
                        select(func.count(user_credentials_table.c.id)).where(
                            and_(
                                user_credentials_table.c.analyst_id == clean_id,
                                user_credentials_table.c.profile_name == prof,
                                user_credentials_table.c.secret_enc != "",
                            )
                        )
                    ).scalar_one()
                    or 0
                )
            tenants_cnt = int(
                sess.execute(
                    select(func.count(discovered_tenants_table.c.tenant_id))
                ).scalar_one()
                or 0
            )
            return {
                "branding_row": branding_row,
                "profile_rows": profile_rows,
                "cred_count": cred_count,
                "tenants_cnt": tenants_cnt,
            }

        meta = self._run_read_op(_read)
        branding_row = meta["branding_row"]
        profile_rows = meta["profile_rows"]
        cred_count = meta["cred_count"]
        tenants_cnt = meta["tenants_cnt"]
        known_profiles = [
            {
                "analyst_id": str(r[0]),
                "display_name": str(r[1] or ""),
                "password_configured": bool(str(r[2] or "").strip()),
            }
            for r in profile_rows
            if r[0]
        ]
        return {
            "branding": self._decode_ui_branding_row(prof, branding_row),
            "any_user_password_configured": any(p["password_configured"] for p in known_profiles),
            "known_user_profiles": known_profiles,
            "user_cred_db_count": cred_count,
            "discovered_tenants_count": min(500, tenants_cnt),
        }

    def get_user_profile_bundle(
        self,
        analyst_id: str,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Fetch user profile, known profiles, RF mapping, and credential metadata in one session."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        clean_prof = str(profile_name or self._config.profile_name or "default").strip() or "default"
        with self.session() as sess:
            prof_rows = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.splunk_es_user,
                    user_profiles_table.c.rf_user,
                    user_profiles_table.c.token_expiry_warn_days,
                    user_profiles_table.c.created_at,
                    user_profiles_table.c.updated_at,
                ).order_by(user_profiles_table.c.analyst_id)
            ).all()
            rf_row = (
                sess.execute(
                    select(rf_user_mappings_table).where(
                        and_(
                            rf_user_mappings_table.c.analyst_id == clean_id,
                            rf_user_mappings_table.c.instance_id == "primary",
                        )
                    )
                )
                .mappings()
                .first()
                if clean_id
                else None
            )
            cred_rows = (
                sess.execute(
                    select(
                        user_credentials_table.c.profile_name,
                        user_credentials_table.c.service,
                        user_credentials_table.c.instance_id,
                        user_credentials_table.c.username,
                        user_credentials_table.c.secret_enc,
                        user_credentials_table.c.input_at,
                        user_credentials_table.c.expires_at,
                        user_credentials_table.c.updated_at,
                    )
                    .where(user_credentials_table.c.analyst_id == clean_id)
                    .order_by(
                        user_credentials_table.c.profile_name,
                        user_credentials_table.c.service,
                        user_credentials_table.c.instance_id,
                    )
                ).all()
                if clean_id
                else []
            )

        known_profiles: list[dict[str, Any]] = []
        active_profile: dict[str, Any] | None = None
        for r in prof_rows:
            aid = str(r[0] or "")
            if not aid:
                continue
            item_p = {
                "analyst_id": aid,
                "display_name": str(r[1] or ""),
                "password_configured": bool(str(r[2] or "").strip()),
                "splunk_es_user": str(r[3] or ""),
                "rf_user": str(r[4] or ""),
                "token_expiry_warn_days": int(r[5] if r[5] is not None else 14),
                "created_at": float(r[6] or 0.0),
                "updated_at": float(r[7] or 0.0),
            }
            known_profiles.append(item_p)
            if clean_id and aid == clean_id:
                active_profile = item_p

        raw_creds: list[dict[str, Any]] = []
        other_by_prof: dict[str, dict[str, Any]] = {}
        for r in cred_rows:
            pname = str(r[0] or "default").strip() or "default"
            enc = str(r[4] or "")
            if pname == clean_prof:
                raw_creds.append(
                    {
                        "profile_name": clean_prof,
                        "service": str(r[1]),
                        "instance_id": str(r[2]),
                        "username": str(r[3] or ""),
                        "cred_configured": bool(enc),
                        "input_at": float(r[5] or 0.0),
                        "expires_at": float(r[6]) if r[6] is not None else None,
                        "updated_at": float(r[7] or 0.0),
                    }
                )
            elif enc.strip():
                rec = other_by_prof.setdefault(
                    pname, {"profile_name": pname, "count": 0, "services": []}
                )
                rec["count"] = int(rec["count"]) + 1
                svc = str(r[1] or "").strip()
                if svc and svc not in rec["services"]:
                    rec["services"].append(svc)

        return {
            "any_user_password_configured": any(
                bool(p.get("password_configured")) for p in known_profiles
            ),
            "known_user_profiles": known_profiles,
            "profile": active_profile,
            "rf_user_mapping": self._row_to_rf_user_mapping(rf_row) if rf_row is not None else None,
            "raw_creds": raw_creds,
            "other_profiles_with_credentials": list(other_by_prof.values()),
        }

    def get_cluster_status_snapshot(
        self,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Fetch sync leases, peers, snapshot ages, and live chat states in a single session."""
        now = time.time()
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            lease_rows = (
                sess.execute(
                    select(sync_leases_table).order_by(sync_leases_table.c.started_at.asc())
                )
                .mappings()
                .all()
            )
            snap_rows = (
                sess.execute(
                    select(
                        alert_snapshots_table.c.source,
                        alert_snapshots_table.c.timeframe,
                        alert_snapshots_table.c.fetched_at,
                        alert_snapshots_table.c.updated_at,
                    ).where(alert_snapshots_table.c.profile_name == clean_prof)
                )
                .mappings()
                .all()
            )
            live_rows = (
                sess.execute(
                    select(chat_live_states_table)
                    .where(
                        and_(
                            chat_live_states_table.c.profile_name == clean_prof,
                            chat_live_states_table.c.expires_at > now,
                        )
                    )
                    .order_by(chat_live_states_table.c.updated_at.asc())
                )
                .mappings()
                .all()
            )

        all_leases = [self._row_to_sync_lease(r) for r in lease_rows]
        peers = [
            lease
            for lease in all_leases
            if lease["scope"] == "peer_heartbeat"
            and lease["status"] == "alive"
            and lease["expires_at"] > now
        ]
        peers.sort(key=lambda r: (float(r.get("started_at") or 0.0), str(r.get("instance_id") or "")))
        return {
            "peers": peers,
            "all_leases": all_leases,
            "alert_snapshots": {
                str(r["source"]): (
                    str(r.get("timeframe") or "last_24h"),
                    float(r.get("fetched_at") or 0.0),
                    float(r.get("updated_at") or 0.0),
                )
                for r in snap_rows
            },
            "live_states": [self._row_to_live_state(r) for r in live_rows],
        }

    @staticmethod
    def _row_to_sync_lease(row: Any) -> dict[str, Any]:
        return {
            "lease_key": str(row.get("lease_key") or ""),
            "scope": str(row.get("scope") or "alert_refresh"),
            "source": str(row.get("source") or ""),
            "timeframe": str(row.get("timeframe") or "last_24h"),
            "holder_id": str(row.get("holder_id") or ""),
            "workstation_id": str(row.get("workstation_id") or ""),
            "instance_id": str(row.get("instance_id") or ""),
            "status": str(row.get("status") or "idle"),
            "started_at": float(row.get("started_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
            "expires_at": float(row.get("expires_at") or 0.0),
            "last_fetched_at": float(row.get("last_fetched_at") or 0.0),
            "error_message": str(row.get("error_message") or ""),
        }

    def get_sync_lease(self, lease_key: str) -> dict[str, Any] | None:
        """Return the current sync lease record for ``lease_key`` or ``None``."""
        clean_key = str(lease_key or "").strip()[:128]
        if not clean_key:
            return None
        self._ensure_ready()
        with self.session() as sess:
            row = (
                sess.execute(
                    select(sync_leases_table).where(sync_leases_table.c.lease_key == clean_key)
                )
                .mappings()
                .first()
            )
        return self._row_to_sync_lease(row) if row is not None else None

    def list_sync_leases(self, *, scope: str | None = None) -> _PyList[dict[str, Any]]:
        """Return all sync lease records optionally filtered by ``scope``."""
        self._ensure_ready()
        stmt = select(sync_leases_table)
        if scope is not None:
            stmt = stmt.where(sync_leases_table.c.scope == str(scope).strip())
        stmt = stmt.order_by(sync_leases_table.c.started_at.asc())
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_sync_lease(r) for r in rows]

    def list_active_sync_leases(self, *, scope: str | None = None) -> _PyList[dict[str, Any]]:
        """Return all non-expired active (running) sync leases."""
        now = time.time()
        self._ensure_ready()
        stmt = select(sync_leases_table).where(
            and_(
                sync_leases_table.c.status == "running",
                sync_leases_table.c.expires_at > now,
            )
        )
        if scope is not None:
            stmt = stmt.where(sync_leases_table.c.scope == str(scope).strip())
        stmt = stmt.order_by(sync_leases_table.c.started_at.asc())
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_sync_lease(r) for r in rows]

    def try_acquire_sync_lease(
        self,
        lease_key: str,
        *,
        scope: str = "alert_refresh",
        source: str = "",
        timeframe: str = "last_24h",
        holder_id: str = "",
        workstation_id: str = "",
        instance_id: str = "",
        ttl_seconds: float = 60.0,
    ) -> tuple[bool, dict[str, Any]]:
        """Atomically acquire or renew a distributed sync lease across DB clients."""
        clean_key = str(lease_key or "").strip()[:128]
        if not clean_key:
            return False, {}
        clean_scope = str(scope or "alert_refresh").strip()[:64] or "alert_refresh"
        clean_src = str(source or "").strip()[:64]
        clean_tf = str(timeframe or "last_24h").strip()[:64] or "last_24h"
        clean_holder = str(holder_id or self._config.analyst_id or "").strip()[:128]
        clean_ws = str(workstation_id or self._config.workstation_id or "").strip()[:128]
        clean_inst = str(instance_id or "").strip()[:128]
        ttl = max(5.0, min(float(ttl_seconds), 600.0))
        self._ensure_ready()

        def _attempt_tx(sess: Session) -> tuple[bool, dict[str, Any]]:
            now = time.time()
            sel = select(sync_leases_table).where(sync_leases_table.c.lease_key == clean_key)
            if self._dialect in ("postgres", "mysql"):
                sel = sel.with_for_update()
            existing = sess.execute(sel).mappings().first()

            if existing is None:
                vals = {
                    "lease_key": clean_key,
                    "scope": clean_scope,
                    "source": clean_src,
                    "timeframe": clean_tf,
                    "holder_id": clean_holder,
                    "workstation_id": clean_ws,
                    "instance_id": clean_inst,
                    "status": "running",
                    "started_at": now,
                    "updated_at": now,
                    "expires_at": now + ttl,
                    "last_fetched_at": 0.0,
                    "error_message": "",
                }
                sess.execute(insert(sync_leases_table).values(**vals))
                return True, self._row_to_sync_lease(vals)

            cur = self._row_to_sync_lease(existing)
            is_held_by_other = (
                cur["status"] == "running"
                and cur["expires_at"] > now
                and (not clean_inst or cur["instance_id"] != clean_inst)
            )
            if is_held_by_other:
                return False, cur

            upd = {
                "scope": clean_scope,
                "source": clean_src,
                "timeframe": clean_tf,
                "holder_id": clean_holder,
                "workstation_id": clean_ws,
                "instance_id": clean_inst,
                "status": "running",
                "started_at": now,
                "updated_at": now,
                "expires_at": now + ttl,
                "error_message": "",
            }
            sess.execute(
                update(sync_leases_table)
                .where(sync_leases_table.c.lease_key == clean_key)
                .values(**upd)
            )
            merged = {**cur, **upd}
            return True, merged

        try:
            return self._run_write_tx(_attempt_tx)
        except IntegrityError:
            # Concurrent insert on Postgres/MySQL: row now exists, retry once with FOR UPDATE.
            return self._run_write_tx(_attempt_tx)

    def release_sync_lease(
        self,
        lease_key: str,
        *,
        instance_id: str = "",
        status: str = "idle",
        last_fetched_at: float | None = None,
        error_message: str = "",
    ) -> bool:
        """Release a distributed sync lease if owned by ``instance_id`` (or forced)."""
        clean_key = str(lease_key or "").strip()[:128]
        if not clean_key:
            return False
        clean_inst = str(instance_id or "").strip()[:128]
        clean_status = str(status or "idle").strip()[:32] or "idle"
        safe_err = str(redact_sensitive_data(error_message or ""))[:1000]
        now = time.time()
        self._ensure_ready()

        def _tx(sess: Session) -> bool:
            stmt = (
                update(sync_leases_table)
                .where(sync_leases_table.c.lease_key == clean_key)
            )
            if clean_inst:
                stmt = stmt.where(sync_leases_table.c.instance_id == clean_inst)
            vals: dict[str, Any] = {
                "status": clean_status,
                "updated_at": now,
                "expires_at": 0.0,
                "error_message": safe_err,
            }
            if last_fetched_at is not None:
                vals["last_fetched_at"] = float(last_fetched_at)
            res = cast(CursorResult[Any], sess.execute(stmt.values(**vals)))
            return int(res.rowcount or 0) > 0

        return self._run_write_tx(_tx)

    def upsert_sync_peer_heartbeat(
        self,
        instance_id: str,
        *,
        holder_id: str = "",
        workstation_id: str = "",
        ttl_seconds: float = 45.0,
    ) -> dict[str, Any]:
        """Register or renew this runtime instance as an active cluster peer."""
        clean_inst = str(instance_id or "").strip()[:128]
        if not clean_inst:
            return {}
        lease_key = f"peer:{clean_inst}"[:128]
        clean_holder = str(holder_id or self._config.analyst_id or "").strip()[:128]
        clean_ws = str(workstation_id or self._config.workstation_id or "").strip()[:128]
        ttl = max(10.0, min(float(ttl_seconds), 300.0))
        self._ensure_ready()

        def _tx(sess: Session) -> dict[str, Any]:
            now = time.time()
            sel = select(sync_leases_table).where(sync_leases_table.c.lease_key == lease_key)
            if self._dialect in ("postgres", "mysql"):
                sel = sel.with_for_update()
            existing = sess.execute(sel).mappings().first()
            if existing is None:
                vals = {
                    "lease_key": lease_key,
                    "scope": "peer_heartbeat",
                    "source": "",
                    "timeframe": "",
                    "holder_id": clean_holder,
                    "workstation_id": clean_ws,
                    "instance_id": clean_inst,
                    "status": "alive",
                    "started_at": now,
                    "updated_at": now,
                    "expires_at": now + ttl,
                    "last_fetched_at": 0.0,
                    "error_message": "",
                }
                sess.execute(insert(sync_leases_table).values(**vals))
                return self._row_to_sync_lease(vals)
            upd = {
                "scope": "peer_heartbeat",
                "holder_id": clean_holder,
                "workstation_id": clean_ws,
                "status": "alive",
                "updated_at": now,
                "expires_at": now + ttl,
            }
            sess.execute(
                update(sync_leases_table)
                .where(sync_leases_table.c.lease_key == lease_key)
                .values(**upd)
            )
            return {**self._row_to_sync_lease(existing), **upd}

        try:
            return self._run_write_tx(_tx)
        except IntegrityError:
            return self._run_write_tx(_tx)

    def remove_sync_peer_heartbeat(self, instance_id: str) -> bool:
        """Remove this instance's peer heartbeat row on clean shutdown."""
        clean_inst = str(instance_id or "").strip()[:128]
        if not clean_inst:
            return False
        lease_key = f"peer:{clean_inst}"[:128]
        self._ensure_ready()

        def _tx(sess: Session) -> bool:
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(sync_leases_table).where(sync_leases_table.c.lease_key == lease_key)
                ),
            )
            return int(res.rowcount or 0) > 0

        return self._run_write_tx(_tx)

    def list_active_sync_peers(self) -> _PyList[dict[str, Any]]:
        """List active connected instances in deterministic round-robin order."""
        now = time.time()
        self._ensure_ready()
        stmt = (
            select(sync_leases_table)
            .where(
                and_(
                    sync_leases_table.c.scope == "peer_heartbeat",
                    sync_leases_table.c.status == "alive",
                    sync_leases_table.c.expires_at > now,
                )
            )
            .order_by(sync_leases_table.c.started_at.asc(), sync_leases_table.c.instance_id.asc())
        )
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_sync_lease(r) for r in rows]


class SOCLearningStore:
    """Global storage-backed repository wrapper for SOC learnings and revisions."""

    def __init__(self, storage: StorageManager) -> None:
        self._storage = storage

    @property
    def storage(self) -> StorageManager:
        return self._storage

    def upsert(self, **kwargs: Any) -> dict[str, Any]:
        return self._storage.upsert_learning(**kwargs)

    def get(self, learning_id: str) -> dict[str, Any] | None:
        return self._storage.get_learning(learning_id)

    def get_by_fingerprint(self, fingerprint: str) -> dict[str, Any] | None:
        return self._storage.get_learning_by_fingerprint(fingerprint)

    def list(
        self,
        *,
        status: str | None = None,
        category: str | None = None,
        source: str | None = None,
        limit: int = 200,
    ) -> _PyList[dict[str, Any]]:
        return self._storage.list_learnings(
            status=status,
            category=category,
            source=source,
            limit=limit,
        )

    def search(
        self,
        query: str,
        *,
        status: str | None = "active",
        category: str | None = None,
        limit: int = 10,
    ) -> _PyList[dict[str, Any]]:
        return self._storage.search_learnings(
            query,
            status=status,
            category=category,
            limit=limit,
        )

    def delete(self, learning_id: str) -> bool:
        return self._storage.delete_learning(learning_id)

    def increment_use(self, learning_id: str, delta: int = 1) -> bool:
        return self._storage.increment_learning_use(learning_id, delta=delta)

    def record_revision(self, **kwargs: Any) -> dict[str, Any]:
        return self._storage.record_learning_revision(**kwargs)

    def get_revisions(self, learning_id: str) -> _PyList[dict[str, Any]]:
        return self._storage.get_learning_revisions(learning_id)


__all__ = [
    "DEFAULT_RETENTION_DAYS",
    "DEFAULT_UI_BRANDING",
    "METADATA",
    "SCHEMA_VERSION",
    "SOCLearningStore",
    "SUPPORTED_DB_BACKENDS",
    "StorageManager",
    "DatabaseConfig",
    "normalize_ui_branding",
    "test_db_connection",
    "validate_ui_branding_input",
]
