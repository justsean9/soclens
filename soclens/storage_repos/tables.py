"""SQLAlchemy 2.0 Core schema tables, indexes, and UI branding normalizers."""

from __future__ import annotations

import logging
import re
import urllib.parse
from collections.abc import Mapping
from typing import Any, TypeVar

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
    text,
)

_PyList = list
_T = TypeVar("_T")
logger = logging.getLogger("soclens.storage_repos")

SUPPORTED_DB_BACKENDS: tuple[str, ...] = ("sqlite", "postgres", "mysql", "custom")
DEFAULT_RETENTION_DAYS: int = 90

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
    Column("persona_id", String(128), nullable=False, default="", server_default=text("''")),
)

queue_item_chats_table = Table(
    "queue_item_chats",
    METADATA,
    Column("profile_name", String(128), primary_key=True, default="default"),
    Column("chat_id", String(128), primary_key=True),
    Column("event_key", String(512), primary_key=True),
    Column("title", String(256), nullable=False, default="Main Triage Chat"),
    Column("created_by", String(128), nullable=False, default=""),
    Column("persona_id", String(128), nullable=False, default="", server_default=text("''")),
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
    Column("metadata_json", Text, nullable=False, default="{}", server_default=text("'{}'")),
    Column("locked", Boolean, nullable=False, default=False, server_default=text("0")),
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
    Column("persona_id", String(128), nullable=False, default="", server_default=text("''")),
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
    Column("persona_id", String(128), nullable=False, default="", server_default=text("''")),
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

soc_personas_table = Table(
    "soc_personas",
    METADATA,
    Column("id", String(128), primary_key=True),
    Column("profile_name", String(128), primary_key=True, default="default"),
    Column("display_name", String(128), nullable=False, default=""),
    Column("badge_text", String(16), nullable=False, default="SOC"),
    Column("accent_color", String(16), nullable=False, default="#2f81f7"),
    Column("description", Text, nullable=False, default=""),
    Column("identity_prompt", Text, nullable=False, default=""),
    Column("investigation_rules", Text, nullable=False, default=""),
    Column("allowed_tools_json", Text, nullable=False, default="[]"),
    Column("preferred_provider", String(64), nullable=False, default=""),
    Column("preferred_model", String(160), nullable=False, default=""),
    Column("temperature", Float, nullable=True),
    Column("reasoning_effort", String(32), nullable=False, default=""),
    Column("max_tool_steps", Integer, nullable=True),
    Column("untrusted_strict_mode", Boolean, nullable=False, default=False),
    Column("is_builtin", Boolean, nullable=False, default=False),
    Column("is_default", Boolean, nullable=False, default=False),
    Column("enabled", Boolean, nullable=False, default=True),
    Column("created_by", String(128), nullable=False, default=""),
    Column("created_at", Float, nullable=False, default=0.0),
    Column("updated_at", Float, nullable=False, default=0.0),
)

soc_entities_table = Table(
    "soc_entities",
    METADATA,
    Column("entity_id", String(256), primary_key=True),
    Column("entity_type", String(64), nullable=False, index=True),
    Column("canonical_name", String(256), nullable=False, index=True),
    Column("display_name", String(256), nullable=False, default=""),
    Column("cim_entity_zone", String(128), nullable=False, default="", index=True),
    Column("aliases_json", Text, nullable=False, default="[]"),
    Column("attributes_json", Text, nullable=False, default="{}"),
    Column("tenant_id", String(256), nullable=False, default="", index=True),
    Column("tenant_field", String(128), nullable=False, default=""),
    Column("source", String(64), nullable=False, default="passive_discovery"),
    Column("confidence", Float, nullable=False, default=0.75),
    Column("locked", Boolean, nullable=False, default=False),
    Column("sighting_count", Integer, nullable=False, default=1),
    Column("first_seen_at", Float, nullable=False, default=0.0),
    Column("last_seen_at", Float, nullable=False, default=0.0, index=True),
    Column("updated_at", Float, nullable=False, default=0.0),
)

soc_entity_edges_table = Table(
    "soc_entity_edges",
    METADATA,
    Column("edge_id", String(256), primary_key=True),
    Column("src_entity_id", String(256), nullable=False, index=True),
    Column("rel_type", String(64), nullable=False, index=True),
    Column("dst_entity_id", String(256), nullable=False, index=True),
    Column("tenant_id", String(256), nullable=False, default="", index=True),
    Column("cim_entity_zone", String(128), nullable=False, default=""),
    Column("source_tool", String(128), nullable=False, default=""),
    Column("evidence_event_key", String(512), nullable=False, default=""),
    Column("evidence_json", Text, nullable=False, default="{}"),
    Column("confidence", Float, nullable=False, default=0.75),
    Column("observation_count", Integer, nullable=False, default=1),
    Column("locked", Boolean, nullable=False, default=False),
    Column("first_seen_at", Float, nullable=False, default=0.0),
    Column("last_seen_at", Float, nullable=False, default=0.0, index=True),
    Column("valid_until", Float, nullable=True, index=True),
)

query_telemetry_table = Table(
    "query_telemetry",
    METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("run_id", String(128), nullable=False, default="", index=True),
    Column("event_key", String(512), nullable=False, default="", index=True),
    Column("connector", String(64), nullable=False, default="splunk", index=True),
    Column("tool_name", String(128), nullable=False, default="", index=True),
    Column("target_scope", String(256), nullable=False, default="", index=True),
    Column("tenant_id", String(256), nullable=False, default="", index=True),
    Column("query_fingerprint", String(128), nullable=False, default="", index=True),
    Column("strategy", String(64), nullable=False, default="monolithic"),
    Column("window_seconds", Float, nullable=False, default=0.0),
    Column("slice_count", Integer, nullable=False, default=1),
    Column("slice_seconds", Float, nullable=False, default=0.0),
    Column("duration_ms", Float, nullable=False, default=0.0),
    Column("scan_count", Integer, nullable=False, default=0),
    Column("event_count", Integer, nullable=False, default=0),
    Column("result_count", Integer, nullable=False, default=0),
    Column("scan_efficiency", Float, nullable=False, default=0.0),
    Column("ok", Boolean, nullable=False, default=True),
    Column("timed_out", Boolean, nullable=False, default=False),
    Column("error_code", String(128), nullable=False, default=""),
    Column("query_preview", Text, nullable=False, default=""),
    Column("created_at", Float, nullable=False, default=0.0, index=True),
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
Index(
    "ix_event_ai_panels_profile_created",
    event_ai_panels_table.c.profile_name,
    event_ai_panels_table.c.created_at,
)
Index(
    "ix_ai_runs_profile_scope_updated",
    ai_runs_table.c.profile_name,
    ai_runs_table.c.scope_type,
    ai_runs_table.c.scope_id,
    ai_runs_table.c.updated_at,
)


