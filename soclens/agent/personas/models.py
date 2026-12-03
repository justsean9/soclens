"""Pydantic schema and SOUL.md / .hrdr/agents/*.md frontmatter import/export for SOC Personas."""

from __future__ import annotations

import re
from typing import Any

import frontmatter
from pydantic import BaseModel, Field, field_validator

from soclens.agent.audit import redact_sensitive_data

_PERSONA_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,126}$")
_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


class SOCPersona(BaseModel):
    """Typed configurable SOC investigation persona."""

    id: str = Field(..., min_length=2, max_length=128)
    profile_name: str = Field(default="default", max_length=128)
    display_name: str = Field(..., min_length=1, max_length=128)
    badge_text: str = Field(default="SOC", max_length=16)
    accent_color: str = Field(default="#2f81f7", max_length=16)
    description: str = Field(default="", max_length=1000)
    identity_prompt: str = Field(default="", max_length=8000)
    investigation_rules: str = Field(default="", max_length=8000)
    allowed_tools: list[str] = Field(default_factory=list)
    preferred_provider: str = Field(default="", max_length=64)
    preferred_model: str = Field(default="", max_length=160)
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    reasoning_effort: str = Field(default="", max_length=32)
    max_tool_steps: int | None = Field(default=None, ge=1, le=500)
    untrusted_strict_mode: bool = False
    is_builtin: bool = False
    is_default: bool = False
    enabled: bool = True
    created_by: str = Field(default="", max_length=128)
    created_at: float = 0.0
    updated_at: float = 0.0

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        clean = str(value or "").strip().lower().replace(" ", "_")
        if not _PERSONA_ID_RE.fullmatch(clean):
            raise ValueError(
                "Persona id must be 2-128 lowercase alphanumeric, underscore, or hyphen characters."
            )
        return clean

    @field_validator("accent_color")
    @classmethod
    def _validate_accent_color(cls, value: str) -> str:
        clean = str(value or "").strip().lower()
        return clean if _HEX_COLOR_RE.fullmatch(clean) else "#2f81f7"

    @field_validator("reasoning_effort")
    @classmethod
    def _validate_reasoning_effort(cls, value: str) -> str:
        clean = str(value or "").strip().lower()
        return clean if clean in ("", "low", "medium", "high") else ""

    @field_validator("allowed_tools")
    @classmethod
    def _clean_allowed_tools(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for item in value:
            clean = str(item or "").strip()
            if clean and clean not in seen:
                seen.add(clean)
                out.append(clean)
        return out

    def to_frontmatter_markdown(self) -> str:
        """Export persona as YAML-frontmatter Markdown compatible with SOUL.md / .hrdr/agents/*.md."""
        meta: dict[str, Any] = {
            "id": self.id,
            "name": self.display_name,
            "badge_text": self.badge_text,
            "accent_color": self.accent_color,
            "description": self.description,
            "allowed_tools": list(self.allowed_tools),
            "preferred_provider": self.preferred_provider,
            "preferred_model": self.preferred_model,
            "temperature": self.temperature,
            "reasoning_effort": self.reasoning_effort,
            "max_tool_steps": self.max_tool_steps,
            "untrusted_strict_mode": self.untrusted_strict_mode,
            "enabled": self.enabled,
        }
        sections: list[str] = []
        if self.identity_prompt.strip():
            sections.append(self.identity_prompt.strip())
        if self.investigation_rules.strip():
            sections.append("## Investigation Rules\n\n" + self.investigation_rules.strip())
        body = "\n\n".join(sections).strip() + "\n"
        post = frontmatter.Post(body, **meta)
        return str(frontmatter.dumps(post))

    @classmethod
    def from_frontmatter_markdown(
        cls,
        raw_markdown: str,
        *,
        fallback_id: str = "",
        created_by: str = "",
    ) -> SOCPersona:
        """Parse a SOUL.md or .hrdr/agents/*.md YAML-frontmatter Markdown document."""
        safe_raw = str(redact_sensitive_data(raw_markdown or "", preserve_env_var_refs=True))
        post = frontmatter.loads(safe_raw)
        meta = dict(post.metadata or {})
        raw_id = str(
            meta.get("id")
            or meta.get("slug")
            or meta.get("name")
            or fallback_id
            or ""
        ).strip().lower()
        slug = re.sub(r"[^a-z0-9_-]+", "_", raw_id).strip("_-")[:128]
        if len(slug) < 2:
            raise ValueError("Imported Markdown must provide a valid persona 'id' or 'name'.")

        body = str(post.content or "").strip()
        identity_prompt = body
        investigation_rules = str(meta.get("investigation_rules") or "").strip()
        marker = "## Investigation Rules"
        if marker in body and not investigation_rules:
            head, tail = body.split(marker, 1)
            identity_prompt = head.strip()
            investigation_rules = tail.strip()

        raw_tools = meta.get("allowed_tools") or meta.get("tools") or []
        tools_list = (
            [str(t).strip() for t in raw_tools if str(t).strip()]
            if isinstance(raw_tools, list)
            else []
        )

        return cls(
            id=slug,
            display_name=str(meta.get("display_name") or meta.get("name") or slug)[:128],
            badge_text=str(meta.get("badge_text") or "SOC")[:16],
            accent_color=str(meta.get("accent_color") or "#2f81f7")[:16],
            description=str(meta.get("description") or "")[:1000],
            identity_prompt=identity_prompt[:8000],
            investigation_rules=investigation_rules[:8000],
            allowed_tools=tools_list,
            preferred_provider=str(meta.get("preferred_provider") or "")[:64],
            preferred_model=str(meta.get("preferred_model") or "")[:160],
            temperature=float(str(meta["temperature"])) if meta.get("temperature") is not None else None,
            reasoning_effort=str(meta.get("reasoning_effort") or "")[:32],
            max_tool_steps=int(str(meta["max_tool_steps"])) if meta.get("max_tool_steps") is not None else None,
            untrusted_strict_mode=bool(meta.get("untrusted_strict_mode", False)),
            is_builtin=False,
            is_default=False,
            enabled=bool(meta.get("enabled", True)),
            created_by=created_by[:128],
        )
