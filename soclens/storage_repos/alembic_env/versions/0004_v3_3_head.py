"""v3.3 head revision: ensure multi-user audit & telemetry indexes."""

from __future__ import annotations

from alembic import op
from sqlalchemy import inspect

revision: str = "0004_v3_3_head"
down_revision: str | None = "0003_v3_2_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Idempotently ensure v3.3 indexes exist across dialects."""
    bind = op.get_bind()
    insp = inspect(bind)
    if insp.has_table("audit_logs"):
        existing_idx = {str(i.get("name") or "") for i in insp.get_indexes("audit_logs")}
        if "ix_audit_logs_prof_created" not in existing_idx:
            op.create_index(
                "ix_audit_logs_prof_created",
                "audit_logs",
                ["profile_name", "created_at", "entry_id"],
            )


def downgrade() -> None:
    """No-op safe downgrade."""
