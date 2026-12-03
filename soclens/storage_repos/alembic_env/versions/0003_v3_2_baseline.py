"""v3.2 baseline revision bridging legacy v1-v3 schema_migrations."""

from __future__ import annotations

revision: str = "0003_v3_2_baseline"
down_revision: str | None = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Baseline marker for pre-Alembic v3.2 databases."""


def downgrade() -> None:
    """No-op baseline downgrade."""
