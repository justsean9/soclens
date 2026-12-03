"""Programmatic Alembic migration environment (SQLite batch mode + Postgres/MySQL DDL)."""

from __future__ import annotations

from alembic import context
from sqlalchemy import engine_from_config, pool

from soclens.storage_repos.tables import METADATA

config = context.config
target_metadata = METADATA


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = config.get_main_option("sqlalchemy.url")
    is_sqlite = bool(url and url.lower().startswith("sqlite"))
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        render_as_batch=is_sqlite,
        compare_type=False,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode using an existing connection when provided."""
    existing_conn = config.attributes.get("connection")
    if existing_conn is not None:
        is_sqlite = existing_conn.dialect.name == "sqlite"
        context.configure(
            connection=existing_conn,
            target_metadata=target_metadata,
            render_as_batch=is_sqlite,
            compare_type=False,
            transaction_per_migration=not is_sqlite,
        )
        with context.begin_transaction():
            context.run_migrations()
        return

    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        is_sqlite = connection.dialect.name == "sqlite"
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=is_sqlite,
            compare_type=False,
            transaction_per_migration=not is_sqlite,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
