"""Alembic migration environment."""

# pylint: disable=no-member

import asyncio
from typing import Literal

from alembic import context
from alembic.autogenerate.api import AutogenContext
from sqlalchemy import Connection

from decoy_sentinel.db import create_engine, get_database_url
from decoy_sentinel.models import Base, UtcDateTime


def render_item(type_: str, obj: object, _: AutogenContext) -> str | Literal[False]:
    """Render custom column types as plain SQL types, so migrations do not depend on models."""
    if type_ == "type" and isinstance(obj, UtcDateTime):
        return "sa.DateTime(timezone=True)"
    return False


def run_migrations_offline() -> None:
    """Print the migration SQL without connecting to a database."""
    context.configure(url=get_database_url(), target_metadata=Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations(connection: Connection) -> None:
    """Apply migrations, using batch mode because SQLite cannot alter most columns in place."""
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        render_as_batch=True,
        render_item=render_item,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    """Connect to the configured database and apply migrations."""
    engine = create_engine(get_database_url())
    async with engine.connect() as connection:
        await connection.run_sync(run_migrations)
    await engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
