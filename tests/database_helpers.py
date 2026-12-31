"""Database helpers shared by tests."""

from sqlalchemy.ext.asyncio import AsyncEngine

from decoy_sentinel.models import Base


async def create_tables(engine: AsyncEngine) -> None:
    """Create the tables directly from the models, without running migrations."""
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
