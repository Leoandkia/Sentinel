from __future__ import annotations

from sentinel.database.manager import Database


async def security_summary(database: Database, guild_id: int) -> dict[str, int]:
    return await database.get_counts(guild_id)
