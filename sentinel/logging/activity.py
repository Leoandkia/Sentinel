from __future__ import annotations

from typing import Any

from sentinel.database.manager import Database


async def log_activity(
    database: Database, guild_id: int, user_id: int | None, event_type: str, **details: Any
) -> None:
    await database.record_activity(guild_id, user_id, event_type, details)
