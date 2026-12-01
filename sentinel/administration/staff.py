from __future__ import annotations

import discord

from sentinel.database.manager import Database


async def add_staff_member(
    database: Database, guild_id: int, user_id: int, added_by: int
) -> None:
    await database.add_staff(guild_id, user_id, added_by)


async def remove_staff_member(database: Database, guild_id: int, user_id: int) -> bool:
    return await database.remove_staff(guild_id, user_id)


def staff_member_label(member: discord.Member) -> str:
    return f"{member.display_name} ({member.id})"
