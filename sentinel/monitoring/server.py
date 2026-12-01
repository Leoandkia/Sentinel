from __future__ import annotations

import discord


def guild_snapshot(guild: discord.Guild) -> dict[str, int | str]:
    return {
        "guild_id": guild.id,
        "name": guild.name,
        "member_count": guild.member_count or 0,
        "role_count": len(guild.roles),
        "channel_count": len(guild.channels),
        "bot_count": sum(1 for member in guild.members if member.bot),
    }
