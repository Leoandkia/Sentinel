from __future__ import annotations

import discord


def can_manage_security(member: discord.Member) -> bool:
    """Security policy changes require Discord's native Manage Server permission."""
    permissions = member.guild_permissions
    return permissions.administrator or permissions.manage_guild


def audit_logging_available(guild: discord.Guild) -> bool:
    bot_member = guild.me
    return bool(bot_member and bot_member.guild_permissions.view_audit_log)
