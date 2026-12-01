from __future__ import annotations

import discord

from sentinel.monitoring.alerts import AlertManager


async def notify(
    alerts: AlertManager, guild: discord.Guild, title: str, message: str, severity: str
) -> None:
    await alerts.send(guild, title, message, severity)
