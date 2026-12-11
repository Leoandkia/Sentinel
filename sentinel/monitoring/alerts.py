from __future__ import annotations

import logging
import time

import discord

from config import Settings
from sentinel.database.manager import Database
from sentinel.logging.categories import log_category
from sentinel.logging.discord_logs import send_log_message

logger = logging.getLogger(__name__)


class AlertManager:
    def __init__(self, settings: Settings, database: Database) -> None:
        self.settings = settings
        self.database = database
        self._last_sent: dict[tuple[int, str, str], float] = {}

    async def send(
        self,
        guild: discord.Guild,
        title: str,
        description: str,
        severity: str = "medium",
        category: str = "incident_response",
        already_sent_channel_id: int | None = None,
    ) -> None:
        key = (guild.id, category, title)
        now = time.monotonic()
        if now - self._last_sent.get(key, float("-inf")) < self.settings.alert_cooldown_seconds:
            logger.warning(
                "Throttled repeated security alert guild_id=%s title=%s", guild.id, title
            )
            return
        self._last_sent[key] = now

        destination = log_category(category)
        category_channel_id = await self.database.get_category_log_channel(
            guild.id, destination
        )
        fallback_channel_id = await self.database.get_alert_channel(guild.id)
        if fallback_channel_id is None:
            fallback_channel_id = self.settings.alert_channel_id
        primary_channel_id = category_channel_id or fallback_channel_id

        channel_ids = []
        if primary_channel_id is not None and primary_channel_id != already_sent_channel_id:
            channel_ids.append(primary_channel_id)
        if category != "security_reports":
            reports_channel_id = await self.database.get_legacy_alert_copy(guild.id)
            if (
                reports_channel_id is not None
                and reports_channel_id != already_sent_channel_id
                and reports_channel_id not in channel_ids
            ):
                channel_ids.append(reports_channel_id)

        if not channel_ids:
            if already_sent_channel_id is not None:
                return
            logger.warning(
                "Security alert guild_id=%s severity=%s title=%s detail=%s",
                guild.id,
                severity,
                title,
                description,
            )
            return
        embed = discord.Embed(
            title=title[:256],
            description=(description[:3979] + "\n[Content truncated]") if len(description) > 4000 else description,
            color=discord.Color.red() if severity == "high" else discord.Color.orange(),
            timestamp=discord.utils.utcnow(),
        )
        embed.set_footer(text=f"Sentinel security alert · {category.replace('_', ' ')} · {severity}")
        for channel_id in channel_ids:
            channel = guild.get_channel(channel_id)
            if channel is None:
                logger.warning(
                    "Security alert channel unavailable guild_id=%s channel_id=%s",
                    guild.id,
                    channel_id,
                )
                continue
            try:
                await send_log_message(channel, guild, embed, destination)
            except discord.HTTPException:
                logger.exception(
                    "Could not send security alert to guild_id=%s channel_id=%s",
                    guild.id,
                    channel_id,
                )
