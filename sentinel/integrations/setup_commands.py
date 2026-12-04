from __future__ import annotations

import logging
import re
import sqlite3
from dataclasses import dataclass
from typing import TYPE_CHECKING

import discord

from sentinel.security.authz import manages_guild
from sentinel.ui_components import EmbedLayoutView, embed_layout

if TYPE_CHECKING:
    from sentinel.integrations.discord_bot import SentinelBot

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class LogRoute:
    category: str
    channel_name: str
    label: str
    aliases: tuple[str, ...] = ()


LOG_ROUTES = (
    LogRoute("member_activity", "member-logs", "Member activity", ("members-log", "member-log")),
    LogRoute("moderation", "mod-logs", "Moderation", ("moderation-logs", "moderation-log")),
    LogRoute("rule_logs", "rules-logs", "Rules / AutoMod", ("automod-logs", "rule-logs")),
    LogRoute("channel_logs", "channel-logs", "Channel changes", ("channels-log",)),
    LogRoute("voice_logs", "voice-logs", "Voice activity", ("vc-logs", "voice-log")),
    LogRoute("audit", "audit-logs", "Audit trail", ("audit-log",)),
    LogRoute("raid_monitor", "raid-monitor", "Raid monitor"),
    LogRoute("anti_nuke", "anti-nuke", "Anti-nuke", ("antinuke", "antinuke-logs")),
    LogRoute("anti_spam", "anti-spam", "Anti-spam", ("antispam", "spam-logs")),
    LogRoute("suspicious_activity", "suspicious-activity", "Suspicious activity"),
    LogRoute("incident_response", "incident-reports", "Incident reports"),
    LogRoute("security_reports", "security-reports", "Security reports"),
    LogRoute("bot_errors", "bot-errors", "Bot errors", ("error-logs",)),
)

SETUP_CATEGORY_NAME = "sentinel-security"


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.casefold()).strip("-")


def _matching_category(guild: discord.Guild) -> discord.CategoryChannel | None:
    accepted = {SETUP_CATEGORY_NAME, "sentinel-logs", "security-logs"}
    return next(
        (
            category
            for category in guild.categories
            if _slug(category.name) in accepted
        ),
        None,
    )


def _find_existing_channel(
    guild: discord.Guild,
    route: LogRoute,
    category: discord.CategoryChannel | None,
    claimed_ids: set[int],
) -> discord.TextChannel | None:
    accepted_names = {_slug(route.channel_name), *(_slug(name) for name in route.aliases)}
    candidates = [
        channel
        for channel in guild.text_channels
        if channel.id not in claimed_ids and _slug(channel.name) in accepted_names
    ]
    candidates.sort(
        key=lambda channel: (
            channel.category_id != (category.id if category else None),
            _slug(channel.name) != _slug(route.channel_name),
            channel.position,
        )
    )
    return candidates[0] if candidates else None


def _private_overwrites(
    guild: discord.Guild,
    bot_member: discord.Member,
    staff_user_ids: list[int],
    staff_role_ids: list[int],
) -> tuple[dict[discord.Role | discord.Member, discord.PermissionOverwrite], list[int]]:
    overwrites: dict[discord.Role | discord.Member, discord.PermissionOverwrite] = {
        guild.default_role: discord.PermissionOverwrite(
            view_channel=False,
            send_messages=False,
            read_message_history=False,
        ),
        bot_member: discord.PermissionOverwrite(
            view_channel=True,
            send_messages=True,
            read_message_history=True,
        ),
    }

    for role in guild.roles:
        if role.permissions.administrator or role.permissions.manage_guild:
            overwrites[role] = discord.PermissionOverwrite(
                view_channel=True,
                send_messages=False,
                read_message_history=True,
            )

    for role_id in staff_role_ids:
        role = guild.get_role(role_id)
        if role is not None and not role.is_default():
            overwrites[role] = discord.PermissionOverwrite(
                view_channel=True,
                send_messages=False,
                read_message_history=True,
            )

    missing_staff_users: list[int] = []
    for user_id in staff_user_ids:
        member = guild.get_member(user_id)
        if member is None:
            missing_staff_users.append(user_id)
            continue
        overwrites[member] = discord.PermissionOverwrite(
            view_channel=True,
            send_messages=False,
            read_message_history=True,
        )
    return overwrites, missing_staff_users


def _preview(guild: discord.Guild) -> tuple[discord.CategoryChannel | None, list[str]]:
    category = _matching_category(guild)
    claimed: set[int] = set()
    lines = []
    for route in LOG_ROUTES:
        existing = _find_existing_channel(guild, route, category, claimed)
        if existing:
            claimed.add(existing.id)
            lines.append(f"Reuse {existing.mention} → **{route.label}**")
        else:
            lines.append(
                f"Create `#{route.channel_name}` → **{route.label}**"
            )
    category_line = (
        f"Reuse category **{category.name}**."
        if category
        else f"Create category **{SETUP_CATEGORY_NAME}**."
    )
    return category, [category_line, *lines]


class _SetupButton(discord.ui.Button):
    def __init__(self, should_confirm: bool) -> None:
        super().__init__(
            label="Create and configure" if should_confirm else "Cancel",
            style=(
                discord.ButtonStyle.success
                if should_confirm
                else discord.ButtonStyle.secondary
            ),
        )
        self.should_confirm = should_confirm

    async def callback(self, interaction: discord.Interaction) -> None:
        if isinstance(self.view, SetupConfirmationView):
            await self.view.handle_button(interaction, self)


class SetupConfirmationView(EmbedLayoutView):
    def __init__(self, owner_id: int, embed: discord.Embed) -> None:
        self.owner_id = owner_id
        self.confirmed: bool | None = None
        super().__init__(
            embed,
            timeout=120,
            buttons=[_SetupButton(True), _SetupButton(False)],
        )

    async def handle_button(
        self, interaction: discord.Interaction, button: _SetupButton
    ) -> None:
        if interaction.user.id != self.owner_id:
            await interaction.response.send_message(
                "Only the administrator who started this setup can confirm it.",
                ephemeral=True,
            )
            return
        self.confirmed = button.should_confirm
        for child in self.walk_children():
            if isinstance(child, discord.ui.Button):
                child.disabled = True
        await interaction.response.defer()
        self.stop()


async def _execute_setup(bot: SentinelBot, guild: discord.Guild) -> list[str]:
    bot_member = guild.me
    if bot_member is None:
        return ["Failed: Sentinel's server member is unavailable."]

    category = _matching_category(guild)
    staff_users, staff_roles = await bot.database.list_staff_access(guild.id)
    overwrites, missing_users = _private_overwrites(
        guild,
        bot_member,
        [int(row["user_id"]) for row in staff_users],
        [int(row["role_id"]) for row in staff_roles],
    )
    outcomes: list[str] = []

    routes_to_create = [
        route
        for route in LOG_ROUTES
        if _find_existing_channel(guild, route, category, set()) is None
    ]
    if routes_to_create and category is None:
        try:
            category = await guild.create_category(
                SETUP_CATEGORY_NAME,
                overwrites=overwrites,
                reason="Sentinel log-channel setup confirmed by server administrator",
            )
        except discord.Forbidden:
            logger.warning("Sentinel setup could not create category guild_id=%s", guild.id)
            outcomes.append("Failed to create private Sentinel category (check Manage Channels).")
        except discord.HTTPException:
            logger.exception("Sentinel setup category creation failed guild_id=%s", guild.id)
            outcomes.append("Failed to create Sentinel category due to a Discord API error.")

    claimed_ids: set[int] = set()
    for route in LOG_ROUTES:
        channel = _find_existing_channel(guild, route, category, claimed_ids)
        if channel is None:
            if category is None:
                outcomes.append(f"Not created: `#{route.channel_name}` (no category available).")
                continue
            try:
                channel = await guild.create_text_channel(
                    route.channel_name,
                    category=category,
                    overwrites=overwrites,
                    reason="Sentinel log-channel setup confirmed by server administrator",
                )
                outcomes.append(f"Created {channel.mention} for **{route.label}**.")
            except discord.Forbidden:
                logger.warning(
                    "Sentinel setup could not create channel guild_id=%s category=%s",
                    guild.id,
                    route.category,
                )
                outcomes.append(
                    f"Failed to create `#{route.channel_name}` (check Manage Channels)."
                )
                continue
            except discord.HTTPException:
                logger.exception(
                    "Sentinel setup channel creation failed guild_id=%s category=%s",
                    guild.id,
                    route.category,
                )
                outcomes.append(
                    f"Failed to create `#{route.channel_name}` due to a Discord API error."
                )
                continue
        else:
            claimed_ids.add(channel.id)
            outcomes.append(f"Reused {channel.mention} for **{route.label}**.")

        try:
            await bot.database.set_category_log_channel(
                guild.id, route.category, channel.id
            )
        except (sqlite3.Error, ValueError):
            logger.exception(
                "Could not save Sentinel channel route guild_id=%s category=%s",
                guild.id,
                route.category,
            )
            outcomes.append(f"Failed to save the **{route.label}** routing setting.")

    if missing_users:
        outcomes.append(
            "Some configured Sentinel staff users were not in the member cache and "
            "were not explicitly added to private-channel access: "
            + ", ".join(f"`{user_id}`" for user_id in missing_users[:10])
            + "."
        )
    outcomes.append(
        "Existing channels were reused without changing their names, location, or permissions. "
        "New channels are private to administrators, Manage Server roles, and configured "
        "Sentinel staff; staff roles/users should be configured before setup."
    )
    return outcomes


def register_setup_command(bot: SentinelBot) -> None:
    @bot.tree.command(
        name="sentinel-setup",
        description="Preview and create Sentinel's private security-log layout",
    )
    async def sentinel_setup(interaction: discord.Interaction) -> None:
        guild = interaction.guild
        member = interaction.user
        if guild is None or not isinstance(member, discord.Member):
            await interaction.response.send_message(
                "Run this setup command inside a server.", ephemeral=True
            )
            return
        if not await manages_guild(member):
            await interaction.response.send_message(
                "Manage Server permission is required.", ephemeral=True
            )
            return
        bot_member = guild.me
        if bot_member is None or not bot_member.guild_permissions.manage_channels:
            await interaction.response.send_message(
                "Sentinel needs Manage Channels permission to create the missing log channels.",
                ephemeral=True,
            )
            return

        category, lines = _preview(guild)
        del category
        embed = discord.Embed(
            title="Sentinel server setup preview",
            description=(
                "\n".join(lines)
                + "\n\nThis setup configures 13 security logging routes, including "
                "incident reports and the aggregate security-reports channel."
                "\n\nNew channels will be private. Existing matching channels will be "
                "reused without permission changes. Sentinel will not delete, rename, "
                "move, or edit existing channels."
                "\n\nPress **Create and configure** to continue."
            ),
            color=discord.Color.blurple(),
            timestamp=discord.utils.utcnow(),
        )
        embed.set_footer(text="Only Manage Server members can start setup; only you can confirm.")
        view = SetupConfirmationView(member.id, embed)
        await interaction.response.send_message(view=view, ephemeral=True)
        await view.wait()
        if view.confirmed is not True:
            message = (
                "Setup cancelled. No channels or settings were changed."
                if view.confirmed is False
                else "Setup preview expired. No channels or settings were changed."
            )
            await interaction.edit_original_response(
                view=embed_layout(
                    discord.Embed(
                        title="Sentinel setup not applied",
                        description=message,
                        color=discord.Color.orange(),
                    )
                ),
            )
            return

        await interaction.edit_original_response(
            view=embed_layout(
                discord.Embed(
                    title="Setting up Sentinel logs",
                    description="Creating/reusing channels and saving category routes...",
                    color=discord.Color.blurple(),
                )
            ),
        )
        outcomes = await _execute_setup(bot, guild)
        result = discord.Embed(
            title="Sentinel setup results",
            description="\n".join(outcomes)[:4000],
            color=discord.Color.green()
            if not any(item.startswith("Failed:") or item.startswith("Failed to") for item in outcomes)
            else discord.Color.orange(),
            timestamp=discord.utils.utcnow(),
        )
        result.set_footer(text="Review channel permissions; existing matches were not changed.")
        await interaction.edit_original_response(view=embed_layout(result))

