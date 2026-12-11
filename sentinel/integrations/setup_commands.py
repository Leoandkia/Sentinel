from __future__ import annotations

import logging
import re
import sqlite3
from dataclasses import dataclass
from typing import TYPE_CHECKING

import discord

from sentinel.database.manager import Database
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
    LogRoute("moderation", "mod-logs", "Moderation", ("moderation-logs", "moderation-log")),
    LogRoute("security", "security-logs", "Security"),
    LogRoute("voice_logs", "voice-logs", "Voice activity", ("vc-logs", "voice-log")),
    LogRoute("audit", "audit-logs", "Audit trail", ("audit-log",)),
)

SETUP_CATEGORY_NAME = "Logs"


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.casefold()).strip("-")


def _matching_category(
    guild: discord.Guild, protected_ids: set[int] | None = None
) -> discord.CategoryChannel | None:
    channel_names = {
        _slug(name)
        for route in LOG_ROUTES
        for name in (route.channel_name, *route.aliases)
    }
    channels = getattr(guild, "channels", guild.text_channels)
    return next(
        (
            category
            for category in guild.categories
            if _slug(category.name) == _slug(SETUP_CATEGORY_NAME)
            and all(
                isinstance(channel, discord.TextChannel)
                and _slug(channel.name) in channel_names
                and channel.id not in (protected_ids or set())
                for channel in channels
                if getattr(channel, "category_id", None) == category.id
            )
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


async def validate_log_destination(
    guild: discord.Guild, database: Database, channel: discord.TextChannel
) -> str | None:
    bot_member = guild.me
    if bot_member is None:
        return "Sentinel's server member is unavailable."
    if guild.default_role.permissions.administrator:
        return "The @everyone role has Administrator; channel privacy cannot be enforced."
    bot_permissions = channel.permissions_for(bot_member)
    if not bot_permissions.view_channel or not bot_permissions.send_messages:
        return "Sentinel needs View Channel and Send Messages."
    staff_users, staff_roles = await database.list_staff_access(guild.id)
    staff_user_ids = {int(row["user_id"]) for row in staff_users}
    staff_role_ids = {int(row["role_id"]) for row in staff_roles}
    for role in guild.roles:
        if role.permissions.administrator:
            continue
        permissions = channel.permissions_for(role)
        staff_role = not role.is_default() and (role.permissions.manage_guild or role.id in staff_role_ids)
        if permissions.view_channel and not staff_role:
            return "A non-staff role can view this channel."
        if permissions.send_messages:
            return "A non-bot role can send messages in this channel."
    for target, overwrite in channel.overwrites.items():
        if isinstance(target, discord.Member):
            if target.id == bot_member.id or target.guild_permissions.administrator:
                continue
            permissions = channel.permissions_for(target)
            is_staff = (
                target.id in staff_user_ids
                or target.guild_permissions.manage_guild
                or any(role.id in staff_role_ids for role in target.roles)
            )
            if permissions.view_channel and not is_staff:
                return "A non-staff member can view this channel."
            if is_staff and permissions.view_channel and permissions.send_messages:
                return "A staff member can send messages in this channel."
        elif not isinstance(target, discord.Role) and (overwrite.view_channel or overwrite.send_messages):
            return "An unresolved permission overwrite grants access to this channel."
    return None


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
    async with bot.log_setup_lock(guild.id):
        return await _execute_setup_locked(bot, guild)


async def _execute_setup_locked(bot: SentinelBot, guild: discord.Guild) -> list[str]:
    bot_member = guild.me
    if bot_member is None:
        return ["Failed: Sentinel's server member is unavailable."]
    if guild.default_role.permissions.administrator:
        return ["Failed: @everyone has Administrator; private log channels cannot be enforced."]

    staff_users, staff_roles = await bot.database.list_staff_access(guild.id)
    overwrites, missing_users = _private_overwrites(
        guild,
        bot_member,
        [int(row["user_id"]) for row in staff_users],
        [int(row["role_id"]) for row in staff_roles],
    )
    outcomes: list[str] = []

    configured = await bot.database.get_category_log_channels(guild.id)
    verification = await bot.database.get_verification_config(guild.id)
    protected_ids = {
        configured.get("bot_updates"),
        await bot.database.get_alert_channel(guild.id),
        bot.settings.alert_channel_id,
        await bot.database.get_legacy_alert_copy(guild.id),
        int(verification["channel_id"]) if verification else None,
    }
    category = _matching_category(
        guild, {channel_id for channel_id in protected_ids if channel_id is not None}
    )
    if category is None:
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

    else:
        try:
            await category.edit(overwrites=overwrites, reason="Sentinel private log setup")
        except discord.HTTPException:
            logger.exception("Could not secure log category guild_id=%s", guild.id)
            return ["Failed to secure the Logs category; routing was not changed."]

    if category is None:
        return outcomes

    claimed_ids: set[int] = {channel_id for channel_id in protected_ids if channel_id is not None}
    routes: dict[str, int] = {}
    for route in LOG_ROUTES:
        configured_id = configured.get(route.category)
        channel = guild.get_channel(configured_id) if configured_id not in claimed_ids else None
        names = {_slug(name) for name in (route.channel_name, *route.aliases)}
        if not isinstance(channel, discord.TextChannel) or _slug(channel.name) not in names:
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
            try:
                await channel.edit(
                    name=route.channel_name, category=category, overwrites=overwrites,
                    reason="Sentinel private log setup",
                )
            except discord.HTTPException:
                logger.exception("Could not secure log channel guild_id=%s channel_id=%s", guild.id, channel.id)
                outcomes.append(f"Failed to secure {channel.mention}; routing was not changed.")
                continue
            outcomes.append(f"Reused {channel.mention} for **{route.label}**.")
        claimed_ids.add(channel.id)
        routes[route.category] = channel.id

    if len(routes) == len(LOG_ROUTES):
        try:
            await bot.database.complete_log_migration(
                guild.id, routes, bot.settings.alert_channel_id
            )
        except (sqlite3.Error, ValueError):
            logger.exception("Could not save log routing guild_id=%s", guild.id)
            outcomes.append("Failed to save log routing; existing routes were preserved.")
        else:
            archive_error = await _archive_legacy_channels(bot, guild, overwrites)
            if archive_error:
                outcomes.append(archive_error)
    else:
        outcomes.append("Failed to complete setup; existing routing was preserved.")

    if missing_users:
        outcomes.append(
            "Some configured Sentinel staff users were not in the member cache and "
            "were not explicitly added to private-channel access: "
            + ", ".join(f"`{user_id}`" for user_id in missing_users[:10])
            + "."
        )
    outcomes.append(
        "Log channels inherit private category permissions. Discord administrators bypass channel restrictions."
    )
    return outcomes


async def _archive_legacy_channels(
    bot: SentinelBot,
    guild: discord.Guild,
    overwrites: dict[discord.Role | discord.Member, discord.PermissionOverwrite],
) -> str | None:
    async with bot.database.routing_lock(guild.id):
        routes = await bot.database.get_category_log_channels(guild.id)
        verification = await bot.database.get_verification_config(guild.id)
        protected = set(routes.values()) | {
            await bot.database.get_alert_channel(guild.id),
            await bot.database.get_legacy_alert_copy(guild.id),
            bot.settings.alert_channel_id,
            int(verification["channel_id"]) if verification else None,
        }
        legacy_channels = [
            channel for channel_id in await bot.database.legacy_log_channels(guild.id)
            if isinstance((channel := guild.get_channel(channel_id)), discord.TextChannel)
            and channel.id not in protected
            and channel.category is not None
            and _slug(channel.category.name) in {"sentinel-security", "sentinel-logs", "security-logs"}
        ]
        if not legacy_channels:
            return None
        archive = next(
            (item for item in guild.categories if _slug(item.name) == "sentinel-legacy-logs"),
            None,
        )
        try:
            if archive is None:
                archive = await guild.create_category(
                    "Sentinel Legacy Logs", overwrites=overwrites,
                    reason="Archive retained Sentinel log channels",
                )
            for channel in legacy_channels:
                await channel.edit(
                    category=archive, sync_permissions=False,
                    reason="Archive retained Sentinel log channel",
                )
        except discord.HTTPException:
            logger.exception("Could not archive legacy logs guild_id=%s", guild.id)
            return "Failed to archive some legacy channels; their IDs and messages were retained."
    return None


async def delete_legacy_channel(
    bot: SentinelBot, guild: discord.Guild, channel_id: int
) -> str:
    async with bot.database.routing_lock(guild.id):
        return await _delete_legacy_channel_locked(bot, guild, channel_id)


async def _delete_legacy_channel_locked(
    bot: SentinelBot, guild: discord.Guild, channel_id: int
) -> str:
    if channel_id not in await bot.database.legacy_log_channels(guild.id):
        return "This channel is not recorded as a legacy log channel."
    routes = await bot.database.get_category_log_channels(guild.id)
    protected = set(routes.values()) | {
        await bot.database.get_alert_channel(guild.id),
        await bot.database.get_legacy_alert_copy(guild.id),
        bot.settings.alert_channel_id,
    }
    verification = await bot.database.get_verification_config(guild.id)
    if verification:
        protected.add(int(verification["channel_id"]))
    if channel_id in protected:
        return "This channel is an active destination and cannot be deleted."
    channel = guild.get_channel(channel_id)
    if channel is None:
        try:
            channel = await guild.fetch_channel(channel_id)
        except discord.NotFound:
            await bot.database.forget_legacy_log_channel(guild.id, channel_id)
            return "The channel no longer exists; its legacy record was removed."
        except discord.HTTPException:
            logger.exception("Could not verify legacy channel guild_id=%s channel_id=%s", guild.id, channel_id)
            return "Discord could not verify the channel; its legacy record was retained."
    if not isinstance(channel, discord.TextChannel):
        return "The recorded channel is not a text channel; no action was taken."
    try:
        await channel.delete(reason="Sentinel legacy log deletion confirmed by staff")
    except discord.HTTPException:
        logger.exception("Could not delete legacy channel guild_id=%s channel_id=%s", guild.id, channel_id)
        return "Discord could not delete the channel; its legacy record was retained."
    await bot.database.forget_legacy_log_channel(guild.id, channel_id)
    return f"Deleted legacy channel `{channel_id}` and its messages."


class LegacyDeleteView(discord.ui.View):
    def __init__(self, bot: SentinelBot, guild: discord.Guild, owner_id: int, channel_id: int) -> None:
        super().__init__(timeout=120)
        self.bot, self.guild, self.owner_id, self.channel_id = bot, guild, owner_id, channel_id

    @discord.ui.button(label="Delete channel and messages", style=discord.ButtonStyle.danger)
    async def confirm(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        if interaction.user.id != self.owner_id or not await manages_guild(interaction.user):
            await interaction.response.send_message("Only the requesting server manager can confirm.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True)
        result = await delete_legacy_channel(self.bot, self.guild, self.channel_id)
        self.stop()
        await interaction.edit_original_response(content=result, view=None)


def register_setup_command(bot: SentinelBot) -> None:
    legacy = discord.app_commands.Group(
        name="sentinel-legacy-logs", description="Review and delete retained legacy log channels"
    )

    @legacy.command(name="list", description="List retained legacy log channel IDs")
    async def list_legacy(interaction: discord.Interaction) -> None:
        guild = interaction.guild
        if guild is None or not await manages_guild(interaction.user):
            await interaction.response.send_message("Manage Server permission is required.", ephemeral=True)
            return
        ids = await bot.database.legacy_log_channels(guild.id)
        text = "\n".join(f"<#{channel_id}> (`{channel_id}`)" for channel_id in ids)
        await interaction.response.send_message(
            text or "No legacy log channels are recorded.",
            ephemeral=True, allowed_mentions=discord.AllowedMentions.none(),
        )

    @legacy.command(name="delete", description="Confirm deletion of one legacy log channel")
    async def delete_legacy(interaction: discord.Interaction, channel_id: str) -> None:
        guild = interaction.guild
        if guild is None or not await manages_guild(interaction.user):
            await interaction.response.send_message("Manage Server permission is required.", ephemeral=True)
            return
        if not channel_id.isdecimal() or int(channel_id) not in await bot.database.legacy_log_channels(guild.id):
            await interaction.response.send_message("Unknown legacy log channel ID.", ephemeral=True)
            return
        await interaction.response.send_message(
            f"Delete <#{channel_id}> and **all its messages**? This cannot be undone.",
            view=LegacyDeleteView(bot, guild, interaction.user.id, int(channel_id)),
            ephemeral=True, allowed_mentions=discord.AllowedMentions.none(),
        )

    bot.tree.add_command(legacy)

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
                + "\n\nSetup configures four private log channels. Matching channels "
                "will be moved into Logs and their permissions synchronized. Legacy "
                "channels and messages are retained."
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
        result.set_footer(text="Review staff access and Discord administrator permissions.")
        await interaction.edit_original_response(view=embed_layout(result))

