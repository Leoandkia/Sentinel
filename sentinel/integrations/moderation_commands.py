from __future__ import annotations

import logging
from datetime import datetime
from typing import TYPE_CHECKING, Any, Awaitable

import discord
from discord import app_commands

from sentinel.logging.discord_logs import send_configured_log
from sentinel.ui_components import embed_layout

if TYPE_CHECKING:
    from sentinel.integrations.discord_bot import SentinelBot

logger = logging.getLogger(__name__)


def _embed(
    title: str, description: str, color: discord.Color | None = None
) -> discord.Embed:
    result = discord.Embed(
        title=title[:256],
        description=description[:4000],
        color=color or discord.Color.blurple(),
        timestamp=discord.utils.utcnow(),
    )
    result.set_footer(text="Sentinel moderation")
    return result


async def _respond(
    interaction: discord.Interaction,
    title: str,
    description: str,
    color: discord.Color | None = None,
) -> None:
    await interaction.response.send_message(
        view=embed_layout(_embed(title, description, color)), ephemeral=True
    )


def _audit_reason(moderator: discord.Member, reason: str) -> str:
    return f"Sentinel moderator_id={moderator.id}: {reason.strip() or 'No reason provided'}"[:512]


def _sensitive_role_permissions(role: discord.Role) -> list[str]:
    flags = (
        "administrator",
        "manage_guild",
        "manage_roles",
        "manage_channels",
        "manage_webhooks",
        "ban_members",
        "kick_members",
        "moderate_members",
        "manage_messages",
        "mention_everyone",
        "view_audit_log",
        "manage_nicknames",
        "manage_events",
        "manage_threads",
        "manage_guild_expressions",
        "manage_emojis_and_stickers",
        "mute_members",
        "deafen_members",
        "move_members",
    )
    return [
        flag.replace("_", " ")
        for flag in flags
        if getattr(role.permissions, flag, False)
    ]


async def _moderator_context(
    interaction: discord.Interaction, permission: str
) -> tuple[discord.Guild, discord.Member] | None:
    guild = interaction.guild
    moderator = interaction.user
    if not guild or not isinstance(moderator, discord.Member):
        await _respond(
            interaction,
            "Server only",
            "This moderation command can only be used in a server.",
            discord.Color.red(),
        )
        return None
    if not getattr(moderator.guild_permissions, permission):
        await _respond(
            interaction,
            "Permission required",
            f"You need the `{permission.replace('_', ' ')}` permission.",
            discord.Color.red(),
        )
        return None
    return guild, moderator


async def _role_context(
    bot: SentinelBot,
    interaction: discord.Interaction,
    member: discord.Member,
    role: discord.Role,
) -> tuple[discord.Guild, discord.Member] | None:
    context = await bot._moderation_context(interaction, "manage_roles", member)
    if not context:
        return None
    guild, moderator = context
    if role.is_default() or role.managed or not role.is_assignable():
        await _respond(
            interaction,
            "Role cannot be changed",
            "Sentinel cannot assign or remove the @everyone, managed, or higher-ranked role.",
            discord.Color.red(),
        )
        return None
    if moderator.id != guild.owner_id and moderator.top_role <= role:
        await _respond(
            interaction,
            "Role hierarchy",
            "Your highest role must be above the role being changed.",
            discord.Color.red(),
        )
        return None
    return guild, moderator


async def _execute_action(
    interaction: discord.Interaction,
    action: Awaitable[Any],
    *,
    name: str,
    success: str,
    failure: str,
) -> None:
    try:
        await action
    except discord.Forbidden:
        logger.error(
            "Discord denied moderation action=%s guild_id=%s",
            name,
            interaction.guild_id,
            exc_info=True,
        )
        await interaction.edit_original_response(
            view=embed_layout(
                _embed(f"{name.title()} failed", failure, discord.Color.red())
            ),
        )
    except discord.HTTPException:
        logger.exception(
            "Discord moderation request failed action=%s guild_id=%s",
            name,
            interaction.guild_id,
        )
        await interaction.edit_original_response(
            view=embed_layout(
                _embed(
                    f"{name.title()} failed",
                    "Discord could not complete the request. Please try again later.",
                    discord.Color.red(),
                )
            ),
        )
    else:
        await interaction.edit_original_response(
            view=embed_layout(
                _embed(f"{name.title()} complete", success, discord.Color.green())
            ),
        )


async def _log_warning(
    bot: SentinelBot,
    guild: discord.Guild,
    moderator: discord.Member,
    member: discord.Member,
    action: str,
    reason: str,
) -> None:
    embed = _embed(
        f"Moderation: {action}",
        "",
        discord.Color.orange(),
    )
    embed.add_field(name="User", value=member.mention, inline=False)
    embed.add_field(name="Moderator", value=moderator.mention, inline=False)
    embed.add_field(name="Reason", value=reason, inline=False)
    await send_configured_log(guild, bot.database, embed, category="moderation")


def register_moderation_group(bot: SentinelBot) -> None:
    group = app_commands.Group(
        name="sentinel-mod",
        description="Additional moderation, member, role, channel, and voice tools",
    )

    @group.command(name="warn", description="Record a warning for a member")
    @app_commands.describe(member="Member to warn", reason="Reason for the warning")
    async def warn(
        interaction: discord.Interaction, member: discord.Member, reason: str
    ) -> None:
        context = await _moderator_context(interaction, "moderate_members")
        if not context:
            return
        guild, moderator = context
        reason = reason.strip()
        if not reason:
            await _respond(interaction, "Reason required", "Enter a reason for the warning.")
            return
        if len(reason) > 500:
            await _respond(
                interaction,
                "Reason too long",
                "Warning reasons must be 500 characters or fewer.",
                discord.Color.red(),
            )
            return
        if not await bot._confirm_moderation(
            interaction,
            "Confirm warning",
            f"Record a warning for {member.mention}?\nReason: {reason}",
        ):
            return
        warning_id = await bot.database.create_warning(
            guild.id, member.id, moderator.id, reason
        )
        await _log_warning(bot, guild, moderator, member, "Warning recorded", reason)
        await interaction.edit_original_response(
            view=embed_layout(
                _embed(
                    "Warning recorded",
                    f"Warning `#{warning_id}` recorded for {member.mention}.\nReason: {reason}",
                    discord.Color.orange(),
                )
            ),
        )

    @group.command(name="warnings", description="View active warnings for a member")
    @app_commands.describe(member="Member whose warnings to view")
    async def warnings(
        interaction: discord.Interaction, member: discord.Member
    ) -> None:
        context = await _moderator_context(interaction, "moderate_members")
        if not context:
            return
        guild, _ = context
        records = await bot.database.recent_warnings(guild.id, member.id, limit=10)
        if not records:
            await _respond(interaction, "No active warnings", f"{member.mention} has no active warnings.")
            return
        lines = []
        for record in records:
            created_at = datetime.fromisoformat(str(record["created_at"]))
            lines.append(
                f"**#{record['id']}** · <t:{int(created_at.timestamp())}:R> · "
                f"Moderator <@{record['moderator_id']}>\n{str(record['reason'])[:180]}"
            )
        await _respond(
            interaction,
            f"Active warnings for {member.display_name}",
            "\n\n".join(lines),
        )

    @group.command(name="remove-warning", description="Remove one active warning by ID")
    @app_commands.describe(warning_id="Warning ID shown by /sentinel-mod warnings")
    async def remove_warning(
        interaction: discord.Interaction,
        warning_id: app_commands.Range[int, 1, 2147483647],
    ) -> None:
        context = await _moderator_context(interaction, "moderate_members")
        if not context:
            return
        guild, moderator = context
        record = await bot.database.get_warning(guild.id, warning_id)
        if not record:
            await _respond(
                interaction,
                "Warning not found",
                "That active warning ID does not exist in this server.",
                discord.Color.red(),
            )
            return
        member = guild.get_member(int(record["user_id"]))
        member_label = member.mention if member else f"`{record['user_id']}`"
        if not await bot._confirm_moderation(
            interaction,
            "Confirm warning removal",
            f"Remove warning `#{warning_id}` for {member_label}?",
        ):
            return
        removed = await bot.database.remove_warning(
            guild.id, warning_id, moderator.id
        )
        if not removed:
            await interaction.edit_original_response(
                view=embed_layout(
                    _embed(
                        "Warning already removed",
                        "No active warning was changed.",
                        discord.Color.orange(),
                    )
                ),
            )
            return
        if member:
            await _log_warning(
                bot, guild, moderator, member, "Warning removed", str(record["reason"])
            )
        await interaction.edit_original_response(
            view=embed_layout(
                _embed(
                    "Warning removed",
                    f"Warning `#{warning_id}` was removed for {member_label}.",
                    discord.Color.green(),
                )
            ),
        )

    @group.command(name="clear-warnings", description="Clear all active warnings for a member")
    @app_commands.describe(member="Member whose warnings to clear")
    async def clear_warnings(
        interaction: discord.Interaction, member: discord.Member
    ) -> None:
        context = await _moderator_context(interaction, "moderate_members")
        if not context:
            return
        guild, moderator = context
        if not await bot._confirm_moderation(
            interaction,
            "Confirm warning clear",
            f"Clear every active Sentinel warning for {member.mention}?",
        ):
            return
        count = await bot.database.clear_warnings(guild.id, member.id, moderator.id)
        await _log_warning(
            bot, guild, moderator, member, "Warnings cleared", f"Cleared {count} warning(s)."
        )
        await interaction.edit_original_response(
            view=embed_layout(
                _embed(
                    "Warnings cleared",
                    f"Cleared {count} active warning(s) for {member.mention}.",
                    discord.Color.green(),
                )
            ),
        )

    @group.command(name="user-info", description="Show basic server and account details")
    @app_commands.describe(member="Member to inspect")
    async def user_info(
        interaction: discord.Interaction, member: discord.Member
    ) -> None:
        context = await _moderator_context(interaction, "moderate_members")
        if not context:
            return
        embed = _embed("Member information", f"{member.mention} (`{member.id}`)")
        embed.add_field(
            name="Account created",
            value=f"<t:{int(member.created_at.timestamp())}:F>",
            inline=True,
        )
        if member.joined_at:
            embed.add_field(
                name="Joined server",
                value=f"<t:{int(member.joined_at.timestamp())}:F>",
                inline=True,
            )
        roles = [role.mention for role in member.roles if not role.is_default()]
        embed.add_field(
            name=f"Roles ({len(roles)})",
            value=", ".join(roles)[:1024] if roles else "No additional roles",
            inline=False,
        )
        embed.add_field(name="Bot account", value="Yes" if member.bot else "No", inline=True)
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="ban-info", description="Look up a user's ban in this server")
    @app_commands.describe(user_id="Numeric Discord ID of the banned user")
    async def ban_info(interaction: discord.Interaction, user_id: str) -> None:
        context = await bot._moderation_context(interaction, "ban_members")
        if not context:
            return
        guild, _ = context
        if not user_id.isdecimal() or not 17 <= len(user_id) <= 20:
            await _respond(
                interaction,
                "Invalid user ID",
                "Enter a numeric Discord ID between 17 and 20 digits.",
                discord.Color.red(),
            )
            return
        try:
            entry = await guild.fetch_ban(discord.Object(id=int(user_id)))
        except discord.NotFound:
            await _respond(interaction, "No ban found", f"No ban was found for `{user_id}`.")
        except discord.Forbidden:
            logger.exception("Discord denied ban lookup guild_id=%s", guild.id)
            await _respond(
                interaction,
                "Ban lookup denied",
                "Sentinel needs Ban Members permission to inspect the ban list.",
                discord.Color.red(),
            )
        except discord.HTTPException:
            logger.exception("Ban lookup failed guild_id=%s", guild.id)
            await _respond(
                interaction, "Ban lookup failed", "Discord could not complete the lookup."
            )
        else:
            embed = _embed("Ban information", f"{entry.user} (`{entry.user.id}`)")
            embed.add_field(name="Reason", value=(entry.reason or "No reason recorded")[:1024])
            await interaction.response.send_message(
                view=embed_layout(embed), ephemeral=True
            )

    @group.command(name="list-bans", description="List up to 25 server bans")
    async def list_bans(interaction: discord.Interaction) -> None:
        context = await bot._moderation_context(interaction, "ban_members")
        if not context:
            return
        guild, _ = context
        try:
            entries = [entry async for entry in guild.bans(limit=25)]
        except discord.Forbidden:
            logger.exception("Discord denied ban listing guild_id=%s", guild.id)
            await _respond(
                interaction,
                "Ban list denied",
                "Sentinel needs Ban Members permission to inspect the ban list.",
                discord.Color.red(),
            )
            return
        except discord.HTTPException:
            logger.exception("Ban listing failed guild_id=%s", guild.id)
            await _respond(interaction, "Ban list failed", "Discord could not load the ban list.")
            return
        if not entries:
            await _respond(interaction, "Ban list", "This server has no active bans.")
            return
        lines = [
            f"`{entry.user.id}` · {str(entry.user)[:48]} · "
            f"{(entry.reason or 'No reason recorded')[:72]}"
            for entry in entries
        ]
        await _respond(interaction, f"Recent bans ({len(entries)})", "\n".join(lines))

    @group.command(name="set-nickname", description="Set a member's server nickname")
    @app_commands.describe(member="Member whose nickname to change", nickname="New nickname (1–32 characters)")
    async def set_nickname(
        interaction: discord.Interaction, member: discord.Member, nickname: str
    ) -> None:
        context = await bot._moderation_context(interaction, "manage_nicknames", member)
        if not context:
            return
        _, moderator = context
        nickname = nickname.strip()
        if not nickname or len(nickname) > 32:
            await _respond(
                interaction, "Invalid nickname", "Nicknames must contain 1–32 characters.",
                discord.Color.red(),
            )
            return
        if not await bot._confirm_moderation(
            interaction, "Confirm nickname change", f"Set {member.mention}'s nickname to **{nickname}**?"
        ):
            return
        await _execute_action(
            interaction,
            member.edit(nick=nickname, reason=_audit_reason(moderator, f"Nickname set: {nickname}")),
            name="Nickname change",
            success=f"Set {member.mention}'s nickname to **{nickname}**.",
            failure="Check Manage Nicknames permissions and role hierarchy.",
        )

    @group.command(name="reset-nickname", description="Remove a member's server nickname")
    @app_commands.describe(member="Member whose nickname to reset")
    async def reset_nickname(
        interaction: discord.Interaction, member: discord.Member
    ) -> None:
        context = await bot._moderation_context(interaction, "manage_nicknames", member)
        if not context:
            return
        _, moderator = context
        if not await bot._confirm_moderation(
            interaction, "Confirm nickname reset", f"Reset {member.mention}'s server nickname?"
        ):
            return
        await _execute_action(
            interaction,
            member.edit(nick=None, reason=_audit_reason(moderator, "Nickname reset")),
            name="Nickname reset",
            success=f"Reset {member.mention}'s server nickname.",
            failure="Check Manage Nicknames permissions and role hierarchy.",
        )

    @group.command(name="add-role", description="Add an eligible role to a member")
    @app_commands.describe(member="Member to update", role="Role to assign")
    async def add_role(
        interaction: discord.Interaction, member: discord.Member, role: discord.Role
    ) -> None:
        context = await _role_context(bot, interaction, member, role)
        if not context:
            return
        _, moderator = context
        if role in member.roles:
            await _respond(interaction, "No change", f"{member.mention} already has {role.mention}.")
            return
        confirmation = f"Add {role.mention} to {member.mention}?"
        sensitive_permissions = _sensitive_role_permissions(role)
        if sensitive_permissions:
            confirmation += (
                "\n\nThis role grants elevated permissions: "
                + ", ".join(sensitive_permissions)
                + "."
            )
        if not await bot._confirm_moderation(
            interaction, "Confirm role assignment", confirmation
        ):
            return
        await _execute_action(
            interaction,
            member.add_roles(role, reason=_audit_reason(moderator, f"Added role {role.id}")),
            name="Role assignment",
            success=f"Added {role.mention} to {member.mention}.",
            failure="Check Manage Roles permissions and role hierarchy.",
        )

    @group.command(name="remove-role", description="Remove an eligible role from a member")
    @app_commands.describe(member="Member to update", role="Role to remove")
    async def remove_role(
        interaction: discord.Interaction, member: discord.Member, role: discord.Role
    ) -> None:
        context = await _role_context(bot, interaction, member, role)
        if not context:
            return
        _, moderator = context
        if role not in member.roles:
            await _respond(interaction, "No change", f"{member.mention} does not have {role.mention}.")
            return
        if not await bot._confirm_moderation(
            interaction, "Confirm role removal", f"Remove {role.mention} from {member.mention}?"
        ):
            return
        await _execute_action(
            interaction,
            member.remove_roles(role, reason=_audit_reason(moderator, f"Removed role {role.id}")),
            name="Role removal",
            success=f"Removed {role.mention} from {member.mention}.",
            failure="Check Manage Roles permissions and role hierarchy.",
        )

    @group.command(name="delete-role", description="Delete an eligible server role")
    @app_commands.describe(role="Role to delete")
    async def delete_role(interaction: discord.Interaction, role: discord.Role) -> None:
        context = await bot._moderation_context(interaction, "manage_roles")
        if not context:
            return
        guild, moderator = context
        if role.is_default() or role.managed or not role.is_assignable():
            await _respond(
                interaction,
                "Role cannot be deleted",
                "Sentinel cannot delete the @everyone, managed, or higher-ranked role.",
                discord.Color.red(),
            )
            return
        if moderator.id != guild.owner_id and moderator.top_role <= role:
            await _respond(
                interaction,
                "Role hierarchy",
                "Your highest role must be above the role being deleted.",
                discord.Color.red(),
            )
            return
        confirmation = (
            f"Delete the role **{role.name}**? This removes it from all members."
        )
        sensitive_permissions = _sensitive_role_permissions(role)
        if sensitive_permissions:
            confirmation += (
                "\n\nThis role grants elevated permissions: "
                + ", ".join(sensitive_permissions)
                + "."
            )
        if not await bot._confirm_moderation(
            interaction,
            "Confirm role deletion",
            confirmation,
        ):
            return
        await _execute_action(
            interaction,
            role.delete(reason=_audit_reason(moderator, f"Deleted role {role.id}")),
            name="Role deletion",
            success=f"Deleted role **{role.name}**.",
            failure="Check Manage Roles permissions and role hierarchy.",
        )

    async def channel_context(
        interaction: discord.Interaction, channel: discord.TextChannel
    ) -> tuple[discord.Guild, discord.Member] | None:
        context = await bot._moderation_context(interaction, "manage_channels")
        if not context:
            return None
        guild, moderator = context
        if channel.guild.id != guild.id:
            await _respond(interaction, "Invalid channel", "Choose a channel in this server.", discord.Color.red())
            return None
        bot_member = guild.me
        if (
            not moderator.guild_permissions.manage_channels
            or not channel.permissions_for(moderator).manage_channels
        ):
            await _respond(
                interaction,
                "Channel permission required",
                "You need Manage Channels permission in the selected channel.",
                discord.Color.red(),
            )
            return None
        if not bot_member or not channel.permissions_for(bot_member).manage_channels:
            await _respond(
                interaction,
                "Bot permission required",
                "Sentinel needs Manage Channels permission in the selected channel.",
                discord.Color.red(),
            )
            return None
        return guild, moderator

    @group.command(name="set-slowmode", description="Set channel slowmode from 0 to 6 hours")
    @app_commands.describe(channel="Text channel to update", seconds="Slowmode duration in seconds (0–21600)")
    async def set_slowmode(
        interaction: discord.Interaction,
        channel: discord.TextChannel,
        seconds: app_commands.Range[int, 0, 21600],
    ) -> None:
        context = await channel_context(interaction, channel)
        if not context:
            return
        _, moderator = context
        if not await bot._confirm_moderation(
            interaction,
            "Confirm slowmode change",
            f"Set slowmode in {channel.mention} to {seconds} second(s)?",
        ):
            return
        await _execute_action(
            interaction,
            channel.edit(
                slowmode_delay=seconds,
                reason=_audit_reason(moderator, f"Set slowmode to {seconds}s"),
            ),
            name="Slowmode update",
            success=f"Set slowmode in {channel.mention} to {seconds} second(s).",
            failure="Check Manage Channels permission.",
        )

    @group.command(name="reset-slowmode", description="Disable slowmode in a text channel")
    @app_commands.describe(channel="Text channel to update")
    async def reset_slowmode(
        interaction: discord.Interaction, channel: discord.TextChannel
    ) -> None:
        context = await channel_context(interaction, channel)
        if not context:
            return
        _, moderator = context
        if not await bot._confirm_moderation(
            interaction, "Confirm slowmode reset", f"Disable slowmode in {channel.mention}?"
        ):
            return
        await _execute_action(
            interaction,
            channel.edit(slowmode_delay=0, reason=_audit_reason(moderator, "Reset slowmode")),
            name="Slowmode reset",
            success=f"Disabled slowmode in {channel.mention}.",
            failure="Check Manage Channels permission.",
        )

    async def lock_channel(
        interaction: discord.Interaction, channel: discord.TextChannel, locked: bool
    ) -> None:
        context = await channel_context(interaction, channel)
        if not context:
            return
        _, moderator = context
        action = "lock" if locked else "unlock"
        if not await bot._confirm_moderation(
            interaction,
            f"Confirm channel {action}",
            f"{'Prevent' if locked else 'Allow'} @everyone from sending messages in {channel.mention}?",
        ):
            return
        overwrite = channel.overwrites_for(channel.guild.default_role)
        if locked:
            overwrite.send_messages = False
        elif overwrite.send_messages is False:
            overwrite.send_messages = None
        await _execute_action(
            interaction,
            channel.set_permissions(
                channel.guild.default_role,
                overwrite=overwrite,
                reason=_audit_reason(moderator, f"Channel {action}"),
            ),
            name=f"Channel {action}",
            success=f"Updated @everyone send-message access in {channel.mention}.",
            failure="Check Manage Channels permission.",
        )

    @group.command(name="lock-channel", description="Block @everyone from sending in a channel")
    @app_commands.describe(channel="Text channel to lock")
    async def lock_channel_command(
        interaction: discord.Interaction, channel: discord.TextChannel
    ) -> None:
        await lock_channel(interaction, channel, True)

    @group.command(name="unlock-channel", description="Allow @everyone to send in a channel")
    @app_commands.describe(channel="Text channel to unlock")
    async def unlock_channel_command(
        interaction: discord.Interaction, channel: discord.TextChannel
    ) -> None:
        await lock_channel(interaction, channel, False)

    @group.command(name="set-channel-topic", description="Set a text channel topic")
    @app_commands.describe(channel="Text channel to update", topic="New topic (up to 1024 characters)")
    async def set_channel_topic(
        interaction: discord.Interaction, channel: discord.TextChannel, topic: str
    ) -> None:
        context = await channel_context(interaction, channel)
        if not context:
            return
        _, moderator = context
        topic = topic.strip()
        if len(topic) > 1024:
            await _respond(
                interaction,
                "Topic too long",
                "Channel topics must be 1024 characters or fewer.",
                discord.Color.red(),
            )
            return
        if not await bot._confirm_moderation(
            interaction,
            "Confirm topic change",
            f"Set the topic for {channel.mention} to:\n{topic or '(empty)'}",
        ):
            return
        await _execute_action(
            interaction,
            channel.edit(topic=topic or None, reason=_audit_reason(moderator, "Channel topic updated")),
            name="Channel topic update",
            success=f"Updated the topic for {channel.mention}.",
            failure="Check Manage Channels permission.",
        )

    @group.command(name="create-text-channel", description="Create a text channel")
    @app_commands.describe(name="New channel name", category="Optional parent category")
    async def create_text_channel(
        interaction: discord.Interaction,
        name: str,
        category: discord.CategoryChannel | None = None,
    ) -> None:
        context = await bot._moderation_context(interaction, "manage_channels")
        if not context:
            return
        guild, moderator = context
        if category and category.guild.id != guild.id:
            await _respond(
                interaction,
                "Invalid category",
                "Choose a category in this server.",
                discord.Color.red(),
            )
            return
        name = name.strip()
        if not name or len(name) > 100:
            await _respond(interaction, "Invalid channel name", "Channel names must contain 1–100 characters.", discord.Color.red())
            return
        if not await bot._confirm_moderation(
            interaction,
            "Confirm channel creation",
            f"Create text channel **#{name}**{f' under {category.name}' if category else ''}?",
        ):
            return
        try:
            channel = await guild.create_text_channel(
                name,
                category=category,
                reason=_audit_reason(moderator, f"Created text channel {name}"),
            )
        except discord.Forbidden:
            logger.exception("Discord denied channel creation guild_id=%s", guild.id)
            result = _embed("Channel creation failed", "Check Manage Channels permission.", discord.Color.red())
        except discord.HTTPException:
            logger.exception("Channel creation failed guild_id=%s", guild.id)
            result = _embed("Channel creation failed", "Discord could not create the channel.", discord.Color.red())
        else:
            result = _embed("Channel created", f"Created {channel.mention}.", discord.Color.green())
        await interaction.edit_original_response(view=embed_layout(result))

    @group.command(name="delete-channel", description="Delete a text channel")
    @app_commands.describe(channel="Text channel to delete")
    async def delete_channel(
        interaction: discord.Interaction, channel: discord.TextChannel
    ) -> None:
        context = await channel_context(interaction, channel)
        if not context:
            return
        guild, moderator = context
        configured_log_channels = set(
            (await bot.database.get_category_log_channels(guild.id)).values()
        )
        configured_log_channels.add(await bot.database.get_log_channel(guild.id))
        configured_log_channels.add(await bot.database.get_alert_channel(guild.id))
        if channel.id in configured_log_channels:
            await _respond(
                interaction,
                "Channel is configured",
                "Change or clear Sentinel's configured log/alert destination before deleting this channel.",
                discord.Color.red(),
            )
            return
        if not await bot._confirm_moderation(
            interaction,
            "Confirm channel deletion",
            f"Delete {channel.mention}? This permanently deletes the channel and its messages.",
        ):
            return
        await _execute_action(
            interaction,
            channel.delete(reason=_audit_reason(moderator, "Channel deleted")),
            name="Channel deletion",
            success=f"Deleted **#{channel.name}**.",
            failure="Check Manage Channels permission.",
        )

    async def voice_context(
        interaction: discord.Interaction,
        member: discord.Member,
        permission: str,
    ) -> tuple[discord.Guild, discord.Member] | None:
        context = await bot._moderation_context(interaction, permission, member)
        if not context:
            return None
        guild, moderator = context
        voice_channel = member.voice.channel if member.voice else None
        if voice_channel is None:
            await _respond(
                interaction, "Member not in voice", f"{member.mention} is not in a voice channel."
            )
            return None
        bot_member = guild.me
        if not getattr(voice_channel.permissions_for(moderator), permission):
            await _respond(
                interaction,
                "Channel permission required",
                f"You need `{permission.replace('_', ' ')}` permission in the member's voice channel.",
                discord.Color.red(),
            )
            return None
        if not bot_member or not getattr(
            voice_channel.permissions_for(bot_member), permission
        ):
            await _respond(
                interaction,
                "Bot permission required",
                f"Sentinel needs `{permission.replace('_', ' ')}` permission in the member's voice channel.",
                discord.Color.red(),
            )
            return None
        return context

    async def voice_action(
        interaction: discord.Interaction,
        member: discord.Member,
        action: str,
        permission: str,
        **changes: bool,
    ) -> None:
        context = await voice_context(interaction, member, permission)
        if not context:
            return
        _, moderator = context
        if not await bot._confirm_moderation(
            interaction,
            f"Confirm voice {action}",
            f"Apply voice action **{action}** to {member.mention}?",
        ):
            return
        if member.voice is None or member.voice.channel is None:
            await interaction.edit_original_response(
                view=embed_layout(
                    _embed(
                        "Member no longer in voice",
                        f"{member.mention} left the voice channel before the action was applied.",
                        discord.Color.orange(),
                    )
                ),
            )
            return
        await _execute_action(
            interaction,
            member.edit(reason=_audit_reason(moderator, f"Voice {action}"), **changes),
            name=f"Voice {action}",
            success=f"Applied voice action **{action}** to {member.mention}.",
            failure="Check the required voice permission and the member's role hierarchy.",
        )

    @group.command(name="voice-mute", description="Server-mute a member in voice")
    @app_commands.describe(member="Member to server-mute")
    async def voice_mute(interaction: discord.Interaction, member: discord.Member) -> None:
        await voice_action(interaction, member, "mute", "mute_members", mute=True)

    @group.command(name="voice-unmute", description="Remove a server mute")
    @app_commands.describe(member="Member to unmute")
    async def voice_unmute(interaction: discord.Interaction, member: discord.Member) -> None:
        await voice_action(interaction, member, "unmute", "mute_members", mute=False)

    @group.command(name="voice-deafen", description="Server-deafen a member in voice")
    @app_commands.describe(member="Member to deafen")
    async def voice_deafen(interaction: discord.Interaction, member: discord.Member) -> None:
        await voice_action(interaction, member, "deafen", "deafen_members", deafen=True)

    @group.command(name="voice-undeafen", description="Remove a server deafen")
    @app_commands.describe(member="Member to undeafen")
    async def voice_undeafen(interaction: discord.Interaction, member: discord.Member) -> None:
        await voice_action(interaction, member, "undeafen", "deafen_members", deafen=False)

    @group.command(name="voice-disconnect", description="Disconnect a member from voice")
    @app_commands.describe(member="Member to disconnect")
    async def voice_disconnect(
        interaction: discord.Interaction, member: discord.Member
    ) -> None:
        context = await voice_context(interaction, member, "move_members")
        if not context:
            return
        _, moderator = context
        voice_channel = member.voice.channel if member.voice else None
        if voice_channel is None:
            await _respond(
                interaction,
                "Member not in voice",
                f"{member.mention} is no longer in a voice channel.",
                discord.Color.orange(),
            )
            return
        if not await bot._confirm_moderation(
            interaction,
            "Confirm voice disconnect",
            f"Disconnect {member.mention} from {voice_channel.mention}?",
        ):
            return
        if member.voice is None or member.voice.channel is None:
            await interaction.edit_original_response(
                view=embed_layout(
                    _embed(
                        "Member no longer in voice",
                        f"{member.mention} left the voice channel before the action was applied.",
                        discord.Color.orange(),
                    )
                ),
            )
            return
        await _execute_action(
            interaction,
            member.move_to(None, reason=_audit_reason(moderator, "Disconnected from voice")),
            name="Voice disconnect",
            success=f"Disconnected {member.mention} from voice.",
            failure="Check Move Members permission and the member's role hierarchy.",
        )

    @group.command(name="voice-move", description="Move a member to a voice channel")
    @app_commands.describe(member="Member to move", channel="Destination voice channel")
    async def voice_move(
        interaction: discord.Interaction,
        member: discord.Member,
        channel: discord.VoiceChannel,
    ) -> None:
        context = await voice_context(interaction, member, "move_members")
        if not context:
            return
        guild, moderator = context
        if channel.guild.id != guild.id:
            await _respond(
                interaction,
                "Invalid channel",
                "Choose a voice channel in this server.",
                discord.Color.red(),
            )
            return
        bot_member = guild.me
        permissions = channel.permissions_for(bot_member) if bot_member else None
        moderator_permissions = channel.permissions_for(moderator)
        if not moderator_permissions.move_members:
            await _respond(
                interaction,
                "Channel permission required",
                "You need Move Members permission in the destination voice channel.",
                discord.Color.red(),
            )
            return
        if not permissions or not permissions.move_members:
            await _respond(
                interaction,
                "Bot permission required",
                "Sentinel needs Move Members permission in the destination voice channel.",
                discord.Color.red(),
            )
            return
        if not permissions or not permissions.connect or not permissions.view_channel:
            await _respond(
                interaction,
                "Voice channel unavailable",
                "Sentinel needs View Channel and Connect permission in the destination.",
                discord.Color.red(),
            )
            return
        if not await bot._confirm_moderation(
            interaction, "Confirm voice move", f"Move {member.mention} to {channel.mention}?"
        ):
            return
        if member.voice is None or member.voice.channel is None:
            await interaction.edit_original_response(
                view=embed_layout(
                    _embed(
                        "Member no longer in voice",
                        f"{member.mention} left the voice channel before the move.",
                        discord.Color.orange(),
                    )
                ),
            )
            return
        await _execute_action(
            interaction,
            member.move_to(channel, reason=_audit_reason(moderator, f"Moved to voice channel {channel.id}")),
            name="Voice move",
            success=f"Moved {member.mention} to {channel.mention}.",
            failure="Check Move Members permission, role hierarchy, and destination access.",
        )

    bot.tree.add_command(group)
