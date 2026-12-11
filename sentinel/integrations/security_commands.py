from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

import discord
from discord import app_commands

from sentinel.logging.audit import SENSITIVE_ACTIONS
from sentinel.logging.categories import LOG_CATEGORIES
from sentinel.security.auth import is_staff
from sentinel.ui_components import embed_layout

if TYPE_CHECKING:
    from sentinel.integrations.discord_bot import SentinelBot

logger = logging.getLogger(__name__)

_SECURITY_PERMISSIONS = (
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


def _embed(title: str, description: str = "") -> discord.Embed:
    result = discord.Embed(
        title=title[:256],
        description=(
            description[:3979] + "\n[Content truncated]"
            if len(description) > 4000 else description or None
        ),
        color=discord.Color.blurple(),
        timestamp=discord.utils.utcnow(),
    )
    result.set_footer(text="Sentinel Security • Read-only report")
    return result


async def _respond(
    interaction: discord.Interaction, title: str, description: str
) -> None:
    await interaction.response.send_message(
        view=embed_layout(_embed(title, description)),
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


async def _staff_guild(
    bot: SentinelBot, interaction: discord.Interaction
) -> discord.Guild | None:
    guild = interaction.guild
    member = interaction.user
    if guild is None or not isinstance(member, discord.Member):
        await _respond(interaction, "Server only", "Use this command inside a server.")
        return None
    if not await is_staff(member, bot.settings, bot.database):
        await _respond(
            interaction,
            "Not authorized",
            "This security report is limited to Sentinel-designated staff.",
        )
        return None
    return guild


def _discord_time(value: datetime | None) -> str:
    if value is None:
        return "Not available"
    timestamp = value.astimezone(timezone.utc)
    return f"<t:{int(timestamp.timestamp())}:F> (<t:{int(timestamp.timestamp())}:R>)"


def _iso_time(value: Any) -> str:
    parsed = datetime.fromisoformat(str(value))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return _discord_time(parsed)


def _permissions(member_or_role: Any) -> list[str]:
    permissions = member_or_role.guild_permissions if isinstance(
        member_or_role, discord.Member
    ) else member_or_role.permissions
    return [
        permission.replace("_", " ")
        for permission in _SECURITY_PERMISSIONS
        if getattr(permissions, permission, False)
    ]


def _channel_label(guild: discord.Guild, channel_id: int | None) -> str:
    if channel_id is None:
        return "Not configured"
    channel = guild.get_channel(channel_id)
    return f"{channel.mention} (`{channel_id}`)" if channel else f"Unavailable (`{channel_id}`)"


def _audit_line(event: dict[str, Any]) -> str:
    details = event["details"]
    actor = details.get("actor_name") or "Unknown actor"
    target = details.get("target_name") or "Unknown target"
    actor_id = event.get("actor_id")
    target_id = event.get("target_id")
    reason = details.get("reason")
    line = (
        f"**{event['action'].replace('_', ' ').title()}** · "
        f"{_iso_time(event['created_at'])}\n"
        f"Actor: {actor} (`{actor_id if actor_id is not None else 'unknown'}`) → "
        f"Target: {target} (`{target_id if target_id is not None else 'unknown'}`)"
    )
    if reason:
        line += f"\nReason: {str(reason)[:180]}"
    return line


def _incident_line(incident: dict[str, Any]) -> str:
    actor = incident.get("actor_id")
    actor_detail = f" · Actor `{actor}`" if actor is not None else ""
    return (
        f"**#{incident['id']} [{str(incident['severity']).upper()}] "
        f"{incident['title']}** · {_iso_time(incident['created_at'])}"
        f"{actor_detail}\n{str(incident['details'])[:240]}"
    )


def _risky_permissions(role: discord.Role) -> list[str]:
    permissions = role.permissions
    return [
        permission.replace("_", " ")
        for permission in _SECURITY_PERMISSIONS
        if getattr(permissions, permission, False)
    ]


def _add_lines(embed: discord.Embed, title: str, lines: list[str]) -> None:
    value = "\n".join(lines) if lines else "None found."
    embed.add_field(name=title, value=value[:1024], inline=False)


def register_security_group(bot: SentinelBot) -> None:
    group = app_commands.Group(
        name="sentinel-sec",
        description="Read-only security reports and configuration checks",
    )

    @group.command(name="overview", description="Show a security overview for this server")
    async def overview(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        counts = await bot.database.get_counts(guild.id)
        raid_enabled = await bot.protection_enabled(guild.id, "anti_raid")
        nuke_enabled = await bot.protection_enabled(guild.id, "anti_nuke")
        spam_enabled = await bot.protection_enabled(guild.id, "anti_spam")
        account_timeout_enabled = await bot.protection_enabled(
            guild.id, "suspicious_account_timeout"
        )
        await _respond(
            interaction,
            "Security overview",
            f"**Server:** {guild.name} (`{guild.id}`)\n"
            f"**Incidents:** {counts['incidents']}\n"
            f"**Audit events:** {counts['audit_events']}\n"
            f"**Activity events:** {counts['activity_events']}\n\n"
            f"**Raid-burst alerts:** {'enabled' if raid_enabled else 'disabled'} · "
            f"{bot.settings.anti_raid_join_threshold} joins / "
            f"{bot.settings.anti_raid_window_seconds}s\n"
            f"**Anti-nuke burst alerts:** {'enabled' if nuke_enabled else 'disabled'} · "
            f"{bot.settings.anti_nuke_action_threshold} sensitive actions / "
            f"{bot.settings.anti_nuke_window_seconds}s\n"
            f"**Anti-spam:** {'enabled' if spam_enabled else 'disabled'}\n"
            f"**New human account timeout:** "
            f"{bot.settings.suspicious_account_timeout_minutes} minutes "
            f"({'enabled' if account_timeout_enabled else 'disabled'})",
        )

    @group.command(name="incidents", description="List recent security incidents")
    @app_commands.describe(limit="Number of incidents to display")
    async def incidents(
        interaction: discord.Interaction,
        limit: app_commands.Range[int, 1, 15] = 10,
    ) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        rows = await bot.database.recent_incidents(guild.id, limit)
        embed = _embed("Recent security incidents")
        _add_lines(embed, "Incidents", [_incident_line(row) for row in rows])
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="incident", description="View a security incident by its ID")
    @app_commands.describe(incident_id="Incident number shown in the incident report")
    async def incident(
        interaction: discord.Interaction,
        incident_id: app_commands.Range[int, 1, 9007199254740991],
    ) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        row = await bot.database.get_incident(guild.id, incident_id)
        if row is None:
            await _respond(interaction, "Incident not found", "No incident with that ID exists here.")
            return
        description = (
            f"**Severity:** {str(row['severity']).upper()}\n"
            f"**Status:** {row['status']}\n"
            f"**Time:** {_iso_time(row['created_at'])}\n"
            f"**Actor ID:** `{row['actor_id']}`\n\n"
            f"{str(row['details'])[:2500]}"
        )
        await _respond(interaction, f"Incident #{row['id']}: {row['title']}", description)

    @group.command(name="audit", description="List recent Discord audit events")
    @app_commands.describe(limit="Number of audit events to display")
    async def audit(
        interaction: discord.Interaction,
        limit: app_commands.Range[int, 1, 15] = 10,
    ) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        rows = await bot.database.recent_audit_events(guild.id, limit)
        embed = _embed("Recent audit events")
        _add_lines(embed, "Discord audit trail", [_audit_line(row) for row in rows])
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="audit-user", description="Show recent audit events for a member")
    @app_commands.describe(member="Member whose audit history you want to inspect")
    async def audit_user(
        interaction: discord.Interaction, member: discord.Member
    ) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        rows = await bot.database.recent_audit_events(
            guild.id, 10, actor_id=member.id
        )
        embed = _embed(
            "Member audit history",
            f"Actor: {member.mention} (`{member.id}`)",
        )
        _add_lines(embed, "Recent actions", [_audit_line(row) for row in rows])
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="audit-action", description="Search recent audit events by action name")
    @app_commands.describe(action="Exact Discord audit action, for example role_update")
    async def audit_action(
        interaction: discord.Interaction, action: str
    ) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        action_name = action.strip().lower()
        if not action_name:
            await _respond(interaction, "Action required", "Enter an audit action name.")
            return
        rows = await bot.database.recent_audit_events(
            guild.id, 10, action=action_name
        )
        embed = _embed(f"Audit action: {action_name.replace('_', ' ').title()}")
        _add_lines(embed, "Matching events", [_audit_line(row) for row in rows])
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="member", description="Inspect a member's security-relevant profile")
    @app_commands.describe(member="Member to inspect")
    async def member_info(
        interaction: discord.Interaction, member: discord.Member
    ) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        risky = _permissions(member)
        roles = [role for role in member.roles if not role.is_default()]
        timeout = _discord_time(member.timed_out_until)
        await _respond(
            interaction,
            f"Member security profile: {member.display_name}",
            f"**User ID:** `{member.id}`\n"
            f"**Account created:** {_discord_time(member.created_at)}\n"
            f"**Joined server:** {_discord_time(member.joined_at)}\n"
            f"**Bot account:** {'Yes' if member.bot else 'No'}\n"
            f"**Current timeout until:** {timeout}\n"
            f"**Roles ({len(roles)}):** "
            + (", ".join(f"{role.name} (`{role.id}`)" for role in roles[:20]) or "None")
            + "\n**Sensitive permissions:** "
            + (", ".join(risky) if risky else "None directly granted"),
        )

    @group.command(name="account-age", description="Check account age and server tenure")
    @app_commands.describe(member="Member whose account age you want to check")
    async def account_age(
        interaction: discord.Interaction, member: discord.Member
    ) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        now = discord.utils.utcnow()
        account_days = max(0, (now - member.created_at).days)
        joined_days = (
            max(0, (now - member.joined_at).days) if member.joined_at else None
        )
        flag = (
            "Matches Sentinel's new-account age threshold."
            if account_days < bot.settings.new_account_days
            else "Does not match Sentinel's new-account age threshold."
        )
        await _respond(
            interaction,
            f"Account age: {member.display_name}",
            f"**User ID:** `{member.id}`\n"
            f"**Account created:** {_discord_time(member.created_at)} "
            f"({account_days} days ago)\n"
            f"**Server joined:** {_discord_time(member.joined_at)}\n"
            f"**Server tenure:** {joined_days if joined_days is not None else 'unknown'} days\n"
            f"**Bot account:** {'Yes' if member.bot else 'No'}\n{flag}",
        )

    @group.command(name="bots", description="List bot accounts currently in the server")
    async def bots(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        members = sorted(
            (member for member in guild.members if member.bot),
            key=lambda item: item.name.casefold(),
        )
        lines = [
            f"{member.mention} · ID `{member.id}` · joined {_discord_time(member.joined_at)}"
            for member in members[:20]
        ]
        embed = _embed(
            f"Bot accounts ({len(members)} cached)",
            "This is the bot's currently cached member list; it may be incomplete in very large servers.",
        )
        _add_lines(embed, "Bots", lines)
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="bot-info", description="Inspect a bot account and its server permissions")
    @app_commands.describe(member="Bot account to inspect")
    async def bot_info(
        interaction: discord.Interaction, member: discord.Member
    ) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        if not member.bot:
            await _respond(interaction, "Not a bot", "Select a bot account in this server.")
            return
        perms = _permissions(member)
        await _respond(
            interaction,
            f"Bot security profile: {member.display_name}",
            f"**Bot ID:** `{member.id}`\n"
            f"**Joined:** {_discord_time(member.joined_at)}\n"
            f"**Highest role:** {member.top_role.name} (`{member.top_role.id}`)\n"
            f"**Sensitive permissions:** {', '.join(perms) if perms else 'None directly granted'}",
        )

    @group.command(name="admins", description="List cached members with server-management permissions")
    async def admins(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        members = sorted(
            (
                member for member in guild.members
                if member.guild_permissions.administrator
                or member.guild_permissions.manage_guild
            ),
            key=lambda item: item.top_role.position,
            reverse=True,
        )
        lines = [
            f"{member.mention} · ID `{member.id}` · "
            f"{'Administrator' if member.guild_permissions.administrator else 'Manage Server'}"
            for member in members[:20]
        ]
        embed = _embed(
            f"Server managers ({len(members)} cached)",
            "This list reflects the bot's cached member list and may be incomplete in very large servers.",
        )
        _add_lines(embed, "Members", lines)
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="staff-access", description="Show Sentinel-designated staff access")
    async def staff_access(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        users, roles = await bot.database.list_staff_access(guild.id)
        user_lines = [
            f"<@{row['user_id']}> · ID `{row['user_id']}` · added {_iso_time(row['added_at'])}"
            for row in users[:15]
        ]
        role_lines = [
            f"<@&{row['role_id']}> · ID `{row['role_id']}`"
            for row in roles[:15]
        ]
        embed = _embed("Sentinel staff access")
        _add_lines(embed, "Authorized users", user_lines)
        _add_lines(embed, "Authorized roles", role_lines)
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="risky-roles", description="Find roles with powerful security permissions")
    async def risky_roles(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        results = []
        for role in sorted(guild.roles, key=lambda item: item.position, reverse=True):
            permissions = _risky_permissions(role)
            if permissions:
                results.append(
                    f"**{role.name}** · ID `{role.id}`\n"
                    f"Members cached: {len(role.members)} · "
                    f"Permissions: {', '.join(permissions)}"
                )
        embed = _embed("Roles with sensitive permissions")
        _add_lines(embed, "Review these roles", results[:12])
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="role", description="Inspect a role's permissions and assignments")
    @app_commands.describe(role="Role to inspect")
    async def role_info(
        interaction: discord.Interaction, role: discord.Role
    ) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        permissions = _risky_permissions(role)
        await _respond(
            interaction,
            f"Role security profile: {role.name}",
            f"**Role ID:** `{role.id}`\n"
            f"**Position:** {role.position}\n"
            f"**Managed by integration:** {'Yes' if role.managed else 'No'}\n"
            f"**Mentionable:** {'Yes' if role.mentionable else 'No'}\n"
            f"**Members cached:** {len(role.members)}\n"
            f"**Sensitive permissions:** {', '.join(permissions) if permissions else 'None'}",
        )

    @group.command(name="permission-changes", description="Show recent privilege grants in audit history")
    async def permission_changes(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        events = await bot.database.recent_audit_events(guild.id, 25)
        results = []
        for event in events:
            gains = event["details"].get("privileged_permissions_enabled", [])
            if gains:
                results.append(
                    f"**{event['action'].replace('_', ' ').title()}** · "
                    f"Actor `{event['actor_id']}` → Target `{event['target_id']}`\n"
                    f"Granted: {', '.join(str(item) for item in gains)} · "
                    f"{_iso_time(event['created_at'])}"
                )
        embed = _embed("Recent privileged permission changes")
        _add_lines(embed, "Audit findings (latest 25 events searched)", results[:10])
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="channels", description="Review visibility and send access in text channels")
    async def channels(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        text_channels = sorted(
            guild.text_channels,
            key=lambda item: (
                item.category.name.casefold() if item.category else "",
                item.position,
            ),
        )
        lines = []
        for channel in text_channels[:20]:
            everyone = channel.permissions_for(guild.default_role)
            lines.append(
                f"{channel.mention} · ID `{channel.id}` · "
                f"@everyone view: {'yes' if everyone.view_channel else 'no'}, "
                f"send: {'yes' if everyone.send_messages else 'no'} · "
                f"overwrites: {len(channel.overwrites)}"
            )
        embed = _embed(
            f"Text channel exposure ({len(text_channels)} total)",
            "Review broad @everyone access; permissions can also be granted by roles and member overwrites.",
        )
        _add_lines(embed, "Channels (first 20)", lines)
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="channel", description="Inspect a text channel's access controls")
    @app_commands.describe(channel="Text channel to inspect")
    async def channel_info(
        interaction: discord.Interaction, channel: discord.TextChannel
    ) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        everyone = channel.permissions_for(guild.default_role)
        bot_member = guild.me
        bot_permissions = channel.permissions_for(bot_member) if bot_member else None
        overrides = []
        for target, overwrite in list(channel.overwrites.items())[:12]:
            allowed, denied = overwrite.pair()
            changes = [
                f"{name.replace('_', ' ')}: {'allow' if getattr(allowed, name) else 'deny'}"
                for name in _SECURITY_PERMISSIONS
                if getattr(allowed, name) or getattr(denied, name)
            ]
            overrides.append(
                f"{getattr(target, 'name', 'Unknown')} (`{target.id}`): "
                f"{', '.join(changes) if changes else 'no sensitive permissions'}"
            )
        await _respond(
            interaction,
            f"Channel security profile: #{channel.name}",
            f"**Channel ID:** `{channel.id}`\n"
            f"**Category:** {channel.category.name if channel.category else 'None'}\n"
            f"**Category ID:** `{channel.category_id}`\n"
            f"**@everyone view/send:** {everyone.view_channel}/{everyone.send_messages}\n"
            f"**Sentinel view/send/embed:** "
            f"{(bot_permissions.view_channel, bot_permissions.send_messages, bot_permissions.embed_links) if bot_permissions else 'Bot member unavailable'}\n"
            f"**Overwrites:** {len(channel.overwrites)}\n\n"
            + ("\n".join(overrides) if overrides else "No explicit permission overwrites."),
        )

    @group.command(name="raid-config", description="Review anti-raid thresholds and alert destination")
    async def raid_config(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        custom = await bot.database.get_category_log_channel(guild.id, "security")
        alert = await bot.database.get_alert_channel(guild.id)
        if alert is None:
            alert = bot.settings.alert_channel_id
        enabled = await bot.protection_enabled(guild.id, "anti_raid")
        await _respond(
            interaction,
            "Anti-raid configuration",
            f"**Enabled:** {'Yes' if enabled else 'No'}\n"
            f"**Threshold:** {bot.settings.anti_raid_join_threshold} joins\n"
            f"**Window:** {bot.settings.anti_raid_window_seconds} seconds\n"
            f"**Cooldown:** {bot.settings.anti_raid_window_seconds} seconds\n"
            f"**Raid alert channel:** {_channel_label(guild, custom or alert)}\n"
            "**Response:** Alert and incident record; no automatic member removal.",
        )

    @group.command(name="antinuke-config", description="Review anti-nuke thresholds and monitored actions")
    async def antinuke_config(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        channel = await bot.database.get_category_log_channel(guild.id, "security")
        if channel is None:
            channel = await bot.database.get_alert_channel(guild.id)
        if channel is None:
            channel = bot.settings.alert_channel_id
        actions = ", ".join(sorted(SENSITIVE_ACTIONS))
        enabled = await bot.protection_enabled(guild.id, "anti_nuke")
        await _respond(
            interaction,
            "Anti-nuke configuration",
            f"**Enabled:** {'Yes' if enabled else 'No'}\n"
            f"**Threshold:** {bot.settings.anti_nuke_action_threshold} sensitive actions\n"
            f"**Detection window:** {bot.settings.anti_nuke_window_seconds} seconds\n"
            f"**Audit fallback poll:** every {bot.settings.audit_poll_seconds} seconds\n"
            f"**Alert route:** {_channel_label(guild, channel)}\n"
            f"**Monitored actions:** {actions}\n"
            "**Response:** Record and alert; Sentinel does not roll back server changes.",
        )

    @group.command(name="antispam-config", description="Review anti-spam thresholds and escalation")
    async def antispam_config(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        channel = await bot.database.get_category_log_channel(guild.id, "moderation")
        if channel is None:
            channel = await bot.database.get_alert_channel(guild.id)
        if channel is None:
            channel = bot.settings.alert_channel_id
        enabled = await bot.protection_enabled(guild.id, "anti_spam")
        await _respond(
            interaction,
            "Anti-spam configuration",
            f"**Enabled:** {'Yes' if enabled else 'No'}\n"
            f"**Rapid messages:** {bot.settings.spam_message_threshold} in "
            f"{bot.settings.spam_message_window_seconds}s\n"
            f"**Distinct mentions:** {bot.settings.spam_mention_threshold} in "
            f"{bot.settings.spam_mention_window_seconds}s\n"
            f"**Severe pings:** {bot.settings.spam_mass_mention_threshold} in "
            f"{bot.settings.spam_mass_mention_window_seconds}s; @everyone/@here is immediate\n"
            "**Timeout ladder:** 5, 10, 15, 20, then doubles to Discord's 28-day maximum\n"
            f"**Warning / kick:** after {bot.settings.spam_kick_warning_timeout_days} "
            "cumulative timeout days; later violations can trigger an individual kick; "
            "rejoining does not trigger a ban\n"
            f"**Strike reset:** {bot.settings.spam_strike_reset_days} days\n"
            f"**Alert route:** {_channel_label(guild, channel)}\n"
            "**Exemptions:** server owner and human members with Moderate Members or Manage Messages.",
        )

    @group.command(name="alert-routing", description="Inspect the security alert fallback channels")
    async def alert_routing(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        per_guild = await bot.database.get_alert_channel(guild.id)
        configured = per_guild if per_guild is not None else bot.settings.alert_channel_id
        route_type = "Server override" if per_guild is not None else "Environment fallback"
        await _respond(
            interaction,
            "Alert routing",
            f"**Active fallback:** {_channel_label(guild, configured)}\n"
            f"**Source:** {route_type}\n"
            "Category-specific channels configured with `/sentinel-logs set` take priority.",
        )

    @group.command(name="log-routing", description="Inspect all configured security log channels")
    async def log_routing(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        configured = await bot.database.get_category_log_channels(guild.id)
        lines = []
        for category, label in LOG_CATEGORIES:
            channel_id = configured.get(category)
            if category == "bot_updates":
                route = (
                    f"public updates: {_channel_label(guild, channel_id)}"
                    if channel_id is not None
                    else "not configured; announcements paused"
                )
                lines.append(f"**{label}:** {route}")
                continue
            route = (
                f"custom: {_channel_label(guild, channel_id)}"
                if channel_id is not None
                else "not configured"
            )
            lines.append(f"**{label}:** {route}")
        embed = _embed("Security log routing")
        _add_lines(embed, "Category destinations", lines)
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="backups", description="List recent Sentinel database backups")
    async def backups(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        directory = bot.settings.backup_directory
        files = (
            sorted(
                directory.glob("sentinel-*.sqlite3"),
                key=lambda path: path.stat().st_mtime,
                reverse=True,
            )
            if directory.is_dir()
            else []
        )
        lines = [
            f"`{path.name}` · {datetime.fromtimestamp(path.stat().st_mtime).astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')} · "
            f"{path.stat().st_size:,} bytes"
            for path in files[:10]
        ]
        embed = _embed(
            "Sentinel database backups",
            f"Retention policy: {bot.settings.backup_retention_days} days · "
            f"Schedule: every {bot.settings.backup_interval_hours} hours",
        )
        _add_lines(embed, "Latest files", lines)
        await interaction.response.send_message(
            view=embed_layout(embed), ephemeral=True
        )

    @group.command(name="database-health", description="Check Sentinel SQLite database integrity")
    async def database_health(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        result = await bot.database.integrity_check()
        size = bot.database.path.stat().st_size if bot.database.path.is_file() else 0
        await _respond(
            interaction,
            "Database health",
            f"**SQLite integrity check:** `{result}`\n"
            f"**Database size:** {size:,} bytes\n"
            f"**Backup directory available:** "
            f"{'Yes' if bot.settings.backup_directory.is_dir() else 'No'}",
        )

    @bot.tree.command(
        name="sentinel-system-check",
        description="Verify Sentinel runtime health and server configuration",
    )
    async def system_check(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return

        lines = [
            f"{'✅' if bot.is_ready() else '⚠️'} **Discord connection:** "
            f"{'Ready' if bot.is_ready() else 'Not ready'}"
        ]
        try:
            integrity = await bot.database.integrity_check()
        except sqlite3.Error:
            logger.exception(
                "System check could not verify database integrity guild_id=%s",
                guild.id,
            )
            lines.append("⚠️ **Database integrity:** Check failed; see application logs.")
        else:
            database_ok = integrity.casefold() == "ok"
            lines.append(
                f"{'✅' if database_ok else '⚠️'} **Database integrity:** `{integrity}`"
            )

        tasks = [
            ("sentinel-audit-monitor", "Audit monitor"),
            ("sentinel-backup-scheduler", "Backup scheduler"),
            ("sentinel-system-monitor", "System monitor"),
        ]
        if bot.settings.dashboard_enabled:
            tasks.append(("sentinel-dashboard-runner", "Dashboard"))
        for task_name, label in tasks:
            status = bot.background_task_statuses.get(task_name, "not started")
            recoveries = bot.background_task_recoveries.get(task_name, 0)
            error = bot.background_task_errors.get(task_name)
            healthy = status == "running"
            detail = f" · recovery attempts: {recoveries}"
            if error:
                detail += f" · last error: {error}"
            lines.append(
                f"{'✅' if healthy else '⚠️'} **{label}:** {status}{detail}"
            )

        bot_member = guild.me
        permissions = bot_member.guild_permissions if bot_member else None
        for name, passed in (
            ("View Audit Log", bool(permissions and permissions.view_audit_log)),
            ("Server Members Intent", bot.intents.members),
            ("Message Content Intent", bot.intents.message_content),
            ("Moderate Members", bool(permissions and permissions.moderate_members)),
            ("Kick Members", bool(permissions and permissions.kick_members)),
            ("Manage Roles", bool(permissions and permissions.manage_roles)),
            ("Send Messages", bool(permissions and permissions.send_messages)),
        ):
            lines.append(
                f"{'✅' if passed else '⚠️'} **{name}:** "
                f"{'Ready' if passed else 'Missing'}"
            )

        try:
            configured_log_channels = await bot.database.get_category_log_channels(
                guild.id
            )
            migration_complete = await bot.database.log_migration_complete(guild.id)
            alert_channel_id = await bot.database.get_alert_channel(guild.id)
            if alert_channel_id is None:
                alert_channel_id = bot.settings.alert_channel_id
        except sqlite3.Error:
            logger.exception(
                "System check could not read log routing guild_id=%s", guild.id
            )
            lines.append("⚠️ **Log/alert routing:** Could not read database settings.")
        else:
            if not migration_complete:
                lines.append("⚠️ **Log setup:** Migration is incomplete; run `/sentinel-setup` and review errors.")
            for category, label in LOG_CATEGORIES:
                channel_id = configured_log_channels.get(category)
                channel = guild.get_channel(channel_id) if channel_id is not None else None
                available = isinstance(channel, discord.TextChannel)
                channel_permissions = (
                    channel.permissions_for(bot_member)
                    if available and bot_member is not None
                    else None
                )
                can_send = bool(
                    channel_permissions
                    and channel_permissions.view_channel
                    and channel_permissions.send_messages
                )
                lines.append(
                    f"{'✅' if can_send else '⚠️'} **{label} log:** "
                    f"{_channel_label(guild, channel_id)}"
                    + ("" if can_send else " (unavailable or missing channel permissions)")
                )
            alert_channel = (
                guild.get_channel(alert_channel_id)
                if alert_channel_id is not None
                else None
            )
            alert_available = isinstance(alert_channel, discord.TextChannel)
            alert_permissions = (
                alert_channel.permissions_for(bot_member)
                if alert_available and bot_member is not None
                else None
            )
            alert_can_send = bool(
                alert_permissions
                and alert_permissions.view_channel
                and alert_permissions.send_messages
            )
            lines.append(
                f"{'✅' if alert_can_send else '⚠️'} **Alert destination:** "
                f"{_channel_label(guild, alert_channel_id)}"
                + ("" if alert_can_send else " (unavailable or missing channel permissions)")
            )

        spam_enabled = await bot.protection_enabled(guild.id, "anti_spam")
        raid_enabled = await bot.protection_enabled(guild.id, "anti_raid")
        nuke_enabled = await bot.protection_enabled(guild.id, "anti_nuke")
        account_timeout_enabled = await bot.protection_enabled(
            guild.id, "suspicious_account_timeout"
        )
        lines.append(
            f"{'✅' if spam_enabled else 'ℹ️'} "
            f"**Anti-spam:** "
            f"{'Enabled' if spam_enabled else 'Disabled'} · "
            f"{bot.settings.spam_message_threshold} messages / "
            f"{bot.settings.spam_message_window_seconds}s · "
            f"{bot.settings.spam_mention_threshold} mentions / "
            f"{bot.settings.spam_mention_window_seconds}s"
        )
        lines.append(
            f"{'✅' if raid_enabled else 'ℹ️'} **Raid-burst alerts:** "
            f"{'Enabled' if raid_enabled else 'Disabled'} · "
            f"{bot.settings.anti_raid_join_threshold} joins / "
            f"{bot.settings.anti_raid_window_seconds}s · "
            f"{'✅' if nuke_enabled else 'ℹ️'} **Anti-nuke burst alerts:** "
            f"{'Enabled' if nuke_enabled else 'Disabled'} · "
            f"{bot.settings.anti_nuke_action_threshold} actions / "
            f"{bot.settings.anti_nuke_window_seconds}s"
        )
        lines.append(
            f"{'✅' if account_timeout_enabled else 'ℹ️'} "
            f"**New-account timeout:** "
            f"{'Enabled' if account_timeout_enabled else 'Disabled'}"
        )
        try:
            verification = await bot.database.get_verification_config(guild.id)
        except sqlite3.Error:
            logger.exception(
                "System check could not read verification config guild_id=%s",
                guild.id,
            )
            lines.append("⚠️ **Member verification:** Could not read configuration.")
        else:
            if verification is None:
                lines.append("ℹ️ **Member verification:** Not configured.")
            else:
                verification_channel = guild.get_channel(
                    int(verification["channel_id"])
                )
                verification_role = guild.get_role(int(verification["role_id"]))
                verification_permissions = (
                    verification_channel.permissions_for(bot_member)
                    if isinstance(verification_channel, discord.TextChannel)
                    and bot_member is not None
                    else None
                )
                verification_ready = (
                    isinstance(verification_channel, discord.TextChannel)
                    and verification_role is not None
                    and bot_member is not None
                    and bot_member.guild_permissions.manage_roles
                    and verification_role < bot_member.top_role
                    and verification_permissions is not None
                    and verification_permissions.view_channel
                    and verification_permissions.send_messages
                )
                lines.append(
                    f"{'✅' if verification_ready else '⚠️'} **Member verification:** "
                    f"{verification['mode']} · "
                    f"{_channel_label(guild, int(verification['channel_id']))} · "
                    f"{verification_role.mention if verification_role else 'role unavailable'}"
                    + ("" if verification_ready else " (check channel, role, and bot permissions)")
                )

        await _respond(
            interaction,
            "Sentinel system verification",
            "\n".join(lines)
            + "\n\nThis check reports observed status; it does not repair missing permissions or configuration.",
        )

    @group.command(name="readiness-check", description="Check Sentinel's server permissions and setup")
    async def readiness_check(interaction: discord.Interaction) -> None:
        guild = await _staff_guild(bot, interaction)
        if guild is None:
            return
        bot_member = guild.me
        permissions = bot_member.guild_permissions if bot_member else None
        checks = [
            ("View Audit Log", bool(permissions and permissions.view_audit_log)),
            ("Server Members Intent", bot.intents.members),
            ("Guild message events", bot.intents.guild_messages),
            ("Moderate Members", bool(permissions and permissions.moderate_members)),
            ("Kick Members", bool(permissions and permissions.kick_members)),
            ("Send Messages", bool(permissions and permissions.send_messages)),
        ]
        lines = [
            f"{'✅' if passed else '⚠️'} **{name}:** {'Ready' if passed else 'Missing'}"
            for name, passed in checks
        ]
        log_channel = await bot.database.get_category_log_channel(guild.id, "audit")
        lines.append(
            f"{'✅' if log_channel else '⚠️'} **Audit log destination:** "
            f"{_channel_label(guild, log_channel)}"
        )
        alert_channel = await bot.database.get_alert_channel(guild.id)
        if alert_channel is None:
            alert_channel = bot.settings.alert_channel_id
        lines.append(
            f"{'✅' if alert_channel else '⚠️'} **Alert destination:** "
            f"{_channel_label(guild, alert_channel)}"
        )
        spam_enabled = await bot.protection_enabled(guild.id, "anti_spam")
        lines.append(
            f"{'✅' if spam_enabled else 'ℹ️'} "
            f"**Automatic anti-spam:** {'Enabled' if spam_enabled else 'Disabled'}"
        )
        account_timeout_enabled = await bot.protection_enabled(
            guild.id, "suspicious_account_timeout"
        )
        lines.append(
            f"{'✅' if account_timeout_enabled else 'ℹ️'} "
            f"**New-account review timeout:** "
            f"{bot.settings.suspicious_account_timeout_minutes} minutes"
            if account_timeout_enabled
            else "ℹ️ **New-account review timeout:** Disabled"
        )
        await _respond(
            interaction,
            "Sentinel readiness check",
            "\n".join(lines)
            + "\n\nA successful check is not a full server security audit; review role and channel reports too.",
        )

    bot.tree.add_command(group)
