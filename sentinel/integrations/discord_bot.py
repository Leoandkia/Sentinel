from __future__ import annotations

import asyncio
import logging
import sqlite3
import sys
import time
from collections.abc import Awaitable, Callable
from datetime import timedelta
from pathlib import Path

import discord
from discord import app_commands

from config import Settings
from sentinel.administration.dashboard import serve_dashboard
from sentinel.administration.moderation import ModerationConfirmationView
from sentinel.administration.reports import security_summary
from sentinel.administration.staff import add_staff_member, remove_staff_member
from sentinel.database.backups import create_backup
from sentinel.database.manager import Database
from sentinel.logging.activity import log_activity
from sentinel.logging.audit import AuditMonitor
from sentinel.logging.categories import LOG_CATEGORIES, LOG_CATEGORY_LABELS
from sentinel.logging.discord_logs import send_configured_log
from sentinel.logging.incidents import format_incident_report, record_incident
from sentinel.monitoring.alerts import AlertManager
from sentinel.monitoring.system import system_snapshot
from sentinel.integrations.moderation_commands import register_moderation_group
from sentinel.intelligence.commands import register_intel_group
from sentinel.intelligence.service import IntelService
from sentinel.intelligence.store import IntelStore
from sentinel.integrations.security_commands import register_security_group
from sentinel.integrations.setup_commands import (
    _execute_setup, register_setup_command, validate_log_destination,
)
from sentinel.integrations.verification import (
    VerificationView,
    register_verification_commands,
)
from sentinel.security.anti_nuke import AntiNukeDetector
from sentinel.security.anti_raid import AntiRaidDetector
from sentinel.security.anti_spam import (
    AntiSpamDetector,
    SpamSignal,
    timeout_seconds_for_strike,
)
from sentinel.security.auth import is_staff
from sentinel.security.authz import Authorizer, is_trusted, manages_guild, set_authorizer
from sentinel.integrations.official_commands import register_official_group
from sentinel.security.threat_detection import ThreatDetector
from sentinel.ui_components import embed_layout
from sentinel.updates import read_latest_update

logger = logging.getLogger(__name__)

_RECOVERY_INITIAL_DELAY_SECONDS = 1
_RECOVERY_MAX_DELAY_SECONDS = 60


def _command_embed(
    title: str, description: str, color: discord.Color | None = None
) -> discord.Embed:
    embed = discord.Embed(
        title=title[:256],
        description=(description[:3979] + "\n[Content truncated]") if len(description) > 4000 else description,
        color=color or discord.Color.blurple(),
        timestamp=discord.utils.utcnow(),
    )
    embed.set_footer(text="Sentinel")
    return embed


def _audit_reason(moderator: discord.Member, reason: str) -> str:
    detail = reason.strip() or "No reason provided"
    return f"Sentinel moderator_id={moderator.id}: {detail}"[:512]


async def _send_embed_response(
    interaction: discord.Interaction,
    title: str,
    description: str,
    color: discord.Color | None = None,
) -> None:
    await interaction.response.send_message(
        view=embed_layout(_command_embed(title, description, color)),
        ephemeral=True,
    )


class SentinelBot(discord.Client):
    def __init__(
        self, settings: Settings, database: Database, accounts: object | None = None
    ) -> None:
        self.accounts = accounts
        self._permit_cache: dict[tuple[int, str], tuple[float, bool]] = {}
        intents = discord.Intents.none()
        intents.guilds = True
        intents.guild_messages = True
        intents.message_content = True
        intents.members = True
        intents.moderation = True
        intents.voice_states = True
        super().__init__(intents=intents)
        self.settings = settings
        self.database = database
        self.tree = app_commands.CommandTree(self)
        self.tree.on_error = self._on_application_command_error
        self.alerts = AlertManager(settings, database)
        self.anti_raid = AntiRaidDetector(
            settings.anti_raid_join_threshold, settings.anti_raid_window_seconds
        )
        self.anti_nuke = AntiNukeDetector(
            settings.anti_nuke_action_threshold, settings.anti_nuke_window_seconds
        )
        self.anti_spam = AntiSpamDetector(
            settings.spam_message_threshold,
            settings.spam_message_window_seconds,
            settings.spam_mention_threshold,
            settings.spam_mention_window_seconds,
            settings.spam_mass_mention_threshold,
            settings.spam_mass_mention_window_seconds,
        )
        self.threat_detector = ThreatDetector(settings.new_account_days)
        self._protection_cache: dict[tuple[int, str], bool] = {}
        self.audit_monitor = AuditMonitor(
            database, settings, self.anti_nuke, self.alerts, self.protection_enabled
        )
        self.authz = Authorizer.from_settings(settings, database, lambda: list(self.guilds))
        set_authorizer(self.authz)
        self.intel_service = IntelService(
            IntelStore(database.path),
            enabled=settings.intel_enabled,
            default_expiration_days=settings.intel_default_expiration_days,
            report_rate_limit=settings.intel_report_rate_limit,
            rate_window_seconds=settings.intel_rate_window_seconds,
            retention_days=settings.intel_retention_days,
            fetch_user=self.fetch_user,
            guilds=lambda: list(self.guilds),
        )
        self._background_tasks: list[asyncio.Task[None]] = []
        self.background_task_statuses: dict[str, str] = {}
        self.background_task_recoveries: dict[str, int] = {}
        self.background_task_errors: dict[str, str] = {}
        self._release_update_check_complete = False
        self._spam_action_locks: dict[tuple[int, int], asyncio.Lock] = {}
        self._spam_lock_users: dict[tuple[int, int], int] = {}
        self._log_setup_locks: dict[int, asyncio.Lock] = {}
        self._register_commands()

    def log_setup_lock(self, guild_id: int) -> asyncio.Lock:
        return self._log_setup_locks.setdefault(guild_id, asyncio.Lock())

    async def protection_enabled(self, guild_id: int, feature: str) -> bool:
        defaults = {
            "anti_raid": True,
            "anti_nuke": True,
            "anti_spam": self.settings.spam_protection_enabled,
            "suspicious_account_timeout": (
                self.settings.suspicious_account_timeout_enabled
            ),
        }
        if feature not in defaults:
            raise ValueError(f"Unknown protection feature: {feature}")
        key = (guild_id, feature)
        if key not in self._protection_cache:
            overrides = await self.database.get_protection_overrides(guild_id)
            self._protection_cache[key] = overrides.get(feature, defaults[feature])
        return self._protection_cache[key]

    async def set_protection_enabled(
        self, guild_id: int, feature: str, enabled: bool
    ) -> None:
        await self.database.set_protection_enabled(guild_id, feature, enabled)
        self._protection_cache[(guild_id, feature)] = enabled
        if not enabled:
            if feature == "anti_raid":
                self.anti_raid.forget_guild(guild_id)
            elif feature == "anti_nuke":
                self.anti_nuke.forget_guild(guild_id)
            elif feature == "anti_spam":
                self.anti_spam.forget_guild(guild_id)

    async def _report_bot_error(
        self,
        guild: discord.Guild | None,
        source: str,
        error: BaseException,
    ) -> None:
        if guild is None:
            return
        embed = _command_embed(
            "Sentinel bot error",
            f"**Source:** `{source[:150]}`\n"
            f"**Error type:** `{type(error).__name__}`\n"
            "Detailed traceback was written to the application logs.",
            discord.Color.red(),
        )
        try:
            await send_configured_log(
                guild, self.database, embed, category="bot_errors"
            )
        except sqlite3.Error:
            logger.exception(
                "Could not route bot error to Discord guild_id=%s", guild.id
            )

    async def _on_application_command_error(
        self, interaction: discord.Interaction, error: app_commands.AppCommandError
    ) -> None:
        command_name = (
            interaction.command.qualified_name if interaction.command else "unknown"
        )
        logger.error(
            "Application command failed guild_id=%s command=%s error_type=%s",
            interaction.guild_id,
            command_name,
            type(error).__name__,
            exc_info=(type(error), error, error.__traceback__),
        )
        try:
            embed = _command_embed(
                "Command failed",
                "Sentinel encountered an error. The issue has been logged for staff.",
                discord.Color.red(),
            )
            if interaction.response.is_done():
                await interaction.followup.send(
                    view=embed_layout(embed), ephemeral=True
                )
            else:
                await interaction.response.send_message(
                    view=embed_layout(embed), ephemeral=True
                )
        except discord.HTTPException:
            logger.exception(
                "Could not report command failure to user guild_id=%s command=%s",
                interaction.guild_id,
                command_name,
            )
        await self._report_bot_error(
            interaction.guild,
            f"slash command /{command_name}",
            error,
        )

    async def on_error(
        self, event_method: str, *args: object, **_kwargs: object
    ) -> None:
        error = sys.exc_info()[1]
        if error is None:
            logger.error("Discord event failed without exception context: %s", event_method)
            return
        logger.error(
            "Discord event failed event=%s error_type=%s",
            event_method,
            type(error).__name__,
            exc_info=(type(error), error, error.__traceback__),
        )
        guild: discord.Guild | None = None
        for argument in (*args, *_kwargs.values()):
            if isinstance(argument, discord.Guild):
                guild = argument
                break
            possible_guild = getattr(argument, "guild", None)
            if isinstance(possible_guild, discord.Guild):
                guild = possible_guild
                break
        await self._report_bot_error(guild, f"gateway event {event_method}", error)

    async def _moderation_context(
        self,
        interaction: discord.Interaction,
        permission: str,
        target: discord.Member | None = None,
    ) -> tuple[discord.Guild, discord.Member] | None:
        guild = interaction.guild
        moderator = interaction.user
        if not guild or not isinstance(moderator, discord.Member):
            await interaction.response.send_message(
                view=embed_layout(_command_embed(
                    "Server only", "This moderation command can only be used in a server.",
                    discord.Color.red(),
                )),
                ephemeral=True,
            )
            return None

        bot_member = guild.me
        if not (getattr(moderator.guild_permissions, permission) or await is_trusted(moderator)):
            await interaction.response.send_message(
                view=embed_layout(_command_embed(
                    "Permission required",
                    f"You need the `{permission.replace('_', ' ')}` permission.",
                    discord.Color.red(),
                )),
                ephemeral=True,
            )
            return None
        if not bot_member or not getattr(bot_member.guild_permissions, permission):
            await interaction.response.send_message(
                view=embed_layout(_command_embed(
                    "Bot permission required",
                    f"Sentinel needs `{permission.replace('_', ' ')}` in this server.",
                    discord.Color.red(),
                )),
                ephemeral=True,
            )
            return None

        if target is not None:
            bot_id = self.user.id if self.user else None
            if target.id == guild.owner_id or target.id == bot_id:
                await interaction.response.send_message(
                    view=embed_layout(_command_embed(
                        "Target cannot be moderated",
                        "The server owner and Sentinel itself are protected.",
                        discord.Color.red(),
                    )),
                    ephemeral=True,
                )
                return None
            if target.id == moderator.id:
                await interaction.response.send_message(
                    view=embed_layout(_command_embed(
                        "Invalid target", "You cannot target yourself.", discord.Color.red()
                    )),
                    ephemeral=True,
                )
                return None
            if moderator.id != guild.owner_id and moderator.top_role <= target.top_role:
                await interaction.response.send_message(
                    view=embed_layout(_command_embed(
                        "Role hierarchy",
                        "Your highest role must be above the target's highest role.",
                        discord.Color.red(),
                    )),
                    ephemeral=True,
                )
                return None
            if bot_member.top_role <= target.top_role:
                await interaction.response.send_message(
                    view=embed_layout(_command_embed(
                        "Bot role hierarchy",
                        "Move Sentinel's highest role above the target's highest role.",
                        discord.Color.red(),
                    )),
                    ephemeral=True,
                )
                return None

        return guild, moderator

    async def _confirm_moderation(
        self, interaction: discord.Interaction, title: str, description: str
    ) -> bool:
        confirmation = _command_embed(title, description, discord.Color.orange())
        view = ModerationConfirmationView(interaction.user.id, confirmation)
        await interaction.response.send_message(
            view=view,
            ephemeral=True,
        )
        await view.wait()
        if view.confirmed is True:
            await interaction.edit_original_response(
                view=embed_layout(_command_embed(
                    "Confirmed", "Applying the moderation action...", discord.Color.orange()
                )),
            )
            return True

        message = (
            "The confirmation expired; no action was taken."
            if view.confirmed is None
            else "Cancelled; no action was taken."
        )
        await interaction.edit_original_response(
            view=embed_layout(_command_embed("No action taken", message))
        )
        return False

    def _register_commands(self) -> None:
        @self.tree.command(name="sentinel-status", description="Show Sentinel monitoring status")
        async def sentinel_status(interaction: discord.Interaction) -> None:
            member = interaction.user
            if not isinstance(member, discord.Member) or not await is_staff(
                member, self.settings, self.database
            ):
                await _send_embed_response(
                    interaction,
                    "Not authorized",
                    "You are not authorized to view Sentinel status.",
                    discord.Color.red(),
                )
                return
            summary = await security_summary(self.database, interaction.guild_id or 0)
            metrics = system_snapshot()
            await _send_embed_response(
                interaction,
                "Sentinel status",
                f"Recorded events: {summary['audit_events']} audit, "
                f"{summary['activity_events']} activity, {summary['incidents']} incidents.\n"
                f"Host CPU {metrics['cpu_percent']}%, memory {metrics['memory_percent']}%, "
                f"disk {metrics['disk_percent']}%.",
            )

        @self.tree.command(name="sentinel-report", description="Show recent security incidents")
        async def sentinel_report(interaction: discord.Interaction) -> None:
            member = interaction.user
            if not isinstance(member, discord.Member) or not await is_staff(
                member, self.settings, self.database
            ):
                await _send_embed_response(
                    interaction,
                    "Not authorized",
                    "You are not authorized to view security reports.",
                    discord.Color.red(),
                )
                return
            report = await format_incident_report(self.database, interaction.guild_id or 0)
            await _send_embed_response(interaction, "Security report", report[:4000])

        @self.tree.command(name="sentinel-staff-add", description="Authorize a staff member")
        @app_commands.describe(member="Member to authorize for Sentinel read-only staff commands")
        async def sentinel_staff_add(
            interaction: discord.Interaction, member: discord.Member
        ) -> None:
            if not interaction.guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            await add_staff_member(
                self.database, interaction.guild.id, member.id, interaction.user.id
            )
            await _send_embed_response(
                interaction, "Staff access granted",
                f"Authorized {member.mention} for Sentinel staff commands.",
            )

        @self.tree.command(name="sentinel-staff-remove", description="Revoke Sentinel staff access")
        @app_commands.describe(member="Member to remove from the Sentinel staff list")
        async def sentinel_staff_remove(
            interaction: discord.Interaction, member: discord.Member
        ) -> None:
            if not interaction.guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            removed = await remove_staff_member(
                self.database, interaction.guild.id, member.id
            )
            message = (
                f"Revoked Sentinel staff access for {member.mention}."
                if removed
                else f"{member.mention} was not on the Sentinel staff list."
            )
            await _send_embed_response(interaction, "Staff access updated", message)

        @self.tree.command(
            name="sentinel-staff-role-add",
            description="Authorize everyone with a role for Sentinel staff commands",
        )
        @app_commands.describe(role="Role whose members may use Sentinel staff commands")
        async def sentinel_staff_role_add(
            interaction: discord.Interaction, role: discord.Role
        ) -> None:
            if not interaction.guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            if role.is_default():
                await _send_embed_response(
                    interaction,
                    "Invalid role",
                    "The @everyone role cannot be granted Sentinel staff access.",
                    discord.Color.red(),
                )
                return
            await self.database.add_staff_role(
                interaction.guild.id, role.id, interaction.user.id
            )
            await _send_embed_response(
                interaction,
                "Staff role granted",
                f"Members with {role.mention} can now use Sentinel staff commands.",
            )

        @self.tree.command(
            name="sentinel-staff-role-remove",
            description="Revoke a role's access to Sentinel staff commands",
        )
        @app_commands.describe(role="Role to remove from Sentinel staff access")
        async def sentinel_staff_role_remove(
            interaction: discord.Interaction, role: discord.Role
        ) -> None:
            if not interaction.guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            removed = await self.database.remove_staff_role(
                interaction.guild.id, role.id
            )
            message = (
                f"Revoked Sentinel staff access for {role.mention}."
                if removed
                else f"{role.mention} was not on the Sentinel staff list."
            )
            await _send_embed_response(interaction, "Staff role updated", message)

        @self.tree.command(name="sentinel-settings", description="Show configured protection thresholds")
        async def sentinel_settings(interaction: discord.Interaction) -> None:
            if not interaction.guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            raid_enabled = await self.protection_enabled(
                interaction.guild.id, "anti_raid"
            )
            nuke_enabled = await self.protection_enabled(
                interaction.guild.id, "anti_nuke"
            )
            spam_enabled = await self.protection_enabled(
                interaction.guild.id, "anti_spam"
            )
            account_timeout_enabled = await self.protection_enabled(
                interaction.guild.id, "suspicious_account_timeout"
            )
            await _send_embed_response(
                interaction,
                "Protection settings",
                f"Raid monitoring: {'enabled' if raid_enabled else 'disabled'}; "
                f"{self.settings.anti_raid_join_threshold} joins in "
                f"{self.settings.anti_raid_window_seconds}s. "
                f"Anti-nuke monitoring: {'enabled' if nuke_enabled else 'disabled'}; "
                f"{self.settings.anti_nuke_action_threshold} sensitive "
                f"audit actions in {self.settings.anti_nuke_window_seconds}s. "
                f"New-account review threshold: under {self.settings.new_account_days} days. "
                f"New human account timeout: "
                f"{'enabled' if account_timeout_enabled else 'disabled'} "
                f"({self.settings.suspicious_account_timeout_minutes} minutes). "
                f"Spam protection: {'enabled' if spam_enabled else 'disabled'}; "
                f"{self.settings.spam_message_threshold} messages in "
                f"{self.settings.spam_message_window_seconds}s or "
                f"{self.settings.spam_mention_threshold} distinct user mentions in "
                f"{self.settings.spam_mention_window_seconds}s triggers escalating timeouts. "
                "Severe mass-ping triggers an individual kick; Sentinel does not automatically ban.",
            )

        @self.tree.command(
            name="sentinel-set-alert-channel",
            description="Choose this server's security alert channel",
        )
        @app_commands.describe(channel="Text channel where Sentinel may post security alerts")
        async def sentinel_set_alert_channel(
            interaction: discord.Interaction, channel: discord.TextChannel
        ) -> None:
            guild = interaction.guild
            if not guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            bot_member = guild.me
            permissions = channel.permissions_for(bot_member) if bot_member else None
            if (
                not permissions
                or not permissions.view_channel
                or not permissions.send_messages
            ):
                await _send_embed_response(
                    interaction,
                    "Channel permissions missing",
                    "Sentinel needs View Channel and Send Messages there.",
                    discord.Color.red(),
                )
                return
            await self.database.set_alert_channel(guild.id, channel.id)
            await _send_embed_response(
                interaction, "Alert channel updated",
                f"Security alerts will be sent to {channel.mention}.",
            )

        @self.tree.command(
            name="sentinel-set-log-channel",
            description="Choose the audit log channel",
        )
        @app_commands.describe(channel="Text channel for audit logs")
        async def sentinel_set_log_channel(
            interaction: discord.Interaction, channel: discord.TextChannel
        ) -> None:
            guild = interaction.guild
            if not guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            if not await self.database.log_migration_complete(guild.id):
                await _send_embed_response(interaction, "Setup required", "Run `/sentinel-setup` before changing log routes.", discord.Color.red())
                return
            bot_member = guild.me
            permissions = channel.permissions_for(bot_member) if bot_member else None
            if (
                not permissions
                or not permissions.view_channel
                or not permissions.send_messages
            ):
                await _send_embed_response(
                    interaction,
                    "Channel permissions missing",
                    "Sentinel needs View Channel and Send Messages there.",
                    discord.Color.red(),
                )
                return
            privacy_error = await validate_log_destination(guild, self.database, channel)
            if privacy_error:
                await _send_embed_response(interaction, "Channel is not private", privacy_error, discord.Color.red())
                return
            configured = await self.database.get_category_log_channels(guild.id)
            if any(value == channel.id for key, value in configured.items() if key != "audit"):
                await _send_embed_response(interaction, "Channel already in use", "Choose a separate audit log channel.", discord.Color.red())
                return
            await self.database.set_category_log_channel(guild.id, "audit", channel.id)
            await _send_embed_response(
                interaction,
                "Audit log channel updated",
                f"Audit events will use {channel.mention}.",
            )

        @self.tree.command(
            name="sentinel-clear-log-channel",
            description="Clear the audit log channel",
        )
        async def sentinel_clear_log_channel(interaction: discord.Interaction) -> None:
            guild = interaction.guild
            if not guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            if not await self.database.log_migration_complete(guild.id):
                await _send_embed_response(interaction, "Setup required", "Run `/sentinel-setup` before changing log routes.", discord.Color.red())
                return
            await self.database.set_category_log_channel(guild.id, "audit", None)
            await _send_embed_response(
                interaction,
                "Audit log channel cleared",
                "Audit events will not be sent until a destination is configured.",
            )

        log_group = app_commands.Group(
            name="sentinel-logs",
            description="Configure Sentinel log channels by security category",
        )
        category_choices = [
            app_commands.Choice(name=label, value=category)
            for category, label in LOG_CATEGORIES
        ]

        @log_group.command(
            name="set", description="Set a destination channel for a category"
        )
        @app_commands.describe(
            category="Security section to route to this channel",
            channel="Text channel for this category's destination",
        )
        @app_commands.choices(category=category_choices)
        async def sentinel_logs_set(
            interaction: discord.Interaction,
            category: app_commands.Choice[str],
            channel: discord.TextChannel,
        ) -> None:
            guild = interaction.guild
            if not guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            if category.value != "bot_updates" and not await self.database.log_migration_complete(guild.id):
                await _send_embed_response(interaction, "Setup required", "Run `/sentinel-setup` before changing log routes.", discord.Color.red())
                return
            bot_member = guild.me
            permissions = channel.permissions_for(bot_member) if bot_member else None
            if (
                not permissions
                or not permissions.view_channel
                or not permissions.send_messages
            ):
                await _send_embed_response(
                    interaction,
                    "Channel permissions missing",
                    "Sentinel needs View Channel and Send Messages there.",
                    discord.Color.red(),
                )
                return
            if category.value != "bot_updates":
                privacy_error = await validate_log_destination(guild, self.database, channel)
                if privacy_error:
                    await _send_embed_response(interaction, "Channel is not private", privacy_error, discord.Color.red())
                    return
            configured = await self.database.get_category_log_channels(guild.id)
            if any(value == channel.id for key, value in configured.items() if key != category.value):
                await _send_embed_response(interaction, "Channel already in use", "Choose a separate channel for each destination.", discord.Color.red())
                return
            await self.database.set_category_log_channel(
                guild.id, category.value, channel.id
            )
            description = (
                f"New release notes from `CHANGELOG.md` will be posted to {channel.mention}."
                if category.value == "bot_updates"
                else f"Logs and security alerts for **{LOG_CATEGORY_LABELS[category.value]}** "
                f"will be sent to {channel.mention}."
            )
            await _send_embed_response(
                interaction,
                f"{LOG_CATEGORY_LABELS[category.value]} channel updated",
                description,
                discord.Color.green(),
            )

        @log_group.command(name="show", description="Show configured log channels")
        async def sentinel_logs_show(interaction: discord.Interaction) -> None:
            guild = interaction.guild
            if not guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            category_channels = await self.database.get_category_log_channels(guild.id)
            alert_channel_id = await self.database.get_alert_channel(guild.id)
            if alert_channel_id is None:
                alert_channel_id = self.settings.alert_channel_id
            alert_destination = (
                f"<#{alert_channel_id}>" if alert_channel_id is not None else "not configured"
            )
            fields = []
            for category_key, label in LOG_CATEGORIES:
                channel_id = category_channels.get(category_key)
                if category_key == "bot_updates":
                    destination = (
                        f"Public updates: <#{channel_id}>"
                        if channel_id is not None
                        else "not configured; announcements paused"
                    )
                elif channel_id is not None:
                    destination = f"<#{channel_id}> (category override)"
                else:
                    destination = (
                        f"Logs: not configured; alerts: {alert_destination}"
                    )
                fields.append(f"**{label}:** {destination}")
            await _send_embed_response(
                interaction,
                "Sentinel log destinations",
                "\n".join(fields)
                + "\n\nCategory channels receive their category events and alerts when applicable. "
                "Bot updates are public release announcements.",
            )

        @log_group.command(name="clear", description="Clear a category-specific log channel")
        @app_commands.describe(category="Category whose custom channel should be cleared")
        @app_commands.choices(category=category_choices)
        async def sentinel_logs_clear(
            interaction: discord.Interaction, category: app_commands.Choice[str]
        ) -> None:
            guild = interaction.guild
            if not guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            if category.value != "bot_updates" and not await self.database.log_migration_complete(guild.id):
                await _send_embed_response(interaction, "Setup required", "Run `/sentinel-setup` before changing log routes.", discord.Color.red())
                return
            await self.database.set_category_log_channel(
                guild.id, category.value, None
            )
            alert_channel_id = await self.database.get_alert_channel(guild.id)
            if alert_channel_id is None:
                alert_channel_id = self.settings.alert_channel_id
            alert_destination = (
                f"<#{alert_channel_id}>" if alert_channel_id is not None else "not configured"
            )
            if category.value == "bot_updates":
                fallback = "Public update announcements will be paused until a Bot updates channel is configured."
            else:
                fallback = f"Logs will have no destination; alerts will use {alert_destination}."
            await _send_embed_response(
                interaction,
                f"{LOG_CATEGORY_LABELS[category.value]} override cleared",
                fallback,
            )

        self.tree.add_command(log_group)

        @self.tree.command(
            name="sentinel-timeout", description="Temporarily timeout a server member"
        )
        @app_commands.describe(
            member="Member to timeout",
            minutes="Timeout duration (1 minute to 28 days)",
            reason="Reason recorded in the Discord audit log",
        )
        async def sentinel_timeout(
            interaction: discord.Interaction,
            member: discord.Member,
            minutes: app_commands.Range[int, 1, 40320],
            reason: str = "",
        ) -> None:
            context = await self._moderation_context(interaction, "moderate_members", member)
            if not context:
                return
            guild, moderator = context
            if member.guild_permissions.administrator:
                await _send_embed_response(
                    interaction,
                    "Target cannot be timed out",
                    "Discord rejected this timeout because the target has Administrator. "
                    "Try a non-administrator member.",
                    discord.Color.red(),
                )
                return
            if not await self._confirm_moderation(
                interaction,
                "Confirm timeout",
                f"Timeout {member.mention} for {minutes} minute(s)?\n"
                f"Reason: {reason.strip() or 'No reason provided'}",
            ):
                return
            try:
                await member.timeout(
                    discord.utils.utcnow() + timedelta(minutes=minutes),
                    reason=_audit_reason(moderator, reason),
                )
            except discord.Forbidden:
                logger.exception("Discord denied timeout guild_id=%s target_id=%s", guild.id, member.id)
                result = _command_embed(
                    "Timeout failed", "Discord denied the action. Check Sentinel's role and permissions.",
                    discord.Color.red(),
                )
            except discord.HTTPException:
                logger.exception("Timeout request failed guild_id=%s target_id=%s", guild.id, member.id)
                result = _command_embed(
                    "Timeout failed", "Discord could not complete the timeout request.",
                    discord.Color.red(),
                )
            else:
                result = _command_embed(
                    "Timeout applied",
                    f"{member.mention} was timed out for {minutes} minute(s).\n"
                    f"Reason: {reason.strip() or 'No reason provided'}",
                    discord.Color.orange(),
                )
            await interaction.edit_original_response(view=embed_layout(result))

        @self.tree.command(
            name="sentinel-untimeout", description="Remove a member's active timeout"
        )
        @app_commands.describe(
            member="Member whose timeout should be removed",
            reason="Reason recorded in the Discord audit log",
        )
        async def sentinel_untimeout(
            interaction: discord.Interaction, member: discord.Member, reason: str = ""
        ) -> None:
            context = await self._moderation_context(interaction, "moderate_members", member)
            if not context:
                return
            guild, moderator = context
            if not await self._confirm_moderation(
                interaction,
                "Confirm timeout removal",
                f"Remove the timeout for {member.mention}?\n"
                f"Reason: {reason.strip() or 'No reason provided'}",
            ):
                return
            try:
                await member.timeout(None, reason=_audit_reason(moderator, reason))
            except discord.Forbidden:
                logger.exception("Discord denied timeout removal guild_id=%s target_id=%s", guild.id, member.id)
                result = _command_embed(
                    "Timeout removal failed",
                    "Discord denied the action. Check Sentinel's role and permissions.",
                    discord.Color.red(),
                )
            except discord.HTTPException:
                logger.exception("Timeout removal failed guild_id=%s target_id=%s", guild.id, member.id)
                result = _command_embed(
                    "Timeout removal failed", "Discord could not complete the request.",
                    discord.Color.red(),
                )
            else:
                result = _command_embed(
                    "Timeout removed", f"The timeout was removed for {member.mention}.",
                    discord.Color.green(),
                )
            await interaction.edit_original_response(view=embed_layout(result))

        @self.tree.command(name="sentinel-kick", description="Kick a member from this server")
        @app_commands.describe(
            member="Member to kick",
            reason="Reason recorded in the Discord audit log",
        )
        async def sentinel_kick(
            interaction: discord.Interaction, member: discord.Member, reason: str = ""
        ) -> None:
            context = await self._moderation_context(interaction, "kick_members", member)
            if not context:
                return
            guild, moderator = context
            if not await self._confirm_moderation(
                interaction,
                "Confirm kick",
                f"Kick {member.mention} from this server?\n"
                f"Reason: {reason.strip() or 'No reason provided'}",
            ):
                return
            try:
                await member.kick(reason=_audit_reason(moderator, reason))
            except discord.Forbidden:
                logger.exception("Discord denied kick guild_id=%s target_id=%s", guild.id, member.id)
                result = _command_embed(
                    "Kick failed", "Discord denied the action. Check Sentinel's role and permissions.",
                    discord.Color.red(),
                )
            except discord.HTTPException:
                logger.exception("Kick failed guild_id=%s target_id=%s", guild.id, member.id)
                result = _command_embed(
                    "Kick failed", "Discord could not complete the kick request.",
                    discord.Color.red(),
                )
            else:
                result = _command_embed(
                    "Member kicked",
                    f"{member.mention} was kicked.\n"
                    f"Reason: {reason.strip() or 'No reason provided'}",
                    discord.Color.orange(),
                )
            await interaction.edit_original_response(view=embed_layout(result))

        @self.tree.command(name="sentinel-ban", description="Ban a member from this server")
        @app_commands.describe(
            member="Member to ban",
            reason="Reason recorded in the Discord audit log",
        )
        async def sentinel_ban(
            interaction: discord.Interaction, member: discord.Member, reason: str = ""
        ) -> None:
            context = await self._moderation_context(interaction, "ban_members", member)
            if not context:
                return
            guild, moderator = context
            if not await self._confirm_moderation(
                interaction,
                "Confirm ban",
                f"Ban {member.mention} from this server? No message history will be deleted.\n"
                f"Reason: {reason.strip() or 'No reason provided'}",
            ):
                return
            try:
                await member.ban(
                    reason=_audit_reason(moderator, reason), delete_message_seconds=0
                )
            except discord.Forbidden:
                logger.exception("Discord denied ban guild_id=%s target_id=%s", guild.id, member.id)
                result = _command_embed(
                    "Ban failed", "Discord denied the action. Check Sentinel's role and permissions.",
                    discord.Color.red(),
                )
            except discord.HTTPException:
                logger.exception("Ban failed guild_id=%s target_id=%s", guild.id, member.id)
                result = _command_embed(
                    "Ban failed", "Discord could not complete the ban request.",
                    discord.Color.red(),
                )
            else:
                result = _command_embed(
                    "Member banned",
                    f"{member.mention} was banned. No message history was deleted.\n"
                    f"Reason: {reason.strip() or 'No reason provided'}",
                    discord.Color.red(),
                )
            await interaction.edit_original_response(view=embed_layout(result))

        @self.tree.command(name="sentinel-unban", description="Unban a user by Discord ID")
        @app_commands.describe(
            user_id="The banned user's numeric Discord ID",
            reason="Reason recorded in the Discord audit log",
        )
        async def sentinel_unban(
            interaction: discord.Interaction, user_id: str, reason: str = ""
        ) -> None:
            context = await self._moderation_context(interaction, "ban_members")
            if not context:
                return
            guild, moderator = context
            if not user_id.isdecimal() or not 17 <= len(user_id) <= 20:
                await _send_embed_response(
                    interaction,
                    "Invalid user ID",
                    "Enter the user's numeric Discord ID (17–20 digits).",
                    discord.Color.red(),
                )
                return
            target_id = int(user_id)
            try:
                await guild.fetch_ban(discord.Object(id=target_id))
            except discord.NotFound:
                await _send_embed_response(
                    interaction, "User not banned", f"No ban was found for `{target_id}`."
                )
                return
            except discord.Forbidden:
                logger.exception("Discord denied ban lookup guild_id=%s", guild.id)
                await _send_embed_response(
                    interaction,
                    "Ban lookup failed",
                    "Discord denied the request. Check Sentinel's Ban Members permission.",
                    discord.Color.red(),
                )
                return
            except discord.HTTPException:
                logger.exception("Ban lookup failed guild_id=%s target_id=%s", guild.id, target_id)
                await _send_embed_response(
                    interaction, "Ban lookup failed", "Discord could not check the ban list.",
                    discord.Color.red(),
                )
                return
            if not await self._confirm_moderation(
                interaction,
                "Confirm unban",
                f"Remove the server ban for `{target_id}`?\n"
                f"Reason: {reason.strip() or 'No reason provided'}",
            ):
                return
            try:
                await guild.unban(
                    discord.Object(id=target_id), reason=_audit_reason(moderator, reason)
                )
            except discord.Forbidden:
                logger.exception("Discord denied unban guild_id=%s target_id=%s", guild.id, target_id)
                result = _command_embed(
                    "Unban failed", "Discord denied the action. Check Sentinel's permissions.",
                    discord.Color.red(),
                )
            except discord.HTTPException:
                logger.exception("Unban failed guild_id=%s target_id=%s", guild.id, target_id)
                result = _command_embed(
                    "Unban failed", "Discord could not complete the unban request.",
                    discord.Color.red(),
                )
            else:
                result = _command_embed(
                    "User unbanned",
                    f"The ban for `{target_id}` was removed.\n"
                    f"Reason: {reason.strip() or 'No reason provided'}",
                    discord.Color.green(),
                )
            await interaction.edit_original_response(view=embed_layout(result))

        @self.tree.command(
            name="sentinel-purge", description="Delete a limited number of recent messages"
        )
        @app_commands.describe(
            count="Number of recent messages to delete (1–100)",
            reason="Reason recorded in the Discord audit log",
        )
        async def sentinel_purge(
            interaction: discord.Interaction,
            count: app_commands.Range[int, 1, 100],
            reason: str = "",
        ) -> None:
            context = await self._moderation_context(interaction, "manage_messages")
            if not context:
                return
            guild, moderator = context
            channel = interaction.channel
            if not isinstance(channel, (discord.TextChannel, discord.Thread)):
                await _send_embed_response(
                    interaction, "Unsupported channel", "Use this command in a text channel.",
                    discord.Color.red(),
                )
                return
            bot_member = guild.me
            channel_permissions = channel.permissions_for(bot_member) if bot_member else None
            moderator_permissions = channel.permissions_for(moderator)
            if (
                not channel_permissions
                or not channel_permissions.manage_messages
                or not channel_permissions.read_message_history
            ):
                await _send_embed_response(
                    interaction,
                    "Bot permission required",
                    "Sentinel needs Manage Messages and Read Message History in this channel.",
                    discord.Color.red(),
                )
                return
            if not moderator_permissions.manage_messages:
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "You need Manage Messages in this channel.",
                    discord.Color.red(),
                )
                return
            if not await self._confirm_moderation(
                interaction,
                "Confirm message deletion",
                f"Delete up to {count} recent messages in {channel.mention}?\n"
                "This cannot be undone. "
                f"Reason: {reason.strip() or 'No reason provided'}",
            ):
                return
            try:
                deleted = await channel.purge(
                    limit=count, reason=_audit_reason(moderator, reason)
                )
            except discord.Forbidden:
                logger.exception("Discord denied purge guild_id=%s channel_id=%s", guild.id, channel.id)
                result = _command_embed(
                    "Purge failed", "Discord denied the action. Check Sentinel's channel permissions.",
                    discord.Color.red(),
                )
            except discord.HTTPException:
                logger.exception("Purge failed guild_id=%s channel_id=%s", guild.id, channel.id)
                result = _command_embed(
                    "Purge failed", "Discord could not complete the message deletion request.",
                    discord.Color.red(),
                )
            else:
                result = _command_embed(
                    "Messages deleted",
                    f"Deleted {len(deleted)} message(s) in {channel.mention}.\n"
                    f"Reason: {reason.strip() or 'No reason provided'}",
                    discord.Color.orange(),
                )
            await interaction.edit_original_response(view=embed_layout(result))

        @self.tree.command(name="sentinel-backup", description="Create an immediate database backup")
        async def sentinel_backup(interaction: discord.Interaction) -> None:
            if not interaction.guild or not await manages_guild(interaction.user):
                await _send_embed_response(
                    interaction,
                    "Permission required",
                    "Manage Server permission is required.",
                    discord.Color.red(),
                )
                return
            await interaction.response.defer(ephemeral=True, thinking=True)
            backup = await create_backup(
                self.database.path,
                self.settings.backup_directory,
                self.settings.backup_retention_days,
            )
            await interaction.followup.send(
                view=embed_layout(
                    _command_embed(
                        "Backup created",
                        f"Database backup created: `{backup.name}`",
                    )
                ),
                ephemeral=True,
            )

        register_moderation_group(self)
        register_security_group(self)
        register_setup_command(self)
        register_verification_commands(self)
        register_intel_group(self)
        register_official_group(self)

    async def setup_hook(self) -> None:
        if self.database.path.is_file():
            backup = await create_backup(
                self.database.path,
                self.settings.backup_directory,
                self.settings.backup_retention_days,
            )
            logger.info("Created pre-migration database backup: %s", backup)
        await self.database.initialize()
        await self.authz.initialize()
        await self._load_application_owner()
        await self.intel_service.initialize()
        self.add_view(VerificationView(self))
        await self.tree.sync()
        self._background_tasks.extend(
            [
                self._start_supervised_task(
                    "sentinel-audit-monitor",
                    lambda: self.audit_monitor.run(self),
                ),
                self._start_supervised_task(
                    "sentinel-backup-scheduler", self._backup_loop
                ),
                self._start_supervised_task(
                    "sentinel-system-monitor", self._system_monitor_loop
                ),
                self._start_supervised_task(
                    "sentinel-intel-sweep", self._intel_sweep_loop
                ),
                self._start_supervised_task(
                    "sentinel-log-migration", self._migrate_log_routes
                ),
            ]
        )
        if self.settings.dashboard_enabled:
            self._background_tasks.append(
                self._start_supervised_task(
                    "sentinel-dashboard-runner", self._dashboard_loop
                )
            )

    async def _migrate_log_routes(self) -> None:
        await self.wait_until_ready()
        for guild in self.guilds:
            if not await self.database.log_migration_complete(guild.id):
                outcomes = await _execute_setup(self, guild)
                for outcome in outcomes:
                    logger.info("Log setup guild_id=%s: %s", guild.id, outcome)

    async def on_guild_join(self, guild: discord.Guild) -> None:
        outcomes = await _execute_setup(self, guild)
        for outcome in outcomes:
            logger.info("Log setup guild_id=%s: %s", guild.id, outcome)

    def _start_supervised_task(
        self, task_name: str, task_factory: Callable[[], Awaitable[None]]
    ) -> asyncio.Task[None]:
        self.background_task_statuses[task_name] = "starting"
        self.background_task_recoveries[task_name] = 0
        return asyncio.create_task(
            self._supervise_background_task(task_name, task_factory),
            name=task_name,
        )

    async def _supervise_background_task(
        self, task_name: str, task_factory: Callable[[], Awaitable[None]]
    ) -> None:
        self.background_task_statuses.setdefault(task_name, "starting")
        self.background_task_recoveries.setdefault(task_name, 0)
        retry_delay = _RECOVERY_INITIAL_DELAY_SECONDS
        attempt = 0
        while not self.is_closed():
            attempt += 1
            logger.info(
                "Starting supervised background task task=%s attempt=%d",
                task_name,
                attempt,
            )
            self.background_task_statuses[task_name] = "running"
            try:
                await task_factory()
            except asyncio.CancelledError:
                self.background_task_statuses[task_name] = "stopped"
                raise
            except Exception as error:
                self.background_task_errors[task_name] = type(error).__name__
                logger.exception(
                    "Supervised background task failed task=%s error_type=%s",
                    task_name,
                    type(error).__name__,
                )
                if not self._is_recoverable_background_error(error):
                    self.background_task_statuses[task_name] = "failed"
                    logger.error(
                        "Automatic recovery skipped task=%s action=none "
                        "reason=non_transient_error",
                        task_name,
                    )
                    return

                self.background_task_statuses[task_name] = "retrying"
                self.background_task_recoveries[task_name] += 1
                logger.warning(
                    "Automatic recovery scheduled task=%s action=restart "
                    "attempt=%d delay_seconds=%d",
                    task_name,
                    attempt,
                    retry_delay,
                )
                await asyncio.sleep(retry_delay)
                if self.is_closed():
                    return
                retry_delay = min(
                    retry_delay * 2, _RECOVERY_MAX_DELAY_SECONDS
                )
            else:
                self.background_task_statuses[task_name] = "stopped"
                return

    @staticmethod
    def _is_recoverable_background_error(error: Exception) -> bool:
        if isinstance(error, (TimeoutError, ConnectionError)):
            return True
        if isinstance(error, sqlite3.OperationalError):
            message = str(error).casefold()
            return "locked" in message or "busy" in message
        if isinstance(error, discord.HTTPException):
            return error.status == 429 or error.status >= 500
        return False

    async def on_ready(self) -> None:
        logger.info("Sentinel connected as %s in %d guilds", self.user, len(self.guilds))
        try:
            await self.authz.reconcile()
        except Exception:
            logger.exception("Sentinel Official reconcile failed")
        if self._release_update_check_complete:
            return
        self._release_update_check_complete = True
        changelog_path = Path(__file__).resolve().parents[2] / "CHANGELOG.md"
        try:
            release = read_latest_update(changelog_path)
        except (OSError, UnicodeError):
            logger.exception("Could not read release notes from %s", changelog_path)
            return
        if release is None:
            logger.warning("No release notes found in %s", changelog_path)
            return
        if len(release.title) > 238 or len(release.body) > 4000:
            logger.error(
                "Release notes exceed Discord embed limits title_length=%d "
                "body_length=%d",
                len(release.title),
                len(release.body),
            )
            return

        for guild in self.guilds:
            try:
                channel_id = await self.database.get_category_log_channel(
                    guild.id, "bot_updates"
                )
                last_release_id = await self.database.get_published_update_id(
                    guild.id
                )
            except sqlite3.Error:
                logger.exception(
                    "Could not check published updates guild_id=%s", guild.id
                )
                continue
            if channel_id is None:
                logger.info(
                    "Skipping update announcement guild_id=%s "
                    "reason=public_update_channel_not_configured",
                    guild.id,
                )
                continue
            if last_release_id == release.release_id:
                continue

            channel = guild.get_channel(channel_id)
            if not isinstance(channel, discord.TextChannel):
                logger.warning(
                    "Public update channel unavailable guild_id=%s channel_id=%s",
                    guild.id,
                    channel_id,
                )
                continue
            bot_member = guild.me
            permissions = (
                channel.permissions_for(bot_member) if bot_member else None
            )
            if not (
                permissions
                and permissions.view_channel
                and permissions.send_messages
            ):
                logger.warning(
                    "Cannot publish update guild_id=%s channel_id=%s "
                    "reason=missing_channel_permissions",
                    guild.id,
                    channel_id,
                )
                continue

            embed = _command_embed(
                f"Sentinel update · {release.title}",
                release.body,
                discord.Color.green(),
            )
            embed.set_footer(text="Sentinel community update")
            try:
                await channel.send(view=embed_layout(embed))
            except discord.HTTPException:
                logger.exception(
                    "Could not publish update guild_id=%s channel_id=%s",
                    guild.id,
                    channel_id,
                )
                continue
            try:
                await self.database.record_published_update(
                    guild.id, release.release_id
                )
            except sqlite3.Error:
                logger.exception(
                    "Update was posted but its delivery was not recorded "
                    "guild_id=%s release_id=%s",
                    guild.id,
                    release.release_id,
                )

    async def on_audit_log_entry_create(
        self, entry: discord.AuditLogEntry
    ) -> None:
        await self.audit_monitor.process_gateway_entry(entry)

    async def has_rule_permit(self, user_id: int, rule: str) -> bool:
        """True when a staff permit issued through the website lets this user bypass `rule`."""
        staff = getattr(self.accounts, "staff", None)
        if staff is None:
            return False
        key = (user_id, rule)
        cached = self._permit_cache.get(key)
        now = time.monotonic()
        if cached and now - cached[0] < 60:
            return cached[1]
        try:
            allowed = await staff.has_active_permit(user_id, "rule_bypass", rule)
        except Exception:
            logger.warning("Permit lookup failed", exc_info=True)
            allowed = False
        if len(self._permit_cache) > 4096:
            self._permit_cache.clear()
        self._permit_cache[key] = (now, allowed)
        return allowed

    async def on_message(self, message: discord.Message) -> None:
        guild = message.guild
        member = message.author
        if (
            guild is None
            or not await self.protection_enabled(guild.id, "anti_spam")
            or not isinstance(member, discord.Member)
            or message.webhook_id is not None
            or (self.user is not None and member.id == self.user.id)
        ):
            return

        if member.id == guild.owner_id:
            return
        if not member.bot and await self.has_rule_permit(member.id, "anti_spam"):
            return
        if not member.bot and (
            member.guild_permissions.moderate_members
            or member.guild_permissions.manage_messages
        ):
            return

        signal = self.anti_spam.record_message(
            guild.id,
            member.id,
            {mentioned.id for mentioned in message.mentions},
            message.mention_everyone,
        )
        if signal is None or (member.bot and not signal.severe):
            return
        key = (guild.id, member.id)
        lock = self._spam_action_locks.setdefault(key, asyncio.Lock())
        self._spam_lock_users[key] = self._spam_lock_users.get(key, 0) + 1
        try:
            async with lock:
                await self._handle_spam_signal(guild, member, signal)
        finally:
            active_handlers = self._spam_lock_users[key] - 1
            if active_handlers:
                self._spam_lock_users[key] = active_handlers
            else:
                self._spam_lock_users.pop(key)
                self._spam_action_locks.pop(key)

    async def on_message_edit(self, before: discord.Message, after: discord.Message) -> None:
        if before.guild is None or before.author.bot or before.content == after.content:
            return
        embed = _command_embed("Message Edited", "")
        embed.add_field(name="User", value=before.author.mention, inline=False)
        embed.add_field(name="Channel", value=before.channel.mention, inline=False)
        embed.add_field(
            name="Details",
            value=f"**Before:** {before.content or '[no text]'}\n**After:** {after.content or '[no text]'}",
            inline=False,
        )
        await send_configured_log(before.guild, self.database, embed, category="audit")

    async def on_raw_message_edit(self, payload: discord.RawMessageUpdateEvent) -> None:
        if payload.guild_id is None or payload.cached_message is not None:
            return
        guild = self.get_guild(payload.guild_id)
        if guild is None:
            return
        author = payload.data.get("author") or {}
        if author.get("bot"):
            return
        user_id = author.get("id")
        content = payload.data.get("content", "[content unavailable]")
        embed = _command_embed("Message Edited", "")
        if user_id and str(user_id).isdecimal():
            username = author.get("username")
            value = f"<@{user_id}>"
            if isinstance(username, str):
                value += f"\n**Username:** `{username}`"
            embed.add_field(name="User", value=value, inline=False)
        embed.add_field(name="Channel", value=f"<#{payload.channel_id}>", inline=False)
        embed.add_field(
            name="Details",
            value=f"Before: [message not cached]\nAfter: {content}\nMessage ID: `{payload.message_id}`",
            inline=False,
        )
        await send_configured_log(guild, self.database, embed, category="audit")

    async def on_raw_message_delete(self, payload: discord.RawMessageDeleteEvent) -> None:
        if payload.guild_id is None:
            return
        guild = self.get_guild(payload.guild_id)
        if guild is None:
            return
        message = payload.cached_message
        if message is not None and message.author.bot:
            return
        content = message.content if message is not None else "[message not cached]"
        embed = _command_embed("Message Deleted", "")
        if message is not None:
            embed.add_field(name="User", value=message.author.mention, inline=False)
        embed.add_field(name="Channel", value=f"<#{payload.channel_id}>", inline=False)
        embed.add_field(
            name="Details", value=f"{content or '[no text]'}\nMessage ID: `{payload.message_id}`",
            inline=False,
        )
        await send_configured_log(guild, self.database, embed, category="audit")

    async def on_raw_bulk_message_delete(self, payload: discord.RawBulkMessageDeleteEvent) -> None:
        if payload.guild_id is None:
            return
        guild = self.get_guild(payload.guild_id)
        if guild is None:
            return
        embed = _command_embed("Messages Purged", "")
        embed.add_field(name="Channel", value=f"<#{payload.channel_id}>", inline=False)
        embed.add_field(name="Details", value=f"{len(payload.message_ids)} messages deleted.", inline=False)
        await send_configured_log(guild, self.database, embed, category="moderation")

    async def _report_automated_moderation(
        self,
        guild: discord.Guild,
        member: discord.Member,
        title: str,
        details: str,
        severity: str = "high",
    ) -> None:
        await record_incident(
            self.database, guild, severity, title, details, actor_id=member.id
        )
        await log_activity(
            self.database,
            guild.id,
            member.id,
            "automated_moderation",
            action=title,
            details=details,
        )
        notification = f"Member: <@{member.id}> (`{member.id}`)\n{details}"
        sent_channel_id = await send_configured_log(
            guild, self.database, _command_embed(title, notification), category="anti_spam"
        )
        await self.alerts.send(
            guild, title, notification, severity, category="anti_spam",
            already_sent_channel_id=sent_channel_id,
        )

    async def _kick_spam_member(
        self, guild: discord.Guild, member: discord.Member, reason: str
    ) -> None:
        audit_reason = f"Sentinel automatic anti-spam: {reason}"[:512]
        try:
            await member.kick(reason=audit_reason)
        except discord.Forbidden:
            logger.exception(
                "Discord denied automatic spam kick guild_id=%s user_id=%s",
                guild.id,
                member.id,
            )
            await self._report_automated_moderation(
                guild,
                member,
                "Automatic kick failed",
                f"Sentinel could not kick the member. Check Kick Members permission and role hierarchy. Trigger: {reason}",
            )
        except discord.HTTPException:
            logger.exception(
                "Automatic spam kick failed guild_id=%s user_id=%s",
                guild.id,
                member.id,
            )
            await self._report_automated_moderation(
                guild,
                member,
                "Automatic kick failed",
                f"Discord could not complete the kick. Trigger: {reason}",
            )
        else:
            await self._report_automated_moderation(
                guild,
                member,
                "Member kicked for spam",
                f"Sentinel kicked the member. No automatic ban will be applied if the account rejoins. Trigger: {reason}",
            )

    async def _handle_spam_signal(
        self, guild: discord.Guild, member: discord.Member, signal: SpamSignal
    ) -> None:
        if signal.mention_everyone:
            reason = "Used an @everyone or @here mention"
        elif signal.severe:
            reason = (
                f"Pinged {signal.mentions_in_five_seconds} distinct users in "
                f"{self.settings.spam_mass_mention_window_seconds} seconds"
            )
        elif signal.kind == "rapid_messages":
            reason = (
                f"Sent {signal.messages_in_five_seconds} messages in "
                f"{self.settings.spam_message_window_seconds} seconds"
            )
        else:
            reason = (
                f"Mentioned {signal.mentions_in_ten_seconds} distinct users in "
                f"{self.settings.spam_mention_window_seconds} seconds"
            )

        if signal.severe:
            await self._kick_spam_member(guild, member, reason)
            return

        state = await self.database.register_spam_violation(
            guild.id, member.id, self.settings.spam_strike_reset_days
        )
        if state["action"] == "kick":
            await self._kick_spam_member(guild, member, f"Repeated spam after warning: {reason}")
            return

        strike_count = int(state["strike_count"])
        timeout_seconds = timeout_seconds_for_strike(strike_count)
        timeout_reason = f"Sentinel automatic anti-spam: {reason}"[:512]
        try:
            await member.timeout(timedelta(seconds=timeout_seconds), reason=timeout_reason)
        except discord.Forbidden:
            logger.exception(
                "Discord denied automatic spam timeout guild_id=%s user_id=%s",
                guild.id,
                member.id,
            )
            await self._report_automated_moderation(
                guild,
                member,
                "Automatic timeout failed",
                f"Sentinel could not apply the {timeout_seconds // 60}-minute timeout. "
                f"Check Moderate Members permission and role hierarchy. Trigger: {reason}",
            )
            return
        except discord.HTTPException:
            logger.exception(
                "Automatic spam timeout failed guild_id=%s user_id=%s",
                guild.id,
                member.id,
            )
            await self._report_automated_moderation(
                guild,
                member,
                "Automatic timeout failed",
                f"Discord could not apply the {timeout_seconds // 60}-minute timeout. "
                f"Trigger: {reason}",
            )
            return

        warning_due = await self.database.record_spam_timeout(
            guild.id,
            member.id,
            timeout_seconds,
            self.settings.spam_kick_warning_timeout_days * 86400,
        )
        await self._report_automated_moderation(
            guild,
            member,
            "Spam timeout applied",
            f"Applied a {timeout_seconds // 60}-minute timeout "
            f"(offense {strike_count}). Trigger: {reason}",
            severity="medium",
        )
        if warning_due:
            await self._warn_spam_member(guild, member)

    async def _warn_spam_member(
        self, guild: discord.Guild, member: discord.Member
    ) -> None:
        bot_member = guild.me
        if bot_member is None:
            logger.error(
                "Cannot record anti-spam kick warning without bot member guild_id=%s",
                guild.id,
            )
            return
        reason = (
            f"Automated anti-spam warning: cumulative timeouts reached "
            f"{self.settings.spam_kick_warning_timeout_days} days. "
            "The next spam violation may result in an individual kick; rejoining will not result in a ban."
        )
        await self.database.create_warning(guild.id, member.id, bot_member.id, reason)
        direct_message = "The warning was recorded, but Sentinel could not DM the member."
        try:
            await member.send(
                view=embed_layout(
                    _command_embed(
                        "Sentinel anti-spam warning",
                        f"You have accumulated {self.settings.spam_kick_warning_timeout_days} "
                        "days of timeout for spam. Another violation will result in a kick; "
                        "Sentinel will not automatically ban you if you rejoin.",
                        discord.Color.orange(),
                    )
                )
            )
        except discord.Forbidden:
            logger.warning(
                "Could not DM anti-spam warning guild_id=%s user_id=%s",
                guild.id,
                member.id,
                exc_info=True,
            )
        except discord.HTTPException:
            logger.exception(
                "Anti-spam warning DM failed guild_id=%s user_id=%s",
                guild.id,
                member.id,
            )
        else:
            direct_message = "A warning DM was sent to the member."
        await self._report_automated_moderation(
            guild,
            member,
            "Anti-spam kick warning issued",
            f"{reason} {direct_message}",
        )

    async def _timeout_suspicious_new_member(
        self, member: discord.Member, reasons: list[str]
    ) -> tuple[bool, bool, str]:
        account_age_reason = next(
            (reason for reason in reasons if reason.startswith("Account is less than ")),
            None,
        )
        if (
            not await self.protection_enabled(
                member.guild.id, "suspicious_account_timeout"
            )
            or member.bot
            or account_age_reason is None
        ):
            return False, False, "No automatic timeout was indicated by policy."

        guild = member.guild
        if member.id == guild.owner_id:
            return False, False, "Server owner is exempt from automatic timeout."
        if await self.has_rule_permit(member.id, "new_account_timeout"):
            return False, False, "Member holds an active Sentinel permit for this rule."
        protected_permissions = (
            "administrator",
            "manage_guild",
            "manage_roles",
            "manage_channels",
            "manage_webhooks",
            "ban_members",
            "kick_members",
            "moderate_members",
            "manage_messages",
        )
        has_protected_permission = any(
            getattr(member.guild_permissions, permission, False)
            for permission in protected_permissions
        )
        if (
            has_protected_permission
            or await is_staff(member, self.settings, self.database)
            or await self.database.is_staff(guild.id, member.id)
            or await self.database.has_staff_role(
                guild.id, {role.id for role in member.roles}
            )
        ):
            return False, False, "Server managers and Sentinel-designated staff are exempt."

        duration = self.settings.suspicious_account_timeout_minutes
        reason = (
            f"Sentinel automatic review: account younger than "
            f"{self.settings.new_account_days} days"
        )[:512]
        try:
            await member.timeout(timedelta(minutes=duration), reason=reason)
        except discord.Forbidden:
            logger.warning(
                "Discord denied suspicious-account timeout guild_id=%s user_id=%s",
                guild.id,
                member.id,
                exc_info=True,
            )
            return (
                False,
                True,
                "Automatic timeout failed: check Moderate Members permission and role hierarchy.",
            )
        except discord.HTTPException:
            logger.exception(
                "Suspicious-account timeout failed guild_id=%s user_id=%s",
                guild.id,
                member.id,
            )
            return (
                False,
                True,
                "Automatic timeout failed: Discord could not complete the action.",
            )

        return (
            True,
            False,
            f"Sentinel applied a reversible {duration}-minute timeout for review.",
        )

    async def on_member_join(self, member: discord.Member) -> None:
        await log_activity(
            self.database, member.guild.id, member.id, "member_join", bot=member.bot
        )
        await send_configured_log(
            member.guild,
            self.database,
            _command_embed(
                "Member joined",
                f"User: {member.mention}\n"
                f"Bot account: {'yes' if member.bot else 'no'}",
                discord.Color.green(),
            ),
            category="member_activity",
        )
        raid_enabled = await self.protection_enabled(member.guild.id, "anti_raid")
        join_count = self.anti_raid.record_join(member.guild.id) if raid_enabled else 0
        if raid_enabled and self.anti_raid.should_alert(member.guild.id, join_count):
            details = (
                f"{join_count} members joined within {self.settings.anti_raid_window_seconds} "
                "seconds. Sentinel has not restricted or removed anyone."
            )
            await record_incident(
                self.database,
                member.guild,
                "high",
                "Possible raid activity",
                details,
            )
            await self.alerts.send(
                member.guild,
                "Possible raid activity",
                details,
                "high",
                category="raid_monitor",
            )

        try:
            await self._intel_join_alert(member)
        except Exception:
            logger.exception("Global Intelligence join alert failed")

        reasons = self.threat_detector.inspect_member(member)
        if reasons:
            action_applied, action_failed, action_details = (
                await self._timeout_suspicious_new_member(member, reasons)
            )
            details = (
                f"Member `{member.id}` joined. Indicators: {'; '.join(reasons)}.\n"
                f"Automatic response: {action_details}"
            )
            title = (
                "Bot joined - verify authorization"
                if member.bot
                else "New account timed out for review"
                if action_applied
                else "New account joined - review"
            )
            severity = "high" if action_failed else "medium"
            await record_incident(
                self.database,
                member.guild,
                severity,
                title,
                details,
                member.id,
            )
            if action_applied:
                await log_activity(
                    self.database,
                    member.guild.id,
                    member.id,
                    "suspicious_account_timeout",
                    duration_minutes=self.settings.suspicious_account_timeout_minutes,
                    indicators=reasons,
                )
            await self.alerts.send(
                member.guild,
                title,
                details,
                severity,
                category="suspicious_activity",
            )

    async def on_member_remove(self, member: discord.Member) -> None:
        self.anti_spam.forget_member(member.guild.id, member.id)
        await log_activity(self.database, member.guild.id, member.id, "member_leave")
        await send_configured_log(
            member.guild,
            self.database,
            _command_embed(
                "Member left",
                f"User: {member.mention}",
                discord.Color.blurple(),
            ),
            category="member_activity",
        )

    async def on_member_update(
        self, before: discord.Member, after: discord.Member
    ) -> None:
        try:
            await self._handle_official_role_change(before, after)
        except Exception:
            logger.exception("Sentinel Official role sync failed")
        before_ids = {role.id for role in before.roles}
        after_ids = {role.id for role in after.roles}
        added = sorted(after_ids - before_ids)
        removed = sorted(before_ids - after_ids)
        if added or removed:
            await log_activity(
                self.database,
                after.guild.id,
                after.id,
                "member_roles_changed",
                added_role_ids=added,
                removed_role_ids=removed,
            )

    async def on_voice_state_update(
        self,
        member: discord.Member,
        before: discord.VoiceState,
        after: discord.VoiceState,
    ) -> None:
        before_channel = before.channel
        after_channel = after.channel
        if before_channel == after_channel:
            channel_change = None
        elif before_channel is None:
            channel_change = f"Joined **{after_channel.name}** (`{after_channel.id}`)"
        elif after_channel is None:
            channel_change = f"Left **{before_channel.name}** (`{before_channel.id}`)"
        else:
            channel_change = (
                f"Moved from **{before_channel.name}** (`{before_channel.id}`) "
                f"to **{after_channel.name}** (`{after_channel.id}`)"
            )

        changes = []
        if channel_change:
            changes.append(channel_change)
        for attribute, label in (
            ("mute", "Server muted"),
            ("deaf", "Server deafened"),
            ("self_mute", "Self-muted"),
            ("self_deaf", "Self-deafened"),
            ("suppress", "Stage suppressed"),
        ):
            old_value = getattr(before, attribute)
            new_value = getattr(after, attribute)
            if old_value != new_value:
                changes.append(f"{label}: {'enabled' if new_value else 'disabled'}")
        if not changes:
            return

        await log_activity(
            self.database,
            member.guild.id,
            member.id,
            "voice_state_changed",
            before_channel_id=before_channel.id if before_channel else None,
            after_channel_id=after_channel.id if after_channel else None,
        )
        title = (
            "Member Joined Voice" if before_channel is None and after_channel is not None
            else "Member Left Voice" if before_channel is not None and after_channel is None
            else "Member Moved" if before_channel != after_channel
            else "Voice Settings Changed"
        )
        embed = _command_embed(
            title,
            f"**Member:** {member.mention} (`{member.id}`)\n"
            f"**Changes:**\n" + "\n".join(f"• {change}" for change in changes),
            discord.Color.blurple(),
        )
        await send_configured_log(
            member.guild, self.database, embed, category="voice_logs"
        )

    async def _dashboard_loop(self) -> None:
        async with serve_dashboard(self, self.database, self.settings, self.accounts):
            await asyncio.Event().wait()

    async def _backup_loop(self) -> None:
        await self.wait_until_ready()
        while not self.is_closed():
            try:
                backup = await create_backup(
                    self.database.path,
                    self.settings.backup_directory,
                    self.settings.backup_retention_days,
                )
                logger.info("Created scheduled database backup: %s", backup.name)
            except (OSError, sqlite3.Error):
                logger.exception("Scheduled database backup failed")
            await asyncio.sleep(self.settings.backup_interval_hours * 3600)

    async def _load_application_owner(self) -> None:
        """The Discord application's owner is always the bot owner, even when BOT_OWNER_ID is unset."""
        try:
            info = await self.application_info()
            owner_id = info.team.owner_id if info.team else info.owner.id
            if owner_id:
                self.authz.add_owner(owner_id)
        except Exception:
            logger.warning("Could not read the Discord application owner; relying on BOT_OWNER_ID")
        if not self.authz.owner_ids:
            logger.warning("No bot owner is known: set BOT_OWNER_ID so owner-level access works")

    async def _handle_official_role_change(
        self, before: discord.Member, after: discord.Member
    ) -> None:
        guild = self.authz._guild()
        if guild is None or after.guild.id != guild.id:
            return
        role = self.authz.official_role(guild)
        if role is None:
            return
        had = any(r.id == role.id for r in before.roles)
        has = any(r.id == role.id for r in after.roles)
        if has and not had:
            granter: int | None = None
            try:
                async for entry in guild.audit_logs(
                    limit=10, action=discord.AuditLogAction.member_role_update
                ):
                    if entry.target is not None and entry.target.id == after.id and any(
                        r.id == role.id for r in getattr(entry.after, "roles", [])
                    ):
                        granter = entry.user.id if entry.user else None
                        break
            except discord.HTTPException:
                logger.warning("Could not read the audit log to verify who granted Sentinel Official")
            outcome = await self.authz.on_role_gained(after, granter)
            if outcome in {"rejected", "cap"}:
                try:
                    await after.remove_roles(role, reason="Sentinel Official can only be granted by a bot owner (or the team is full)")
                except discord.HTTPException:
                    logger.warning("Could not remove an unauthorized Sentinel Official role from %s", after.id)
                await self.alerts.send(
                    guild,
                    "Sentinel Official grant refused",
                    f"{after.mention} was given the Sentinel Official role"
                    + (f" by <@{granter}>" if granter else "")
                    + ". Only a bot owner can grant it"
                    + (" and the team is limited in size" if outcome == "cap" else "")
                    + ". The role was removed and no access was given.",
                    "high",
                    category="suspicious_activity",
                )
        elif had and not has:
            await self.authz.on_role_lost(after)

    async def _intel_sweep_loop(self) -> None:
        await self.wait_until_ready()
        last_purge = 0.0
        while not self.is_closed():
            await self.intel_service.sweep_expired()
            if time.monotonic() - last_purge >= 86400:
                await self.intel_service.purge_retention()
                last_purge = time.monotonic()
            await asyncio.sleep(3600)

    async def _intel_join_alert(self, member: discord.Member) -> None:
        if member.bot:
            return
        reports = await self.intel_service.join_alert_reports(member.guild.id, member.id)
        if not reports:
            return
        categories = ", ".join(sorted({r["category"].replace("_", " ") for r in reports}))
        details = (
            f"{member.mention} (`{member.id}`) has {len(reports)} verified Global Intelligence "
            f"report(s): {categories}. Sentinel has not restricted them; review with /intel lookup."
        )
        await self.alerts.send(
            member.guild,
            "Member with verified intelligence reports joined",
            details,
            "high",
            category="suspicious_activity",
        )

    async def _system_monitor_loop(self) -> None:
        await self.wait_until_ready()
        while not self.is_closed():
            logger.info("System metrics: %s", system_snapshot())
            await asyncio.sleep(self.settings.system_poll_seconds)

    async def close(self) -> None:
        for task in self._background_tasks:
            task.cancel()
        if self._background_tasks:
            await asyncio.gather(*self._background_tasks, return_exceptions=True)
        await super().close()
