from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

import discord

from config import Settings
from sentinel.database.manager import Database
from sentinel.logging.activity import log_activity
from sentinel.logging.discord_logs import audit_entry_embed, send_configured_log
from sentinel.logging.incidents import record_incident
from sentinel.monitoring.alerts import AlertManager
from sentinel.security.anti_nuke import AntiNukeDetector

logger = logging.getLogger(__name__)

PRIVILEGED_PERMISSIONS = (
    "administrator",
    "manage_guild",
    "manage_roles",
    "manage_channels",
    "manage_webhooks",
    "ban_members",
    "kick_members",
)

SENSITIVE_ACTIONS = frozenset(
    {
        "channel_create",
        "channel_delete",
        "role_create",
        "role_delete",
        "role_update",
        "member_role_update",
        "webhook_create",
        "webhook_delete",
        "integration_create",
        "integration_delete",
        "guild_update",
        "ban",
        "kick",
        "bot_add",
        "emoji_delete",
        "sticker_delete",
        "automod_rule_delete",
    }
)

_VOICE_ACTIONS = frozenset({"member_move", "member_disconnect"})
_MODERATION_ACTIONS = frozenset(
    {
        "ban",
        "unban",
        "kick",
        "member_prune",
        "member_update",
        "message_bulk_delete",
        "member_role_update",
        "automod_timeout_member",
    }
)


def audit_log_category(action: str, target: Any = None, changes: dict[str, Any] | None = None) -> str:
    if action in _VOICE_ACTIONS:
        return "voice_logs"
    if action == "member_update":
        changed = set(changes or {})
        if changed & {"mute", "deaf"}:
            return "voice_logs"
        if changed & {"nick", "timed_out_until", "communication_disabled_until"}:
            return "moderation"
        return "audit"
    if action in _MODERATION_ACTIONS:
        return "moderation"
    return "audit"


def _json_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, discord.Permissions):
        return {
            "value": value.value,
            "enabled": [name for name, enabled in value if enabled],
        }
    if isinstance(value, discord.Role):
        return {"id": value.id, "name": value.name}
    if isinstance(value, discord.abc.Snowflake):
        return {"id": value.id}
    if isinstance(value, (list, tuple, set)):
        return [_json_value(item) for item in value]
    return str(value)[:300]


def audit_change_summary(changes: Any) -> tuple[dict[str, Any], list[str]]:
    before = dict(changes.before)
    after = dict(changes.after)
    summary: dict[str, Any] = {}
    privileged_gains: list[str] = []
    for field in before.keys() | after.keys():
        old_value = before.get(field)
        new_value = after.get(field)
        if old_value == new_value:
            continue
        if field == "permissions" and (
            old_value is None or isinstance(old_value, discord.Permissions)
        ) and (new_value is None or isinstance(new_value, discord.Permissions)):
            old_permissions = old_value or discord.Permissions.none()
            new_permissions = new_value or discord.Permissions.none()
            old_flags = dict(old_permissions)
            new_flags = dict(new_permissions)
            changed_permissions = {
                name: {"before": old_flags[name], "after": new_flags[name]}
                for name in old_flags.keys() | new_flags.keys()
                if old_flags.get(name, False) != new_flags.get(name, False)
            }
            summary[field] = changed_permissions
            privileged_gains.extend(
                name
                for name in PRIVILEGED_PERMISSIONS
                if not getattr(old_permissions, name) and getattr(new_permissions, name)
            )
        else:
            summary[field] = {
                "before": _json_value(old_value),
                "after": _json_value(new_value),
            }
    return summary, privileged_gains


class AuditMonitor:
    def __init__(
        self,
        database: Database,
        settings: Settings,
        detector: AntiNukeDetector,
        alerts: AlertManager,
        protection_enabled: Callable[[int, str], Awaitable[bool]],
    ) -> None:
        self.database = database
        self.settings = settings
        self.detector = detector
        self.alerts = alerts
        self.protection_enabled = protection_enabled
        self._missing_permission_warnings: set[int] = set()

    async def process_gateway_entry(self, entry: discord.AuditLogEntry) -> None:
        guild = entry.guild
        await self._process_entry(guild, f"audit:{guild.id}", entry)

    async def poll_guild(self, guild: discord.Guild) -> None:
        checkpoint_name = f"audit:{guild.id}"
        cursor = await self.database.get_checkpoint(checkpoint_name)
        if cursor is None:
            latest = None
            async for entry in guild.audit_logs(limit=1):
                latest = entry
                break
            await self.database.set_checkpoint(
                checkpoint_name, str(latest.id) if latest is not None else "0"
            )
            return

        after = discord.Object(id=int(cursor))
        async for entry in guild.audit_logs(after=after, oldest_first=True, limit=100):
            await self._process_entry(guild, checkpoint_name, entry)

    def _has_audit_log(self, guild: discord.Guild) -> bool:
        return bool(guild.me and guild.me.guild_permissions.view_audit_log)

    async def _process_entry(
        self, guild: discord.Guild, checkpoint_name: str, entry: discord.AuditLogEntry
    ) -> None:
        action = entry.action.name
        actor_id = entry.user.id if entry.user else None
        actor_name = (
            getattr(entry.user, "display_name", None) or entry.user.name
            if entry.user
            else None
        )
        target_id = getattr(entry.target, "id", None)
        target_type = "Unknown"
        if isinstance(entry.target, discord.Member):
            target_type = "Member"
        elif isinstance(entry.target, discord.User):
            target_type = "User"
        elif isinstance(entry.target, discord.Role):
            target_type = "Role"
        elif isinstance(entry.target, discord.abc.GuildChannel):
            target_type = "Channel"
        elif entry.target is not None:
            target_type = type(entry.target).__name__

        details: dict[str, Any] = {
            "reason": entry.reason,
            "guild_name": guild.name,
            "target_type": target_type,
        }
        if entry.user:
            details["actor_name"] = actor_name
            details["actor_username"] = entry.user.name
        changes, privileged_gains = audit_change_summary(entry.changes)
        if changes:
            details["changes"] = changes
        if privileged_gains:
            details["privileged_permissions_enabled"] = privileged_gains
        target_name = (
            getattr(entry.target, "display_name", None)
            or getattr(entry.target, "name", None)
        )
        if target_name:
            details["target_name"] = str(target_name)
        if isinstance(entry.target, (discord.Member, discord.User)):
            details["target_username"] = entry.target.name
        location = getattr(entry.extra, "channel", None) if entry.extra else None
        if location is None and isinstance(entry.target, discord.abc.GuildChannel):
            location = entry.target
        if location is not None and getattr(location, "id", None) is not None:
            details["location_id"] = location.id
            location_name = getattr(location, "name", None)
            if location_name:
                details["location_name"] = str(location_name)
            category = getattr(location, "category", None)
            if category is not None:
                details["location_category_id"] = category.id
                details["location_category_name"] = category.name
        if entry.extra:
            extra_context = {
                name: getattr(entry.extra, name)
                for name in ("count", "delete_member_days", "members_removed")
                if getattr(entry.extra, name, None) is not None
            }
            if extra_context:
                details["additional_context"] = extra_context
        inserted = await self.database.record_audit(
            audit_id=entry.id,
            guild_id=guild.id,
            actor_id=actor_id,
            action=action,
            target_id=target_id,
            details=details,
        )
        if not inserted:
            await self.database.set_checkpoint(checkpoint_name, str(entry.id))
            return

        destination = audit_log_category(action, entry.target, changes)
        if entry.reason and entry.reason.startswith("Sentinel automatic review:"):
            destination = "security"
        elif (
            action == "member_role_update"
            and entry.user is not None
            and entry.user.bot
            and not (entry.reason or "").startswith("Sentinel moderator_id=")
        ):
            destination = "audit"
        await send_configured_log(
            guild,
            self.database,
            audit_entry_embed(
                guild_id=guild.id,
                audit_id=entry.id,
                action=action,
                actor_id=actor_id,
                target_id=target_id,
                reason=entry.reason,
                created_at=entry.created_at,
                details=details,
                sensitive=action in SENSITIVE_ACTIONS,
            ),
            category=destination,
        )
        await log_activity(
            self.database, guild.id, actor_id, "audit_action", action=action, target_id=target_id
        )
        bot_id = guild.me.id if guild.me else None
        if (
            action in SENSITIVE_ACTIONS
            and actor_id is not None
            and actor_id != bot_id
        ):
            from sentinel.security.authz import Level, get_authorizer

            authorizer = get_authorizer()
            trusted = actor_id == self.settings.owner_user_id or (
                authorizer is not None and await authorizer.level_of(actor_id) >= Level.OFFICIAL
            )
            trusted = trusted or await self.database.is_staff(guild.id, actor_id)
            actor_member = guild.get_member(actor_id)
            if actor_member:
                trusted = trusted or await self.database.has_staff_role(
                    guild.id, {role.id for role in actor_member.roles}
                )
            if privileged_gains:
                details_text = (
                    f"Audit action `{action}` enabled privileged permissions "
                    f"({', '.join(privileged_gains)}) on target `{target_id}` by actor "
                    f"`{actor_id}`. Verify this change; Sentinel did not modify it."
                )
                await record_incident(
                    self.database,
                    guild,
                    "high",
                    "Privileged permissions enabled",
                    details_text,
                    actor_id,
                )
                await self.alerts.send(
                    guild,
                    "Privileged permissions enabled",
                    details_text,
                    "high",
                    category="incident_response",
                )
            elif not trusted:
                details_text = (
                    f"Sensitive audit action `{action}` was performed by non-designated staff "
                    f"member `{actor_id}`. Review the audit entry before taking action."
                )
                await record_incident(
                    self.database,
                    guild,
                    "high",
                    "Sensitive action by non-designated staff",
                    details_text,
                    actor_id,
                )
                await self.alerts.send(
                    guild,
                    "Sensitive action requires review",
                    details_text,
                    "high",
                    category="suspicious_activity",
                )

            if await self.protection_enabled(guild.id, "anti_nuke"):
                count, should_alert = self.detector.record_action(guild.id, actor_id)
            else:
                count, should_alert = 0, False
            if should_alert:
                description = (
                    f"Actor `{actor_id}` performed {count} sensitive audit-log actions "
                    f"within {self.settings.anti_nuke_window_seconds} seconds. "
                    "Sentinel has not changed server state; review the audit log and verify "
                    "the actor before taking action."
                )
                await record_incident(
                    self.database,
                    guild,
                    "high",
                    "Possible anti-nuke incident",
                    description,
                    actor_id,
                )
                await self.alerts.send(
                    guild,
                    "Possible anti-nuke activity",
                    description,
                    "high",
                    category="anti_nuke",
                )
        await self.database.set_checkpoint(checkpoint_name, str(entry.id))

    async def run(self, bot: discord.Client) -> None:
        await bot.wait_until_ready()
        while not bot.is_closed():
            for guild in bot.guilds:
                if not self._has_audit_log(guild):
                    if guild.id not in self._missing_permission_warnings:
                        logger.warning(
                            "Missing View Audit Log permission in guild_id=%s", guild.id
                        )
                        self._missing_permission_warnings.add(guild.id)
                    continue
                self._missing_permission_warnings.discard(guild.id)
                try:
                    await self.poll_guild(guild)
                except discord.Forbidden:
                    logger.warning("Audit log access denied in guild_id=%s", guild.id)
                except discord.HTTPException:
                    logger.exception("Audit log request failed in guild_id=%s", guild.id)
            await asyncio.sleep(self.settings.audit_poll_seconds)
