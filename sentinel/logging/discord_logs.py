from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any

import discord

from sentinel.database.manager import Database
from sentinel.logging.categories import log_category

logger = logging.getLogger(__name__)


def _truncate(value: str, limit: int) -> str:
    suffix = " [truncated]"
    return value if len(value) <= limit else value[:limit - len(suffix)] + suffix

_COLORS = {
    "moderation": 0xE74C3C,
    "security": 0xE67E22,
    "voice_logs": 0x3498DB,
    "audit": 0x95A5A6,
}
_FIELD_NAMES = {
    "user": "User", "member": "User", "related member": "User",
    "target": "User", "moderator": "Moderator/Executor",
    "executor": "Moderator/Executor", "performed by": "Moderator/Executor",
    "requested by": "Moderator/Executor", "channel": "Channel",
    "location": "Channel", "reason": "Reason",
}


def log_layout(guild: discord.Guild, embed: discord.Embed, category: str) -> discord.ui.LayoutView:
    """Render all Discord logs with one bounded Components V2 layout."""
    grouped: dict[str, list[str]] = {
        "User": [], "Moderator/Executor": [], "Channel": [], "Reason": [], "Details": [],
    }

    def add(name: str, value: str) -> None:
        destination = _FIELD_NAMES.get(name.casefold(), "Details")
        if name.casefold() == "target" and not re.search(r"<@!?\d+>", value):
            destination = "Details"
        grouped[destination].append(
            value if destination != "Details" or not name or name.casefold() == "details"
            else f"**{name}:** {value}"
        )

    if embed.description:
        for line in embed.description.splitlines():
            match = re.match(r"^(?:\*\*)?([^:\n*]{1,40}):(?:\*\*)?\s*(.*)$", line)
            if match:
                add(match.group(1).strip(), match.group(2))
            else:
                add("", line)
    for field in embed.fields:
        add(field.name, field.value)

    known_names: dict[int, str] = {}
    for values in grouped.values():
        for value in values:
            ids = re.findall(r"<@!?(\d+)>", value)
            username = re.search(r"\*\*Username:\*\*\s*`?([^`\n]+)", value)
            if len(ids) == 1 and username:
                known_names[int(ids[0])] = username.group(1).strip()

    def user_label(match: re.Match[str]) -> str:
        user_id = int(match.group(1))
        member = guild.get_member(user_id)
        name = member.name if member is not None else known_names.get(user_id, "Unknown user")
        return f"<@{user_id}> ({discord.utils.escape_markdown(name)}, `{user_id}`)"

    parts = [f"# {(embed.title or 'Log event')[:256]}"]
    if not grouped["Details"]:
        grouped["Details"].append("No additional details.")
    for label, values in grouped.items():
        if values:
            value = re.sub(r"<@!?(\d+)>", user_label, "\n".join(values))
            parts.append(f"**{label}:** {value}")
    timestamp = embed.timestamp or discord.utils.utcnow()
    footer = f"-# <t:{int(timestamp.timestamp())}:F>"
    text = "\n\n".join(parts)
    limit = 3700 - len(footer)
    if len(text) > limit:
        text = text[:limit - 25] + "\n\n[Content truncated]"
    view = discord.ui.LayoutView(timeout=None)
    container = discord.ui.Container(accent_color=_COLORS.get(log_category(category), _COLORS["audit"]))
    container.add_item(discord.ui.TextDisplay(f"{text}\n\n{footer}"))
    view.add_item(container)
    return view

_MEMBER_ACTIONS = {
    "ban",
    "kick",
    "member_prune",
    "member_role_update",
    "member_update",
    "unban",
}


async def send_log_message(
    channel: discord.abc.Messageable,
    guild: discord.Guild,
    embed: discord.Embed,
    category: str,
) -> None:
    await channel.send(
        view=log_layout(guild, embed, category),
        allowed_mentions=discord.AllowedMentions.none(),
    )


async def send_configured_log(
    guild: discord.Guild,
    database: Database,
    embed: discord.Embed,
    category: str = "audit",
) -> int | None:
    category = log_category(category)
    channel_id = await database.get_category_log_channel(guild.id, category)
    if channel_id is None:
        logger.warning("Log destination not configured guild_id=%s category=%s", guild.id, category)
        return

    channel = guild.get_channel(channel_id)
    if not isinstance(channel, discord.TextChannel):
        logger.warning(
            "Configured audit log channel is unavailable guild_id=%s channel_id=%s",
            guild.id,
            channel_id,
        )
        return

    try:
        await send_log_message(channel, guild, embed, category)
        return channel_id
    except discord.Forbidden:
        logger.error(
            "Missing permission to send audit log embed guild_id=%s channel_id=%s",
            guild.id,
            channel_id,
            exc_info=True,
        )
    except discord.HTTPException:
        logger.exception(
            "Could not send audit log embed guild_id=%s channel_id=%s",
            guild.id,
            channel_id,
        )
    return None


def _format_value(value: Any) -> str:
    if value is None:
        return "Not set"
    if isinstance(value, bool):
        return "Enabled" if value else "Disabled"
    if isinstance(value, dict):
        if value.get("name"):
            return str(value["name"])
        if value.get("id"):
            return f"`{value['id']}`"
        return ", ".join(
            f"{str(key).replace('_', ' ').title()}: {_format_value(item)}"
            for key, item in sorted(value.items())
        )
    if isinstance(value, (list, tuple, set)):
        items = [_format_value(item) for item in value]
        return ", ".join(sorted(items, key=str.casefold)) or "None"
    return str(value)


def _role_names(value: Any) -> dict[str, str]:
    if not isinstance(value, (list, tuple, set)):
        return {}
    roles: dict[str, str] = {}
    for role in value:
        if isinstance(role, dict):
            name = str(role.get("name") or f"Role {role.get('id', '')}").strip()
            role_id = role.get("id")
            key = str(role_id) if role_id is not None else name.casefold()
            if role_id is not None:
                name = f"{name} (`{role_id}`)"
        else:
            name = str(role).strip()
            key = name.casefold()
        if name:
            roles[key] = name
    return roles


def _format_changes(changes: Any) -> str:
    if not isinstance(changes, dict):
        return _format_value(changes)

    lines: list[str] = []
    for field, change in sorted(changes.items()):
        label = str(field).replace("_", " ").capitalize()
        if field == "roles" and isinstance(change, dict):
            before = _role_names(change.get("before", []))
            after = _role_names(change.get("after", []))
            added = sorted(
                (after[key] for key in after.keys() - before.keys()),
                key=str.casefold,
            )
            removed = sorted(
                (before[key] for key in before.keys() - after.keys()),
                key=str.casefold,
            )
            if added:
                lines.append(f"**Roles added:** {', '.join(added)}")
            if removed:
                lines.append(f"**Roles removed:** {', '.join(removed)}")
            continue
        if field == "permissions" and isinstance(change, dict):
            for permission, values in sorted(change.items()):
                if (
                    isinstance(values, dict)
                    and "before" in values
                    and "after" in values
                    and values["before"] != values["after"]
                ):
                    permission_label = str(permission).replace("_", " ").title()
                    lines.append(
                        f"**{permission_label}:** {_format_value(values['before'])} "
                        f"→ {_format_value(values['after'])}"
                    )
            continue
        if isinstance(change, dict) and "before" in change and "after" in change:
            if change["before"] == change["after"]:
                continue
            lines.append(
                f"**{label}:** {_format_value(change['before'])} "
                f"→ {_format_value(change['after'])}"
            )
            continue
        if field == "roles":
            role_names = _role_names(change)
            value = ", ".join(sorted(role_names.values(), key=str.casefold))
        else:
            value = _format_value(change)
        if value:
            lines.append(f"**{label}:** {value}")

    return "\n".join(lines) if lines else "No additional change details."


def _target_value(action: str, target_id: int | None, details: dict[str, Any]) -> str:
    target_name = details.get("target_name")
    if target_id is None:
        return str(target_name)[:150] if target_name else "Not specified"
    if action.startswith("channel_") or action.startswith("overwrite_"):
        mention = f"<#{target_id}>"
    elif action.startswith("member_") or action in _MEMBER_ACTIONS or action == "bot_add":
        mention = f"<@{target_id}>"
    elif action.startswith("role_"):
        mention = f"<@&{target_id}>"
    else:
        mention = f"`{target_id}`"

    lines = [mention]
    target_type = details.get("target_type")
    if target_type:
        lines.append(f"**Type:** {str(target_type)[:80]}")
    if target_name:
        lines.append(f"**Name:** {str(target_name)[:150]}")
    if details.get("target_username"):
        lines.append(f"**Username:** `{str(details['target_username'])[:100]}`")
    lines.append(f"**ID:** `{target_id}`")
    return "\n".join(lines)


def _format_event_time(created_at: datetime) -> tuple[datetime, str]:
    utc_time = (
        created_at.replace(tzinfo=timezone.utc)
        if created_at.tzinfo is None
        else created_at.astimezone(timezone.utc)
    )
    local_time = utc_time.astimezone()
    offset = local_time.strftime("%z")
    if len(offset) == 5:
        offset = f"{offset[:3]}:{offset[3:]}"
    zone_name = local_time.tzname() or "Host local time"
    display_time = (
        f"**UTC:** {utc_time.strftime('%Y-%m-%d %H:%M:%S')} UTC\n"
        f"**Host local:** {local_time.strftime('%Y-%m-%d %H:%M:%S')} "
        f"{zone_name} (UTC{offset})"
    )
    return utc_time, display_time


def audit_entry_embed(
    *,
    guild_id: int,
    audit_id: int,
    action: str,
    actor_id: int | None,
    target_id: int | None,
    reason: str | None,
    created_at: datetime,
    details: dict[str, Any],
    sensitive: bool,
) -> discord.Embed:
    event_time, display_time = _format_event_time(created_at)
    guild_name = str(details.get("guild_name") or "Unknown server")
    actor_name = details.get("actor_name")
    actor_username = details.get("actor_username")
    actor_value = f"<@{actor_id}>" if actor_id else "Unknown"
    if actor_name:
        actor_value += f"\n**Display name:** {str(actor_name)[:150]}"
    if actor_username and actor_username != actor_name:
        actor_value += f"\n**Username:** `{str(actor_username)[:100]}`"
    if actor_id:
        actor_value += f"\n**User ID:** `{actor_id}`"

    location_id = details.get("location_id")
    location_name = details.get("location_name")
    if location_id is not None:
        location_value = f"<#{location_id}>"
        if location_name:
            location_value += f"\n**Channel:** {str(location_name)[:150]}"
        location_value += f"\n**Channel ID:** `{location_id}`"
        category_name = details.get("location_category_name")
        category_id = details.get("location_category_id")
        if category_name:
            location_value += f"\n**Category:** {str(category_name)[:100]}"
        if category_id is not None:
            location_value += f"\n**Category ID:** `{category_id}`"
    else:
        location_value = "Server-wide (no channel context in the audit entry)"

    action_titles = {
        "ban": "Member Banned", "unban": "Member Unbanned",
        "kick": "Member Kicked", "member_role_update": "Member Roles Changed",
        "member_update": "Member Updated", "message_delete": "Message Deleted",
        "message_bulk_delete": "Messages Purged", "member_move": "Member Moved",
        "member_disconnect": "Member Disconnected",
    }
    embed = discord.Embed(
        title=action_titles.get(action, action.replace("_", " ").title())[:256],
        color=discord.Color.red() if sensitive else discord.Color.blurple(),
        description=(
            "Sensitive server action recorded by Discord."
            if sensitive
            else "Change recorded in the Discord audit log."
        ),
        timestamp=event_time,
    )
    embed.add_field(
        name="Server",
        value=f"**{guild_name[:150]}**\n**Server ID:** `{guild_id}`",
        inline=True,
    )
    embed.add_field(
        name="Performed by",
        value=actor_value,
        inline=True,
    )
    embed.add_field(
        name="Target",
        value=_target_value(action, target_id, details),
        inline=True,
    )
    embed.add_field(name="Location", value=location_value, inline=False)
    embed.add_field(name="Event time", value=display_time, inline=False)
    if reason and reason.startswith("Sentinel moderator_id="):
        moderator_value, _, reason = reason.partition(": ")
        moderator_id = moderator_value.removeprefix("Sentinel moderator_id=")
        if moderator_id.isdecimal():
            embed.add_field(
                name="Requested by", value=f"<@{moderator_id}> (`{moderator_id}`)", inline=True
            )
    if reason:
        embed.add_field(name="Reason", value=_truncate(reason, 1024), inline=False)

    changes = details.get("changes")
    if changes:
        embed.add_field(
            name="What changed",
            value=_truncate(_format_changes(changes), 1024),
            inline=False,
        )

    additional_context = details.get("additional_context")
    if isinstance(additional_context, dict) and additional_context:
        context_lines = [
            f"**{str(key).replace('_', ' ').title()}:** {_format_value(value)}"
            for key, value in sorted(additional_context.items())
        ]
        embed.add_field(
            name="Additional context",
            value=_truncate("\n".join(context_lines), 1024),
            inline=False,
        )

    privileged_gains = details.get("privileged_permissions_enabled")
    if privileged_gains:
        embed.add_field(
            name="Privileged permissions enabled",
            value=_truncate(", ".join(str(item) for item in privileged_gains), 1024),
            inline=False,
        )

    embed.set_footer(text=f"Sentinel Security Audit • Entry ID: {audit_id}")
    return embed
