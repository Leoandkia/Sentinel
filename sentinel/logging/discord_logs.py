from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

import discord

from sentinel.database.manager import Database
from sentinel.ui_components import embed_layout

logger = logging.getLogger(__name__)

_MEMBER_ACTIONS = {
    "ban",
    "kick",
    "member_prune",
    "member_role_update",
    "member_update",
    "unban",
}


async def send_configured_log(
    guild: discord.Guild,
    database: Database,
    embed: discord.Embed,
    category: str = "audit",
) -> None:
    channel_id = await database.get_category_log_channel(guild.id, category)
    if channel_id is None:
        channel_id = await database.get_log_channel(guild.id)
    if channel_id is None:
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
        await channel.send(
            view=embed_layout(embed), allowed_mentions=discord.AllowedMentions.none()
        )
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

    embed = discord.Embed(
        title=f"Audit Event · {action.replace('_', ' ').title()}"[:256],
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
        embed.add_field(name="Reason", value=reason[:1024], inline=False)

    changes = details.get("changes")
    if changes:
        embed.add_field(
            name="What changed",
            value=_format_changes(changes)[:1024],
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
            value="\n".join(context_lines)[:1024],
            inline=False,
        )

    privileged_gains = details.get("privileged_permissions_enabled")
    if privileged_gains:
        embed.add_field(
            name="Privileged permissions enabled",
            value=", ".join(str(item) for item in privileged_gains)[:1024],
            inline=False,
        )

    embed.set_footer(text=f"Sentinel Security Audit • Entry ID: {audit_id}")
    return embed
