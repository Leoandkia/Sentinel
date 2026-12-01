from __future__ import annotations

import discord

from sentinel.database.manager import Database
from sentinel.logging.discord_logs import send_configured_log


async def format_incident_report(database: Database, guild_id: int, limit: int = 10) -> str:
    incidents = await database.recent_incidents(guild_id, limit)
    if not incidents:
        return "No incidents have been recorded for this server."

    lines = ["Recent security incidents:"]
    for incident in incidents:
        lines.append(
            f"#{incident['id']} [{incident['severity'].upper()}] "
            f"{incident['title']} — {incident['created_at']}"
        )
        lines.append(str(incident["details"]).replace("\n", " ")[:300])
    return "\n".join(lines)


async def record_incident(
    database: Database,
    guild: discord.Guild,
    severity: str,
    title: str,
    details: str,
    actor_id: int | None = None,
) -> int:
    incident_id = await database.create_incident(
        guild.id, severity, title, details, actor_id
    )
    color = discord.Color.red() if severity == "high" else discord.Color.orange()
    embed = discord.Embed(
        title=f"Incident #{incident_id}: {title}"[:256],
        description=details[:4000],
        color=color,
        timestamp=discord.utils.utcnow(),
    )
    embed.add_field(name="Severity", value=severity.upper(), inline=True)
    if actor_id is not None:
        embed.add_field(
            name="Related member", value=f"<@{actor_id}> (`{actor_id}`)", inline=True
        )
    embed.set_footer(text="Sentinel Incident Report")
    await send_configured_log(guild, database, embed, category="incident_response")
    return incident_id
