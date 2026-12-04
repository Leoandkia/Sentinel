from __future__ import annotations

from typing import TYPE_CHECKING, Any

import discord
from discord import app_commands

from sentinel.intelligence.service import Lookup, parse_user_id
from sentinel.intelligence.store import CATEGORIES, VERIFICATION_STATUSES
from sentinel.security.auth import is_staff
from sentinel.ui_components import embed_layout

if TYPE_CHECKING:
    from sentinel.integrations.discord_bot import SentinelBot

GOLD = discord.Color.from_str("#d4af37")
_CATEGORY_CHOICES = [app_commands.Choice(name=label, value=key) for key, label in CATEGORIES.items()]
_STATUS_CHOICES = [
    app_commands.Choice(name=label, value=key)
    for key, label in VERIFICATION_STATUSES.items()
    if key != "expired"
]


def _embed(title: str, description: str = "", color: discord.Color = GOLD) -> discord.Embed:
    result = discord.Embed(
        title=title[:256], description=description[:3800] or None, color=color,
        timestamp=discord.utils.utcnow(),
    )
    result.set_footer(text="Sentinel Global Intelligence")
    return result


async def _reply(interaction: discord.Interaction, title: str, description: str = "", ok: bool = True) -> None:
    color = GOLD if ok else discord.Color.red()
    await interaction.response.send_message(view=embed_layout(_embed(title, description, color)), ephemeral=True)


def _report_line(report: dict[str, Any]) -> str:
    status = VERIFICATION_STATUSES.get(report["verification_status"], report["verification_status"])
    flag = " · BLACKLISTED" if report.get("blacklist_status") == "active" else ""
    return (
        f"**#{report['id']}** {CATEGORIES.get(report['category'], report['category'])} · {status}{flag}\n"
        f"{report['summary'][:160]}\n-# Reported by {report.get('reporter_display', 'a community')} · "
        f"{report['created_at'][:10]}"
    )


def format_lookup(found: Lookup) -> str:
    identity = found.identity
    lines = [f"**User ID:** `{found.user_id}`"]
    if identity is None:
        lines.append("Discord reports no account with this ID.")
    else:
        if identity.get("name"):
            kind = " (bot)" if identity.get("bot") else ""
            lines.append(f"**Account:** {discord.utils.escape_markdown(identity['name'])}{kind}")
        lines.append(f"**Created:** <t:{int(identity['created_at'].timestamp())}:R>")
    if found.blacklist:
        lines.append("\n**Blacklisted**\n" + "\n".join(_report_line(r) for r in found.blacklist[:3]))
    lines.append(f"\n**Verified reports ({len(found.verified)})**")
    lines.extend(_report_line(r) for r in found.verified[:5])
    lines.append(f"\n**Unverified reports ({len(found.unverified)})** — not reviewed by staff, treat with caution")
    lines.extend(_report_line(r) for r in found.unverified[:5])
    if found.servers is not None:
        lines.append(f"\n**Servers Sentinel shares with this account ({len(found.servers)})**")
        lines.extend(f"{discord.utils.escape_markdown(s['name'])} (`{s['id']}`)" for s in found.servers[:25])
        if len(found.servers) > 25:
            lines.append(f"…and {len(found.servers) - 25} more (see the dashboard)")
        if not found.servers:
            lines.append("None.")
    if not (found.verified or found.unverified or found.blacklist):
        lines.append("\nNo reports on record.")
    return "\n".join(lines)


def register_intel_group(bot: SentinelBot) -> None:
    group = app_commands.Group(
        name="intel",
        description="Global Intelligence: shared reports about harmful accounts",
        guild_only=True,
    )
    blacklist = app_commands.Group(name="blacklist", description="Blacklist records", parent=group)

    async def context(interaction: discord.Interaction, staff_only: bool = False) -> tuple[bool, bool] | None:
        """Returns (is_sentinel_staff, ok). Replies and returns None when refused."""
        service = getattr(bot, "intel_service", None)
        member = interaction.user
        if service is None or not service.enabled:
            await _reply(interaction, "Unavailable", "Global Intelligence is not available right now.", False)
            return None
        if interaction.guild is None or not isinstance(member, discord.Member):
            await _reply(interaction, "Server only", "Use this command inside a server.", False)
            return None
        # Sentinel-wide authority (owner, Sentinel Official, portal staff with server management)
        # decides global actions. A server's own local staff list never does.
        staff = await bot.authz.is_sentinel_staff(member.id, member)
        if staff_only:
            allowed = staff
            who = "Sentinel staff"
        else:
            allowed = (
                staff
                or member.guild_permissions.manage_guild
                or await is_staff(member, bot.settings, bot.database)
            )
            who = "Sentinel staff or members with Manage Server"
        if not allowed:
            await _reply(interaction, "Not authorized", f"This command is limited to {who}.", False)
            return None
        return staff, True

    @group.command(name="register", description="Join Global Intelligence with this community")
    @app_commands.describe(
        share_name="Show this server's name on its reports (default yes)",
        share_reports="Let other communities see this server's reports (default yes)",
    )
    async def register(
        interaction: discord.Interaction, share_name: bool = True, share_reports: bool = True
    ) -> None:
        if await context(interaction) is None:
            return
        guild, service = interaction.guild, bot.intel_service
        result = await service.register_community(guild.id, guild.name, interaction.user.id)
        if result.ok:
            await service.set_sharing(guild.id, interaction.user.id, share_name, share_reports)
        await _reply(interaction, "Register", result.message, result.ok)

    @group.command(name="lookup", description="Look up an account by Discord user ID")
    @app_commands.describe(user_id="The Discord user ID (or mention)")
    async def lookup(interaction: discord.Interaction, user_id: str) -> None:
        checked = await context(interaction)
        if checked is None:
            return
        target = parse_user_id(user_id)
        if target is None:
            await _reply(interaction, "Invalid ID", "Enter a numeric Discord user ID.", False)
            return
        await interaction.response.defer(ephemeral=True)
        result = await bot.intel_service.lookup(target, interaction.user.id, interaction.guild.id, checked[0])
        title, body = ("Intelligence lookup", format_lookup(result.data)) if result.ok else ("Lookup failed", result.message)
        await interaction.followup.send(view=embed_layout(_embed(title, body, GOLD if result.ok else discord.Color.red())), ephemeral=True)

    @group.command(name="report", description="Report an account to Global Intelligence")
    @app_commands.describe(user_id="The Discord user ID", category="What happened", summary="Short factual summary", evidence="Links or message IDs (kept private)")
    @app_commands.choices(category=_CATEGORY_CHOICES)
    async def report(
        interaction: discord.Interaction, user_id: str, category: app_commands.Choice[str],
        summary: app_commands.Range[str, 5, 500], evidence: app_commands.Range[str, 0, 1000] = "",
    ) -> None:
        if await context(interaction) is None:
            return
        target = parse_user_id(user_id)
        if target is None:
            await _reply(interaction, "Invalid ID", "Enter a numeric Discord user ID.", False)
            return
        result = await bot.intel_service.submit_report(
            interaction.guild.id, interaction.user.id, target, category.value, summary, evidence
        )
        await _reply(interaction, "Report", result.message, result.ok)

    @group.command(name="history", description="Show the report history for an account")
    async def history(interaction: discord.Interaction, user_id: str) -> None:
        checked = await context(interaction)
        if checked is None:
            return
        target = parse_user_id(user_id)
        if target is None:
            await _reply(interaction, "Invalid ID", "Enter a numeric Discord user ID.", False)
            return
        reports = await bot.intel_service.history(target, interaction.guild.id, checked[0])
        body = "\n\n".join(_report_line(r) for r in reports[:10]) or "No reports on record."
        await _reply(interaction, f"History for {target}", body)

    @blacklist.command(name="view", description="List active blacklist records")
    async def blacklist_view(interaction: discord.Interaction) -> None:
        if await context(interaction) is None:
            return
        service = bot.intel_service
        records = [
            shown for r in await service.blacklist(25)
            if (shown := service.present(r, interaction.guild.id, False)) is not None
        ]
        body = "\n\n".join(f"`{r['target_user_id']}`\n{_report_line(r)}" for r in records[:10]) or "No active blacklist records."
        await _reply(interaction, "Blacklist", body)

    @blacklist.command(name="add", description="Blacklist an account (Sentinel staff)")
    @app_commands.choices(category=_CATEGORY_CHOICES)
    async def blacklist_add(
        interaction: discord.Interaction, user_id: str, category: app_commands.Choice[str],
        reason: app_commands.Range[str, 5, 500],
    ) -> None:
        if await context(interaction, staff_only=True) is None:
            return
        target = parse_user_id(user_id)
        if target is None:
            await _reply(interaction, "Invalid ID", "Enter a numeric Discord user ID.", False)
            return
        result = await bot.intel_service.blacklist_add(target, category.value, reason, interaction.user.id, staff=True)
        await _reply(interaction, "Blacklist", result.message, result.ok)

    @blacklist.command(name="lift", description="Lift a blacklist record (Sentinel staff)")
    async def blacklist_lift(interaction: discord.Interaction, user_id: str, note: str = "") -> None:
        if await context(interaction, staff_only=True) is None:
            return
        target = parse_user_id(user_id)
        if target is None:
            await _reply(interaction, "Invalid ID", "Enter a numeric Discord user ID.", False)
            return
        result = await bot.intel_service.blacklist_lift(target, interaction.user.id, note, staff=True)
        await _reply(interaction, "Blacklist", result.message, result.ok)

    @group.command(name="remove", description="Withdraw a report your community submitted")
    async def remove(interaction: discord.Interaction, report_id: int) -> None:
        checked = await context(interaction)
        if checked is None:
            return
        result = await bot.intel_service.withdraw(report_id, interaction.user.id, interaction.guild.id, staff=checked[0])
        await _reply(interaction, "Withdraw report", result.message, result.ok)

    @group.command(name="appeal", description="Appeal a report that names you")
    @app_commands.describe(report_id="The report number", statement="Why the report is wrong")
    async def appeal(
        interaction: discord.Interaction, report_id: int, statement: app_commands.Range[str, 5, 1000]
    ) -> None:
        service = getattr(bot, "intel_service", None)
        if service is None or not service.enabled:
            await _reply(interaction, "Unavailable", "Global Intelligence is not available right now.", False)
            return
        result = await service.appeal(report_id, interaction.user.id, statement)
        await _reply(interaction, "Appeal", result.message, result.ok)

    @group.command(name="appeal-resolve", description="Approve or deny an appeal (Sentinel staff)")
    async def appeal_resolve(
        interaction: discord.Interaction, appeal_id: int, approve: bool, note: str = ""
    ) -> None:
        if await context(interaction, staff_only=True) is None:
            return
        result = await bot.intel_service.resolve_appeal(appeal_id, approve, interaction.user.id, note, staff=True)
        await _reply(interaction, "Appeal", result.message, result.ok)

    @group.command(name="verify", description="Set a report's verification status (Sentinel staff)")
    @app_commands.choices(status=_STATUS_CHOICES)
    async def verify(
        interaction: discord.Interaction, report_id: int, status: app_commands.Choice[str], note: str = ""
    ) -> None:
        if await context(interaction, staff_only=True) is None:
            return
        result = await bot.intel_service.verify(report_id, status.value, interaction.user.id, note, staff=True)
        await _reply(interaction, "Verify", result.message, result.ok)

    @group.command(name="servers", description="List participating communities")
    async def servers(interaction: discord.Interaction) -> None:
        checked = await context(interaction)
        if checked is None:
            return
        rows = await bot.intel_service.communities()
        lines = [
            f"{'**' + r['guild_name'] + '**' if (checked[0] or r['share_guild_name']) else '_Anonymous community_'}"
            f" · joined {r['registered_at'][:10]}"
            for r in rows[:40]
        ]
        await _reply(interaction, f"Participating communities ({len(rows)})", "\n".join(lines) or "None yet.")

    @group.command(name="alerts", description="Alert this server when a member with verified reports joins")
    @app_commands.describe(enabled="Turn join alerts on or off")
    async def alerts(interaction: discord.Interaction, enabled: bool) -> None:
        if await context(interaction) is None:
            return
        result = await bot.intel_service.set_sharing(interaction.guild.id, interaction.user.id, alerts_enabled=enabled)
        suffix = f" Join alerts are now {'on' if enabled else 'off'}." if result.ok else ""
        await _reply(interaction, "Alerts", result.message + suffix, result.ok)

    bot.tree.add_command(group)
