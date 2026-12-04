from __future__ import annotations

from typing import TYPE_CHECKING

import discord
from discord import app_commands

from sentinel.security.authz import Level
from sentinel.ui_components import embed_layout

if TYPE_CHECKING:
    from sentinel.integrations.discord_bot import SentinelBot


def register_official_group(bot: SentinelBot) -> None:
    """Owner-only control of the Sentinel Official team. Every change is audited."""
    group = app_commands.Group(
        name="sentinel-official", description="Manage the Sentinel Official trusted team (bot owner only)",
        guild_only=True,
    )

    async def reply(interaction: discord.Interaction, title: str, text: str, ok: bool = True) -> None:
        embed = discord.Embed(title=title, description=text[:3800], color=discord.Color.gold() if ok else discord.Color.red())
        await interaction.response.send_message(view=embed_layout(embed), ephemeral=True)

    async def owner_only(interaction: discord.Interaction) -> bool:
        if await bot.authz.level_of(interaction.user.id) is not Level.OWNER:
            await reply(interaction, "Not authorized", "Only the bot owner can manage Sentinel Officials.", False)
            return False
        if not bot.authz.official_enabled:
            await reply(interaction, "Not configured", "Set SENTINEL_OFFICIAL_GUILD_ID to enable Sentinel Official.", False)
            return False
        return True

    @group.command(name="approve", description="Approve a member as a Sentinel Official and give them the role")
    async def approve(interaction: discord.Interaction, member: discord.Member) -> None:
        if not await owner_only(interaction):
            return
        guild = bot.authz._guild()
        role = bot.authz.official_role(guild) if guild else None
        target = guild.get_member(member.id) if guild else None
        if role is None or target is None:
            await reply(interaction, "Not possible", "The member must be in the authorized server and the role must exist.", False)
            return
        if not await bot.authz.approve(member.id, interaction.user.id, "approved with /sentinel-official"):
            await reply(interaction, "Team is full", f"At most {bot.authz.max_officials} Sentinel Officials are allowed.", False)
            return
        try:
            await target.add_roles(role, reason=f"Approved by {interaction.user.id}")
        except discord.HTTPException:
            await reply(interaction, "Approved, role not added", "Approved, but I could not add the role. Add it manually.", False)
            return
        await reply(interaction, "Sentinel Official", f"{member.mention} is now a Sentinel Official.")

    @group.command(name="revoke", description="Revoke a Sentinel Official and remove the role")
    async def revoke(interaction: discord.Interaction, member: discord.User) -> None:
        if not await owner_only(interaction):
            return
        if member.id in bot.authz.owner_ids:
            await reply(interaction, "Protected", "The bot owner's access cannot be revoked.", False)
            return
        await bot.authz.revoke(member.id, interaction.user.id, "revoked with /sentinel-official")
        guild = bot.authz._guild()
        role = bot.authz.official_role(guild) if guild else None
        target = guild.get_member(member.id) if guild else None
        if role and target:
            try:
                await target.remove_roles(role, reason=f"Revoked by {interaction.user.id}")
            except discord.HTTPException:
                pass
        await reply(interaction, "Sentinel Official", f"Access for <@{member.id}> revoked.")

    @group.command(name="list", description="List the Sentinel Official team and recent changes")
    async def list_team(interaction: discord.Interaction) -> None:
        if not await owner_only(interaction):
            return
        roster = [r for r in await bot.authz.roster() if r["approved"] and r["active"]]
        recent = await bot.authz.audit_entries(8)
        lines = [f"<@{r['user_id']}> · since {r['first_seen'][:10]}" for r in roster] or ["No officials."]
        lines.append(f"\nTeam size {len(roster)} of {bot.authz.max_officials}.\n**Recent changes**")
        lines += [f"{e['at'][:16]} · {e['action']} · <@{e['target_id']}>" for e in recent if e["target_id"]]
        await reply(interaction, "Sentinel Officials", "\n".join(lines))

    bot.tree.add_command(group)
