from __future__ import annotations

import logging
import secrets
import sqlite3
from typing import TYPE_CHECKING

import discord
from discord import app_commands

from sentinel.security.authz import manages_guild
from sentinel.logging.discord_logs import send_configured_log
from sentinel.ui_components import EmbedLayoutView

if TYPE_CHECKING:
    from sentinel.integrations.discord_bot import SentinelBot

logger = logging.getLogger(__name__)


async def _respond(interaction: discord.Interaction, message: str) -> None:
    if interaction.response.is_done():
        await interaction.followup.send(message, ephemeral=True)
    else:
        await interaction.response.send_message(message, ephemeral=True)


async def _assign_verified_role(
    interaction: discord.Interaction,
    guild: discord.Guild,
    member: discord.Member,
    role_id: int,
    bot: SentinelBot,
) -> None:
    role = guild.get_role(role_id)
    bot_member = guild.me
    if role is None or role.is_default() or bot_member is None:
        await _respond(
            interaction,
            "Verification is not configured correctly. Please contact a server moderator.",
        )
        await _log_verification(bot, guild, member, "Verification Failed", "Verification role is unavailable.")
        return
    if (
        not bot_member.guild_permissions.manage_roles
        or role >= bot_member.top_role
    ):
        await _respond(
            interaction,
            "Sentinel cannot assign the verification role. Please contact a server moderator.",
        )
        await _log_verification(bot, guild, member, "Verification Failed", "Sentinel cannot assign the verification role.")
        return
    if role in member.roles:
        await _respond(interaction, "You are already verified.")
        await _log_verification(bot, guild, member, "Verification Complete", "Member already had the verification role.")
        return
    try:
        await member.add_roles(role, reason="Sentinel member verification")
    except discord.HTTPException:
        logger.exception(
            "Could not assign verification role guild_id=%s member_id=%s role_id=%s",
            guild.id,
            member.id,
            role.id,
        )
        await _respond(
            interaction,
            "Sentinel could not assign your role. Please contact a server moderator.",
        )
        await _log_verification(bot, guild, member, "Verification Failed", "Role assignment failed.")
        return
    await _respond(interaction, "Verification complete. Your member role was assigned.")
    await _log_verification(bot, guild, member, "Verification Complete", "Verification role assigned.")


async def _log_verification(
    bot: SentinelBot, guild: discord.Guild, member: discord.Member, title: str, details: str
) -> None:
    embed = discord.Embed(title=title, description=f"User: {member.mention}\nDetails: {details}")
    await send_configured_log(guild, bot.database, embed, category="audit")


class MathVerificationModal(discord.ui.Modal):
    def __init__(
        self,
        bot: SentinelBot,
        guild_id: int,
        role_id: int,
        expected_answer: int,
        question: str,
    ) -> None:
        super().__init__(title=f"Verification: {question}", timeout=300)
        self.bot = bot
        self.guild_id = guild_id
        self.role_id = role_id
        self.expected_answer = expected_answer
        self.answer = discord.ui.TextInput(
            label="Enter the answer",
            placeholder="Numbers only",
            max_length=3,
            required=True,
        )
        self.add_item(self.answer)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        member = interaction.user
        if (
            guild is None
            or guild.id != self.guild_id
            or not isinstance(member, discord.Member)
        ):
            await _respond(interaction, "This verification request is no longer valid.")
            return
        try:
            config = await self.bot.database.get_verification_config(guild.id)
        except sqlite3.Error:
            logger.exception(
                "Could not read verification config guild_id=%s", guild.id
            )
            await _respond(
                interaction,
                "Verification is temporarily unavailable. Please try again later.",
            )
            return
        if (
            config is None
            or config["mode"] != "math"
            or config["role_id"] != self.role_id
        ):
            await _respond(
                interaction,
                "Verification settings changed. Please start again from the verification button.",
            )
            await _log_verification(self.bot, guild, member, "Verification Failed", "Verification settings changed.")
            return
        answer = self.answer.value.strip()
        if not answer.isdecimal() or int(answer) != self.expected_answer:
            await _respond(
                interaction,
                "That answer was not correct. Please try again from the verification button.",
            )
            await _log_verification(self.bot, guild, member, "Verification Failed", "Incorrect answer.")
            return
        await _assign_verified_role(
            interaction, guild, member, self.role_id, self.bot
        )


class _VerificationButton(discord.ui.Button):
    def __init__(self, bot: SentinelBot) -> None:
        super().__init__(
            label="Verify",
            style=discord.ButtonStyle.success,
            custom_id="sentinel:member-verification",
        )
        self.bot = bot

    async def callback(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        member = interaction.user
        if guild is None or not isinstance(member, discord.Member):
            await _respond(interaction, "Use this button inside the server.")
            return
        try:
            config = await self.bot.database.get_verification_config(guild.id)
        except sqlite3.Error:
            logger.exception(
                "Could not read verification config guild_id=%s", guild.id
            )
            await _respond(
                interaction,
                "Verification is temporarily unavailable. Please try again later.",
            )
            return
        if config is None:
            await _respond(
                interaction,
                "Member verification is not configured. Please contact a server moderator.",
            )
            await _log_verification(self.bot, guild, member, "Verification Failed", "Verification is not configured.")
            return
        if config["mode"] == "math":
            first = secrets.randbelow(9) + 2
            second = secrets.randbelow(9) + 2
            modal = MathVerificationModal(
                self.bot,
                guild.id,
                int(config["role_id"]),
                first * second,
                f"{first} × {second}",
            )
            await interaction.response.send_modal(modal)
            return
        await _assign_verified_role(
            interaction,
            guild,
            member,
            int(config["role_id"]),
            self.bot,
        )


class VerificationView(EmbedLayoutView):
    def __init__(
        self, bot: SentinelBot, embed: discord.Embed | None = None
    ) -> None:
        self.bot = bot
        super().__init__(
            embed
            or discord.Embed(
                title="New member verification",
                description="Press **Verify** to receive the member role.",
                color=discord.Color.blurple(),
            ),
            timeout=None,
            buttons=[_VerificationButton(bot)],
        )


def register_verification_commands(bot: SentinelBot) -> None:
    group = app_commands.Group(
        name="sentinel-verify",
        description="Configure new-member verification",
    )

    @group.command(name="setup", description="Configure a member verification panel")
    @app_commands.describe(
        channel="Text channel where members will verify",
        role="Role to assign after verification",
        mode="Button acknowledgment or a basic math challenge",
    )
    @app_commands.choices(
        mode=[
            app_commands.Choice(name="Verify button", value="button"),
            app_commands.Choice(name="Basic math challenge", value="math"),
        ]
    )
    async def setup(
        interaction: discord.Interaction,
        channel: discord.TextChannel,
        role: discord.Role,
        mode: app_commands.Choice[str],
    ) -> None:
        guild = interaction.guild
        member = interaction.user
        if guild is None or not isinstance(member, discord.Member):
            await _respond(interaction, "Run this command inside a server.")
            return
        if not await manages_guild(member):
            await _respond(interaction, "Manage Server permission is required.")
            return
        bot_member = guild.me
        if role.is_default() or role.managed:
            await _respond(
                interaction,
                "Choose a regular, non-managed member role.",
            )
            return
        if (
            bot_member is None
            or not bot_member.guild_permissions.manage_roles
            or role >= bot_member.top_role
        ):
            await _respond(
                interaction,
                "Sentinel needs Manage Roles, and its highest role must be above the verification role.",
            )
            return
        channel_permissions = channel.permissions_for(bot_member)
        if not (
            channel_permissions.view_channel
            and channel_permissions.send_messages
        ):
            await _respond(
                interaction,
                "Sentinel needs View Channel and Send Messages in that channel.",
            )
            return

        try:
            previous = await bot.database.get_verification_config(guild.id)
        except sqlite3.Error:
            logger.exception(
                "Could not read verification config guild_id=%s", guild.id
            )
            await _respond(interaction, "Could not read the current verification setup.")
            return

        await interaction.response.defer(ephemeral=True, thinking=True)
        embed = discord.Embed(
            title="New member verification",
            description=(
                "Press **Verify** and follow the prompt to receive the member role."
                if mode.value == "math"
                else "Press **Verify** to receive the member role."
            ),
            color=discord.Color.blurple(),
        )
        embed.set_footer(text="If you need help, contact a server moderator.")
        try:
            panel = await channel.send(view=VerificationView(bot, embed))
        except discord.HTTPException:
            logger.exception(
                "Could not publish verification panel guild_id=%s channel_id=%s",
                guild.id,
                channel.id,
            )
            await _respond(
                interaction,
                "Sentinel could not publish the verification panel. Check its channel permissions and try again.",
            )
            return

        try:
            await bot.database.set_verification_config(
                guild.id, channel.id, role.id, mode.value, panel.id
            )
        except sqlite3.Error:
            logger.exception(
                "Could not save verification config guild_id=%s", guild.id
            )
            try:
                await panel.delete()
            except discord.HTTPException:
                logger.exception(
                    "Could not remove unpublished verification panel "
                    "guild_id=%s message_id=%s",
                    guild.id,
                    panel.id,
                )
            await _respond(
                interaction,
                "The panel was not activated because Sentinel could not save its configuration.",
            )
            return

        if previous is not None:
            old_channel = guild.get_channel(int(previous["channel_id"]))
            if isinstance(old_channel, discord.TextChannel):
                try:
                    old_panel = await old_channel.fetch_message(
                        int(previous["message_id"])
                    )
                    await old_panel.edit(view=None)
                except discord.HTTPException:
                    logger.warning(
                        "Could not disable previous verification panel "
                        "guild_id=%s message_id=%s",
                        guild.id,
                        previous["message_id"],
                        exc_info=True,
                    )
        await _respond(
            interaction,
            f"Verification panel published in {channel.mention}. "
            f"Mode: **{mode.name}**. Role: {role.mention}.",
        )

    @group.command(name="disable", description="Disable member verification")
    async def disable(interaction: discord.Interaction) -> None:
        guild = interaction.guild
        member = interaction.user
        if guild is None or not isinstance(member, discord.Member):
            await _respond(interaction, "Run this command inside a server.")
            return
        if not await manages_guild(member):
            await _respond(interaction, "Manage Server permission is required.")
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        try:
            config = await bot.database.get_verification_config(guild.id)
            if config is None:
                await _respond(interaction, "Member verification is not configured.")
                return
            await bot.database.clear_verification_config(guild.id)
        except sqlite3.Error:
            logger.exception(
                "Could not disable verification config guild_id=%s", guild.id
            )
            await _respond(interaction, "Could not disable member verification.")
            return

        channel = guild.get_channel(int(config["channel_id"]))
        panel_disabled = True
        if isinstance(channel, discord.TextChannel):
            try:
                panel = await channel.fetch_message(int(config["message_id"]))
                await panel.edit(view=None)
            except discord.HTTPException:
                panel_disabled = False
                logger.warning(
                    "Could not disable verification panel guild_id=%s message_id=%s",
                    guild.id,
                    config["message_id"],
                    exc_info=True,
                )
        message = (
            "Member verification is disabled."
            if panel_disabled
            else "Member verification is disabled, but Sentinel could not update the old panel. Its button will no longer grant roles."
        )
        await _respond(interaction, message)

    bot.tree.add_command(group)
