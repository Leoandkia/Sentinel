from __future__ import annotations

import discord

from sentinel.ui_components import EmbedLayoutView, embed_layout


class _ConfirmationButton(discord.ui.Button):
    def __init__(self, confirmed: bool) -> None:
        super().__init__(
            label="Confirm" if confirmed else "Cancel",
            style=(
                discord.ButtonStyle.danger
                if confirmed
                else discord.ButtonStyle.secondary
            ),
        )
        self.confirmed_value = confirmed

    async def callback(self, interaction: discord.Interaction) -> None:
        if isinstance(self.view, ModerationConfirmationView):
            await self.view.handle_button(interaction, self)


class ModerationConfirmationView(EmbedLayoutView):
    def __init__(self, requester_id: int, embed: discord.Embed) -> None:
        self.requester_id = requester_id
        self.confirmed: bool | None = None
        buttons = [_ConfirmationButton(True), _ConfirmationButton(False)]
        super().__init__(embed, timeout=30, buttons=buttons)

    async def handle_button(
        self,
        interaction: discord.Interaction,
        button: _ConfirmationButton,
    ) -> None:
        if interaction.user.id != self.requester_id:
            await interaction.response.send_message(
                view=embed_layout(
                    discord.Embed(
                        title="Not authorized",
                        description="Only the moderator who started this action can confirm it.",
                        color=discord.Color.red(),
                    )
                ),
                ephemeral=True,
            )
            return
        self.confirmed = button.confirmed_value
        for child in self.walk_children():
            if isinstance(child, discord.ui.Button):
                child.disabled = True
        await interaction.response.defer()
        self.stop()
