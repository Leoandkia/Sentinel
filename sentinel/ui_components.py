from __future__ import annotations

from collections.abc import Sequence

import discord

_TEXT_DISPLAY_LIMIT = 3800


def _chunks(value: str) -> list[str]:
    chunks: list[str] = []
    remaining = value
    while len(remaining) > _TEXT_DISPLAY_LIMIT:
        split_at = remaining.rfind("\n", 0, _TEXT_DISPLAY_LIMIT)
        if split_at <= 0:
            split_at = _TEXT_DISPLAY_LIMIT
        chunks.append(remaining[:split_at].strip())
        remaining = remaining[split_at:].strip()
    if remaining:
        chunks.append(remaining)
    return chunks


class EmbedLayoutView(discord.ui.LayoutView):
    def __init__(
        self,
        embed: discord.Embed,
        *,
        timeout: float | None = None,
        buttons: Sequence[discord.ui.Button] = (),
    ) -> None:
        super().__init__(timeout=timeout)
        container = discord.ui.Container(
            accent_color=embed.color.value if embed.color else None
        )
        content: list[str] = []
        if embed.author.name:
            content.append(f"**{embed.author.name}**")
        if embed.title:
            content.append(f"# {embed.title}")
        if embed.description:
            content.append(embed.description)
        for field in embed.fields:
            content.append(f"### {field.name}\n{field.value}")
        if embed.timestamp is not None:
            content.append(
                f"-# <t:{int(embed.timestamp.timestamp())}:F>"
            )
        if embed.footer.text:
            content.append(f"-# {embed.footer.text}")

        text = "\n\n---\n\n".join(content) or "-# Sentinel"
        for chunk in _chunks(text):
            container.add_item(discord.ui.TextDisplay(chunk))
        if buttons:
            container.add_item(discord.ui.Separator())
            container.add_item(discord.ui.ActionRow(*buttons))
        self.add_item(container)


def embed_layout(
    embed: discord.Embed, *, timeout: float | None = None
) -> EmbedLayoutView:
    return EmbedLayoutView(embed, timeout=timeout)
