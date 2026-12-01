from __future__ import annotations

import unittest

import discord

from sentinel.ui_components import EmbedLayoutView, embed_layout


class UIComponentsTests(unittest.TestCase):
    def test_embed_layout_serializes_as_components_v2_container(self) -> None:
        view = embed_layout(
            discord.Embed(title="Release notes", description="A new feature.")
        )

        container = view.to_components()[0]

        self.assertEqual(container["type"], 17)
        self.assertIn("# Release notes", container["components"][0]["content"])
        self.assertIn("A new feature.", container["components"][0]["content"])

    def test_embed_layout_places_buttons_in_action_row(self) -> None:
        view = EmbedLayoutView(
            discord.Embed(title="Confirm action"),
            buttons=[discord.ui.Button(label="Confirm")],
        )

        container = view.to_components()[0]

        self.assertEqual(container["components"][-2]["type"], 14)
        action_row = container["components"][-1]
        self.assertEqual(action_row["type"], 1)
        self.assertEqual(action_row["components"][0]["label"], "Confirm")


if __name__ == "__main__":
    unittest.main()
