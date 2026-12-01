from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import discord

from sentinel.integrations.setup_commands import (
    LOG_ROUTES,
    SetupConfirmationView,
    _execute_setup,
    _private_overwrites,
)


class FakeRole:
    def __init__(
        self,
        role_id: int,
        *,
        administrator: bool = False,
        manage_guild: bool = False,
        default: bool = False,
    ) -> None:
        self.id = role_id
        self.permissions = SimpleNamespace(
            administrator=administrator, manage_guild=manage_guild
        )
        self._default = default

    def is_default(self) -> bool:
        return self._default


class FakeMember:
    def __init__(self, member_id: int) -> None:
        self.id = member_id


class SetupCommandTests(unittest.IsolatedAsyncioTestCase):
    async def test_private_overwrites_restrict_new_channel_access(self) -> None:
        everyone = FakeRole(1, default=True)
        admin = FakeRole(2, administrator=True)
        staff_role = FakeRole(3)
        bot_member = FakeMember(10)
        staff_member = FakeMember(11)
        guild = SimpleNamespace(
            default_role=everyone,
            roles=[everyone, admin, staff_role],
            get_role=Mock(return_value=staff_role),
            get_member=Mock(return_value=staff_member),
        )

        overwrites, missing_users = _private_overwrites(
            guild, bot_member, [11], [3]
        )

        self.assertFalse(overwrites[everyone].view_channel)
        self.assertTrue(overwrites[admin].view_channel)
        self.assertTrue(overwrites[staff_role].view_channel)
        self.assertTrue(overwrites[staff_member].view_channel)
        self.assertTrue(overwrites[bot_member].send_messages)
        self.assertEqual(missing_users, [])

    async def test_setup_creates_missing_routes_and_persists_each(self) -> None:
        class FakeCategory:
            def __init__(self, category_id: int, name: str) -> None:
                self.id = category_id
                self.name = name

        class FakeChannel:
            def __init__(
                self, channel_id: int, name: str, category_id: int
            ) -> None:
                self.id = channel_id
                self.name = name
                self.category_id = category_id
                self.position = channel_id
                self.mention = f"<#{channel_id}>"

        class FakeGuild:
            id = 50

            def __init__(self) -> None:
                self.categories: list[FakeCategory] = []
                self.text_channels: list[FakeChannel] = []
                self.roles = [FakeRole(1, default=True)]
                self.default_role = self.roles[0]
                self.me = FakeMember(99)
                self.created_category: FakeCategory | None = None
                self.members: dict[int, FakeMember] = {}

            def get_role(self, role_id: int) -> FakeRole | None:
                return next((role for role in self.roles if role.id == role_id), None)

            def get_member(self, member_id: int) -> FakeMember | None:
                return self.members.get(member_id)

            async def create_category(self, name: str, **kwargs: object) -> FakeCategory:
                self.created_category = FakeCategory(100, name)
                self.category_overwrites = kwargs.get("overwrites")
                self.categories.append(self.created_category)
                return self.created_category

            async def create_text_channel(
                self, name: str, **kwargs: object
            ) -> FakeChannel:
                category = kwargs["category"]
                channel = FakeChannel(
                    200 + len(self.text_channels), name, category.id
                )
                self.text_channels.append(channel)
                return channel

        guild = FakeGuild()
        database = SimpleNamespace(
            list_staff_access=AsyncMock(return_value=([], [])),
            set_category_log_channel=AsyncMock(),
        )

        outcomes = await _execute_setup(SimpleNamespace(database=database), guild)

        self.assertEqual(len(guild.text_channels), len(LOG_ROUTES))
        self.assertIsNotNone(guild.created_category)
        self.assertEqual(database.set_category_log_channel.await_count, len(LOG_ROUTES))
        self.assertTrue(all(outcome.startswith("Created ") for outcome in outcomes[:-1]))
        self.assertTrue(
            guild.category_overwrites[guild.default_role].view_channel is False
        )

    async def test_cancel_button_marks_setup_as_cancelled(self) -> None:
        view = SetupConfirmationView(
            owner_id=10, embed=discord.Embed(title="Setup preview")
        )
        cancel_button = next(
            button
            for button in view.walk_children()
            if isinstance(button, discord.ui.Button) and button.label == "Cancel"
        )
        interaction = SimpleNamespace(
            user=SimpleNamespace(id=10),
            response=SimpleNamespace(defer=AsyncMock()),
        )

        await cancel_button.callback(interaction)

        self.assertFalse(view.confirmed)
        interaction.response.defer.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
