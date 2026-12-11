from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import discord

from sentinel.integrations.verification import (
    VerificationView,
    _assign_verified_role,
)


class _Role:
    id = 30
    mention = "<@&30>"

    def is_default(self) -> bool:
        return False

    def __ge__(self, _other: object) -> bool:
        del _other
        return False


class VerificationTests(unittest.IsolatedAsyncioTestCase):
    async def test_successful_verification_assigns_role(self) -> None:
        role = _Role()
        member = SimpleNamespace(
            id=20,
            roles=[],
            add_roles=AsyncMock(),
        )
        guild = SimpleNamespace(
            id=10,
            me=SimpleNamespace(
                guild_permissions=SimpleNamespace(manage_roles=True),
                top_role=object(),
            ),
            get_role=Mock(return_value=role),
        )
        interaction = SimpleNamespace(
            response=SimpleNamespace(
                is_done=lambda: False,
                send_message=AsyncMock(),
            ),
            followup=SimpleNamespace(send=AsyncMock()),
        )

        with patch("sentinel.integrations.verification._log_verification", new_callable=AsyncMock):
            await _assign_verified_role(interaction, guild, member, role.id, SimpleNamespace())

        member.add_roles.assert_awaited_once_with(
            role, reason="Sentinel member verification"
        )
        interaction.response.send_message.assert_awaited_once_with(
            "Verification complete. Your member role was assigned.",
            ephemeral=True,
        )

    def test_verification_button_is_persistent(self) -> None:
        view = VerificationView(SimpleNamespace())

        self.assertTrue(view.is_persistent())
        button = next(
            item
            for item in view.walk_children()
            if isinstance(item, discord.ui.Button)
        )
        self.assertEqual(button.custom_id, "sentinel:member-verification")


if __name__ == "__main__":
    unittest.main()
