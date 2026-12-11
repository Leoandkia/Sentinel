from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import discord

from sentinel.logging.discord_logs import send_configured_log
from sentinel.logging.incidents import record_incident
from sentinel.monitoring.alerts import AlertManager
from sentinel.integrations.security_commands import _respond


def _view_text(view: discord.ui.LayoutView) -> str:
    return "\n".join(
        item.content
        for item in view.walk_children()
        if isinstance(item, discord.ui.TextDisplay)
    )


class DiscordLogTests(unittest.IsolatedAsyncioTestCase):
    async def test_security_report_response_disables_mentions(self) -> None:
        interaction = SimpleNamespace(
            response=SimpleNamespace(send_message=AsyncMock())
        )

        await _respond(interaction, "System check", "<@42> @everyone")

        self.assertEqual(
            interaction.response.send_message.await_args.kwargs[
                "allowed_mentions"
            ].to_dict(),
            {"parse": []},
        )

    async def test_configured_log_channel_receives_components_card(self) -> None:
        database = SimpleNamespace(
            get_category_log_channel=AsyncMock(return_value=20),
            get_log_channel=AsyncMock(return_value=30),
        )
        channel = Mock(spec=discord.TextChannel)
        channel.send = AsyncMock()
        guild = SimpleNamespace(id=10, get_channel=Mock(return_value=channel))
        embed = discord.Embed(title="Audit event")

        await send_configured_log(guild, database, embed)

        database.get_category_log_channel.assert_awaited_once_with(10, "audit")
        guild.get_channel.assert_called_once_with(20)
        channel.send.assert_awaited_once()
        self.assertEqual(
            channel.send.await_args.kwargs["allowed_mentions"].to_dict(), {"parse": []}
        )
        self.assertIn(
            "# Audit event", _view_text(channel.send.await_args.kwargs["view"])
        )

    async def test_unconfigured_log_channel_sends_nothing(self) -> None:
        database = SimpleNamespace(
            get_category_log_channel=AsyncMock(return_value=None),
            get_log_channel=AsyncMock(return_value=None),
        )
        guild = SimpleNamespace(id=10, get_channel=Mock())
        embed = discord.Embed(title="Audit event")

        await send_configured_log(guild, database, embed)

        guild.get_channel.assert_not_called()

    async def test_category_log_falls_back_to_default_log_channel(self) -> None:
        database = SimpleNamespace(
            get_category_log_channel=AsyncMock(return_value=None),
            get_log_channel=AsyncMock(return_value=30),
        )
        channel = Mock(spec=discord.TextChannel)
        channel.send = AsyncMock()
        guild = SimpleNamespace(id=10, get_channel=Mock(return_value=channel))
        embed = discord.Embed(title="Audit event")

        await send_configured_log(guild, database, embed, category="anti_spam")

        database.get_category_log_channel.assert_awaited_once_with(10, "anti_spam")
        guild.get_channel.assert_called_once_with(30)
        channel.send.assert_awaited_once()
        self.assertIn(
            "# Audit event", _view_text(channel.send.await_args.kwargs["view"])
        )

    async def test_alert_uses_category_channel_before_default_alert_channel(self) -> None:
        settings = SimpleNamespace(
            alert_cooldown_seconds=0,
            alert_channel_id=40,
        )
        database = SimpleNamespace(
            get_category_log_channel=AsyncMock(
                side_effect=lambda guild_id, category: {
                    (10, "raid_monitor"): 20
                }.get((guild_id, category))
            ),
            get_alert_channel=AsyncMock(return_value=30),
        )
        channel = Mock(spec=discord.TextChannel)
        channel.send = AsyncMock()
        guild = SimpleNamespace(id=10, get_channel=Mock(return_value=channel))
        alerts = AlertManager(settings, database)

        await alerts.send(
            guild, "Raid detected", "Join burst", "high", category="raid_monitor"
        )

        self.assertEqual(
            database.get_category_log_channel.await_args_list[0].args,
            (10, "raid_monitor"),
        )
        self.assertEqual(
            database.get_category_log_channel.await_args_list[1].args,
            (10, "security_reports"),
        )
        database.get_alert_channel.assert_awaited_once_with(10)
        guild.get_channel.assert_called_once_with(20)
        channel.send.assert_awaited_once()

    async def test_alert_is_also_mirrored_to_security_reports(self) -> None:
        settings = SimpleNamespace(
            alert_cooldown_seconds=0,
            alert_channel_id=40,
        )
        database = SimpleNamespace(
            get_category_log_channel=AsyncMock(
                side_effect=lambda guild_id, category: {
                    (10, "raid_monitor"): 20,
                    (10, "security_reports"): 30,
                }.get((guild_id, category))
            ),
            get_alert_channel=AsyncMock(return_value=None),
        )
        primary = Mock(spec=discord.TextChannel)
        primary.send = AsyncMock()
        reports = Mock(spec=discord.TextChannel)
        reports.send = AsyncMock()
        guild = SimpleNamespace(
            id=10,
            get_channel=Mock(side_effect={20: primary, 30: reports}.get),
        )
        alerts = AlertManager(settings, database)

        await alerts.send(
            guild, "Raid detected", "Join burst", "high", category="raid_monitor"
        )

        primary.send.assert_awaited_once()
        reports.send.assert_awaited_once()
        for channel in (primary, reports):
            self.assertEqual(
                channel.send.await_args.kwargs["allowed_mentions"].to_dict(),
                {"parse": []},
            )
        self.assertIn(
            "# Raid detected", _view_text(primary.send.await_args.kwargs["view"])
        )
        self.assertIn(
            "# Raid detected", _view_text(reports.send.await_args.kwargs["view"])
        )

    async def test_incident_is_stored_and_sent_to_incident_route(self) -> None:
        database = SimpleNamespace(
            create_incident=AsyncMock(return_value=7),
            get_category_log_channel=AsyncMock(return_value=20),
            get_log_channel=AsyncMock(return_value=None),
        )
        channel = Mock(spec=discord.TextChannel)
        channel.send = AsyncMock()
        guild = SimpleNamespace(id=10, get_channel=Mock(return_value=channel))

        incident_id = await record_incident(
            database, guild, "high", "Possible raid", "Join burst", actor_id=42
        )

        self.assertEqual(incident_id, 7)
        database.create_incident.assert_awaited_once_with(
            10, "high", "Possible raid", "Join burst", 42
        )
        database.get_category_log_channel.assert_awaited_once_with(
            10, "incident_response"
        )
        channel.send.assert_awaited_once()
        self.assertIn(
            "# Incident #7: Possible raid",
            _view_text(channel.send.await_args.kwargs["view"]),
        )


if __name__ == "__main__":
    unittest.main()
