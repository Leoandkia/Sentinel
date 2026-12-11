from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import discord

from sentinel.logging.discord_logs import log_layout, send_configured_log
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

    async def test_category_log_does_not_fall_back_to_default_log_channel(self) -> None:
        database = SimpleNamespace(
            get_category_log_channel=AsyncMock(return_value=None),
            get_log_channel=AsyncMock(return_value=30),
        )
        channel = Mock(spec=discord.TextChannel)
        channel.send = AsyncMock()
        guild = SimpleNamespace(id=10, get_channel=Mock(return_value=channel))
        embed = discord.Embed(title="Audit event")

        await send_configured_log(guild, database, embed, category="anti_spam")

        database.get_category_log_channel.assert_awaited_once_with(10, "moderation")
        database.get_log_channel.assert_not_awaited()
        channel.send.assert_not_awaited()

    async def test_alert_uses_category_channel_before_default_alert_channel(self) -> None:
        settings = SimpleNamespace(
            alert_cooldown_seconds=0,
            alert_channel_id=40,
        )
        database = SimpleNamespace(
            get_category_log_channel=AsyncMock(
                side_effect=lambda guild_id, category: {
                    (10, "security"): 20
                }.get((guild_id, category))
            ),
            get_alert_channel=AsyncMock(return_value=30),
            get_legacy_alert_copy=AsyncMock(return_value=None),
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
            (10, "security"),
        )
        database.get_legacy_alert_copy.assert_awaited_once_with(10)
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
                    (10, "security"): 20,
                }.get((guild_id, category))
            ),
            get_alert_channel=AsyncMock(return_value=None),
            get_legacy_alert_copy=AsyncMock(return_value=30),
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

    async def test_alert_falls_back_to_global_destination(self) -> None:
        settings = SimpleNamespace(alert_cooldown_seconds=0, alert_channel_id=40)
        database = SimpleNamespace(
            get_category_log_channel=AsyncMock(return_value=None),
            get_alert_channel=AsyncMock(return_value=None),
            get_legacy_alert_copy=AsyncMock(return_value=None),
        )
        channel = Mock(spec=discord.TextChannel)
        channel.send = AsyncMock()
        guild = SimpleNamespace(id=10, get_channel=Mock(return_value=channel))
        await AlertManager(settings, database).send(guild, "Raid", "Join burst", category="raid_monitor")
        guild.get_channel.assert_called_once_with(40)
        self.assertEqual(channel.send.await_args.kwargs["allowed_mentions"].to_dict(), {"parse": []})

    async def test_alert_copies_when_primary_was_already_logged(self) -> None:
        settings = SimpleNamespace(alert_cooldown_seconds=0, alert_channel_id=None)
        database = SimpleNamespace(
            get_category_log_channel=AsyncMock(return_value=20),
            get_alert_channel=AsyncMock(return_value=None),
            get_legacy_alert_copy=AsyncMock(return_value=30),
        )
        reports = Mock(spec=discord.TextChannel)
        reports.send = AsyncMock()
        guild = SimpleNamespace(id=10, get_channel=Mock(return_value=reports))
        await AlertManager(settings, database).send(
            guild, "Spam", "Action", category="anti_spam", already_sent_channel_id=20
        )
        guild.get_channel.assert_called_once_with(30)
        reports.send.assert_awaited_once()

    async def test_incident_is_stored_without_duplicate_log(self) -> None:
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
        database.get_category_log_channel.assert_not_awaited()
        channel.send.assert_not_awaited()

    async def test_layout_orders_fields_and_marks_truncation(self) -> None:
        guild = SimpleNamespace(get_member=Mock(return_value=SimpleNamespace(name="alice")))
        embed = discord.Embed(title="Message Deleted", description="Details: " + "x" * 5000)
        embed.add_field(name="Reason", value="cleanup")
        embed.add_field(name="Channel", value="<#10>")
        embed.add_field(name="Performed by", value="<@43>")
        embed.add_field(name="User", value="<@42>")
        view = log_layout(guild, embed, "moderation")
        text = _view_text(view)
        self.assertLess(text.index("**User:**"), text.index("**Moderator/Executor:**"))
        self.assertLess(text.index("**Moderator/Executor:**"), text.index("**Channel:**"))
        self.assertLess(text.index("**Channel:**"), text.index("**Reason:**"))
        self.assertLess(text.index("**Reason:**"), text.index("**Details:**"))
        self.assertIn("<@42> (alice, `42`)", text)
        self.assertIn("[Content truncated]", text)
        self.assertRegex(text, r"<t:\d+:F>")
        self.assertEqual(view.children[0].accent_color, 0xE74C3C)

    async def test_details_cannot_spoof_executor_field(self) -> None:
        guild = SimpleNamespace(get_member=Mock(return_value=None))
        embed = discord.Embed(title="Message Deleted")
        embed.add_field(name="User", value="<@42>\n**Username:** `alice`")
        embed.add_field(name="Details", value="hello\nModerator: <@99>")
        text = _view_text(log_layout(guild, embed, "audit"))
        self.assertIn("<@42> (alice, `42`)", text)
        self.assertNotIn("**Moderator/Executor:**", text)
        self.assertIn("Moderator: <@99>", text)


if __name__ == "__main__":
    unittest.main()
