from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
import sqlite3
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, PropertyMock, patch

import discord
from discord import app_commands

from config import Settings
from sentinel.administration.moderation import ModerationConfirmationView
from sentinel.database.manager import Database
from sentinel.integrations.discord_bot import SentinelBot
from sentinel.integrations.setup_commands import LOG_ROUTES, _preview
from sentinel.security.anti_spam import SpamSignal
from sentinel.updates import UpdateRelease


def _view_text(view: discord.ui.LayoutView) -> str:
    return "\n".join(
        item.content
        for item in view.walk_children()
        if isinstance(item, discord.ui.TextDisplay)
    )


class SentinelBotTests(unittest.IsolatedAsyncioTestCase):
    async def test_spam_actions_are_logged_even_when_alerts_are_throttled(self) -> None:
        bot = SimpleNamespace(
            database=object(), alerts=SimpleNamespace(send=AsyncMock())
        )
        guild = SimpleNamespace(id=10)
        member = SimpleNamespace(id=20)
        with (
            patch("sentinel.integrations.discord_bot.record_incident", new_callable=AsyncMock),
            patch("sentinel.integrations.discord_bot.log_activity", new_callable=AsyncMock),
            patch("sentinel.integrations.discord_bot.send_configured_log", new_callable=AsyncMock, return_value=30) as send,
        ):
            for _ in range(2):
                await SentinelBot._report_automated_moderation(bot, guild, member, "Spam timeout", "Details")
        self.assertEqual(send.await_count, 2)
        self.assertEqual(bot.alerts.send.await_count, 2)
        self.assertEqual(bot.alerts.send.await_args.kwargs["already_sent_channel_id"], 30)

    async def test_startup_backs_up_before_initializing_schema(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ), patch("config.load_dotenv"):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            path = root / "sentinel.sqlite3"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE old_data (value INTEGER)")
                db.execute("INSERT INTO old_data VALUES (42)")
            settings = replace(settings, database_path=path, backup_directory=root / "backups")
            bot = SentinelBot(settings, Database(path))
            try:
                with (
                    patch.object(bot.authz, "initialize", new_callable=AsyncMock),
                    patch.object(bot, "_load_application_owner", new_callable=AsyncMock),
                    patch.object(bot.intel_service, "initialize", new_callable=AsyncMock),
                    patch.object(bot.tree, "sync", new_callable=AsyncMock),
                    patch.object(
                        bot, "_start_supervised_task",
                        side_effect=lambda *args: asyncio.create_task(asyncio.sleep(3600)),
                    ),
                ):
                    await bot.setup_hook()
                backups = list((root / "backups").glob("sentinel-*.sqlite3"))
                self.assertEqual(len(backups), 1)
                with sqlite3.connect(backups[0]) as backup:
                    self.assertEqual(backup.execute("SELECT value FROM old_data").fetchone(), (42,))
                    self.assertIsNone(backup.execute(
                        "SELECT name FROM sqlite_master WHERE name='log_migrations'"
                    ).fetchone())
                self.assertFalse(await bot.database.log_migration_complete(10))
            finally:
                await bot.close()

    async def test_dashboard_runner_stays_alive_until_cancelled(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            bot = SentinelBot(
                settings, Database(Path(temporary_directory) / "sentinel.sqlite3")
            )
            entered = asyncio.Event()
            exited = asyncio.Event()

            class DashboardContext:
                async def __aenter__(self) -> None:
                    entered.set()

                async def __aexit__(self, *_: object) -> None:
                    exited.set()

            try:
                with patch(
                    "sentinel.integrations.discord_bot.serve_dashboard",
                    return_value=DashboardContext(),
                ):
                    task = asyncio.create_task(bot._dashboard_loop())
                    await asyncio.wait_for(entered.wait(), timeout=1)
                    self.assertFalse(task.done())
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                self.assertTrue(exited.is_set())
            finally:
                await bot.close()

    async def test_dashboard_protection_changes_apply_per_server_immediately(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()
            bot = SentinelBot(settings, database)
            try:
                self.assertTrue(await bot.protection_enabled(10, "anti_spam"))
                await bot.set_protection_enabled(10, "anti_spam", False)
                self.assertFalse(await bot.protection_enabled(10, "anti_spam"))
                self.assertTrue(await bot.protection_enabled(11, "anti_spam"))
                self.assertEqual(
                    await database.get_protection_overrides(10),
                    {"anti_spam": False},
                )
            finally:
                await bot.close()

    async def test_commands_register_without_network_or_token_disclosure(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            bot = SentinelBot(
                settings, Database(Path(temporary_directory) / "sentinel.sqlite3")
            )
            try:
                self.assertTrue(bot.intents.guild_messages)
                self.assertTrue(bot.intents.message_content)
                self.assertEqual(
                    {command.name for command in bot.tree.get_commands()},
                    {
                        "intel",
                        "sentinel-official",
                        "sentinel-status",
                        "sentinel-report",
                        "sentinel-staff-add",
                        "sentinel-staff-remove",
                        "sentinel-staff-role-add",
                        "sentinel-staff-role-remove",
                        "sentinel-settings",
                        "sentinel-set-alert-channel",
                        "sentinel-set-log-channel",
                        "sentinel-clear-log-channel",
                        "sentinel-logs",
                        "sentinel-timeout",
                        "sentinel-untimeout",
                        "sentinel-kick",
                        "sentinel-ban",
                        "sentinel-unban",
                        "sentinel-purge",
                        "sentinel-backup",
                        "sentinel-mod",
                        "sentinel-sec",
                        "sentinel-system-check",
                        "sentinel-verify",
                        "sentinel-setup",
                        "sentinel-legacy-logs",
                    },
                )
                moderation_group = bot.tree.get_command("sentinel-mod")
                if not isinstance(moderation_group, app_commands.Group):
                    self.fail("sentinel-mod group was not registered")
                self.assertEqual(
                    {
                        command.name
                        for command in moderation_group.commands
                    },
                    {
                        "warn",
                        "warnings",
                        "remove-warning",
                        "clear-warnings",
                        "user-info",
                        "ban-info",
                        "list-bans",
                        "set-nickname",
                        "reset-nickname",
                        "add-role",
                        "remove-role",
                        "delete-role",
                        "set-slowmode",
                        "reset-slowmode",
                        "lock-channel",
                        "unlock-channel",
                        "set-channel-topic",
                        "create-text-channel",
                        "delete-channel",
                        "voice-mute",
                        "voice-unmute",
                        "voice-deafen",
                        "voice-undeafen",
                        "voice-disconnect",
                        "voice-move",
                    },
                )
                log_group = bot.tree.get_command("sentinel-logs")
                if not isinstance(log_group, app_commands.Group):
                    self.fail("sentinel-logs group was not registered")
                self.assertEqual(
                    {command.name for command in log_group.commands},
                    {"set", "show", "clear"},
                )
                self.assertEqual(log_group.to_dict(bot.tree)["name"], "sentinel-logs")
                security_group = bot.tree.get_command("sentinel-sec")
                if not isinstance(security_group, app_commands.Group):
                    self.fail("sentinel-sec group was not registered")
                self.assertEqual(len(security_group.commands), 25)
                self.assertEqual(
                    {command.name for command in security_group.commands},
                    {
                        "overview",
                        "incidents",
                        "incident",
                        "audit",
                        "audit-user",
                        "audit-action",
                        "member",
                        "account-age",
                        "bots",
                        "bot-info",
                        "admins",
                        "staff-access",
                        "risky-roles",
                        "role",
                        "permission-changes",
                        "channels",
                        "channel",
                        "raid-config",
                        "antinuke-config",
                        "antispam-config",
                        "alert-routing",
                        "log-routing",
                        "backups",
                        "database-health",
                        "readiness-check",
                    },
                )
                self.assertEqual(security_group.to_dict(bot.tree)["name"], "sentinel-sec")
                verification_group = bot.tree.get_command("sentinel-verify")
                if not isinstance(verification_group, app_commands.Group):
                    self.fail("sentinel-verify group was not registered")
                self.assertEqual(
                    {command.name for command in verification_group.commands},
                    {"setup", "disable"},
                )
                self.assertEqual(
                    verification_group.to_dict(bot.tree)["name"],
                    "sentinel-verify",
                )
                self.assertEqual(
                    bot.tree.get_command("sentinel-system-check").to_dict(
                        bot.tree
                    )["name"],
                    "sentinel-system-check",
                )
                setup_command = bot.tree.get_command("sentinel-setup")
                self.assertIsNotNone(setup_command)
            finally:
                await bot.close()

    async def test_system_check_reports_database_recovery_and_verification(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()
            await database.set_verification_config(10, 20, 30, "math", 40)
            bot = SentinelBot(settings, database)
            bot.background_task_statuses["sentinel-audit-monitor"] = "retrying"
            bot.background_task_recoveries["sentinel-audit-monitor"] = 2
            bot.background_task_errors["sentinel-audit-monitor"] = "ConnectionError"
            guild = SimpleNamespace(
                id=10,
                me=SimpleNamespace(guild_permissions=SimpleNamespace(
                    view_audit_log=True,
                    moderate_members=True,
                    kick_members=True,
                    manage_roles=True,
                    send_messages=True,
                    embed_links=True,
                )),
                get_channel=Mock(return_value=None),
                get_role=Mock(return_value=None),
            )
            interaction = SimpleNamespace(
                response=SimpleNamespace(
                    send_message=AsyncMock(), is_done=lambda: False
                )
            )
            try:
                system_check = bot.tree.get_command("sentinel-system-check")
                with patch(
                    "sentinel.integrations.security_commands._staff_guild",
                    new_callable=AsyncMock,
                    return_value=guild,
                ):
                    await system_check.callback(interaction)

                report = _view_text(
                    interaction.response.send_message.await_args.kwargs["view"]
                )
                self.assertIn("**Database integrity:** `ok`", report)
                self.assertIn("**Audit monitor:** retrying", report)
                self.assertIn("recovery attempts: 2", report)
                self.assertIn("last error: ConnectionError", report)
                self.assertIn("**Member verification:** math", report)
                self.assertIn("**Log setup:** Migration is incomplete", report)
                self.assertEqual(
                    interaction.response.send_message.await_args.kwargs["allowed_mentions"].to_dict(),
                    {"parse": []},
                )
            finally:
                await bot.close()

    async def test_release_notes_are_published_once_per_server(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()
            await database.set_category_log_channel(10, "bot_updates", 50)
            bot = SentinelBot(
                settings, database
            )
            channel = Mock(spec=discord.TextChannel)
            channel.permissions_for.return_value = SimpleNamespace(
                view_channel=True,
                send_messages=True,
                embed_links=True,
            )
            channel.send = AsyncMock()
            guild = SimpleNamespace(
                id=10,
                name="Test server",
                me=object(),
                get_channel=Mock(return_value=channel),
            )
            release = UpdateRelease(
                release_id="release-1",
                title="Verification and health check",
                body="New feature notes.",
            )
            second_bot = SentinelBot(settings, database)
            try:
                with (
                    patch.object(
                        SentinelBot,
                        "guilds",
                        new_callable=PropertyMock,
                        return_value=[guild],
                    ),
                    patch(
                        "sentinel.integrations.discord_bot.read_latest_update",
                        return_value=release,
                    ),
                ):
                    await bot.on_ready()
                    await bot.on_ready()
                    await second_bot.on_ready()

                channel.send.assert_awaited_once()
                announcement = _view_text(
                    channel.send.await_args.kwargs["view"]
                )
                self.assertIn(release.title, announcement)
                self.assertIn(release.body, announcement)
                self.assertEqual(
                    await database.get_published_update_id(10), release.release_id
                )
            finally:
                await bot.close()
                await second_bot.close()

    async def test_setup_preview_reuses_existing_matching_channels(self) -> None:
        guild = SimpleNamespace(
            categories=[],
            text_channels=[
                SimpleNamespace(
                    id=20,
                    name="mod-logs",
                    category_id=None,
                    position=0,
                    mention="<#20>",
                )
            ],
        )

        category, lines = _preview(guild)

        self.assertIsNone(category)
        self.assertTrue(
            any("Reuse <#20>" in line and "Moderation" in line for line in lines)
        )
        self.assertEqual(len(lines) - 1, len(LOG_ROUTES))
        self.assertTrue(any("Create category" in line for line in lines))

    async def test_audit_gateway_event_is_processed_immediately(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()
            bot = SentinelBot(
                settings, database
            )
            try:
                entry = SimpleNamespace(guild=SimpleNamespace(id=10))
                with patch.object(
                    bot.audit_monitor,
                    "process_gateway_entry",
                    new_callable=AsyncMock,
                ) as process_entry:
                    await bot.on_audit_log_entry_create(entry)
                process_entry.assert_awaited_once_with(entry)
            finally:
                await bot.close()

    async def test_member_role_changes_are_sent_to_member_activity_logs(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            bot = SentinelBot(
                settings, Database(Path(temporary_directory) / "sentinel.sqlite3")
            )
            try:
                guild = SimpleNamespace(
                    id=10,
                    get_role=lambda role_id: SimpleNamespace(
                        id=role_id, mention=f"<@&{role_id}>"
                    ),
                )
                before = SimpleNamespace(
                    guild=guild,
                    id=20,
                    mention="<@20>",
                    roles=[SimpleNamespace(id=1)],
                )
                after = SimpleNamespace(
                    guild=guild,
                    id=20,
                    mention="<@20>",
                    roles=[SimpleNamespace(id=1), SimpleNamespace(id=2)],
                )
                with (
                    patch(
                        "sentinel.integrations.discord_bot.log_activity",
                        new_callable=AsyncMock,
                    ) as activity,
                    patch(
                        "sentinel.integrations.discord_bot.send_configured_log",
                        new_callable=AsyncMock,
                    ) as send_log,
                ):
                    await bot.on_member_update(before, after)

                activity.assert_awaited_once()
                send_log.assert_not_awaited()
            finally:
                await bot.close()

    async def test_spam_signal_applies_first_timeout_and_records_it(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            bot = SentinelBot(
                settings, Database(Path(temporary_directory) / "sentinel.sqlite3")
            )
            try:
                member = SimpleNamespace(id=20, mention="<@20>", timeout=AsyncMock())
                state = {
                    "action": "timeout",
                    "strike_count": 1,
                    "cumulative_timeout_seconds": 0,
                    "kick_pending": False,
                }
                with (
                    patch.object(
                        bot.database,
                        "register_spam_violation",
                        new_callable=AsyncMock,
                        return_value=state,
                    ),
                    patch.object(
                        bot.database,
                        "record_spam_timeout",
                        new_callable=AsyncMock,
                        return_value=False,
                    ) as record_timeout,
                    patch.object(
                        bot, "_report_automated_moderation", new_callable=AsyncMock
                    ),
                ):
                    await bot._handle_spam_signal(
                        SimpleNamespace(id=10),
                        member,
                        SpamSignal("rapid_messages", 6, 0, 0, False),
                    )

                member.timeout.assert_awaited_once()
                self.assertEqual(
                    member.timeout.await_args.args[0], timedelta(minutes=5)
                )
                record_timeout.assert_awaited_once_with(10, 20, 300, 7 * 86400)
            finally:
                await bot.close()

    async def test_severe_ping_kicks_without_queueing_an_automatic_ban(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            bot = SentinelBot(
                settings, Database(Path(temporary_directory) / "sentinel.sqlite3")
            )
            try:
                member = SimpleNamespace(id=20, mention="<@20>", kick=AsyncMock())
                with (
                    patch.object(
                        bot.database,
                        "queue_spam_rejoin_ban",
                        new_callable=AsyncMock,
                    ) as queue_ban,
                    patch.object(
                        bot, "_report_automated_moderation", new_callable=AsyncMock
                    ),
                ):
                    await bot._handle_spam_signal(
                        SimpleNamespace(id=10),
                        member,
                        SpamSignal("mass_ping", 1, 10, 10, False),
                    )

                member.kick.assert_awaited_once()
                queue_ban.assert_not_awaited()
            finally:
                await bot.close()

    async def test_suspicious_new_human_gets_configured_reversible_timeout(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()
            bot = SentinelBot(
                settings, database
            )
            try:
                member = SimpleNamespace(
                    id=20,
                    bot=False,
                    guild=SimpleNamespace(id=10, owner_id=1),
                    roles=[],
                    guild_permissions=SimpleNamespace(
                        administrator=False,
                        manage_guild=False,
                        moderate_members=False,
                        manage_messages=False,
                    ),
                    timeout=AsyncMock(),
                )
                with (
                    patch.object(
                        bot.database, "is_staff", new_callable=AsyncMock, return_value=False
                    ),
                    patch.object(
                        bot.database,
                        "has_staff_role",
                        new_callable=AsyncMock,
                        return_value=False,
                    ),
                ):
                    applied, failed, detail = await bot._timeout_suspicious_new_member(
                        member, ["Account is less than 7 days old"]
                    )

                self.assertTrue(applied)
                self.assertFalse(failed)
                self.assertIn("5-minute timeout", detail)
                member.timeout.assert_awaited_once()
                self.assertEqual(
                    member.timeout.await_args.args[0], timedelta(minutes=5)
                )
            finally:
                await bot.close()

    async def test_suspicious_account_timeout_exempts_bots_and_server_managers(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()
            bot = SentinelBot(
                settings, database
            )
            try:
                bot_member = SimpleNamespace(
                    id=21,
                    bot=True,
                    guild=SimpleNamespace(id=10, owner_id=1),
                    roles=[],
                    guild_permissions=SimpleNamespace(
                        administrator=False,
                        manage_guild=False,
                        moderate_members=False,
                        manage_messages=False,
                    ),
                    timeout=AsyncMock(),
                )
                admin_member = SimpleNamespace(
                    id=22,
                    bot=False,
                    guild=SimpleNamespace(id=10, owner_id=1),
                    roles=[],
                    guild_permissions=SimpleNamespace(
                        administrator=False,
                        manage_guild=True,
                        manage_roles=False,
                        manage_channels=False,
                        manage_webhooks=False,
                        ban_members=False,
                        kick_members=False,
                        moderate_members=False,
                        manage_messages=False,
                    ),
                    timeout=AsyncMock(),
                )
                bot_result = await bot._timeout_suspicious_new_member(
                    bot_member, ["Account is less than 7 days old"]
                )
                admin_result = await bot._timeout_suspicious_new_member(
                    admin_member, ["Account is less than 7 days old"]
                )
                self.assertFalse(bot_result[0])
                self.assertFalse(admin_result[0])
                bot_member.timeout.assert_not_awaited()
                admin_member.timeout.assert_not_awaited()
            finally:
                await bot.close()

    async def test_warnings_command_formats_persisted_iso_timestamp(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            bot = SentinelBot(
                settings, Database(Path(temporary_directory) / "sentinel.sqlite3")
            )
            try:
                guild = SimpleNamespace(id=10)
                member = SimpleNamespace(id=20, display_name="member", mention="<@20>")
                interaction = SimpleNamespace(
                    response=SimpleNamespace(send_message=AsyncMock())
                )
                warnings_command = bot.tree.get_command("sentinel-mod").get_command(
                    "warnings"
                )
                with (
                    patch(
                        "sentinel.integrations.moderation_commands._moderator_context",
                        new_callable=AsyncMock,
                        return_value=(guild, object()),
                    ),
                    patch.object(
                        bot.database,
                        "recent_warnings",
                        new_callable=AsyncMock,
                        return_value=[
                            {
                                "id": 1,
                                "moderator_id": 30,
                                "reason": "Test warning",
                                "created_at": "2024-01-01T00:00:00+00:00",
                            }
                        ],
                    ),
                ):
                    await warnings_command.callback(interaction, member)

                text = _view_text(
                    interaction.response.send_message.await_args.kwargs["view"]
                )
                self.assertIn("<t:1704067200:R>", text)
            finally:
                await bot.close()

    async def test_warn_edits_confirmation_response_after_recording_warning(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            bot = SentinelBot(
                settings, Database(Path(temporary_directory) / "sentinel.sqlite3")
            )
            try:
                guild = SimpleNamespace(id=10)
                moderator = SimpleNamespace(id=30)
                member = SimpleNamespace(id=20, mention="<@20>")
                interaction = SimpleNamespace(
                    response=SimpleNamespace(send_message=AsyncMock()),
                    edit_original_response=AsyncMock(),
                )
                moderation_group = bot.tree.get_command("sentinel-mod")
                if not isinstance(moderation_group, app_commands.Group):
                    self.fail("sentinel-mod group was not registered")
                warn_command = moderation_group.get_command("warn")
                with (
                    patch(
                        "sentinel.integrations.moderation_commands._moderator_context",
                        new_callable=AsyncMock,
                        return_value=(guild, moderator),
                    ),
                    patch.object(
                        bot,
                        "_confirm_moderation",
                        new_callable=AsyncMock,
                        return_value=True,
                    ),
                    patch.object(
                        bot.database,
                        "create_warning",
                        new_callable=AsyncMock,
                        return_value=7,
                    ) as create_warning,
                    patch(
                        "sentinel.integrations.moderation_commands._log_warning",
                        new_callable=AsyncMock,
                    ),
                ):
                    await warn_command.callback(interaction, member, "Test reason")

                create_warning.assert_awaited_once_with(10, 20, 30, "Test reason")
                interaction.response.send_message.assert_not_awaited()
                interaction.edit_original_response.assert_awaited_once()
                text = _view_text(
                    interaction.edit_original_response.await_args.kwargs["view"]
                )
                self.assertIn("Warning `#7` recorded", text)
            finally:
                await bot.close()

    async def test_scheduled_backups_wait_for_discord_ready(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            bot = SentinelBot(
                settings, Database(Path(temporary_directory) / "sentinel.sqlite3")
            )
            try:
                with (
                    patch.object(
                        bot, "wait_until_ready", new_callable=AsyncMock,
                        side_effect=RuntimeError("Discord connection not ready"),
                    ),
                    patch(
                        "sentinel.integrations.discord_bot.create_backup",
                        new_callable=AsyncMock,
                    ) as create_backup_mock,
                ):
                    with self.assertRaisesRegex(
                        RuntimeError, "Discord connection not ready"
                    ):
                        await bot._backup_loop()
                create_backup_mock.assert_not_awaited()
            finally:
                await bot.close()

    async def test_background_task_restarts_after_transient_error(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            bot = SentinelBot(
                settings, Database(Path(temporary_directory) / "sentinel.sqlite3")
            )
            try:
                task_factory = AsyncMock(
                    side_effect=[ConnectionError("temporary network issue"), None]
                )
                with (
                    patch(
                        "sentinel.integrations.discord_bot.asyncio.sleep",
                        new_callable=AsyncMock,
                    ) as sleep,
                    self.assertLogs(
                        "sentinel.integrations.discord_bot", level="WARNING"
                    ) as captured_logs,
                ):
                    await bot._supervise_background_task(
                        "test-background-task", task_factory
                    )

                self.assertEqual(task_factory.await_count, 2)
                sleep.assert_awaited_once_with(1)
                self.assertIn("action=restart", "\n".join(captured_logs.output))
                self.assertIn("error_type=ConnectionError", "\n".join(captured_logs.output))
            finally:
                await bot.close()

    async def test_background_task_does_not_restart_for_unexpected_error(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            bot = SentinelBot(
                settings, Database(Path(temporary_directory) / "sentinel.sqlite3")
            )
            try:
                task_factory = AsyncMock(side_effect=RuntimeError("programming error"))
                with self.assertLogs(
                    "sentinel.integrations.discord_bot", level="ERROR"
                ) as captured_logs:
                    await bot._supervise_background_task(
                        "test-background-task", task_factory
                    )

                task_factory.assert_awaited_once()
                self.assertIn("action=none", "\n".join(captured_logs.output))
                self.assertIn(
                    "reason=non_transient_error", "\n".join(captured_logs.output)
                )
            finally:
                await bot.close()

    async def test_only_the_requesting_moderator_can_confirm(self) -> None:
        view = ModerationConfirmationView(
            requester_id=10, embed=discord.Embed(title="Confirm action")
        )
        send_message = AsyncMock()
        interaction = SimpleNamespace(
            user=SimpleNamespace(id=11),
            response=SimpleNamespace(send_message=send_message),
        )
        button = next(
            item
            for item in view.walk_children()
            if isinstance(item, discord.ui.Button)
        )

        await view.handle_button(interaction, button)
        send_message.assert_awaited_once()
        self.assertIsNone(view.confirmed)

    async def test_timeout_rejects_administrator_targets_with_clear_embed(self) -> None:
        with patch.dict(
            os.environ,
            {"DISCORD_TOKEN": "test-token-not-used", "DASHBOARD_ENABLED": "false"},
            clear=True,
        ):
            settings = Settings.from_env()
        with tempfile.TemporaryDirectory() as temporary_directory:
            bot = SentinelBot(
                settings, Database(Path(temporary_directory) / "sentinel.sqlite3")
            )
            try:
                context = AsyncMock(return_value=(object(), object()))
                send_message = AsyncMock()
                interaction = SimpleNamespace(
                    response=SimpleNamespace(send_message=send_message)
                )
                target = SimpleNamespace(
                    guild_permissions=SimpleNamespace(administrator=True)
                )
                command = bot.tree.get_command("sentinel-timeout")
                self.assertIsNotNone(command)
                with patch.object(bot, "_moderation_context", context):
                    await command.callback(interaction, target, 10, "")

                context.assert_awaited_once()
                text = _view_text(send_message.await_args.kwargs["view"])
                self.assertIn("# Target cannot be timed out", text)
            finally:
                await bot.close()


if __name__ == "__main__":
    unittest.main()
