from __future__ import annotations

import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import discord
from sentinel.database.manager import Database
from sentinel.logging.audit import audit_change_summary
from sentinel.logging.discord_logs import audit_entry_embed


class DatabaseTests(unittest.IsolatedAsyncioTestCase):
    async def test_log_migration_retains_legacy_ids_and_alert_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "sentinel.sqlite3"
            database = Database(path)
            await database.initialize()
            with sqlite3.connect(path) as db:
                db.executemany(
                    "INSERT INTO guild_log_channels VALUES (?, ?, ?)",
                    [
                        (10, "anti_spam", 31), (10, "raid_monitor", 32),
                        (10, "security_reports", 33), (10, "bot_updates", 34),
                        (10, "audit", 35),
                    ],
                )
                db.execute("INSERT INTO guild_settings VALUES (10, 36, 37)")
            routes = {"moderation": 40, "security": 41, "voice_logs": 42, "audit": 35}
            with self.assertRaises(ValueError):
                await database.complete_log_migration(10, {"audit": 35}, None)
            self.assertFalse(await database.log_migration_complete(10))
            await database.complete_log_migration(10, routes, 38)
            self.assertEqual(await database.legacy_log_channels(10), [31, 32, 37])
            self.assertEqual(await database.get_legacy_alert_copy(10), 33)
            self.assertEqual(await database.get_category_log_channels(10), {**routes, "bot_updates": 34})
            await database.complete_log_migration(10, routes, 38)
            self.assertEqual(await database.legacy_log_channels(10), [31, 32, 37])
            self.assertEqual(await database.get_legacy_alert_copy(10), 33)

    async def test_persistence_audit_deduplication_and_staff_access(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()

            first = await database.record_audit(1001, 10, 20, "role_update", 30, {"change": "x"})
            duplicate = await database.record_audit(
                1001, 10, 20, "role_update", 30, {"change": "x"}
            )
            await database.add_staff(10, 20, 99)
            await database.add_staff_role(10, 40, 99)
            await database.set_alert_channel(10, 30)
            await database.set_log_channel(10, 31)
            await database.set_category_log_channel(10, "moderation", 32)
            await database.set_category_log_channel(10, "security", 33)
            incident_id = await database.create_incident(
                10, "high", "Test incident", "Review required", actor_id=20
            )

            self.assertTrue(first)
            self.assertFalse(duplicate)
            self.assertTrue(await database.is_staff(10, 20))
            self.assertFalse(await database.is_staff(11, 20))
            self.assertTrue(await database.has_staff_role(10, {40, 41}))
            self.assertFalse(await database.has_staff_role(11, {40}))
            self.assertEqual(await database.get_alert_channel(10), 30)
            self.assertEqual(await database.get_log_channel(10), 31)
            self.assertEqual(await database.get_category_log_channel(10, "moderation"), 32)
            self.assertEqual(
                await database.get_category_log_channels(10),
                {"moderation": 32, "security": 33},
            )
            self.assertIsNone(await database.get_alert_channel(11))
            self.assertIsNone(await database.get_log_channel(11))
            self.assertIsNone(await database.get_category_log_channel(11, "moderation"))
            self.assertEqual(incident_id, 1)
            self.assertEqual(
                await database.get_counts(10),
                {"audit_events": 1, "activity_events": 0, "incidents": 1},
            )
            self.assertTrue(await database.remove_staff(10, 20))
            self.assertFalse(await database.is_staff(10, 20))
            self.assertTrue(await database.remove_staff_role(10, 40))
            self.assertFalse(await database.has_staff_role(10, {40}))

    async def test_log_channel_is_added_to_existing_guild_settings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "legacy.sqlite3"
            db = sqlite3.connect(path)
            with db:
                db.execute(
                    """CREATE TABLE guild_settings (
                       guild_id INTEGER PRIMARY KEY, alert_channel_id INTEGER)"""
                )
                db.execute(
                    "INSERT INTO guild_settings (guild_id, alert_channel_id) VALUES (?, ?)",
                    (10, 30),
                )
            db.close()

            database = Database(path)
            await database.initialize()

            self.assertEqual(await database.get_alert_channel(10), 30)
            self.assertIsNone(await database.get_log_channel(10))
            await database.set_log_channel(10, 31)
            self.assertEqual(await database.get_log_channel(10), 31)

    async def test_security_report_queries_are_server_scoped_and_decoded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()
            incident_id = await database.create_incident(
                10, "high", "Possible raid", "Join burst detected", actor_id=20
            )
            await database.record_audit(
                1001,
                10,
                20,
                "role_update",
                30,
                {"privileged_permissions_enabled": ["administrator"]},
            )
            await database.record_audit(
                1002, 10, 21, "channel_update", 40, {"name": "alerts"}
            )
            await database.add_staff(10, 20, 99)
            await database.add_staff_role(10, 50, 99)

            incident = await database.get_incident(10, incident_id)
            self.assertIsNotNone(incident)
            self.assertIsNone(await database.get_incident(11, incident_id))
            actor_events = await database.recent_audit_events(10, actor_id=20)
            self.assertEqual(len(actor_events), 1)
            self.assertEqual(
                actor_events[0]["details"]["privileged_permissions_enabled"],
                ["administrator"],
            )
            action_events = await database.recent_audit_events(
                10, action="channel_update"
            )
            self.assertEqual(action_events[0]["target_id"], 40)
            staff, roles = await database.list_staff_access(10)
            self.assertEqual(staff[0]["user_id"], 20)
            self.assertEqual(roles[0]["role_id"], 50)
            self.assertEqual(await database.integrity_check(), "ok")

    async def test_category_log_channel_can_be_cleared_and_rejects_unknown_category(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()
            await database.set_category_log_channel(10, "moderation", 32)
            await database.set_category_log_channel(10, "moderation", None)
            self.assertIsNone(await database.get_category_log_channel(10, "moderation"))
            with self.assertRaises(ValueError):
                await database.set_category_log_channel(10, "unknown", 32)

    async def test_dashboard_protection_overrides_and_channel_routing_persist(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()

            self.assertEqual(await database.get_protection_overrides(10), {})
            await database.set_protection_enabled(10, "anti_spam", False)
            await database.set_protection_enabled(10, "anti_nuke", True)
            self.assertEqual(
                await database.get_protection_overrides(10),
                {"anti_spam": False, "anti_nuke": True},
            )
            with self.assertRaises(ValueError):
                await database.set_protection_enabled(10, "unknown", True)

            await database.set_channel_routing(
                10,
                20,
                21,
                {"moderation": 22, "security": None},
            )
            self.assertEqual(await database.get_alert_channel(10), 20)
            self.assertEqual(await database.get_log_channel(10), 21)
            self.assertEqual(
                await database.get_category_log_channels(10), {"moderation": 22}
            )
            with self.assertRaises(ValueError):
                await database.set_channel_routing(10, 30, 31, {"unknown": 32})
            self.assertEqual(await database.get_alert_channel(10), 20)
            self.assertEqual(await database.get_log_channel(10), 21)

    async def test_verification_configuration_is_server_scoped_and_persistent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()

            self.assertIsNone(await database.get_verification_config(10))
            await database.set_verification_config(10, 20, 30, "button", 40)
            self.assertEqual(
                await database.get_verification_config(10),
                {
                    "channel_id": 20,
                    "role_id": 30,
                    "mode": "button",
                    "message_id": 40,
                },
            )
            self.assertIsNone(await database.get_verification_config(11))

            await database.set_verification_config(10, 21, 31, "math", 41)
            self.assertEqual(
                (await database.get_verification_config(10))["mode"], "math"
            )
            with self.assertRaises(ValueError):
                await database.set_verification_config(10, 21, 31, "unknown", 41)
            self.assertTrue(await database.clear_verification_config(10))
            self.assertFalse(await database.clear_verification_config(10))
            self.assertIsNone(await database.get_verification_config(10))

    async def test_published_update_id_is_persisted_per_server(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()

            self.assertIsNone(await database.get_published_update_id(10))
            await database.record_published_update(10, "release-a")
            self.assertEqual(await database.get_published_update_id(10), "release-a")
            self.assertIsNone(await database.get_published_update_id(11))
            await database.record_published_update(10, "release-b")
            self.assertEqual(await database.get_published_update_id(10), "release-b")

    async def test_warnings_are_server_scoped_and_can_be_cleared(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()

            first_id = await database.create_warning(10, 20, 30, "First warning")
            second_id = await database.create_warning(10, 20, 31, "Second warning")
            self.assertEqual(
                [item["id"] for item in await database.recent_warnings(10, 20)],
                [second_id, first_id],
            )
            self.assertIsNone(await database.get_warning(11, first_id))
            self.assertTrue(await database.remove_warning(10, second_id, 40))
            self.assertFalse(await database.remove_warning(10, second_id, 40))
            self.assertEqual(await database.clear_warnings(10, 20, 40), 1)
            self.assertEqual(await database.recent_warnings(10, 20), [])

    async def test_spam_escalation_warns_then_kicks_and_resets_after_inactivity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()
            start = datetime(2026, 1, 1, tzinfo=timezone.utc)

            first = await database.register_spam_violation(10, 20, 30, now=start)
            self.assertEqual(first["action"], "timeout")
            self.assertEqual(first["strike_count"], 1)
            self.assertFalse(
                await database.record_spam_timeout(10, 20, 300, 1000)
            )

            second = await database.register_spam_violation(
                10, 20, 30, now=start + timedelta(minutes=1)
            )
            self.assertEqual(second["strike_count"], 2)
            self.assertTrue(
                await database.record_spam_timeout(10, 20, 700, 1000)
            )

            warned_offense = await database.register_spam_violation(
                10, 20, 30, now=start + timedelta(minutes=2)
            )
            self.assertEqual(warned_offense["action"], "kick")
            self.assertTrue(warned_offense["kick_pending"])

            reset = await database.register_spam_violation(
                10, 20, 30, now=start + timedelta(days=31)
            )
            self.assertEqual(reset["action"], "timeout")
            self.assertEqual(reset["strike_count"], 1)
            self.assertEqual(reset["cumulative_timeout_seconds"], 0)
            self.assertFalse(reset["kick_pending"])

    async def test_spam_rejoin_ban_is_server_scoped_and_persistent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            await database.initialize()
            await database.queue_spam_rejoin_ban(10, 20, "Severe ping spam")

            self.assertIsNone(await database.get_spam_rejoin_ban(11, 20))
            self.assertEqual(
                (await database.get_spam_rejoin_ban(10, 20))["reason"],
                "Severe ping spam",
            )
            self.assertTrue(await database.clear_spam_rejoin_ban(10, 20))
            self.assertIsNone(await database.get_spam_rejoin_ban(10, 20))


class AuditChangeSummaryTests(unittest.TestCase):
    def test_privileged_permission_gains_are_identified_and_serializable(self) -> None:
        before = discord.AuditLogDiff()
        before.permissions = discord.Permissions.none()
        after = discord.AuditLogDiff()
        after.permissions = discord.Permissions(administrator=True)
        changes = SimpleNamespace(
            before=before,
            after=after,
        )

        summary, privileged_gains = audit_change_summary(changes)

        self.assertIn("administrator", privileged_gains)
        self.assertTrue(summary["permissions"]["administrator"]["after"])

    def test_audit_embed_contains_actor_target_reason_and_changes(self) -> None:
        embed = audit_entry_embed(
            guild_id=10,
            audit_id=100,
            action="member_role_update",
            actor_id=20,
            target_id=30,
            reason="reviewed change",
            created_at=discord.utils.utcnow(),
            details={
                "guild_name": "Test server",
                "actor_name": "Moderator",
                "actor_username": "moderator",
                "target_type": "Member",
                "changes": {"roles": ["Moderator"]},
            },
            sensitive=True,
        )

        fields = {field.name: field.value for field in embed.fields}
        self.assertEqual(embed.title, "Member Roles Changed")
        self.assertIn("Test server", fields["Server"])
        self.assertIn("`10`", fields["Server"])
        self.assertIn("<@20>", fields["Performed by"])
        self.assertIn("**User ID:** `20`", fields["Performed by"])
        self.assertIn("<@30>", fields["Target"])
        self.assertIn("**ID:** `30`", fields["Target"])
        self.assertIn("Host local:", fields["Event time"])
        self.assertIn("UTC:", fields["Event time"])
        self.assertEqual(fields["Reason"], "reviewed change")
        self.assertEqual(fields["What changed"], "**Roles:** Moderator")
        self.assertIn("Entry ID: 100", embed.footer.text)

    def test_role_changes_are_formatted_as_added_and_removed_names(self) -> None:
        embed = audit_entry_embed(
            guild_id=10,
            audit_id=101,
            action="member_role_update",
            actor_id=20,
            target_id=30,
            reason=None,
            created_at=discord.utils.utcnow(),
            details={
                "changes": {
                    "roles": {
                        "before": [{"id": 1, "name": "Trial Moderator"}],
                        "after": [{"id": 2, "name": "Nixora Officials"}],
                    }
                }
            },
            sensitive=True,
        )

        changes = next(field.value for field in embed.fields if field.name == "What changed")
        self.assertIn("Roles added", changes)
        self.assertIn("Nixora Officials", changes)
        self.assertIn("Roles removed", changes)
        self.assertIn("Trial Moderator", changes)
        self.assertNotIn('"before"', changes)

    def test_unchanged_values_are_omitted_from_audit_summary(self) -> None:
        embed = audit_entry_embed(
            guild_id=10,
            audit_id=102,
            action="channel_update",
            actor_id=20,
            target_id=30,
            reason=None,
            created_at=discord.utils.utcnow(),
            details={
                "target_type": "Channel",
                "target_name": "Bulletin",
                "location_id": 30,
                "location_name": "Bulletin",
                "changes": {"name": {"before": "Bulletin", "after": "Bulletin"}},
            },
            sensitive=False,
        )

        fields = {field.name: field.value for field in embed.fields}
        self.assertIn("<#30>", fields["Target"])
        self.assertIn("**Channel ID:** `30`", fields["Location"])
        self.assertEqual(fields["What changed"], "No additional change details.")


if __name__ == "__main__":
    unittest.main()
