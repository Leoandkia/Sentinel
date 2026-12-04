from __future__ import annotations

import sqlite3
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

from sentinel.accounts.store import Session, User
from sentinel.administration.dashboard import create_dashboard_app
from sentinel.database.manager import Database
from sentinel.intelligence.service import IntelService, RateLimiter, snowflake_created
from sentinel.intelligence.store import CATEGORIES, VERIFICATION_STATUSES, IntelStore, stamp, utcnow

TARGET = 111111111111111111
OTHER = 222222222222222222
REPORTER = 333333333333333333
STAFF = 444444444444444444


class IntelBase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "sentinel.sqlite3"
        self.store = IntelStore(self.path)
        self.service = IntelService(self.store, report_rate_limit=10, rate_window_seconds=60)
        self.assertTrue(await self.service.initialize())
        await self.service.register_community(1, "Alpha", REPORTER)
        await self.service.register_community(2, "Beta", REPORTER)

    async def asyncTearDown(self) -> None:
        self.tmp.cleanup()

    async def report(self, guild: int = 1, category: str = "scam", target: int = TARGET) -> int:
        result = await self.service.submit_report(guild, REPORTER, target, category, "Sent phishing DMs")
        self.assertTrue(result.ok, result.message)
        return result.data


class SchemaTests(IntelBase):
    async def test_tables_and_catalogues(self) -> None:
        with sqlite3.connect(self.path) as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"intel_communities", "intel_reports", "intel_appeals", "intel_audit_log"} <= tables)
        self.assertEqual(len(CATEGORIES), 9)
        self.assertEqual(len(VERIFICATION_STATUSES), 6)
        columns = {r[1] for r in sqlite3.connect(self.path).execute("PRAGMA table_info(intel_communities)")}
        self.assertTrue({"share_guild_name", "share_reports"} <= columns)
        self.assertIn("withdrawn", {r[1] for r in sqlite3.connect(self.path).execute("PRAGMA table_info(intel_reports)")})

    async def test_initialize_is_idempotent(self) -> None:
        await self.store.initialize()
        await self.store.initialize()


class ReportTests(IntelBase):
    async def test_duplicate_incident_is_rejected(self) -> None:
        await self.report()
        again = await self.service.submit_report(1, REPORTER, TARGET, "scam", "Again")
        self.assertFalse(again.ok)
        self.assertIn("already reported", again.message)
        self.assertTrue((await self.service.submit_report(1, REPORTER, TARGET, "raid", "Other")).ok)
        self.assertTrue((await self.service.submit_report(2, REPORTER, TARGET, "scam", "Other guild")).ok)

    async def test_withdrawn_report_can_be_resubmitted(self) -> None:
        report_id = await self.report()
        self.assertTrue((await self.service.withdraw(report_id, REPORTER, 1)).ok)
        self.assertTrue((await self.service.submit_report(1, REPORTER, TARGET, "scam", "Corrected")).ok)

    async def test_requires_registration_valid_category_and_target(self) -> None:
        self.assertFalse((await self.service.submit_report(9, REPORTER, TARGET, "scam", "x")).ok)
        self.assertFalse((await self.service.submit_report(1, REPORTER, TARGET, "bogus", "x")).ok)
        self.assertFalse((await self.service.submit_report(1, REPORTER, REPORTER, "scam", "x")).ok)

    async def test_only_reporting_community_or_staff_can_withdraw(self) -> None:
        report_id = await self.report()
        self.assertFalse((await self.service.withdraw(report_id, REPORTER, 2)).ok)
        self.assertTrue((await self.service.withdraw(report_id, STAFF, None, staff=True)).ok)


class VerificationTests(IntelBase):
    async def test_verified_and_unverified_are_separated(self) -> None:
        first = await self.report(category="scam")
        await self.report(category="raid")
        self.assertFalse((await self.service.verify(first, "verified", STAFF, staff=False)).ok)
        self.assertTrue((await self.service.verify(first, "verified", STAFF, "checked", staff=True)).ok)
        found = (await self.service.lookup(TARGET, STAFF, 1, False)).data
        self.assertEqual([r["id"] for r in found.verified], [first])
        self.assertEqual(len(found.unverified), 1)
        self.assertEqual(found.unverified[0]["category"], "raid")

    async def test_unknown_status_rejected(self) -> None:
        report_id = await self.report()
        self.assertFalse((await self.service.verify(report_id, "expired", STAFF, staff=True)).ok)
        self.assertFalse((await self.service.verify(999, "verified", STAFF, staff=True)).ok)


class BlacklistAndAppealTests(IntelBase):
    async def test_blacklist_add_view_lift(self) -> None:
        self.assertFalse((await self.service.blacklist_add(TARGET, "scam", "why", STAFF, staff=False)).ok)
        self.assertTrue((await self.service.blacklist_add(TARGET, "scam", "Confirmed scammer", STAFF, staff=True)).ok)
        self.assertFalse((await self.service.blacklist_add(TARGET, "scam", "again", STAFF, staff=True)).ok)
        self.assertEqual(len(await self.service.blacklist()), 1)
        self.assertTrue((await self.service.blacklist_lift(TARGET, STAFF, "mistake", staff=True)).ok)
        self.assertEqual(await self.service.blacklist(), [])
        self.assertTrue((await self.service.blacklist_add(TARGET, "scam", "Back again", STAFF, staff=True)).ok)
        self.assertEqual(len(await self.service.blacklist()), 1)

    async def test_appeal_approved_rejects_report_and_lifts_blacklist(self) -> None:
        added = await self.service.blacklist_add(TARGET, "scam", "Confirmed", STAFF, staff=True)
        self.assertFalse((await self.service.appeal(added.data, OTHER, "not me")).ok)
        appeal = await self.service.appeal(added.data, TARGET, "This was my hacked account")
        self.assertTrue(appeal.ok)
        self.assertFalse((await self.service.appeal(added.data, TARGET, "again")).ok)
        self.assertFalse((await self.service.resolve_appeal(appeal.data, True, STAFF, staff=False)).ok)
        self.assertTrue((await self.service.resolve_appeal(appeal.data, True, STAFF, "ok", staff=True)).ok)
        report = await self.store.get_report(added.data)
        self.assertEqual(report["verification_status"], "rejected")
        self.assertEqual(report["blacklist_status"], "lifted")
        self.assertFalse((await self.service.resolve_appeal(appeal.data, False, STAFF, staff=True)).ok)

    async def test_appeal_denied_keeps_report(self) -> None:
        report_id = await self.report()
        appeal = await self.service.appeal(report_id, TARGET, "nope")
        await self.service.resolve_appeal(appeal.data, False, STAFF, "evidence stands", staff=True)
        self.assertEqual((await self.store.get_report(report_id))["verification_status"], "unverified")
        self.assertEqual((await self.store.get_appeal(appeal.data))["status"], "denied")


class UpkeepTests(IntelBase):
    async def test_expiry_sweep_spares_active_blacklist(self) -> None:
        report_id = await self.report()
        added = await self.service.blacklist_add(OTHER, "scam", "x", STAFF, staff=True)
        past = stamp(utcnow() - timedelta(days=1))
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE intel_reports SET expires_at=?", (past,))
        self.assertEqual(await self.service.sweep_expired(), 1)
        self.assertEqual((await self.store.get_report(report_id))["verification_status"], "expired")
        self.assertEqual((await self.store.get_report(added.data))["verification_status"], "verified")
        found = (await self.service.lookup(TARGET, STAFF, 2, False)).data
        self.assertEqual(found.unverified + found.verified, [])

    async def test_retention_purge(self) -> None:
        report_id = await self.report()
        kept = await self.report(category="raid")
        old = stamp(utcnow() - timedelta(days=800))
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE intel_reports SET verification_status='expired', expires_at=? WHERE id=?", (old, report_id))
        self.assertEqual(await self.service.purge_retention(), 1)
        self.assertIsNone(await self.store.get_report(report_id))
        self.assertIsNotNone(await self.store.get_report(kept))

    async def test_rate_limiting(self) -> None:
        self.service = IntelService(self.store, report_rate_limit=3, rate_window_seconds=60)
        for index in range(3):
            self.assertTrue((await self.service.submit_report(1, REPORTER, TARGET + index, "spam", "s")).ok)
        blocked = await self.service.submit_report(1, REPORTER, TARGET + 9, "spam", "s")
        self.assertFalse(blocked.ok)
        self.assertIn("too quickly", blocked.message)
        limiter = RateLimiter(1, 10)
        self.assertTrue(limiter.allow("k", 1, now=0))
        self.assertFalse(limiter.allow("k", 1, now=5))
        self.assertTrue(limiter.allow("k", 1, now=11))

    async def test_every_admin_action_is_audited(self) -> None:
        report_id = await self.report()
        await self.service.verify(report_id, "verified", STAFF, staff=True)
        await self.service.blacklist_add(OTHER, "raid", "x", STAFF, staff=True)
        await self.service.blacklist_lift(OTHER, STAFF, staff=True)
        actions = {e["action"] for e in await self.service.audit_entries()}
        self.assertTrue({"verify", "blacklist_add", "blacklist_lift", "report", "community_register"} <= actions)


class PrivacyTests(IntelBase):
    async def test_sharing_preferences(self) -> None:
        report_id = await self.report(guild=1)
        await self.service.verify(report_id, "verified", STAFF, staff=True)
        await self.service.set_sharing(1, REPORTER, share_guild_name=False)
        seen = (await self.service.lookup(TARGET, STAFF, 2, False)).data.verified[0]
        self.assertEqual(seen["reporter_display"], "Anonymous community")
        self.assertNotIn("evidence", seen)
        self.assertNotIn("reporter_user_id", seen)
        await self.service.set_sharing(1, REPORTER, share_reports=False)
        self.assertEqual((await self.service.lookup(TARGET, STAFF, 2, False)).data.verified, [])
        own = (await self.service.lookup(TARGET, STAFF, 1, False)).data.verified[0]
        self.assertEqual(own["reporter_display"], "Alpha")
        staff_view = (await self.service.lookup(TARGET, STAFF, 2, True)).data.verified[0]
        self.assertEqual(staff_view["reporter_display"], "Alpha")

    async def test_join_alert_is_opt_in(self) -> None:
        report_id = await self.report(guild=1)
        await self.service.verify(report_id, "verified", STAFF, staff=True)
        self.assertEqual(await self.service.join_alert_reports(2, TARGET), [])
        await self.service.set_sharing(2, REPORTER, alerts_enabled=True)
        self.assertEqual(len(await self.service.join_alert_reports(2, TARGET)), 1)


class MutualServerTests(IntelBase):
    async def test_staff_lookup_lists_servers_member_is_in(self) -> None:
        class Guild:
            def __init__(self, gid, name, members):
                self.id, self.name, self.member_count, self._m = gid, name, 5, members

            def get_member(self, uid):
                return SimpleNamespace(joined_at=None) if uid in self._m else None

            async def fetch_member(self, uid):
                raise LookupError

        guilds = [Guild(2, "Zeta", {TARGET}), Guild(1, "Alpha", {TARGET}), Guild(3, "Other", set())]
        self.service.guilds = lambda: guilds
        staff_view = (await self.service.lookup(TARGET, STAFF, 1, True)).data
        self.assertEqual([s["name"] for s in staff_view.servers], ["Alpha", "Zeta"])
        self.assertIsNone((await self.service.lookup(TARGET, STAFF, 1, False)).data.servers)


class DegradationTests(unittest.IsolatedAsyncioTestCase):
    async def test_unavailable_database_never_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "file"
            blocker.write_text("x")
            service = IntelService(IntelStore(blocker / "db.sqlite3"))
            self.assertFalse(await service.initialize())
            self.assertFalse(service.enabled)
            self.assertFalse((await service.submit_report(1, 2, 3, "scam", "s")).ok)
            self.assertEqual(await service.blacklist(), [])
            self.assertEqual(await service.sweep_expired(), 0)

    async def test_failure_after_start_is_contained(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = IntelStore(Path(tmp) / "i.sqlite3")
            service = IntelService(store)
            await service.initialize()
            (Path(tmp) / "i.sqlite3").write_bytes(b"not a database")
            for suffix in ("-wal", "-shm"):
                (Path(tmp) / f"i.sqlite3{suffix}").unlink(missing_ok=True)
            result = await service.register_community(1, "A", 1)
            self.assertFalse(result.ok)
            self.assertEqual(await service.communities(), [])

    async def test_identity_lookup_uses_fetch_user(self) -> None:
        async def fetch(user_id: int):
            return SimpleNamespace(name="eve", display_name="Eve", bot=False)

        service = IntelService(IntelStore(Path("unused")), fetch_user=fetch)
        identity = await service.lookup_identity(TARGET)
        self.assertEqual(identity["name"], "eve")
        self.assertEqual(identity["created_at"], snowflake_created(TARGET))


class DashboardTests(IntelBase):
    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        self.database = Database(Path(self.tmp.name) / "d.sqlite3")
        await self.database.initialize()
        bot = SimpleNamespace(guilds=[], intel_service=self.service)
        self.app = create_dashboard_app(bot, self.database, SimpleNamespace(), SimpleNamespace())

    def route(self, path: str, method: str = "GET"):
        return next(r for r in self.app.routes if getattr(r, "path", None) == path and method in r.methods)

    async def test_routes_registered(self) -> None:
        paths = {getattr(r, "path", "") for r in self.app.routes}
        for expected in ("/intel", "/intel/search", "/intel/reports", "/intel/reports/{report_id}",
                         "/intel/blacklist", "/intel/communities", "/intel/history", "/intel/verifications",
                         "/intel/appeals", "/intel/notifications", "/intel/settings",
                         "/api/intel/overview", "/api/intel/lookup/{user_id}", "/api/intel/reports"):
            self.assertIn(expected, paths)

    async def test_overview_and_report_pages_render_escaped(self) -> None:
        admin = Session(User(1, "op", "admin"), "csrf", None)
        await self.service.submit_report(1, REPORTER, TARGET, "scam", "<script>alert(1)</script>")
        page = (await self.route("/intel").endpoint(SimpleNamespace(query_params={}), (admin, True))).body.decode()
        self.assertIn("GLOBAL INTELLIGENCE", page)
        self.assertNotIn("<script>alert(1)", page)
        detail = (await self.route("/intel/reports/{report_id}").endpoint(
            1, SimpleNamespace(query_params={}), (admin, True))).body.decode()
        self.assertIn("&lt;script&gt;alert(1)", detail)
        self.assertIn("Update verification", detail)
        read_only = (await self.route("/intel/reports/{report_id}").endpoint(
            1, SimpleNamespace(query_params={}), (admin, False))).body.decode()
        self.assertNotIn("Update verification", read_only)

    async def test_json_overview(self) -> None:
        admin = Session(User(1, "op", "admin"), "csrf", None)
        await self.report()
        response = await self.route("/api/intel/overview").endpoint((admin, True))
        self.assertIn(b'"reports":1', response.body)

    async def test_unavailable_service_renders_notice(self) -> None:
        self.service.enabled = False
        admin = Session(User(1, "op", "admin"), "csrf", None)
        page = (await self.route("/intel").endpoint(SimpleNamespace(query_params={}), (admin, True))).body.decode()
        self.assertIn("disabled or its database is unavailable", page)


if __name__ == "__main__":
    unittest.main()
