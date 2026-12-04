from __future__ import annotations

import os
import unittest
from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import urlencode

import asyncpg

from sentinel.accounts.migrate import run_migrations
from sentinel.accounts.store import AccountStore
from sentinel.staff import rbac
from sentinel.staff.rbac import EscalationError
from sentinel.staff.store import StaffError, StaffStore, now

URL = os.getenv("TEST_DATABASE_URL")


class RbacTests(unittest.TestCase):
    def test_ownership_only_cannot_be_delegated(self) -> None:
        perms = rbac.effective_permissions("moderator", ["staff_ids.manage", "audit.view"])
        self.assertIn("audit.view", perms)
        self.assertNotIn("staff_ids.manage", perms)
        admin = rbac.Actor(1, "a", "admin", "x", rbac.effective_permissions("admin"))
        with self.assertRaises(EscalationError):
            rbac.check_can_grant(admin, ["incidents.resolve"])
        with self.assertRaises(EscalationError):
            rbac.check_can_grant(admin, ["permits.approve"])  # admin does not hold it
        with self.assertRaises(EscalationError):
            rbac.check_can_assign_position("assistant_owner", "co_owner")
        with self.assertRaises(EscalationError):
            rbac.check_can_assign_position("co_owner", "owner")


@unittest.skipUnless(URL, "TEST_DATABASE_URL not set")
class StaffStoreTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.pool = await asyncpg.create_pool(URL, min_size=1, max_size=4)
        await self.pool.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
        await run_migrations(self.pool)
        self.accounts = AccountStore(self.pool)
        self.staff = StaffStore(self.pool, b"pepper")
        self.users = {}
        for name in ("owner", "coowner", "admin", "mod", "mod2", "rando"):
            self.users[name] = (await self.accounts.create_user(name, "password-12345678")).id
        await self.staff.ensure_owner(self.users["owner"])
        self.owner = await self.actor("owner")
        for name, pos in (("coowner", "co_owner"), ("admin", "admin"), ("mod", "moderator"), ("mod2", "moderator")):
            await self.staff.add_staff(self.owner, name, pos, "Dept", None)

    async def asyncTearDown(self) -> None:
        await self.pool.close()

    async def actor(self, name: str):
        return self.staff.actor_from_profile(await self.staff.get_profile(self.users[name]))

    async def active_id(self, name: str) -> str:
        raw = await self.staff.generate_id(self.owner, self.users[name], False, "", None)
        ref = await self.staff.live_id_ref(self.users[name])
        await self.staff.set_id_status(self.owner, ref, "activate", "", None)
        return raw

    async def test_official_grant_revoke_and_owner_protection(self) -> None:
        mod, owner_uid = self.users["mod"], self.users["owner"]
        await self.pool.execute("UPDATE users SET discord_id=$2 WHERE id=$1", owner_uid, 9001)
        await self.pool.execute("UPDATE users SET discord_id=$2 WHERE id=$1", self.users["rando"], 9002)
        self.staff.protected_discord_ids = {9001}
        # a manual moderator becomes an Official and gets the old position back on revoke
        self.assertTrue(await self.staff.ensure_official(mod))
        profile = await self.staff.get_profile(mod)
        self.assertEqual((profile["position"], profile["source"], profile["prior_position"]),
                         ("sentinel_official", "discord_role", "moderator"))
        self.assertFalse(await self.staff.ensure_official(mod))
        self.assertTrue(await self.staff.revoke_official(mod, "role removed"))
        self.assertEqual((await self.staff.get_profile(mod))["position"], "moderator")
        # a fresh Official gets a profile that must issue its own first ID; revoking removes it
        rando = self.users["rando"]
        await self.staff.ensure_official(rando)
        self.assertTrue((await self.staff.get_profile(rando))["needs_initial_id"])
        self.assertEqual((await self.staff.get_profile_by_discord(9002))["user_id"], rando)
        self.assertTrue(await self.staff.revoke_official(rando, "role removed"))
        self.assertIsNone(await self.staff.get_profile(rando))
        # revoke never touches manual profiles or the owner
        self.assertFalse(await self.staff.revoke_official(self.users["admin"], "x"))
        self.assertFalse(await self.staff.revoke_official(owner_uid, "x"))
        # nobody else can change, lock, remove or re-ID the protected owner
        co = await self.actor("coowner")
        for call in (
            self.staff.update_staff(co, owner_uid, None, "x", [], [], None),
            self.staff.set_account_status(co, owner_uid, "locked", "r", None),
            self.staff.remove_staff(co, owner_uid, None),
            self.staff.generate_id(co, owner_uid, True, "r", None),
        ):
            with self.assertRaises(EscalationError):
                await call
        actions = {r["action"] for r in await self.staff.list_audit(200)}
        self.assertTrue({"staff.official_granted", "staff.official_revoked"} <= actions)

    async def test_owner_id_reset_allows_reissue_once_per_key(self) -> None:
        uid = self.users["owner"]
        first = await self.staff.generate_id(self.owner, uid, False, "initial", None, initial_owner=True)
        self.assertFalse((await self.staff.get_profile(uid))["needs_initial_id"])
        self.assertTrue(await self.staff.reset_owner_id(uid, "owner"))
        self.assertTrue((await self.staff.get_profile(uid))["needs_initial_id"])
        second = await self.staff.generate_id(self.owner, uid, True, "again", None, initial_owner=True)
        self.assertNotEqual(first, second)
        self.assertFalse(await self.staff.reset_owner_id(uid, "owner"))
        self.assertFalse((await self.staff.get_profile(uid))["needs_initial_id"])
        self.assertTrue(await self.staff.reset_owner_id(uid, "owner:2"))
        self.assertFalse(await self.staff.reset_owner_id(self.users["mod"], "mod"))

    async def test_id_is_hashed_pending_and_needs_activation(self) -> None:
        raw = await self.staff.generate_id(self.owner, self.users["mod"], False, "", None)
        self.assertEqual(len(raw), 12)
        row = await self.pool.fetchrow("SELECT * FROM staff_ids WHERE user_id=$1", self.users["mod"])
        self.assertEqual(row["status"], "pending")
        self.assertNotIn(raw, "|".join(str(v) for v in row.values()))
        outcome, token = await self.staff.verify_id(self.users["mod"], raw, "1.1.1.1", "ua")
        self.assertEqual((outcome, token), ("inactive", None))
        await self.staff.set_id_status(self.owner, row["id"], "activate", "", None)
        outcome, token = await self.staff.verify_id(self.users["mod"], raw, "1.1.1.1", "ua")
        self.assertEqual(outcome, "ok")
        self.assertIsNotNone(await self.staff.get_staff_session(token))

    async def test_suspend_kills_sessions_and_replace_revokes_old(self) -> None:
        raw = await self.active_id("mod")
        _, token = await self.staff.verify_id(self.users["mod"], raw, "1.1.1.1", "ua")
        ref = await self.staff.live_id_ref(self.users["mod"])
        await self.staff.set_id_status(self.owner, ref, "suspend", "stolen?", None)
        self.assertIsNone(await self.staff.get_staff_session(token))
        new = await self.staff.generate_id(self.owner, self.users["mod"], True, "compromised", None)
        old = await self.pool.fetchval("SELECT status FROM staff_ids WHERE id=$1", ref)
        self.assertEqual(old, "revoked")
        self.assertNotEqual(new, raw)
        with self.assertRaises(StaffError):
            await self.staff.set_id_status(self.owner, ref, "activate", "", None)

    async def test_bruteforce_pauses_account_and_opens_incident(self) -> None:
        await self.active_id("mod")
        for _ in range(5):
            outcome, _ = await self.staff.verify_id(self.users["mod"], "123456789012", "2.2.2.2", "ua")
        self.assertEqual(outcome, "rate_limited")
        profile = await self.staff.get_profile(self.users["mod"])
        self.assertEqual(profile["status"], "locked")
        self.assertIsNotNone(profile["locked_until"])  # temporary, not permanent
        incidents = await self.staff.list_incidents()
        self.assertEqual(incidents[0]["kind"], "id_bruteforce")

    async def test_using_someone_elses_id_is_critical_and_locks(self) -> None:
        await self.active_id("mod")
        other = await self.active_id("mod2")
        await self.pool.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at) VALUES ('h',$1,'c',now()+interval '1 hour')",
            self.users["mod"])
        outcome, _ = await self.staff.verify_id(self.users["mod"], other, "3.3.3.3", "ua")
        self.assertEqual(outcome, "locked")
        inc = (await self.staff.list_incidents())[0]
        self.assertEqual((inc["kind"], inc["severity"]), ("foreign_id_used", "critical"))
        self.assertEqual((await self.staff.get_profile(self.users["mod"]))["status"], "locked")
        self.assertEqual(await self.pool.fetchval("SELECT count(*) FROM sessions WHERE user_id=$1", self.users["mod"]), 0)
        self.assertGreaterEqual(await self.staff.unread_count(self.users["owner"]), 1)
        self.assertIn("mod2", inc["reason"])

    async def test_unauthorized_attempt_locks_but_denied_view_only_warns(self) -> None:
        mod = await self.actor("mod")
        args = (mod, "security.view", "View Security Center", "medium", False, "1.1.1.1", "ua", "abc")
        self.assertIsNone(await self.staff.evaluate_request(*args))  # first denial: warning only
        incident = await self.staff.evaluate_request(mod, "staff_ids.manage", "Generate Staff ID", "high", True, "1.1.1.1", "ua", "abc")
        self.assertIsNotNone(incident)
        self.assertEqual((await self.staff.get_profile(self.users["mod"]))["status"], "locked")

    async def test_incident_resolution_rules(self) -> None:
        mod = await self.actor("mod")
        incident = await self.staff.evaluate_request(mod, "staff_ids.manage", "Generate Staff ID", "high", True, None, None, None)
        admin = await self.actor("admin")
        with self.assertRaises(EscalationError):
            await self.staff.resolve_incident(admin, incident, "false_positive", "", None)
        await self.staff.resolve_incident(self.owner, incident, "false_positive", "legit", None)
        self.assertEqual((await self.staff.get_profile(self.users["mod"]))["status"], "active")
        self.assertEqual((await self.staff.get_incident(incident))["status"], "false_positive")

    async def test_cannot_manage_ids_without_ownership_or_above_rank(self) -> None:
        admin = await self.actor("admin")
        with self.assertRaises(EscalationError):
            await self.staff.generate_id(admin, self.users["mod"], False, "", None)
        co = await self.actor("coowner")
        with self.assertRaises(EscalationError):
            await self.staff.generate_id(co, self.users["owner"], False, "", None)
        with self.assertRaises(EscalationError):
            await self.staff.update_staff(admin, self.users["mod"], None, None, ["audit.view"], [], None)

    async def test_audit_log_is_chained_and_immutable(self) -> None:
        await self.active_id("mod")
        ok, count, _ = await self.staff.verify_audit_chain()
        self.assertTrue(ok)
        self.assertGreater(count, 3)
        with self.assertRaises(asyncpg.PostgresError):
            await self.pool.execute("UPDATE staff_audit_log SET action='x'")
        with self.assertRaises(asyncpg.PostgresError):
            await self.pool.execute("DELETE FROM staff_audit_log")
        with self.assertRaises(asyncpg.PostgresError):
            await self.pool.execute("TRUNCATE staff_audit_log")
        # Even a superuser bypassing the trigger is detected by the hash chain.
        async with self.pool.acquire() as conn:
            await conn.execute("ALTER TABLE staff_audit_log DISABLE TRIGGER staff_audit_log_no_change")
            await conn.execute("UPDATE staff_audit_log SET actor_label='evil' WHERE seq=2")
            await conn.execute("ALTER TABLE staff_audit_log ENABLE TRIGGER staff_audit_log_no_change")
        ok, _, bad = await self.staff.verify_audit_chain()
        self.assertEqual((ok, bad), (False, 2))

    async def test_permits_respect_issuer_authority(self) -> None:
        admin, mod = await self.actor("admin"), await self.actor("mod")
        exp = now() + timedelta(days=3)
        with self.assertRaises(EscalationError):  # moderator cannot issue permits at all
            await self.staff.create_permit(mod, self.users["mod2"], "moderation_commands", "", [], "r", exp, None)
        with self.assertRaises(EscalationError):  # admin lacks nothing for this but not for peers/self
            await self.staff.create_permit(admin, self.users["admin"], "rule_bypass", "", ["anti_spam"], "r", exp, None)
        with self.assertRaises(StaffError):
            await self.staff.create_permit(admin, self.users["mod"], "rule_bypass", "", ["anti_spam"], "r", now() + timedelta(days=90), None)
        pid = await self.staff.create_permit(admin, self.users["mod"], "rule_bypass", "123456789012345678", ["anti_spam"], "event", exp, None)
        self.assertEqual((await self.staff.list_permits())[0]["status"], "pending")
        with self.assertRaises(EscalationError):  # no self approval / admin cannot approve
            await self.staff.decide_permit(admin, pid, "approve", None)
        await self.pool.execute("UPDATE users SET discord_id=555 WHERE id=$1", self.users["mod"])
        self.assertFalse(await self.staff.has_active_permit(555, "rule_bypass", "anti_spam"))
        await self.staff.decide_permit(self.owner, pid, "approve", None)
        self.assertTrue(await self.staff.has_active_permit(555, "rule_bypass", "anti_spam"))
        self.assertFalse(await self.staff.has_active_permit(555, "rule_bypass", "anti_raid"))
        await self.staff.decide_permit(admin, pid, "disable", None)
        self.assertFalse(await self.staff.has_active_permit(555, "rule_bypass", "anti_spam"))
        await self.staff.decide_permit(self.owner, pid, "revoke", None)
        self.assertEqual((await self.staff.list_permits())[0]["status"], "revoked")
        self.assertEqual(len(await self.staff.permit_history(pid)), 4)

    async def test_session_idle_timeout(self) -> None:
        raw = await self.active_id("mod")
        _, token = await self.staff.verify_id(self.users["mod"], raw, None, None)
        await self.pool.execute("UPDATE staff_sessions SET last_seen_at = now() - interval '31 minutes'")
        self.assertIsNone(await self.staff.get_staff_session(token))


@unittest.skipUnless(URL, "TEST_DATABASE_URL not set")
class PortalHttpTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        import httpx
        from sentinel.administration.dashboard import create_dashboard_app

        self.pool = await asyncpg.create_pool(URL, min_size=1, max_size=4)
        await self.pool.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
        await run_migrations(self.pool)
        self.accounts = AccountStore(self.pool)
        self.staff = StaffStore(self.pool, b"pepper")
        self.accounts.staff = self.staff
        self.ids = {}
        for name in ("owner", "mod", "nobody"):
            self.ids[name] = (await self.accounts.create_user(name, "password-12345678")).id
        await self.staff.ensure_owner(self.ids["owner"])
        owner = self.staff.actor_from_profile(await self.staff.get_profile(self.ids["owner"]))
        await self.staff.add_staff(owner, "mod", "moderator", "Mods", None)
        self.owner = owner
        bot = SimpleNamespace(guilds=[], latency=0.05)
        settings = SimpleNamespace(owner_user_id=None, discord_token="t", registration_enabled=False)
        self.app = create_dashboard_app(bot, SimpleNamespace(), settings, self.accounts)
        self.httpx = httpx

    async def asyncTearDown(self) -> None:
        await self.pool.close()

    def client(self):
        return self.httpx.AsyncClient(transport=self.httpx.ASGITransport(app=self.app), base_url="https://t",
                                      headers={"origin": "https://t"})

    async def login(self, c, name):
        r = await c.post("/login", content=urlencode({"username": name, "password": "password-12345678"}),
                         headers={"content-type": "application/x-www-form-urlencoded"})
        self.assertEqual(r.status_code, 303)
        row = await self.pool.fetchrow("SELECT csrf_token FROM sessions WHERE user_id=$1 ORDER BY created_at DESC", self.ids[name])
        return row["csrf_token"]

    async def post(self, c, path, csrf, **fields):
        return await c.post(path, content=urlencode({"csrf_token": csrf, **fields}),
                            headers={"content-type": "application/x-www-form-urlencoded"})

    async def test_members_never_see_the_portal(self) -> None:
        async with self.client() as c:
            self.assertEqual((await c.get("/portal/overview")).headers["location"], "/login")
            await self.login(c, "nobody")
            r = await c.get("/portal/overview")
            self.assertEqual(r.status_code, 404)
            self.assertNotIn("Staff Portal", (await c.get("/portal/unlock")).text.replace("This area does not exist", ""))

    async def test_full_owner_flow_and_moderator_escalation(self) -> None:
        async with self.client() as c:
            csrf = await self.login(c, "owner")
            r = await c.get("/portal/overview")
            self.assertEqual(r.headers["location"], "/portal/unlock")
            r = await self.post(c, "/portal/unlock", csrf, staff_id="000000000000")
            self.assertIn("not valid", (await c.get(r.headers["location"])).text)
            # Owner issues their own initial ID once.
            self.assertIn("Issue your Owner", (await c.get("/portal/unlock")).text)
            r = await self.post(c, "/portal/issue-owner-id", csrf)
            import re
            raw = re.search(r'data-copy="(\d{12})"', r.text).group(1)
            self.assertEqual((await self.post(c, "/portal/issue-owner-id", csrf)).status_code, 403)
            r = await self.post(c, "/portal/unlock", csrf, staff_id=raw)
            self.assertEqual(r.status_code, 303)
            for path in ("overview", "security", "staff-management", "permits", "audit", "bot", "servers", "account", "ownership", "staff"):
                page = await c.get(f"/portal/{path}")
                self.assertEqual(page.status_code, 200, path)
            self.assertIn("chain intact", (await c.get("/portal/audit")).text)
            # CSRF is enforced.
            self.assertEqual((await self.post(c, "/portal/staff-management/id/generate", "bad", user_id=self.ids["mod"])).status_code, 403)
            r = await self.post(c, "/portal/staff-management/id/generate", csrf, user_id=self.ids["mod"])
            modid = re.search(r'data-copy="(\d{12})"', r.text).group(1)

        async with self.client() as m:
            mcsrf = await self.login(m, "mod")
            self.assertIn("not active", (await m.get((await self.post(m, "/portal/unlock", mcsrf, staff_id=modid)).headers["location"])).text)
            ref = await self.staff.live_id_ref(self.ids["mod"])
            await self.staff.set_id_status(self.owner, ref, "activate", "", None)
            self.assertEqual((await self.post(m, "/portal/unlock", mcsrf, staff_id=modid)).status_code, 303)
            page = await m.get("/portal/staff")
            self.assertNotIn("/portal/ownership", page.text)  # hidden nav
            self.assertNotIn("/portal/audit", page.text)
            self.assertEqual((await m.get("/portal/audit")).status_code, 403)  # server-side check, warning only
            r = await self.post(m, "/portal/staff-management/id/generate", mcsrf, user_id=self.ids["owner"])
            self.assertEqual(r.status_code, 303)
            self.assertIn("incident=", r.headers["location"])
            self.assertEqual((await self.staff.get_profile(self.ids["mod"]))["status"], "locked")
            self.assertEqual((await m.get("/portal/overview")).headers["location"], "/login")
            self.assertEqual((await m.get("/dashboard")).status_code, 303)  # base session revoked too
        incident = (await self.staff.list_incidents())[0]
        self.assertEqual(incident["severity"], "critical")
        async with self.client() as c:
            csrf = await self.login(c, "owner")
            await self.post(c, "/portal/unlock", csrf, staff_id=raw)
            page = await c.get("/portal/security")
            self.assertIn("Restore account access", page.text)
            self.assertIn("Generate replacement ID", page.text)
            await self.post(c, "/portal/security/incident", csrf, incident_id=incident["id"], decision="restore")
        self.assertEqual((await self.staff.get_profile(self.ids["mod"]))["status"], "active")


if __name__ == "__main__":
    unittest.main()
