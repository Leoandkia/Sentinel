from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from sentinel.accounts.store import Session, User
from sentinel.database.manager import Database
from sentinel.security.auth import is_staff
from sentinel.security.authz import (
    Authorizer, Level, is_trusted, manages_guild, permissions_for, set_authorizer,
)
from sentinel.staff import rbac
from sentinel.staff.rbac import EscalationError

OWNER, OFFICIAL, OFFICIAL2, RANDOM, OUTSIDER = 1001, 2002, 2003, 3003, 4004
HOME, OTHER = 50, 60
ROLE_ID = 777


class Role(SimpleNamespace):
    pass


class Member:
    def __init__(self, uid: int, guild: "Guild", roles: list[Role] | None = None) -> None:
        self.id, self.guild, self.roles, self.bot = uid, guild, list(roles or []), False
        self.joined_at = None
        self.guild_permissions = SimpleNamespace(manage_guild=False)


class Guild:
    def __init__(self, gid: int, role_name: str = "Sentinel Official") -> None:
        self.id = gid
        self.role = Role(id=ROLE_ID + gid, name=role_name)
        self.roles = [self.role]
        self.members: dict[int, Member] = {}

    def add(self, uid: int, official: bool = False) -> Member:
        member = Member(uid, self, [self.role] if official else [])
        self.members[uid] = member
        return member

    def get_member(self, uid):
        return self.members.get(uid)

    def get_role(self, rid):
        return self.role if rid == self.role.id else None

    async def fetch_member(self, uid):
        raise LookupError


class FakeStaff:
    """Stands in for the Postgres StaffStore."""

    def __init__(self) -> None:
        self.profiles: dict[int, dict] = {}
        self.calls: list[tuple] = []
        self.protected_discord_ids: set[int] = set()

    async def get_profile(self, user_id):
        return self.profiles.get(user_id)

    async def get_profile_by_discord(self, discord_id):
        return next((p for p in self.profiles.values() if p.get("discord_id") == discord_id), None)

    async def ensure_owner(self, user_id):
        self.profiles[user_id] = {**self.profiles.get(user_id, {}), "user_id": user_id, "position": "owner", "status": "active", "source": "manual"}
        self.calls.append(("owner", user_id))
        return True

    async def ensure_official(self, user_id, granted_by=None):
        if user_id in self.profiles:
            return False
        self.profiles[user_id] = {"user_id": user_id, "position": "sentinel_official", "status": "active",
                                  "source": "discord_role", "discord_id": self._did(user_id)}
        self.calls.append(("official", user_id))
        return True

    async def revoke_official(self, user_id, reason):
        profile = self.profiles.get(user_id)
        if profile and profile["source"] == "discord_role":
            del self.profiles[user_id]
            self.calls.append(("revoked", user_id))
            return True
        return False

    async def audit(self, *args, **kwargs):
        self.calls.append(("audit", args[1]))

    def actor_from_profile(self, profile):
        return rbac.Actor(profile["user_id"], "u", profile["position"], "d",
                          rbac.effective_permissions(profile["position"], [], []))

    @staticmethod
    def _did(user_id):
        return user_id + 100000


class AuthzBase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.database = Database(Path(self.tmp.name) / "s.sqlite3")
        await self.database.initialize()
        self.home, self.other = Guild(HOME), Guild(OTHER, role_name="Sentinel Official")
        self.settings = SimpleNamespace(owner_user_id=OWNER)
        self.authz = Authorizer(
            self.settings, self.database, lambda: [self.home, self.other],
            official_guild_id=HOME, max_officials=2,
        )
        await self.authz.initialize()
        set_authorizer(self.authz)
        self.addCleanup(set_authorizer, None)
        self.addAsyncCleanup(self._cleanup)

    async def _cleanup(self) -> None:
        self.tmp.cleanup()

    async def make_official(self, uid: int) -> Member:
        member = self.home.add(uid, official=True)
        await self.authz.on_role_gained(member, OWNER)
        return member


class LevelTests(AuthzBase):
    async def test_owner_needs_no_role_database_or_approval(self) -> None:
        member = self.other.add(OWNER)  # no role, no staff rows, different server
        self.assertIs(await self.authz.level_of(OWNER, member), Level.OWNER)
        self.assertIs(await self.authz.level_of(OWNER), Level.OWNER)
        self.assertTrue(await is_staff(member, self.settings, self.database))

    async def test_application_owner_is_owner_even_without_bot_owner_id(self) -> None:
        bare = Authorizer(SimpleNamespace(owner_user_id=None), self.database)
        self.assertIs(await bare.level_of(OWNER), Level.NONE)
        bare.add_owner(OWNER)
        self.assertIs(await bare.level_of(OWNER), Level.OWNER)

    async def test_official_is_recognised_as_staff_automatically(self) -> None:
        member = await self.make_official(OFFICIAL)
        self.assertIs(await self.authz.level_of(OFFICIAL, member), Level.OFFICIAL)
        self.assertTrue(await is_staff(member, self.settings, self.database))
        self.assertTrue(await is_trusted(member))
        # also recognised from another server and from the dashboard (no member object)
        elsewhere = self.other.add(OFFICIAL)
        self.assertIs(await self.authz.level_of(OFFICIAL, elsewhere), Level.OFFICIAL)
        self.assertIs(await self.authz.level_of(OFFICIAL), Level.OFFICIAL)

    async def test_regular_member_is_denied(self) -> None:
        member = self.home.add(RANDOM)
        self.assertIs(await self.authz.level_of(RANDOM, member), Level.NONE)
        self.assertFalse(await is_staff(member, self.settings, self.database))
        self.assertFalse(await manages_guild(member))
        self.assertFalse(await self.authz.can(RANDOM, "servers.manage", member))

    async def test_look_alike_role_in_another_server_grants_nothing(self) -> None:
        fake = self.other.add(OUTSIDER, official=True)
        await self.authz.on_role_gained(fake, OWNER)
        self.assertIs(await self.authz.level_of(OUTSIDER, fake), Level.NONE)

    async def test_disabled_without_configured_guild(self) -> None:
        bare = Authorizer(self.settings, self.database, lambda: [self.home])
        member = self.home.add(OFFICIAL, official=True)
        await bare.on_role_gained(member, OWNER)
        self.assertIs(await bare.level_of(OFFICIAL, member), Level.NONE)

    async def test_local_staff_list_is_staff_level_but_not_sentinel_wide(self) -> None:
        member = self.home.add(RANDOM)
        await self.database.add_staff(HOME, RANDOM, OWNER)
        self.assertIs(await self.authz.level_of(RANDOM, member), Level.STAFF)
        self.assertTrue(await is_staff(member, self.settings, self.database))
        self.assertFalse(await self.authz.is_sentinel_staff(RANDOM, member))


class LifecycleTests(AuthzBase):
    async def test_removing_the_role_removes_access(self) -> None:
        member = await self.make_official(OFFICIAL)
        self.assertIs(await self.authz.level_of(OFFICIAL, member), Level.OFFICIAL)
        member.roles.clear()
        await self.authz.on_role_lost(member)
        self.assertIs(await self.authz.level_of(OFFICIAL, member), Level.NONE)
        self.assertFalse(await is_staff(member, self.settings, self.database))

    async def test_role_lost_without_event_is_still_caught(self) -> None:
        member = await self.make_official(OFFICIAL)
        member.roles.clear()  # no gateway event processed
        self.assertIs(await self.authz.level_of(OFFICIAL, member), Level.NONE)

    async def test_regranting_the_role_alone_does_not_restore_access(self) -> None:
        member = await self.make_official(OFFICIAL)
        member.roles.clear()
        await self.authz.on_role_lost(member)
        member.roles.append(self.home.role)
        self.assertIs(await self.authz.level_of(OFFICIAL, member), Level.NONE)
        self.assertEqual(await self.authz.on_role_gained(member, OFFICIAL2), "rejected")

    async def test_only_an_owner_can_grant_the_role(self) -> None:
        sneaky = self.home.add(RANDOM, official=True)
        self.assertEqual(await self.authz.on_role_gained(sneaky, OFFICIAL), "rejected")
        self.assertEqual(await self.authz.on_role_gained(sneaky, None), "rejected")
        self.assertIs(await self.authz.level_of(RANDOM, sneaky), Level.NONE)
        self.assertEqual(await self.authz.on_role_gained(sneaky, OWNER), "approved")
        self.assertIs(await self.authz.level_of(RANDOM, sneaky), Level.OFFICIAL)

    async def test_team_cap(self) -> None:
        await self.make_official(OFFICIAL)
        await self.make_official(OFFICIAL2)
        third = self.home.add(RANDOM, official=True)
        self.assertEqual(await self.authz.on_role_gained(third, OWNER), "cap")
        self.assertIs(await self.authz.level_of(RANDOM, third), Level.NONE)

    async def test_owner_revoke_beats_the_role(self) -> None:
        member = await self.make_official(OFFICIAL)
        await self.authz.revoke(OFFICIAL, OWNER, "test")
        self.assertIs(await self.authz.level_of(OFFICIAL, member), Level.NONE)

    async def test_startup_reconcile_grandfathers_holders_and_drops_stale(self) -> None:
        holder = self.home.add(OFFICIAL, official=True)
        self.home.role.members = [holder]
        self.assertEqual(await self.authz.reconcile(), 1)
        self.assertIs(await self.authz.level_of(OFFICIAL, holder), Level.OFFICIAL)
        holder.roles.clear()
        self.home.role.members = []
        await self.authz.reconcile()
        self.assertIs(await self.authz.level_of(OFFICIAL, holder), Level.NONE)

    async def test_every_change_is_audited(self) -> None:
        member = await self.make_official(OFFICIAL)
        await self.authz.on_role_gained(self.home.add(RANDOM, official=True), OFFICIAL)
        member.roles.clear()
        await self.authz.on_role_lost(member)
        actions = [e["action"] for e in await self.authz.audit_entries()]
        for expected in ("official_approved", "official_grant_rejected", "official_revoked"):
            self.assertIn(expected, actions)


class PortalAndDashboardTests(AuthzBase):
    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        self.staff = FakeStaff()
        self.authz.attach_staff(self.staff)

    def user(self, uid: int, role: str = "user") -> User:
        return User(uid, f"u{uid}", role, discord_id=uid)

    async def test_owner_is_protected_through_shared_set(self) -> None:
        self.assertIs(self.staff.protected_discord_ids, self.authz.owner_ids)
        self.assertIn(OWNER, self.staff.protected_discord_ids)

    async def test_sync_grants_official_portal_access_then_revokes_it(self) -> None:
        member = await self.make_official(OFFICIAL)
        self.staff._did = lambda uid: uid  # profiles keyed by discord id in this fake
        profile = await self.authz.sync_profile(self.staff, self.user(OFFICIAL))
        self.assertEqual(profile["position"], "sentinel_official")
        member.roles.clear()
        await self.authz.on_role_lost(member)
        self.assertIsNone(await self.authz.sync_profile(self.staff, self.user(OFFICIAL)))
        self.assertIn(("revoked", OFFICIAL), self.staff.calls)

    async def test_sync_owner_without_any_existing_profile(self) -> None:
        profile = await self.authz.sync_profile(self.staff, self.user(OWNER))
        self.assertEqual(profile["position"], "owner")

    async def test_regular_account_gets_nothing_and_unlinked_account_cannot_be_elevated(self) -> None:
        self.assertIsNone(await self.authz.sync_profile(self.staff, self.user(RANDOM)))
        unlinked = Session(User(9, "pw-user", "user"), "c", frozenset())
        self.assertIs(await self.authz.elevate_session(unlinked), unlinked)

    async def test_session_elevation_follows_the_role(self) -> None:
        member = await self.make_official(OFFICIAL)
        plain = Session(self.user(OFFICIAL), "c", frozenset({HOME}))
        elevated = await self.authz.elevate_session(plain)
        self.assertTrue(elevated.user.is_admin)
        self.assertIsNone(elevated.guild_ids)
        member.roles.clear()
        again = await self.authz.elevate_session(plain)
        self.assertFalse(again.user.is_admin)
        self.assertEqual(again.guild_ids, frozenset({HOME}))
        owner = await self.authz.elevate_session(Session(self.user(OWNER), "c", frozenset()))
        self.assertTrue(owner.user.is_admin)

    async def test_portal_staff_with_permission_counts_for_intel(self) -> None:
        self.staff.profiles[5] = {"user_id": 5, "position": "admin", "status": "active", "source": "manual", "discord_id": 5555}
        self.assertTrue(await self.authz.can(5555, "servers.manage"))
        self.staff.profiles[5]["status"] = "locked"
        self.assertFalse(await self.authz.can(5555, "servers.manage"))


class RbacTests(unittest.TestCase):
    def test_level_permissions_are_defined(self) -> None:
        self.assertEqual(permissions_for(Level.NONE), frozenset())
        owner, official = permissions_for(Level.OWNER), permissions_for(Level.OFFICIAL)
        self.assertEqual(owner, frozenset(rbac.PERMISSIONS))
        self.assertTrue({"servers.manage", "staff.manage", "audit.view", "security.view", "ownership.center"} <= official)
        self.assertNotIn("permissions.grant", official)
        self.assertLess(official, owner)

    def test_official_outranks_staff_but_not_owner_and_cannot_be_assigned_by_hand(self) -> None:
        self.assertGreater(rbac.rank("sentinel_official"), rbac.rank("assistant_owner"))
        self.assertLess(rbac.rank("sentinel_official"), rbac.rank("owner"))
        with self.assertRaises(EscalationError):
            rbac.check_can_manage("sentinel_official", 1, "owner", 2)
        with self.assertRaises(EscalationError):
            rbac.check_can_assign_position("owner", "sentinel_official")
        with self.assertRaises(EscalationError):
            rbac.check_can_assign_position("owner", "owner")
        official = rbac.Actor(1, "o", "sentinel_official", "x", permissions_for(Level.OFFICIAL))
        with self.assertRaises(EscalationError):
            rbac.check_can_grant(official, ["permissions.grant"])


if __name__ == "__main__":
    unittest.main()
