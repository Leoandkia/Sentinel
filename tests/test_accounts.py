from __future__ import annotations

import os
import unittest

import asyncpg

from sentinel.accounts.discord_oauth import managed_guilds
from sentinel.accounts.migrate import run_migrations
from sentinel.accounts.passwords import hash_password, verify_password
from sentinel.accounts.store import AccountStore, DiscordAccountConflict


class PasswordTests(unittest.TestCase):
    def test_hash_is_salted_and_verifiable(self) -> None:
        first, second = hash_password("correct horse battery"), hash_password("correct horse battery")
        self.assertNotEqual(first, second)
        self.assertNotIn("correct horse", first)
        self.assertTrue(verify_password("correct horse battery", first))
        self.assertFalse(verify_password("wrong", first))
        self.assertFalse(verify_password("x", "garbage"))


class DiscordPermissionTests(unittest.TestCase):
    def test_only_owner_admin_or_manage_server_count(self) -> None:
        guilds = [
            {"id": "1", "owner": True, "permissions": "0"},
            {"id": "2", "owner": False, "permissions": str(0x8)},
            {"id": "3", "owner": False, "permissions": str(0x20)},
            {"id": "4", "owner": False, "permissions": str(0x400)},
        ]
        self.assertEqual(managed_guilds(guilds), frozenset({1, 2, 3}))


@unittest.skipUnless(os.getenv("TEST_DATABASE_URL"), "TEST_DATABASE_URL not set")
class AccountStoreTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.pool = await asyncpg.create_pool(os.environ["TEST_DATABASE_URL"], min_size=1, max_size=3)
        await self.pool.execute(
            "DROP SCHEMA public CASCADE; CREATE SCHEMA public"
        )
        self.assertEqual(
            await run_migrations(self.pool),
            ["0001_accounts", "0002_discord_login", "0003_discord_username", "0004_staff_platform", "0005_sentinel_official"],
        )
        self.store = AccountStore(self.pool)

    async def asyncTearDown(self) -> None:
        await self.pool.close()

    async def test_migrations_are_idempotent(self) -> None:
        self.assertEqual(await run_migrations(self.pool), [])

    async def test_login_session_and_guild_scope(self) -> None:
        await self.store.create_user("Alice", "a-long-password!", "user", (5,))
        self.assertIsNone(await self.store.authenticate("alice", "nope"))
        self.assertIsNone(await self.store.authenticate("nobody", "a-long-password!"))
        user = await self.store.authenticate("alice", "a-long-password!")
        self.assertIsNotNone(user)

        token = await self.store.create_session(user)
        session = await self.store.get_session(token)
        self.assertEqual(session.guild_ids, frozenset({5}))
        self.assertTrue(session.can_access(5))
        self.assertFalse(session.can_access(6))
        stored = await self.pool.fetchval("SELECT token_hash FROM sessions")
        self.assertNotEqual(stored, token)
        self.assertNotIn(
            "a-long-password!", await self.pool.fetchval("SELECT password_hash FROM users")
        )

        await self.store.delete_session(token)
        self.assertIsNone(await self.store.get_session(token))

    async def test_discord_login_creates_passwordless_user_and_syncs_servers(self) -> None:
        user = await self.store.login_with_discord(555, "Cool Name", frozenset({1, 2}))
        self.assertEqual((user.username, user.role), ("Cool_Name", "user"))
        self.assertEqual((user.discord_id, user.discord_username), (555, "Cool Name"))
        again = await self.store.login_with_discord(555, "Renamed", frozenset({2, 3}))
        self.assertEqual(again.id, user.id)
        self.assertEqual(again.discord_username, "Renamed")
        session = await self.store.get_session(await self.store.create_session(again))
        self.assertEqual(session.guild_ids, frozenset({2, 3}))
        self.assertIsNone(await self.store.authenticate("Cool_Name", "anything-long-enough"))
        owner = await self.store.login_with_discord(556, "Cool Name", frozenset(), True)
        self.assertEqual(owner.role, "admin")
        self.assertNotEqual(owner.username, user.username)

    async def test_link_merges_passwordless_discord_account_and_access(self) -> None:
        account = await self.store.create_user("normal", "long-enough-password", guild_ids=(8,))
        discord_user = await self.store.login_with_discord(777, "Discord Name", frozenset({1}))
        await self.store.grant_guild(discord_user.username, 9)
        old_session = await self.store.create_session(discord_user)

        linked = await self.store.link_discord(
            account.id, 777, "Discord Name", frozenset({2})
        )

        self.assertEqual(linked.id, account.id)
        self.assertEqual((linked.discord_id, linked.discord_username), (777, "Discord Name"))
        session = await self.store.get_session(await self.store.create_session(linked))
        self.assertEqual(session.guild_ids, frozenset({2, 8, 9}))
        self.assertIsNone(await self.store.get_session(old_session))

    async def test_link_rejects_discord_identity_on_another_password_account(self) -> None:
        account = await self.store.create_user("normal", "long-enough-password")
        other = await self.store.create_user("other", "another-long-password")
        await self.store.link_discord(other.id, 888, "Discord Name", frozenset())

        with self.assertRaises(DiscordAccountConflict):
            await self.store.link_discord(account.id, 888, "Discord Name", frozenset())

    async def test_admin_sees_all_and_short_passwords_rejected(self) -> None:
        admin = await self.store.create_user("root", "another-long-pass", "admin")
        session = await self.store.get_session(await self.store.create_session(admin))
        self.assertTrue(session.can_access(123456))
        with self.assertRaises(ValueError):
            await self.store.create_user("weak", "short")


if __name__ == "__main__":
    unittest.main()
