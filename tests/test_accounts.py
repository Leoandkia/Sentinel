from __future__ import annotations

import os
import unittest

import asyncpg

from sentinel.accounts.discord_oauth import managed_guilds
from sentinel.accounts.migrate import run_migrations
from sentinel.accounts.passwords import hash_password, verify_password
from sentinel.accounts.store import AccountStore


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
            "DROP TABLE IF EXISTS sessions, user_guild_access, users, schema_migrations"
        )
        self.assertEqual(
            await run_migrations(self.pool), ["0001_accounts", "0002_discord_login"]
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
        again = await self.store.login_with_discord(555, "Renamed", frozenset({2, 3}))
        self.assertEqual(again.id, user.id)
        session = await self.store.get_session(await self.store.create_session(again))
        self.assertEqual(session.guild_ids, frozenset({2, 3}))
        self.assertIsNone(await self.store.authenticate("Cool_Name", "anything-long-enough"))
        owner = await self.store.login_with_discord(556, "Cool Name", frozenset(), True)
        self.assertEqual(owner.role, "admin")
        self.assertNotEqual(owner.username, user.username)

    async def test_linking_merges_discord_only_account_and_keeps_one_login(self) -> None:
        discord_only = await self.store.login_with_discord(900, "dd", frozenset({1}), True)
        mine = await self.store.create_user("mine", "my-long-password!", "user")

        self.assertEqual(await self.store.link_discord(mine.id, 900, frozenset({2})), "ok")

        account = await self.store.get_account(mine.id)
        self.assertEqual((account["discord_id"], account["role"]), (900, "admin"))
        self.assertIsNone(await self.store.get_account(discord_only.id))
        session = await self.store.get_session(await self.store.create_session(mine))
        self.assertTrue(session.can_access(1234))  # admin now
        again = await self.store.login_with_discord(900, "dd", frozenset({2}))
        self.assertEqual(again.id, mine.id)

    async def test_cannot_link_discord_owned_by_account_with_password(self) -> None:
        first = await self.store.create_user("first", "first-long-password")
        second = await self.store.create_user("second", "second-long-password")
        self.assertEqual(await self.store.link_discord(first.id, 901, frozenset()), "ok")
        self.assertEqual(await self.store.link_discord(second.id, 901, frozenset()), "taken")

    async def test_unlink_requires_password_and_drops_discord_servers(self) -> None:
        user = await self.store.create_user("user1", "u1-long-password-x", "user", (7,))
        await self.store.link_discord(user.id, 902, frozenset({8}))
        self.assertTrue(await self.store.unlink_discord(user.id))
        session = await self.store.get_session(await self.store.create_session(user))
        self.assertEqual(session.guild_ids, frozenset({7}))  # manual grant kept
        passwordless = await self.store.login_with_discord(903, "po", frozenset())
        self.assertFalse(await self.store.unlink_discord(passwordless.id))

    async def test_admin_sees_all_and_short_passwords_rejected(self) -> None:
        admin = await self.store.create_user("root", "another-long-pass", "admin")
        session = await self.store.get_session(await self.store.create_session(admin))
        self.assertTrue(session.can_access(123456))
        with self.assertRaises(ValueError):
            await self.store.create_user("weak", "short")


if __name__ == "__main__":
    unittest.main()
