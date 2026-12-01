from __future__ import annotations

import os
import unittest

import asyncpg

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


@unittest.skipUnless(os.getenv("TEST_DATABASE_URL"), "TEST_DATABASE_URL not set")
class AccountStoreTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.pool = await asyncpg.create_pool(os.environ["TEST_DATABASE_URL"], min_size=1, max_size=3)
        await self.pool.execute(
            "DROP TABLE IF EXISTS sessions, user_guild_access, users, schema_migrations"
        )
        self.assertEqual(await run_migrations(self.pool), ["0001_accounts"])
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

    async def test_admin_sees_all_and_short_passwords_rejected(self) -> None:
        admin = await self.store.create_user("root", "another-long-pass", "admin")
        session = await self.store.get_session(await self.store.create_session(admin))
        self.assertTrue(session.can_access(123456))
        with self.assertRaises(ValueError):
            await self.store.create_user("weak", "short")


if __name__ == "__main__":
    unittest.main()
