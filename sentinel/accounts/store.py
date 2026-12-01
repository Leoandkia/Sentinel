from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import asyncpg

from sentinel.accounts.migrate import run_migrations
from sentinel.accounts.passwords import DUMMY_HASH, hash_password, verify_password

SESSION_TTL = timedelta(hours=12)
MIN_PASSWORD_LENGTH = 12
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_.-]{3,64}")


class UsernameTaken(ValueError):
    pass


class DiscordAccountConflict(ValueError):
    pass


@dataclass(frozen=True)
class User:
    id: int
    username: str
    role: str
    discord_id: int | None = None
    discord_username: str | None = None

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


@dataclass(frozen=True)
class Session:
    user: User
    csrf_token: str
    # None means every server (admins); otherwise only these guild ids.
    guild_ids: frozenset[int] | None

    def can_access(self, guild_id: int) -> bool:
        return self.guild_ids is None or guild_id in self.guild_ids


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class AccountStore:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self.pool = pool

    @classmethod
    async def connect(cls, database_url: str) -> "AccountStore":
        pool = await asyncpg.create_pool(database_url, min_size=1, max_size=5)
        await run_migrations(pool)
        return cls(pool)

    async def close(self) -> None:
        await self.pool.close()

    async def user_count(self) -> int:
        return await self.pool.fetchval("SELECT count(*) FROM users")

    async def create_user(
        self,
        username: str,
        password: str,
        role: str = "user",
        guild_ids: tuple[int, ...] = (),
    ) -> User:
        username = username.strip()
        if role not in {"admin", "user"}:
            raise ValueError("role must be 'admin' or 'user'")
        if not USERNAME_PATTERN.fullmatch(username):
            raise ValueError(
                "username must be 3-64 characters: letters, digits, '.', '_' or '-'"
            )
        if len(password) < MIN_PASSWORD_LENGTH:
            raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
        password_hash = await asyncio.to_thread(hash_password, password)
        async with self.pool.acquire() as connection, connection.transaction():
            try:
                row = await connection.fetchrow(
                    "INSERT INTO users (username, password_hash, role) "
                    "VALUES ($1, $2, $3) RETURNING id, username, role",
                    username,
                    password_hash,
                    role,
                )
            except asyncpg.UniqueViolationError as error:
                raise UsernameTaken("That username is already taken") from error
            for guild_id in guild_ids:
                await connection.execute(
                    "INSERT INTO user_guild_access (user_id, guild_id) VALUES ($1, $2) "
                    "ON CONFLICT DO NOTHING",
                    row["id"],
                    guild_id,
                )
        return User(row["id"], row["username"], row["role"])

    async def grant_guild(self, username: str, guild_id: int) -> bool:
        result = await self.pool.execute(
            "INSERT INTO user_guild_access (user_id, guild_id) "
            "SELECT id, $2 FROM users WHERE lower(username) = lower($1) "
            "ON CONFLICT DO NOTHING",
            username,
            guild_id,
        )
        return result.endswith(" 1")

    async def revoke_guild(self, username: str, guild_id: int) -> None:
        await self.pool.execute(
            "DELETE FROM user_guild_access WHERE guild_id = $2 AND user_id = "
            "(SELECT id FROM users WHERE lower(username) = lower($1))",
            username,
            guild_id,
        )

    async def authenticate(self, username: str, password: str) -> User | None:
        row = await self.pool.fetchrow(
            "SELECT id, username, role, password_hash, is_active FROM users "
            "WHERE lower(username) = lower($1)",
            username.strip(),
        )
        stored = (row["password_hash"] if row else None) or DUMMY_HASH
        valid = await asyncio.to_thread(verify_password, password, stored)
        if row is None or row["password_hash"] is None or not valid or not row["is_active"]:
            return None
        await self.pool.execute(
            "UPDATE users SET last_login_at = now() WHERE id = $1", row["id"]
        )
        return User(row["id"], row["username"], row["role"])

    async def create_session(self, user: User) -> str:
        token = secrets.token_urlsafe(32)
        await self.pool.execute("DELETE FROM sessions WHERE expires_at < now()")
        await self.pool.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at) "
            "VALUES ($1, $2, $3, $4)",
            _hash_token(token),
            user.id,
            secrets.token_urlsafe(32),
            datetime.now(timezone.utc) + SESSION_TTL,
        )
        return token

    async def get_session(self, token: str) -> Session | None:
        row = await self.pool.fetchrow(
            "SELECT s.csrf_token, u.id, u.username, u.role, u.discord_id, "
            "u.discord_username FROM sessions s "
            "JOIN users u ON u.id = s.user_id "
            "WHERE s.token_hash = $1 AND s.expires_at > now() AND u.is_active",
            _hash_token(token),
        )
        if row is None:
            return None
        user = User(
            row["id"], row["username"], row["role"],
            row["discord_id"], row["discord_username"],
        )
        guild_ids = None
        if not user.is_admin:
            guild_ids = frozenset(
                record["guild_id"]
                for record in await self.pool.fetch(
                    "SELECT guild_id FROM user_guild_access WHERE user_id = $1", user.id
                )
            )
        return Session(user, row["csrf_token"], guild_ids)

    async def delete_session(self, token: str) -> None:
        await self.pool.execute(
            "DELETE FROM sessions WHERE token_hash = $1", _hash_token(token)
        )

    async def list_users(self) -> list[dict]:
        rows = await self.pool.fetch(
            "SELECT u.id, u.username, u.role, u.is_active, "
            "COALESCE(array_agg(g.guild_id ORDER BY g.guild_id) "
            "FILTER (WHERE g.guild_id IS NOT NULL), '{}') AS guild_ids "
            "FROM users u LEFT JOIN user_guild_access g ON g.user_id = u.id "
            "GROUP BY u.id ORDER BY lower(u.username)"
        )
        return [dict(row) for row in rows]

    async def set_guild_access(self, user_id: int, guild_id: int, allowed: bool) -> None:
        if allowed:
            await self.pool.execute(
                "INSERT INTO user_guild_access (user_id, guild_id) VALUES ($1, $2) "
                "ON CONFLICT DO NOTHING",
                user_id,
                guild_id,
            )
        else:
            await self.pool.execute(
                "DELETE FROM user_guild_access WHERE user_id = $1 AND guild_id = $2",
                user_id,
                guild_id,
            )

    async def login_with_discord(
        self,
        discord_id: int,
        display_name: str,
        guild_ids: frozenset[int],
        is_owner: bool = False,
    ) -> User | None:
        """Find or create the account for a Discord user and re-sync its servers."""
        async with self.pool.acquire() as connection, connection.transaction():
            row = await connection.fetchrow(
                "SELECT id, username, role, is_active FROM users WHERE discord_id = $1",
                discord_id,
            )
            if row is None:
                base = re.sub(r"[^A-Za-z0-9_.-]", "_", display_name)[:50] or "discord"
                base = base.ljust(3, "_")
                row = None
                for candidate in (base, f"{base}_{discord_id}"):
                    row = await connection.fetchrow(
                        "INSERT INTO users "
                        "(username, password_hash, role, discord_id, discord_username) "
                        "VALUES ($1, NULL, $2, $3, $4) ON CONFLICT DO NOTHING "
                        "RETURNING id, username, role, is_active",
                        candidate,
                        "admin" if is_owner else "user",
                        discord_id,
                        display_name,
                    )
                    if row:
                        break
                if row is None:
                    return None
            elif not row["is_active"]:
                return None
            elif is_owner and row["role"] != "admin":
                await connection.execute(
                    "UPDATE users SET role = 'admin' WHERE id = $1", row["id"]
                )
                row = {**dict(row), "role": "admin"}
            await connection.execute(
                "DELETE FROM user_guild_access WHERE user_id = $1 AND source = 'discord'",
                row["id"],
            )
            for guild_id in guild_ids:
                await connection.execute(
                    "INSERT INTO user_guild_access (user_id, guild_id, source) "
                    "VALUES ($1, $2, 'discord') ON CONFLICT DO NOTHING",
                    row["id"],
                    guild_id,
                )
            await connection.execute(
                "UPDATE users SET discord_username = $2, last_login_at = now() "
                "WHERE id = $1",
                row["id"],
                display_name,
            )
        return User(row["id"], row["username"], row["role"], discord_id, display_name)

    async def link_discord(
        self,
        user_id: int,
        discord_id: int,
        display_name: str,
        guild_ids: frozenset[int],
        is_owner: bool = False,
    ) -> User | None:
        """Link a verified Discord identity, merging only passwordless Discord accounts."""
        try:
            async with self.pool.acquire() as connection, connection.transaction():
                user = await connection.fetchrow(
                    "SELECT id, username, role, discord_id, is_active "
                    "FROM users WHERE id = $1 FOR UPDATE",
                    user_id,
                )
                if user is None or not user["is_active"]:
                    return None
                if user["discord_id"] not in (None, discord_id):
                    raise DiscordAccountConflict(
                        "This Sentinel account already has a different Discord identity."
                    )

                previous = await connection.fetchrow(
                    "SELECT id, role, password_hash, is_active FROM users "
                    "WHERE discord_id = $1 AND id <> $2 FOR UPDATE",
                    discord_id,
                    user_id,
                )
                keep_admin = is_owner or user["role"] == "admin"
                if previous is not None:
                    if previous["password_hash"] is not None or not previous["is_active"]:
                        raise DiscordAccountConflict(
                            "That Discord identity is already linked to another Sentinel account."
                        )
                    keep_admin = keep_admin or previous["role"] == "admin"
                    await connection.execute(
                        "INSERT INTO user_guild_access (user_id, guild_id, source) "
                        "SELECT $1, guild_id, source FROM user_guild_access "
                        "WHERE user_id = $2 ON CONFLICT DO NOTHING",
                        user_id,
                        previous["id"],
                    )
                    await connection.execute(
                        "DELETE FROM users WHERE id = $1", previous["id"]
                    )

                row = await connection.fetchrow(
                    "UPDATE users SET discord_id = $2, discord_username = $3, "
                    "role = $4, last_login_at = now() WHERE id = $1 "
                    "RETURNING id, username, role",
                    user_id,
                    discord_id,
                    display_name,
                    "admin" if keep_admin else user["role"],
                )
                if row is None:
                    raise RuntimeError("Account disappeared while linking Discord.")
                await connection.execute(
                    "DELETE FROM user_guild_access "
                    "WHERE user_id = $1 AND source = 'discord'",
                    user_id,
                )
                for guild_id in guild_ids:
                    await connection.execute(
                        "INSERT INTO user_guild_access (user_id, guild_id, source) "
                        "VALUES ($1, $2, 'discord') ON CONFLICT DO NOTHING",
                        user_id,
                        guild_id,
                    )
        except asyncpg.UniqueViolationError as error:
            raise DiscordAccountConflict(
                "That Discord identity is already linked to another Sentinel account."
            ) from error
        return User(row["id"], row["username"], row["role"], discord_id, display_name)
