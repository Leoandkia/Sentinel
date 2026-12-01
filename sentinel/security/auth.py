from __future__ import annotations

import hmac
import time
from collections import defaultdict, deque

import discord

from config import Settings
from sentinel.database.manager import Database


class DashboardLoginLimiter:
    def __init__(self, maximum_attempts: int = 5, window_seconds: int = 60) -> None:
        self.maximum_attempts = maximum_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def is_limited(self, client: str, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        failures = self._failures.get(client)
        if failures is None:
            return False
        while failures and current - failures[0] >= self.window_seconds:
            failures.popleft()
        if not failures:
            self._failures.pop(client, None)
        return len(failures) >= self.maximum_attempts

    def record_failure(self, client: str, now: float | None = None) -> None:
        current = time.monotonic() if now is None else now
        if client not in self._failures and len(self._failures) >= 4096:
            for existing_client, failures in list(self._failures.items()):
                while failures and current - failures[0] >= self.window_seconds:
                    failures.popleft()
                if not failures:
                    self._failures.pop(existing_client, None)
            if len(self._failures) >= 4096:
                self._failures.pop(next(iter(self._failures)))
        self._failures[client].append(current)

    def clear(self, client: str) -> None:
        self._failures.pop(client, None)


async def is_staff(member: discord.Member, settings: Settings, database: Database) -> bool:
    if settings.owner_user_id == member.id:
        return True
    if await database.is_staff(member.guild.id, member.id):
        return True
    return await database.has_staff_role(
        member.guild.id, {role.id for role in member.roles}
    )


def is_guild_admin(member: discord.Member) -> bool:
    return member.guild_permissions.administrator or member.guild_permissions.manage_guild


def verify_dashboard_credentials(
    username: str, password: str, expected_username: str, expected_password: str
) -> bool:
    return hmac.compare_digest(username, expected_username) and hmac.compare_digest(
        password, expected_password
    )
