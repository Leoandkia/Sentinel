from __future__ import annotations

import json
import asyncio
from collections.abc import Awaitable, Callable
from functools import wraps
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Concatenate, ParamSpec, TypeVar

import aiosqlite

from sentinel.logging.categories import LOG_CATEGORY_LABELS


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


P = ParamSpec("P")
R = TypeVar("R")


def _routing_change(
    method: Callable[Concatenate[Database, int, P], Awaitable[R]],
) -> Callable[Concatenate[Database, int, P], Awaitable[R]]:
    @wraps(method)
    async def locked(
        self: Database, guild_id: int, *args: P.args, **kwargs: P.kwargs
    ) -> R:
        async with self.routing_lock(guild_id):
            return await method(self, guild_id, *args, **kwargs)
    return locked


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._routing_locks: dict[int, asyncio.Lock] = {}

    def routing_lock(self, guild_id: int) -> asyncio.Lock:
        return self._routing_locks.setdefault(guild_id, asyncio.Lock())

    async def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(self.path) as db:
            await db.execute("PRAGMA journal_mode=WAL")
            await db.execute("PRAGMA foreign_keys=ON")
            await db.executescript(
                """
                CREATE TABLE IF NOT EXISTS staff (
                    guild_id INTEGER NOT NULL,
                    user_id INTEGER NOT NULL,
                    added_by INTEGER NOT NULL,
                    added_at TEXT NOT NULL,
                    PRIMARY KEY (guild_id, user_id)
                );
                CREATE TABLE IF NOT EXISTS staff_roles (
                    guild_id INTEGER NOT NULL,
                    role_id INTEGER NOT NULL,
                    added_by INTEGER NOT NULL,
                    added_at TEXT NOT NULL,
                    PRIMARY KEY (guild_id, role_id)
                );
                CREATE TABLE IF NOT EXISTS moderation_warnings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    guild_id INTEGER NOT NULL,
                    user_id INTEGER NOT NULL,
                    moderator_id INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    cleared_by INTEGER,
                    cleared_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_warnings_guild_user_active
                    ON moderation_warnings(guild_id, user_id, active, id DESC);
                CREATE TABLE IF NOT EXISTS spam_escalations (
                    guild_id INTEGER NOT NULL,
                    user_id INTEGER NOT NULL,
                    strike_count INTEGER NOT NULL DEFAULT 0,
                    cumulative_timeout_seconds INTEGER NOT NULL DEFAULT 0,
                    last_violation_at TEXT NOT NULL,
                    kick_pending INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (guild_id, user_id)
                );
                CREATE TABLE IF NOT EXISTS spam_rejoin_bans (
                    guild_id INTEGER NOT NULL,
                    user_id INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (guild_id, user_id)
                );
                CREATE TABLE IF NOT EXISTS guild_settings (
                    guild_id INTEGER PRIMARY KEY,
                    alert_channel_id INTEGER,
                    log_channel_id INTEGER
                );
                CREATE TABLE IF NOT EXISTS guild_protection_settings (
                    guild_id INTEGER NOT NULL,
                    feature TEXT NOT NULL,
                    enabled INTEGER NOT NULL CHECK(enabled IN (0, 1)),
                    PRIMARY KEY (guild_id, feature)
                );
                CREATE TABLE IF NOT EXISTS guild_log_channels (
                    guild_id INTEGER NOT NULL,
                    category TEXT NOT NULL,
                    channel_id INTEGER NOT NULL,
                    PRIMARY KEY (guild_id, category)
                );
                CREATE TABLE IF NOT EXISTS legacy_log_channels (
                    guild_id INTEGER NOT NULL,
                    channel_id INTEGER NOT NULL,
                    PRIMARY KEY (guild_id, channel_id)
                );
                CREATE TABLE IF NOT EXISTS log_migrations (
                    guild_id INTEGER PRIMARY KEY,
                    alert_copy_channel_id INTEGER
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    audit_id INTEGER PRIMARY KEY,
                    guild_id INTEGER NOT NULL,
                    actor_id INTEGER,
                    action TEXT NOT NULL,
                    target_id INTEGER,
                    details TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_guild_time
                    ON audit_events(guild_id, created_at DESC);
                CREATE TABLE IF NOT EXISTS activity_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    guild_id INTEGER NOT NULL,
                    user_id INTEGER,
                    event_type TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_activity_guild_time
                    ON activity_events(guild_id, created_at DESC);
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    guild_id INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    details TEXT NOT NULL,
                    actor_id INTEGER,
                    status TEXT NOT NULL DEFAULT 'open',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_incidents_guild_time
                    ON incidents(guild_id, created_at DESC);
                CREATE TABLE IF NOT EXISTS checkpoints (
                    name TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS guild_verification (
                    guild_id INTEGER PRIMARY KEY,
                    channel_id INTEGER NOT NULL,
                    role_id INTEGER NOT NULL,
                    mode TEXT NOT NULL CHECK(mode IN ('button', 'math')),
                    message_id INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS guild_update_deliveries (
                    guild_id INTEGER PRIMARY KEY,
                    release_id TEXT NOT NULL,
                    published_at TEXT NOT NULL
                );
                """
            )
            cursor = await db.execute("PRAGMA table_info(guild_settings)")
            settings_columns = {str(row[1]) for row in await cursor.fetchall()}
            if "log_channel_id" not in settings_columns:
                await db.execute(
                    "ALTER TABLE guild_settings ADD COLUMN log_channel_id INTEGER"
                )
            await db.commit()

    async def record_audit(
        self,
        audit_id: int,
        guild_id: int,
        actor_id: int | None,
        action: str,
        target_id: int | None,
        details: dict[str, Any],
    ) -> bool:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                """INSERT OR IGNORE INTO audit_events
                   (audit_id, guild_id, actor_id, action, target_id, details, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (audit_id, guild_id, actor_id, action, target_id, json.dumps(details), _timestamp()),
            )
            await db.commit()
            return cursor.rowcount == 1

    async def record_activity(
        self, guild_id: int, user_id: int | None, event_type: str, details: dict[str, Any]
    ) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """INSERT INTO activity_events (guild_id, user_id, event_type, details, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (guild_id, user_id, event_type, json.dumps(details), _timestamp()),
            )
            await db.commit()

    async def create_incident(
        self,
        guild_id: int,
        severity: str,
        title: str,
        details: str,
        actor_id: int | None = None,
    ) -> int:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                """INSERT INTO incidents
                   (guild_id, severity, title, details, actor_id, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (guild_id, severity, title, details, actor_id, _timestamp()),
            )
            await db.commit()
            return int(cursor.lastrowid)

    async def recent_incidents(self, guild_id: int, limit: int = 25) -> list[dict[str, Any]]:
        async with aiosqlite.connect(self.path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                """SELECT id, severity, title, details, actor_id, status, created_at
                   FROM incidents WHERE guild_id = ? ORDER BY id DESC LIMIT ?""",
                (guild_id, limit),
            )
            return [dict(row) for row in await cursor.fetchall()]

    async def get_incident(self, guild_id: int, incident_id: int) -> dict[str, Any] | None:
        async with aiosqlite.connect(self.path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                """SELECT id, severity, title, details, actor_id, status, created_at
                   FROM incidents WHERE guild_id = ? AND id = ?""",
                (guild_id, incident_id),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None

    async def recent_audit_events(
        self,
        guild_id: int,
        limit: int = 10,
        *,
        actor_id: int | None = None,
        action: str | None = None,
    ) -> list[dict[str, Any]]:
        conditions = ["guild_id = ?"]
        parameters: list[int | str] = [guild_id]
        if actor_id is not None:
            conditions.append("actor_id = ?")
            parameters.append(actor_id)
        if action is not None:
            conditions.append("action = ?")
            parameters.append(action)
        parameters.append(max(1, min(limit, 25)))
        async with aiosqlite.connect(self.path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                f"""SELECT audit_id, actor_id, action, target_id, details, created_at
                    FROM audit_events WHERE {' AND '.join(conditions)}
                    ORDER BY created_at DESC LIMIT ?""",
                parameters,
            )
            rows = await cursor.fetchall()
            results: list[dict[str, Any]] = []
            for row in rows:
                item = dict(row)
                item["details"] = json.loads(str(item["details"]))
                results.append(item)
            return results

    async def public_activity_totals(self, since_iso: str) -> dict[str, int]:
        """Aggregate counts across all servers since a timestamp (no per-server data)."""
        async with aiosqlite.connect(self.path) as db:
            result: dict[str, int] = {}
            for table, key in (
                ("audit_events", "events"),
                ("activity_events", "events_activity"),
                ("incidents", "alerts"),
            ):
                cursor = await db.execute(
                    f"SELECT COUNT(*) FROM {table} WHERE created_at >= ?", (since_iso,)
                )
                row = await cursor.fetchone()
                result[key] = int(row[0])
            result["events"] += result.pop("events_activity")
            return result

    async def get_counts(self, guild_id: int) -> dict[str, int]:
        async with aiosqlite.connect(self.path) as db:
            result: dict[str, int] = {}
            for table, key in (
                ("audit_events", "audit_events"),
                ("activity_events", "activity_events"),
                ("incidents", "incidents"),
            ):
                cursor = await db.execute(
                    f"SELECT COUNT(*) FROM {table} WHERE guild_id = ?", (guild_id,)
                )
                row = await cursor.fetchone()
                result[key] = int(row[0])
            return result

    async def is_staff(self, guild_id: int, user_id: int) -> bool:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                "SELECT 1 FROM staff WHERE guild_id = ? AND user_id = ?", (guild_id, user_id)
            )
            return await cursor.fetchone() is not None

    async def add_staff(self, guild_id: int, user_id: int, added_by: int) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """INSERT INTO staff (guild_id, user_id, added_by, added_at) VALUES (?, ?, ?, ?)
                   ON CONFLICT(guild_id, user_id) DO NOTHING""",
                (guild_id, user_id, added_by, _timestamp()),
            )
            await db.commit()

    async def list_staff_access(
        self, guild_id: int
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        async with aiosqlite.connect(self.path) as db:
            db.row_factory = aiosqlite.Row
            staff_cursor = await db.execute(
                """SELECT user_id, added_by, added_at FROM staff
                   WHERE guild_id = ? ORDER BY added_at DESC""",
                (guild_id,),
            )
            role_cursor = await db.execute(
                """SELECT role_id, added_by, added_at FROM staff_roles
                   WHERE guild_id = ? ORDER BY added_at DESC""",
                (guild_id,),
            )
            return (
                [dict(row) for row in await staff_cursor.fetchall()],
                [dict(row) for row in await role_cursor.fetchall()],
            )

    async def remove_staff(self, guild_id: int, user_id: int) -> bool:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                "DELETE FROM staff WHERE guild_id = ? AND user_id = ?", (guild_id, user_id)
            )
            await db.commit()
            return cursor.rowcount == 1

    async def has_staff_role(self, guild_id: int, role_ids: set[int]) -> bool:
        if not role_ids:
            return False
        placeholders = ",".join("?" for _ in role_ids)
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                f"""SELECT 1 FROM staff_roles
                    WHERE guild_id = ? AND role_id IN ({placeholders}) LIMIT 1""",
                (guild_id, *role_ids),
            )
            return await cursor.fetchone() is not None

    async def add_staff_role(self, guild_id: int, role_id: int, added_by: int) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """INSERT INTO staff_roles (guild_id, role_id, added_by, added_at)
                   VALUES (?, ?, ?, ?) ON CONFLICT(guild_id, role_id) DO NOTHING""",
                (guild_id, role_id, added_by, _timestamp()),
            )
            await db.commit()

    async def remove_staff_role(self, guild_id: int, role_id: int) -> bool:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                "DELETE FROM staff_roles WHERE guild_id = ? AND role_id = ?",
                (guild_id, role_id),
            )
            await db.commit()
            return cursor.rowcount == 1

    async def get_alert_channel(self, guild_id: int) -> int | None:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                "SELECT alert_channel_id FROM guild_settings WHERE guild_id = ?", (guild_id,)
            )
            row = await cursor.fetchone()
            return int(row[0]) if row and row[0] is not None else None

    @_routing_change
    async def set_alert_channel(self, guild_id: int, channel_id: int | None) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """INSERT INTO guild_settings (guild_id, alert_channel_id) VALUES (?, ?)
                   ON CONFLICT(guild_id) DO UPDATE SET alert_channel_id = excluded.alert_channel_id""",
                (guild_id, channel_id),
            )
            await db.commit()

    async def get_protection_overrides(self, guild_id: int) -> dict[str, bool]:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                """SELECT feature, enabled FROM guild_protection_settings
                   WHERE guild_id = ?""",
                (guild_id,),
            )
            return {str(row[0]): bool(row[1]) for row in await cursor.fetchall()}

    async def set_protection_enabled(
        self, guild_id: int, feature: str, enabled: bool
    ) -> None:
        if feature not in {
            "anti_raid",
            "anti_nuke",
            "anti_spam",
            "suspicious_account_timeout",
        }:
            raise ValueError(f"Unknown protection feature: {feature}")
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """INSERT INTO guild_protection_settings (guild_id, feature, enabled)
                   VALUES (?, ?, ?)
                   ON CONFLICT(guild_id, feature)
                   DO UPDATE SET enabled = excluded.enabled""",
                (guild_id, feature, int(enabled)),
            )
            await db.commit()

    async def get_log_channel(self, guild_id: int) -> int | None:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                "SELECT log_channel_id FROM guild_settings WHERE guild_id = ?",
                (guild_id,),
            )
            row = await cursor.fetchone()
            return int(row[0]) if row and row[0] is not None else None

    @_routing_change
    async def set_log_channel(self, guild_id: int, channel_id: int | None) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """INSERT INTO guild_settings (guild_id, log_channel_id) VALUES (?, ?)
                   ON CONFLICT(guild_id) DO UPDATE SET log_channel_id = excluded.log_channel_id""",
                (guild_id, channel_id),
            )
            await db.commit()

    async def get_category_log_channel(self, guild_id: int, category: str) -> int | None:
        if category not in LOG_CATEGORY_LABELS:
            raise ValueError(f"Unknown log category: {category}")
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                """SELECT channel_id FROM guild_log_channels
                   WHERE guild_id = ? AND category = ?""",
                (guild_id, category),
            )
            row = await cursor.fetchone()
            return int(row[0]) if row else None

    async def get_category_log_channels(self, guild_id: int) -> dict[str, int]:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                """SELECT category, channel_id FROM guild_log_channels
                   WHERE guild_id = ?""",
                (guild_id,),
            )
            return {str(row[0]): int(row[1]) for row in await cursor.fetchall()}

    async def get_legacy_alert_copy(self, guild_id: int) -> int | None:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                "SELECT alert_copy_channel_id FROM log_migrations WHERE guild_id = ?",
                (guild_id,),
            )
            row = await cursor.fetchone()
            if row:
                return int(row[0]) if row[0] is not None else None
            cursor = await db.execute(
                "SELECT channel_id FROM guild_log_channels WHERE guild_id = ? AND category = 'security_reports'",
                (guild_id,),
            )
            row = await cursor.fetchone()
            return int(row[0]) if row else None

    async def log_migration_complete(self, guild_id: int) -> bool:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                "SELECT 1 FROM log_migrations WHERE guild_id = ?", (guild_id,)
            )
            return await cursor.fetchone() is not None

    async def legacy_log_channels(self, guild_id: int) -> list[int]:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                "SELECT channel_id FROM legacy_log_channels WHERE guild_id = ? ORDER BY channel_id",
                (guild_id,),
            )
            return [int(row[0]) for row in await cursor.fetchall()]

    async def forget_legacy_log_channel(self, guild_id: int, channel_id: int) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                "DELETE FROM legacy_log_channels WHERE guild_id = ? AND channel_id = ?",
                (guild_id, channel_id),
            )
            await db.commit()

    @_routing_change
    async def complete_log_migration(
        self, guild_id: int, routes: dict[str, int], global_alert_id: int | None
    ) -> None:
        if set(routes) != {"moderation", "security", "voice_logs", "audit"}:
            raise ValueError("All four log routes are required")
        if len(set(routes.values())) != 4:
            raise ValueError("Log routes must use separate channels")
        async with aiosqlite.connect(self.path) as db:
            await db.execute("BEGIN IMMEDIATE")
            cursor = await db.execute(
                "SELECT category, channel_id FROM guild_log_channels WHERE guild_id = ?",
                (guild_id,),
            )
            old = {str(row[0]): int(row[1]) for row in await cursor.fetchall()}
            if old.get("bot_updates") in routes.values():
                raise ValueError("Bot updates must use a separate channel")
            cursor = await db.execute(
                "SELECT alert_channel_id, log_channel_id FROM guild_settings WHERE guild_id = ?",
                (guild_id,),
            )
            settings = await cursor.fetchone()
            alert = int(settings[0]) if settings and settings[0] is not None else None
            default = int(settings[1]) if settings and settings[1] is not None else None
            cursor = await db.execute(
                "SELECT alert_copy_channel_id FROM log_migrations WHERE guild_id = ?", (guild_id,)
            )
            existing = await cursor.fetchone()
            copy = existing[0] if existing else old.get("security_reports")
            protected = set(routes.values()) | {old.get("bot_updates"), alert, global_alert_id, copy, None}
            candidates = (set(old.values()) | {default}) - protected
            await db.executemany(
                "INSERT OR IGNORE INTO legacy_log_channels (guild_id, channel_id) VALUES (?, ?)",
                ((guild_id, channel_id) for channel_id in candidates),
            )
            await db.execute(
                "DELETE FROM guild_log_channels WHERE guild_id = ? AND category != 'bot_updates'",
                (guild_id,),
            )
            await db.executemany(
                "INSERT INTO guild_log_channels (guild_id, category, channel_id) VALUES (?, ?, ?)",
                ((guild_id, key, value) for key, value in routes.items()),
            )
            await db.execute(
                "INSERT OR IGNORE INTO log_migrations (guild_id, alert_copy_channel_id) VALUES (?, ?)",
                (guild_id, copy),
            )
            await db.commit()

    @_routing_change
    async def set_category_log_channel(
        self, guild_id: int, category: str, channel_id: int | None
    ) -> None:
        if category not in LOG_CATEGORY_LABELS:
            raise ValueError(f"Unknown log category: {category}")
        async with aiosqlite.connect(self.path) as db:
            if channel_id is None:
                await db.execute(
                    "DELETE FROM guild_log_channels WHERE guild_id = ? AND category = ?",
                    (guild_id, category),
                )
            else:
                cursor = await db.execute(
                    """SELECT category FROM guild_log_channels
                       WHERE guild_id = ? AND channel_id = ? AND category != ?
                       AND category IN ('moderation', 'security', 'voice_logs', 'audit', 'bot_updates')""",
                    (guild_id, channel_id, category),
                )
                if await cursor.fetchone():
                    raise ValueError("Log destinations must use separate channels")
                await db.execute(
                    """INSERT INTO guild_log_channels (guild_id, category, channel_id)
                       VALUES (?, ?, ?)
                       ON CONFLICT(guild_id, category)
                       DO UPDATE SET channel_id = excluded.channel_id""",
                    (guild_id, category, channel_id),
                )
            await db.commit()

    @_routing_change
    async def set_channel_routing(
        self,
        guild_id: int,
        alert_channel_id: int | None,
        log_channel_id: int | None,
        category_channels: dict[str, int | None],
    ) -> None:
        unknown_categories = set(category_channels) - set(LOG_CATEGORY_LABELS)
        if unknown_categories:
            raise ValueError(f"Unknown log categories: {sorted(unknown_categories)}")
        channels = [channel_id for channel_id in category_channels.values() if channel_id is not None]
        if len(channels) != len(set(channels)):
            raise ValueError("Log destinations must use separate channels")
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """INSERT INTO guild_settings (guild_id, alert_channel_id, log_channel_id)
                   VALUES (?, ?, ?)
                   ON CONFLICT(guild_id) DO UPDATE SET
                   alert_channel_id = excluded.alert_channel_id,
                   log_channel_id = excluded.log_channel_id""",
                (guild_id, alert_channel_id, log_channel_id),
            )
            await db.execute(
                "DELETE FROM guild_log_channels WHERE guild_id = ?", (guild_id,)
            )
            await db.executemany(
                """INSERT INTO guild_log_channels (guild_id, category, channel_id)
                   VALUES (?, ?, ?)""",
                (
                    (guild_id, category, channel_id)
                    for category, channel_id in category_channels.items()
                    if channel_id is not None
                ),
            )
            await db.commit()

    async def get_verification_config(
        self, guild_id: int
    ) -> dict[str, int | str] | None:
        async with aiosqlite.connect(self.path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                """SELECT channel_id, role_id, mode, message_id
                   FROM guild_verification WHERE guild_id = ?""",
                (guild_id,),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None

    @_routing_change
    async def set_verification_config(
        self,
        guild_id: int,
        channel_id: int,
        role_id: int,
        mode: str,
        message_id: int,
    ) -> None:
        if mode not in {"button", "math"}:
            raise ValueError(f"Unknown verification mode: {mode}")
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """INSERT INTO guild_verification
                   (guild_id, channel_id, role_id, mode, message_id)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(guild_id) DO UPDATE SET
                       channel_id = excluded.channel_id,
                       role_id = excluded.role_id,
                       mode = excluded.mode,
                       message_id = excluded.message_id""",
                (guild_id, channel_id, role_id, mode, message_id),
            )
            await db.commit()

    @_routing_change
    async def clear_verification_config(self, guild_id: int) -> bool:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                "DELETE FROM guild_verification WHERE guild_id = ?", (guild_id,)
            )
            await db.commit()
            return cursor.rowcount == 1

    async def get_published_update_id(self, guild_id: int) -> str | None:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                "SELECT release_id FROM guild_update_deliveries WHERE guild_id = ?",
                (guild_id,),
            )
            row = await cursor.fetchone()
            return str(row[0]) if row else None

    async def record_published_update(self, guild_id: int, release_id: str) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """INSERT INTO guild_update_deliveries
                   (guild_id, release_id, published_at) VALUES (?, ?, ?)
                   ON CONFLICT(guild_id) DO UPDATE SET
                       release_id = excluded.release_id,
                       published_at = excluded.published_at""",
                (guild_id, release_id, _timestamp()),
            )
            await db.commit()

    async def integrity_check(self) -> str:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute("PRAGMA integrity_check")
            row = await cursor.fetchone()
            return str(row[0]) if row else "No result returned"

    async def create_warning(
        self, guild_id: int, user_id: int, moderator_id: int, reason: str
    ) -> int:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                """INSERT INTO moderation_warnings
                   (guild_id, user_id, moderator_id, reason, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (guild_id, user_id, moderator_id, reason, _timestamp()),
            )
            await db.commit()
            return int(cursor.lastrowid)

    async def recent_warnings(
        self, guild_id: int, user_id: int, limit: int = 10
    ) -> list[dict[str, Any]]:
        async with aiosqlite.connect(self.path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                """SELECT id, moderator_id, reason, created_at
                   FROM moderation_warnings
                   WHERE guild_id = ? AND user_id = ? AND active = 1
                   ORDER BY id DESC LIMIT ?""",
                (guild_id, user_id, limit),
            )
            return [dict(row) for row in await cursor.fetchall()]

    async def get_warning(self, guild_id: int, warning_id: int) -> dict[str, Any] | None:
        async with aiosqlite.connect(self.path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                """SELECT id, user_id, moderator_id, reason, created_at
                   FROM moderation_warnings
                   WHERE guild_id = ? AND id = ? AND active = 1""",
                (guild_id, warning_id),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None

    async def remove_warning(self, guild_id: int, warning_id: int, cleared_by: int) -> bool:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                """UPDATE moderation_warnings
                   SET active = 0, cleared_by = ?, cleared_at = ?
                   WHERE guild_id = ? AND id = ? AND active = 1""",
                (cleared_by, _timestamp(), guild_id, warning_id),
            )
            await db.commit()
            return cursor.rowcount == 1

    async def clear_warnings(self, guild_id: int, user_id: int, cleared_by: int) -> int:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                """UPDATE moderation_warnings
                   SET active = 0, cleared_by = ?, cleared_at = ?
                   WHERE guild_id = ? AND user_id = ? AND active = 1""",
                (cleared_by, _timestamp(), guild_id, user_id),
            )
            await db.commit()
            return cursor.rowcount

    async def register_spam_violation(
        self,
        guild_id: int,
        user_id: int,
        reset_after_days: int,
        now: datetime | None = None,
    ) -> dict[str, int | bool | str]:
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        async with aiosqlite.connect(self.path) as db:
            db.row_factory = aiosqlite.Row
            await db.execute("BEGIN IMMEDIATE")
            cursor = await db.execute(
                """SELECT strike_count, cumulative_timeout_seconds,
                          last_violation_at, kick_pending
                   FROM spam_escalations WHERE guild_id = ? AND user_id = ?""",
                (guild_id, user_id),
            )
            row = await cursor.fetchone()
            strike_count = 0
            cumulative_timeout_seconds = 0
            kick_pending = False
            if row:
                last_violation = datetime.fromisoformat(str(row["last_violation_at"]))
                if last_violation.tzinfo is None:
                    last_violation = last_violation.replace(tzinfo=timezone.utc)
                if (current - last_violation).total_seconds() < reset_after_days * 86400:
                    strike_count = int(row["strike_count"])
                    cumulative_timeout_seconds = int(
                        row["cumulative_timeout_seconds"]
                    )
                    kick_pending = bool(row["kick_pending"])

            strike_count += 1
            action = "kick" if kick_pending else "timeout"
            await db.execute(
                """INSERT INTO spam_escalations
                   (guild_id, user_id, strike_count, cumulative_timeout_seconds,
                    last_violation_at, kick_pending)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(guild_id, user_id) DO UPDATE SET
                     strike_count = excluded.strike_count,
                     cumulative_timeout_seconds = excluded.cumulative_timeout_seconds,
                     last_violation_at = excluded.last_violation_at,
                     kick_pending = excluded.kick_pending""",
                (
                    guild_id,
                    user_id,
                    strike_count,
                    cumulative_timeout_seconds,
                    current.isoformat(),
                    int(kick_pending),
                ),
            )
            await db.commit()
        return {
            "action": action,
            "strike_count": strike_count,
            "cumulative_timeout_seconds": cumulative_timeout_seconds,
            "kick_pending": kick_pending,
        }

    async def record_spam_timeout(
        self,
        guild_id: int,
        user_id: int,
        timeout_seconds: int,
        warning_threshold_seconds: int,
    ) -> bool:
        async with aiosqlite.connect(self.path) as db:
            await db.execute("BEGIN IMMEDIATE")
            cursor = await db.execute(
                """SELECT cumulative_timeout_seconds, kick_pending
                   FROM spam_escalations WHERE guild_id = ? AND user_id = ?""",
                (guild_id, user_id),
            )
            row = await cursor.fetchone()
            if row is None:
                raise RuntimeError("Cannot record a timeout without a spam escalation")
            previous_total = int(row[0])
            already_pending = bool(row[1])
            new_total = previous_total + timeout_seconds
            warning_due = (
                not already_pending and new_total >= warning_threshold_seconds
            )
            await db.execute(
                """UPDATE spam_escalations
                   SET cumulative_timeout_seconds = ?, kick_pending = ?
                   WHERE guild_id = ? AND user_id = ?""",
                (
                    new_total,
                    int(already_pending or warning_due),
                    guild_id,
                    user_id,
                ),
            )
            await db.commit()
            return warning_due

    async def queue_spam_rejoin_ban(
        self, guild_id: int, user_id: int, reason: str
    ) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """INSERT INTO spam_rejoin_bans (guild_id, user_id, reason, created_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(guild_id, user_id) DO UPDATE SET
                     reason = excluded.reason, created_at = excluded.created_at""",
                (guild_id, user_id, reason, _timestamp()),
            )
            await db.commit()

    async def get_spam_rejoin_ban(
        self, guild_id: int, user_id: int
    ) -> dict[str, Any] | None:
        async with aiosqlite.connect(self.path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                """SELECT reason, created_at FROM spam_rejoin_bans
                   WHERE guild_id = ? AND user_id = ?""",
                (guild_id, user_id),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None

    async def clear_spam_rejoin_ban(self, guild_id: int, user_id: int) -> bool:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute(
                "DELETE FROM spam_rejoin_bans WHERE guild_id = ? AND user_id = ?",
                (guild_id, user_id),
            )
            await db.commit()
            return cursor.rowcount == 1

    async def get_checkpoint(self, name: str) -> str | None:
        async with aiosqlite.connect(self.path) as db:
            cursor = await db.execute("SELECT value FROM checkpoints WHERE name = ?", (name,))
            row = await cursor.fetchone()
            return str(row[0]) if row else None

    async def set_checkpoint(self, name: str, value: str) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """INSERT INTO checkpoints (name, value, updated_at) VALUES (?, ?, ?)
                   ON CONFLICT(name) DO UPDATE SET value = excluded.value,
                   updated_at = excluded.updated_at""",
                (name, value, _timestamp()),
            )
            await db.commit()
