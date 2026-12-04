from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import aiosqlite

CATEGORIES: dict[str, str] = {
    "scam": "Scam or fraud",
    "raid": "Raiding",
    "nuke": "Server nuking",
    "harassment": "Harassment",
    "doxxing": "Doxxing",
    "malware": "Malware or phishing links",
    "impersonation": "Impersonation",
    "spam": "Spam or advertising",
    "ban_evasion": "Ban evasion",
}
VERIFICATION_STATUSES: dict[str, str] = {
    "unverified": "Unverified",
    "pending_review": "Pending review",
    "verified": "Verified",
    "disputed": "Disputed",
    "rejected": "Rejected",
    "expired": "Expired",
}
APPEAL_STATUSES = ("pending", "approved", "denied", "withdrawn")
BLACKLIST_STATUSES = ("none", "active", "lifted")



def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def stamp(value: datetime | None = None) -> str:
    return (value or utcnow()).isoformat(timespec="seconds")


_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS intel_communities (
    guild_id INTEGER PRIMARY KEY,
    guild_name TEXT NOT NULL,
    registered_by INTEGER NOT NULL,
    registered_at TEXT NOT NULL,
    share_guild_name INTEGER NOT NULL DEFAULT 1,
    share_reports INTEGER NOT NULL DEFAULT 1,
    alerts_enabled INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS intel_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_user_id INTEGER NOT NULL,
    reporter_guild_id INTEGER NOT NULL,
    reporter_user_id INTEGER NOT NULL,
    category TEXT NOT NULL,
    summary TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    verification_status TEXT NOT NULL DEFAULT 'unverified',
    verified_by INTEGER,
    verified_at TEXT,
    verification_note TEXT NOT NULL DEFAULT '',
    blacklist_status TEXT NOT NULL DEFAULT 'none',
    created_at TEXT NOT NULL,
    expires_at TEXT,
    withdrawn INTEGER NOT NULL DEFAULT 0,
    withdrawn_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS intel_reports_dedup
    ON intel_reports (target_user_id, reporter_guild_id, category)
    WHERE withdrawn = 0 AND verification_status NOT IN ('rejected','expired');
CREATE INDEX IF NOT EXISTS intel_reports_target ON intel_reports (target_user_id);
CREATE INDEX IF NOT EXISTS intel_reports_status ON intel_reports (verification_status);
CREATE TABLE IF NOT EXISTS intel_appeals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id INTEGER NOT NULL REFERENCES intel_reports(id) ON DELETE CASCADE,
    appellant_user_id INTEGER NOT NULL,
    statement TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    resolved_by INTEGER,
    resolved_at TEXT,
    resolution_note TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS intel_appeals_open
    ON intel_appeals (report_id, appellant_user_id) WHERE status = 'pending';
CREATE TABLE IF NOT EXISTS intel_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER,
    actor_guild_id INTEGER,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS intel_audit_created ON intel_audit_log (created_at);
"""


class IntelStore:
    """Persistence for Global Intelligence, kept in the bot's existing SQLite file."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def _connect(self) -> aiosqlite.Connection:
        return aiosqlite.connect(self.path)

    async def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        async with self._connect() as db:
            await db.execute("PRAGMA journal_mode=WAL")
            await db.executescript(_SCHEMA)
            await db.commit()

    async def _rows(self, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
        async with self._connect() as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(sql, args)
            return [dict(row) for row in await cursor.fetchall()]

    async def _one(self, sql: str, args: tuple = ()) -> dict[str, Any] | None:
        rows = await self._rows(sql, args)
        return rows[0] if rows else None

    async def _write(self, sql: str, args: tuple = ()) -> int:
        async with self._connect() as db:
            await db.execute("PRAGMA foreign_keys=ON")
            cursor = await db.execute(sql, args)
            await db.commit()
            return cursor.lastrowid if sql.lstrip().upper().startswith("INSERT") else cursor.rowcount

    # ---------------------------------------------------------------- communities
    async def upsert_community(self, guild_id: int, name: str, registered_by: int) -> None:
        await self._write(
            "INSERT INTO intel_communities (guild_id, guild_name, registered_by, registered_at) "
            "VALUES (?,?,?,?) ON CONFLICT(guild_id) DO UPDATE SET guild_name=excluded.guild_name, active=1",
            (guild_id, name[:100], registered_by, stamp()),
        )

    async def get_community(self, guild_id: int) -> dict[str, Any] | None:
        return await self._one("SELECT * FROM intel_communities WHERE guild_id=?", (guild_id,))

    async def list_communities(self, active_only: bool = True) -> list[dict[str, Any]]:
        where = "WHERE active=1 " if active_only else ""
        return await self._rows(f"SELECT * FROM intel_communities {where}ORDER BY guild_name COLLATE NOCASE")

    async def set_community_prefs(
        self,
        guild_id: int,
        share_guild_name: bool | None = None,
        share_reports: bool | None = None,
        alerts_enabled: bool | None = None,
    ) -> bool:
        updates = {
            "share_guild_name": share_guild_name,
            "share_reports": share_reports,
            "alerts_enabled": alerts_enabled,
        }
        chosen = {k: int(v) for k, v in updates.items() if v is not None}
        if not chosen:
            return False
        sets = ", ".join(f"{k}=?" for k in chosen)
        return bool(await self._write(
            f"UPDATE intel_communities SET {sets} WHERE guild_id=?", (*chosen.values(), guild_id)
        ))

    async def deactivate_community(self, guild_id: int) -> bool:
        return bool(await self._write("UPDATE intel_communities SET active=0 WHERE guild_id=?", (guild_id,)))

    # -------------------------------------------------------------------- reports
    async def add_report(
        self,
        target_user_id: int,
        reporter_guild_id: int,
        reporter_user_id: int,
        category: str,
        summary: str,
        evidence: str = "",
        expires_in_days: int | None = None,
        verification_status: str = "unverified",
        blacklist_status: str = "none",
        verified_by: int | None = None,
    ) -> int | None:
        """Insert a report. Returns None when it duplicates an open one."""
        created = utcnow()
        expires = stamp(created + timedelta(days=expires_in_days)) if expires_in_days else None
        verified_at = stamp(created) if verified_by is not None else None
        try:
            return await self._write(
                "INSERT INTO intel_reports (target_user_id, reporter_guild_id, reporter_user_id, category, "
                "summary, evidence, verification_status, verified_by, verified_at, blacklist_status, "
                "created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    target_user_id, reporter_guild_id, reporter_user_id, category, summary[:1000],
                    evidence[:2000], verification_status, verified_by, verified_at, blacklist_status,
                    stamp(created), expires,
                ),
            )
        except aiosqlite.IntegrityError:
            return None

    async def get_report(self, report_id: int) -> dict[str, Any] | None:
        return await self._one(_REPORT_SELECT + "WHERE r.id=?", (report_id,))

    async def reports_for_user(self, target_user_id: int, include_withdrawn: bool = False) -> list[dict[str, Any]]:
        extra = "" if include_withdrawn else " AND r.withdrawn=0"
        return await self._rows(
            _REPORT_SELECT + f"WHERE r.target_user_id=?{extra} ORDER BY r.created_at DESC, r.id DESC",
            (target_user_id,),
        )

    async def list_reports(
        self,
        status: str | None = None,
        category: str | None = None,
        blacklist: str | None = None,
        reporter_guild_id: int | None = None,
        include_withdrawn: bool = True,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses, args = [], []
        if status:
            clauses.append("r.verification_status=?")
            args.append(status)
        if category:
            clauses.append("r.category=?")
            args.append(category)
        if blacklist:
            clauses.append("r.blacklist_status=?")
            args.append(blacklist)
        if reporter_guild_id is not None:
            clauses.append("r.reporter_guild_id=?")
            args.append(reporter_guild_id)
        if not include_withdrawn:
            clauses.append("r.withdrawn=0")
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        return await self._rows(
            _REPORT_SELECT + where + "ORDER BY r.created_at DESC, r.id DESC LIMIT ?", (*args, limit)
        )

    async def set_verification(
        self, report_id: int, status: str, verified_by: int, note: str = ""
    ) -> bool:
        return bool(await self._write(
            "UPDATE intel_reports SET verification_status=?, verified_by=?, verified_at=?, "
            "verification_note=? WHERE id=?",
            (status, verified_by, stamp(), note[:500], report_id),
        ))

    async def set_blacklist(self, report_id: int, status: str) -> bool:
        return bool(await self._write(
            "UPDATE intel_reports SET blacklist_status=? WHERE id=?", (status, report_id)
        ))

    async def withdraw_report(self, report_id: int) -> bool:
        return bool(await self._write(
            "UPDATE intel_reports SET withdrawn=1, withdrawn_at=? WHERE id=? AND withdrawn=0",
            (stamp(), report_id),
        ))

    async def active_blacklist(self, target_user_id: int) -> list[dict[str, Any]]:
        return await self._rows(
            _REPORT_SELECT + "WHERE r.target_user_id=? AND r.blacklist_status='active' AND r.withdrawn=0 "
            "ORDER BY r.created_at DESC",
            (target_user_id,),
        )

    async def expire_reports(self) -> int:
        """Expire reports past their date. Active blacklist entries stay until lifted."""
        return await self._write(
            "UPDATE intel_reports SET verification_status='expired' "
            "WHERE expires_at IS NOT NULL AND expires_at <= ? AND blacklist_status != 'active' "
            f"AND verification_status NOT IN ('expired','rejected')",
            (stamp(),),
        )

    async def purge_old(self, retention_days: int) -> int:
        cutoff = stamp(utcnow() - timedelta(days=retention_days))
        removed = await self._write(
            "DELETE FROM intel_reports WHERE blacklist_status != 'active' AND "
            "(verification_status IN ('expired','rejected') OR withdrawn=1) AND "
            "COALESCE(withdrawn_at, expires_at, verified_at, created_at) <= ?",
            (cutoff,),
        )
        await self._write("DELETE FROM intel_audit_log WHERE created_at <= ?", (cutoff,))
        return removed

    # -------------------------------------------------------------------- appeals
    async def add_appeal(self, report_id: int, appellant_user_id: int, statement: str) -> int | None:
        try:
            return await self._write(
                "INSERT INTO intel_appeals (report_id, appellant_user_id, statement, created_at) "
                "VALUES (?,?,?,?)",
                (report_id, appellant_user_id, statement[:1500], stamp()),
            )
        except aiosqlite.IntegrityError:
            return None

    async def get_appeal(self, appeal_id: int) -> dict[str, Any] | None:
        return await self._one("SELECT * FROM intel_appeals WHERE id=?", (appeal_id,))

    async def list_appeals(self, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        where, args = ("WHERE a.status=? ", (status,)) if status else ("", ())
        return await self._rows(
            "SELECT a.*, r.category, r.target_user_id FROM intel_appeals a "
            "JOIN intel_reports r ON r.id=a.report_id " + where + "ORDER BY a.created_at DESC LIMIT ?",
            (*args, limit),
        )

    async def resolve_appeal(self, appeal_id: int, status: str, resolved_by: int, note: str) -> bool:
        return bool(await self._write(
            "UPDATE intel_appeals SET status=?, resolved_by=?, resolved_at=?, resolution_note=? "
            "WHERE id=? AND status='pending'",
            (status, resolved_by, stamp(), note[:500], appeal_id),
        ))

    # ---------------------------------------------------------------------- audit
    async def add_audit(
        self, actor_id: int | None, actor_guild_id: int | None, action: str, target: str = "", detail: str = ""
    ) -> None:
        await self._write(
            "INSERT INTO intel_audit_log (actor_id, actor_guild_id, action, target, detail, created_at) "
            "VALUES (?,?,?,?,?,?)",
            (actor_id, actor_guild_id, action, target[:100], detail[:500], stamp()),
        )

    async def list_audit(self, actions: tuple[str, ...] | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if actions:
            marks = ",".join("?" for _ in actions)
            return await self._rows(
                f"SELECT * FROM intel_audit_log WHERE action IN ({marks}) ORDER BY id DESC LIMIT ?",
                (*actions, limit),
            )
        return await self._rows("SELECT * FROM intel_audit_log ORDER BY id DESC LIMIT ?", (limit,))

    async def counts(self) -> dict[str, int]:
        row = await self._one(
            "SELECT "
            "(SELECT count(*) FROM intel_communities WHERE active=1) AS communities, "
            "(SELECT count(*) FROM intel_reports WHERE withdrawn=0) AS reports, "
            "(SELECT count(*) FROM intel_reports WHERE withdrawn=0 AND verification_status='verified') AS verified, "
            "(SELECT count(*) FROM intel_reports WHERE withdrawn=0 AND verification_status IN ('unverified','pending_review')) AS pending, "
            "(SELECT count(*) FROM intel_reports WHERE withdrawn=0 AND blacklist_status='active') AS blacklisted, "
            "(SELECT count(*) FROM intel_appeals WHERE status='pending') AS appeals"
        )
        return {k: int(v or 0) for k, v in (row or {}).items()}


_REPORT_SELECT = (
    "SELECT r.*, c.guild_name AS reporter_guild_name, c.share_guild_name AS reporter_share_name, "
    "c.share_reports AS reporter_share_reports FROM intel_reports r "
    "LEFT JOIN intel_communities c ON c.guild_id = r.reporter_guild_id "
)
