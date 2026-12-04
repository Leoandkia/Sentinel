"""One authorization system for the bot, the dashboard, the staff portal and Global Intelligence.

Levels, highest first:
  OWNER     the bot owner's Discord ID (BOT_OWNER_ID and/or the Discord application owner).
            Independent of roles, databases and approvals; cannot be removed from the portal.
  OFFICIAL  holds the Sentinel Official role in the one configured authorized server, was
            approved by an owner, and is within the team cap. Revoked automatically when the role goes.
  STAFF     listed as Sentinel staff in a server (local, command-level trust only), or a portal
            staff member with the permission being asked about.
Identity is always the Discord ID: dashboard accounts only count when linked through Discord OAuth.
"""
from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import IntEnum
from pathlib import Path
from typing import Any

import aiosqlite

from sentinel.staff import rbac

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS authz_official (
    user_id INTEGER PRIMARY KEY,
    first_seen TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1,
    granted_by INTEGER,
    note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS authz_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor_id INTEGER,
    action TEXT NOT NULL,
    target_id INTEGER,
    detail TEXT NOT NULL DEFAULT ''
);
"""


class Level(IntEnum):
    NONE = 0
    STAFF = 1
    OFFICIAL = 2
    OWNER = 3


def permissions_for(level: Level) -> frozenset[str]:
    """What each Sentinel-wide level may do, in the portal's permission vocabulary."""
    if level is Level.OWNER:
        return rbac.effective_permissions("owner")
    if level is Level.OFFICIAL:
        return rbac.effective_permissions("sentinel_official")
    return frozenset()


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Authorizer:
    settings: Any
    database: Any
    guilds: Callable[[], list[Any]] = lambda: []
    official_guild_id: int | None = None
    official_role_id: int | None = None
    official_role_name: str = "Sentinel Official"
    max_officials: int = 5

    def __post_init__(self) -> None:
        self.owner_ids: set[int] = set()
        owner = getattr(self.settings, "owner_user_id", None)
        if owner:
            self.owner_ids.add(int(owner))
        self.staff: Any = None  # StaffStore, attached by the dashboard
        self.path = Path(self.database.path)
        self._missing: dict[int, float] = {}
        self.on_official_revoked: Callable[[int, str], Any] | None = None

    @classmethod
    def from_settings(cls, settings: Any, database: Any, guilds: Callable[[], list[Any]]) -> "Authorizer":
        return cls(
            settings, database, guilds,
            official_guild_id=getattr(settings, "official_guild_id", None),
            official_role_id=getattr(settings, "official_role_id", None),
            official_role_name=getattr(settings, "official_role_name", "Sentinel Official"),
            max_officials=getattr(settings, "official_max", 5),
        )

    # ----------------------------------------------------------------- setup
    async def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(self.path) as db:
            await db.executescript(_SCHEMA)
            await db.commit()

    def add_owner(self, user_id: int) -> None:
        self.owner_ids.add(int(user_id))

    def attach_staff(self, staff: Any) -> None:
        self.staff = staff
        staff.protected_discord_ids = self.owner_ids  # same set: owners added later are protected too

    @property
    def official_enabled(self) -> bool:
        return self.official_guild_id is not None

    # ----------------------------------------------------------------- storage
    async def _rows(self, sql: str, args: tuple = ()) -> list[dict]:
        async with aiosqlite.connect(self.path) as db:
            db.row_factory = aiosqlite.Row
            return [dict(r) for r in await (await db.execute(sql, args)).fetchall()]

    async def _write(self, sql: str, args: tuple = ()) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.execute(sql, args)
            await db.commit()

    async def audit(self, actor_id: int | None, action: str, target_id: int | None, detail: str = "") -> None:
        try:
            await self._write(
                "INSERT INTO authz_audit (at, actor_id, action, target_id, detail) VALUES (?,?,?,?,?)",
                (_now(), actor_id, action, target_id, detail[:500]),
            )
        except Exception:
            logger.exception("Could not write authorization audit entry %s", action)
        staff = self.staff
        if staff is not None:
            try:
                await staff.audit(None, f"authz.{action}", target_type="discord_user", target_id=target_id,
                                  detail={"by_discord_id": actor_id, "detail": detail}, actor_label="authorization")
            except Exception:
                logger.exception("Could not mirror authorization audit entry to the staff log")

    async def audit_entries(self, limit: int = 100) -> list[dict]:
        return await self._rows("SELECT * FROM authz_audit ORDER BY id DESC LIMIT ?", (limit,))

    # ---------------------------------------------------------------- the role
    def _guild(self) -> Any | None:
        if self.official_guild_id is None:
            return None
        return next((g for g in self.guilds() if g.id == self.official_guild_id), None)

    def official_role(self, guild: Any) -> Any | None:
        if self.official_role_id:
            return guild.get_role(self.official_role_id)
        wanted = self.official_role_name.casefold()
        return next((r for r in guild.roles if r.name.casefold() == wanted), None)

    def _has_role(self, member: Any, role: Any) -> bool:
        return role is not None and any(r.id == role.id for r in member.roles)

    async def holds_role(self, user_id: int, member: Any = None) -> bool:
        guild = self._guild()
        if guild is None:
            return False
        role = self.official_role(guild)
        if role is None:
            return False
        if member is None or member.guild.id != guild.id:
            member = guild.get_member(user_id)
        if member is None:
            if time.monotonic() - self._missing.get(user_id, -1e9) < 60:
                return False
            try:
                member = await guild.fetch_member(user_id)
            except Exception:
                self._missing[user_id] = time.monotonic()
                return False
        return self._has_role(member, role)

    # --------------------------------------------------------------- the roster
    async def roster(self) -> list[dict]:
        return await self._rows("SELECT * FROM authz_official ORDER BY first_seen, user_id")

    async def _within_cap(self, user_id: int) -> bool:
        rows = await self._rows(
            "SELECT user_id FROM authz_official WHERE approved=1 AND active=1 ORDER BY first_seen, user_id LIMIT ?",
            (self.max_officials,),
        )
        return user_id in {r["user_id"] for r in rows}

    async def approve(self, user_id: int, granted_by: int | None, note: str = "") -> bool:
        """Record an owner-approved Sentinel Official. False when the team is already full."""
        rows = await self._rows("SELECT user_id FROM authz_official WHERE approved=1 AND active=1")
        if user_id not in {r["user_id"] for r in rows} and len(rows) >= self.max_officials:
            await self.audit(granted_by, "official_denied_cap", user_id, f"team already has {self.max_officials}")
            return False
        await self._write(
            "INSERT INTO authz_official (user_id, first_seen, approved, active, granted_by, note) VALUES (?,?,1,1,?,?) "
            "ON CONFLICT(user_id) DO UPDATE SET approved=1, active=1, granted_by=excluded.granted_by, note=excluded.note",
            (user_id, _now(), granted_by, note[:200]),
        )
        await self.audit(granted_by, "official_approved", user_id, note)
        return True

    async def revoke(self, user_id: int, actor_id: int | None, reason: str) -> bool:
        rows = await self._rows("SELECT active, approved FROM authz_official WHERE user_id=?", (user_id,))
        await self._write(
            "INSERT INTO authz_official (user_id, first_seen, approved, active, granted_by) VALUES (?,?,0,0,NULL) "
            "ON CONFLICT(user_id) DO UPDATE SET approved=0, active=0", (user_id, _now()),
        )
        changed = bool(rows and (rows[0]["active"] or rows[0]["approved"]))
        if changed:
            await self.audit(actor_id, "official_revoked", user_id, reason)
        await self._drop_portal_access(user_id, reason)
        return changed

    async def _drop_portal_access(self, user_id: int, reason: str) -> None:
        staff = self.staff
        if staff is None:
            return
        try:
            profile = await staff.get_profile_by_discord(user_id)
            if profile:
                await staff.revoke_official(profile["user_id"], reason)
        except Exception:
            logger.exception("Could not revoke portal access for %s", user_id)

    async def reconcile(self) -> int:
        """Startup: current role holders become the approved team (audited); stale approvals are dropped."""
        guild = self._guild()
        role = self.official_role(guild) if guild else None
        if guild is None or role is None:
            if self.official_enabled:
                logger.warning("Sentinel Official is configured but its server or role was not found")
            return 0
        added = 0
        holders = sorted((m for m in role.members if not m.bot), key=lambda m: (m.joined_at is None, m.joined_at))
        held_ids = {m.id for m in holders}
        known = {r["user_id"]: r for r in await self.roster()}
        for member in holders:
            if member.id in self.owner_ids:
                continue
            row = known.get(member.id)
            if row is None:
                if await self.approve(member.id, None, "grandfathered at startup: already held the role"):
                    added += 1
            # A row with approved=0 means an owner revoked or rejected them: keep it that way.
        for user_id, row in known.items():
            if row["active"] and user_id not in held_ids:
                await self.revoke(user_id, None, "role no longer held")
        return added

    async def on_role_gained(self, member: Any, granter_id: int | None) -> str:
        """Called when someone is given the Official role. Only an owner's grant is honoured."""
        if member.id in self.owner_ids or member.bot:
            return "ignored"
        if granter_id is not None and granter_id in self.owner_ids:
            ok = await self.approve(member.id, granter_id, "role granted by an owner")
            return "approved" if ok else "cap"
        await self.audit(granter_id, "official_grant_rejected", member.id,
                         "role granted by someone who is not a bot owner" if granter_id else "granter could not be determined")
        await self._write(
            "INSERT INTO authz_official (user_id, first_seen, approved, active) VALUES (?,?,0,0) "
            "ON CONFLICT(user_id) DO UPDATE SET approved=0, active=0", (member.id, _now()))
        return "rejected"

    async def on_role_lost(self, member: Any) -> None:
        rows = await self._rows("SELECT 1 FROM authz_official WHERE user_id=? AND active=1", (member.id,))
        if rows:
            await self.revoke(member.id, None, "Sentinel Official role removed")

    # ------------------------------------------------------------------ levels
    async def is_official(self, user_id: int, member: Any = None) -> bool:
        if not self.official_enabled:
            return False
        rows = await self._rows("SELECT approved, active FROM authz_official WHERE user_id=?", (user_id,))
        if not rows or not rows[0]["approved"] or not rows[0]["active"]:
            return False
        if not await self.holds_role(user_id, member):
            await self.revoke(user_id, None, "role no longer held")
            return False
        return await self._within_cap(user_id)

    async def level_of(self, user_id: int, member: Any = None) -> Level:
        if user_id in self.owner_ids:
            return Level.OWNER
        if await self.is_official(user_id, member):
            return Level.OFFICIAL
        if member is not None and getattr(member, "guild", None) is not None:
            if await self.database.is_staff(member.guild.id, member.id) or await self.database.has_staff_role(
                member.guild.id, {r.id for r in member.roles}
            ):
                return Level.STAFF
        return Level.NONE

    async def portal_actor(self, user_id: int) -> rbac.Actor | None:
        """The active portal staff member behind a Discord ID, if any."""
        if self.staff is None:
            return None
        profile = await self.staff.get_profile_by_discord(user_id)
        if not profile or profile["status"] != "active":
            return None
        return self.staff.actor_from_profile(profile)

    async def can(self, user_id: int, permission: str, member: Any = None) -> bool:
        level = await self.level_of(user_id, member)
        if level >= Level.OFFICIAL:
            return permission in permissions_for(level)
        actor = await self.portal_actor(user_id)
        return actor is not None and actor.can(permission)

    async def is_sentinel_staff(self, user_id: int, member: Any = None) -> bool:
        """Sentinel-wide authority (owner, official, or portal staff with server management)."""
        return await self.can(user_id, "servers.manage", member)

    # --------------------------------------------------- dashboard integration
    async def elevate_session(self, session: Any) -> Any:
        """Owners and Officials see every server and the admin tools; recomputed per request, so losing the role ends it."""
        user = session.user
        if user.discord_id is None:
            return session
        level = await self.level_of(user.discord_id)
        if level < Level.OFFICIAL or (user.is_admin and session.guild_ids is None):
            return session
        return replace(session, user=replace(user, role="admin"), guild_ids=None)

    async def sync_profile(self, staff: Any, user: Any) -> dict | None:
        """Make the portal profile match the Discord-side authorization, then return it."""
        did = getattr(user, "discord_id", None)
        if did is not None:
            level = await self.level_of(did)
            if level is Level.OWNER:
                await staff.ensure_owner(user.id)
            elif level is Level.OFFICIAL:
                if await staff.ensure_official(user.id):
                    await self.audit(None, "portal_access_granted", did, "Sentinel Official")
            else:
                profile = await staff.get_profile(user.id)
                if profile and profile.get("source") == "discord_role":
                    await staff.revoke_official(user.id, "no longer a Sentinel Official")
                    await self.audit(None, "portal_access_revoked", did, "Sentinel Official")
        return await staff.get_profile(user.id)


_current: Authorizer | None = None


def set_authorizer(authorizer: Authorizer | None) -> None:
    global _current
    _current = authorizer


def get_authorizer() -> Authorizer | None:
    return _current


async def is_trusted(member: Any) -> bool:
    """Owner or Sentinel Official: may use commands that normally need a Discord permission."""
    authorizer = _current
    return authorizer is not None and await authorizer.level_of(member.id, member) >= Level.OFFICIAL


async def manages_guild(member: Any) -> bool:
    return bool(member.guild_permissions.manage_guild) or await is_trusted(member)
