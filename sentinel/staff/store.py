"""Database layer for the staff portal: profiles, Staff IDs, sessions, incidents, permits, audit."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Awaitable, Callable

import asyncpg

from sentinel.accounts.passwords import DUMMY_HASH, hash_password, verify_password
from sentinel.staff import detection, rbac
from sentinel.staff.rbac import Actor, EscalationError

SESSION_ABSOLUTE = timedelta(hours=8)
SESSION_IDLE = timedelta(minutes=30)
_AUDIT_LOCK = 7_351_002
GENESIS = "GENESIS"
ID_PATTERN = re.compile(r"\d{12}")
RULE_ID_PATTERN = re.compile(r"\d{5,20}")

Notifier = Callable[[dict, list[int]], Awaitable[None]]


class StaffError(ValueError):
    """A request that is invalid or not allowed; the message is safe to show."""


def derive_pepper(settings: object) -> bytes:
    """Key for Staff ID fingerprints: STAFF_ID_PEPPER if set, otherwise derived from the bot token."""
    import os

    explicit = os.getenv("STAFF_ID_PEPPER", "").strip()
    seed = explicit or f"sentinel-staff-id|{getattr(settings, 'discord_token', '')}"
    return hashlib.sha256(seed.encode()).digest()


def now() -> datetime:
    return datetime.now(timezone.utc)


def mask_id(last4: str | None) -> str:
    return "••••••••" + (last4 or "????")


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def generate_staff_id() -> str:
    while True:
        value = f"{secrets.randbelow(10**12):012d}"
        if len(set(value)) >= 5:  # avoid trivially guessable patterns like 000000000001
            return value


def _canonical(detail: dict) -> str:
    return json.dumps(detail, sort_keys=True, separators=(",", ":"), default=str)


def _entry_hash(prev: str, at: datetime, actor_id, actor_label, action, ttype, tid, detail: dict, ip) -> str:
    payload = "|".join(
        [prev, at.astimezone(timezone.utc).isoformat(), str(actor_id), actor_label, action,
         str(ttype), str(tid), _canonical(detail), str(ip)]
    )
    return hashlib.sha256(payload.encode()).hexdigest()


class StaffStore:
    def __init__(self, pool: asyncpg.Pool, pepper: bytes, notifier: Notifier | None = None) -> None:
        self.pool = pool
        self.pepper = pepper
        self.notifier = notifier
        # Discord IDs of the bot owner(s). Shared with the Authorizer; nobody else may alter them.
        self.protected_discord_ids: set[int] = set()

    # ------------------------------------------------------------------ audit
    async def _audit(
        self, conn: asyncpg.Connection, actor: Actor | None, action: str,
        target_type: str | None = None, target_id: object = None,
        detail: dict | None = None, ip: str | None = None,
        actor_user_id: int | None = None, actor_label: str | None = None,
    ) -> None:
        await conn.execute("SELECT pg_advisory_xact_lock($1)", _AUDIT_LOCK)
        prev = await conn.fetchval("SELECT entry_hash FROM staff_audit_log ORDER BY seq DESC LIMIT 1") or GENESIS
        at = now()
        uid = actor.user_id if actor else actor_user_id
        who = actor.username if actor else (actor_label or "system")
        detail = {k: v for k, v in (detail or {}).items()}
        digest = _entry_hash(prev, at, uid, who, action, target_type, target_id, detail, ip)
        await conn.execute(
            "INSERT INTO staff_audit_log (at, actor_user_id, actor_label, action, target_type, "
            "target_id, detail, ip, prev_hash, entry_hash) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10)",
            at, uid, who, action, target_type,
            None if target_id is None else str(target_id),
            _canonical(detail), ip, prev, digest,
        )

    async def audit(self, actor: Actor | None, action: str, **kwargs) -> None:
        async with self.pool.acquire() as conn, conn.transaction():
            await self._audit(conn, actor, action, **kwargs)

    async def list_audit(self, limit: int = 100, offset: int = 0, search: str = "", order: str = "desc",
                         actions: tuple[str, ...] = ()) -> list[dict]:
        direction = "ASC" if order == "asc" else "DESC"
        rows = await self.pool.fetch(
            "SELECT * FROM staff_audit_log WHERE ($3 = '' OR action ILIKE '%'||$3||'%' "
            "OR actor_label ILIKE '%'||$3||'%' OR target_id = $3) "
            "AND (cardinality($4::text[]) = 0 OR action = ANY($4::text[])) "
            f"ORDER BY seq {direction} LIMIT $1 OFFSET $2",
            limit, offset, search, list(actions),
        )
        return [dict(r) for r in rows]

    async def verify_audit_chain(self) -> tuple[bool, int, int | None]:
        """Returns (intact, entries checked, first bad seq)."""
        prev, count = GENESIS, 0
        async with self.pool.acquire() as conn, conn.transaction():
            async for row in conn.cursor("SELECT * FROM staff_audit_log ORDER BY seq"):
                detail = json.loads(row["detail"]) if isinstance(row["detail"], str) else row["detail"]
                expected = _entry_hash(
                    prev, row["at"], row["actor_user_id"], row["actor_label"], row["action"],
                    row["target_type"], row["target_id"], detail, row["ip"],
                )
                if row["prev_hash"] != prev or row["entry_hash"] != expected:
                    return False, count, row["seq"]
                prev, count = row["entry_hash"], count + 1
        return True, count, None

    # --------------------------------------------------------------- profiles
    async def get_profile(self, user_id: int) -> dict | None:
        row = await self.pool.fetchrow(
            "SELECT p.*, u.username, u.discord_id, u.discord_username FROM staff_profiles p "
            "JOIN users u ON u.id = p.user_id WHERE p.user_id = $1",
            user_id,
        )
        if row is None:
            return None
        profile = dict(row)
        if profile["status"] == "locked" and profile["locked_until"] and profile["locked_until"] <= now():
            await self.pool.execute(
                "UPDATE staff_profiles SET status='active', locked_until=NULL, lock_reason=NULL, "
                "updated_at=now() WHERE user_id=$1 AND status='locked' AND locked_until <= now()",
                user_id,
            )
            profile.update(status="active", locked_until=None, lock_reason=None)
        return profile

    def actor_from_profile(self, profile: dict) -> Actor:
        return Actor(
            profile["user_id"], profile["username"], profile["position"], profile["department"],
            rbac.effective_permissions(
                profile["position"], profile["extra_permissions"], profile["denied_permissions"]
            ),
        )

    async def ensure_owner(self, user_id: int, issue_initial_id: bool = True) -> bool:
        """Make a user the Owner (bootstrap). Returns True if a profile was created/changed."""
        async with self.pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow("SELECT position FROM staff_profiles WHERE user_id=$1", user_id)
            if row and row["position"] == "owner":
                return False
            ever_id = await conn.fetchval("SELECT count(*) FROM staff_ids WHERE user_id=$1", user_id)
            await conn.execute(
                "INSERT INTO staff_profiles (user_id, position, department, needs_initial_id) "
                "VALUES ($1,'owner','Ownership',$2) ON CONFLICT (user_id) DO UPDATE SET "
                "position='owner', department='Ownership', status='active', locked_until=NULL, "
                "needs_initial_id=EXCLUDED.needs_initial_id, updated_at=now()",
                user_id, issue_initial_id and not ever_id,
            )
            await self._audit(conn, None, "staff.owner_bootstrap", "user", user_id,
                              {"note": "Owner designated by deployment configuration"},
                              actor_label="bootstrap")
        return True

    async def get_profile_by_discord(self, discord_id: int) -> dict | None:
        user_id = await self.pool.fetchval("SELECT id FROM users WHERE discord_id=$1", discord_id)
        return await self.get_profile(user_id) if user_id is not None else None

    async def ensure_official(self, user_id: int, granted_by: int | None = None) -> bool:
        """Give a verified Sentinel Official the Sentinel Official position. True when something changed."""
        async with self.pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow("SELECT position, source FROM staff_profiles WHERE user_id=$1 FOR UPDATE", user_id)
            if row and (row["position"] in {"owner", "sentinel_official"}):
                return False
            ever_id = await conn.fetchval("SELECT count(*) FROM staff_ids WHERE user_id=$1", user_id)
            if row:
                await conn.execute(
                    "UPDATE staff_profiles SET position='sentinel_official', source='discord_role', "
                    "prior_position=$2, department='Sentinel Official', extra_permissions='{}', "
                    "denied_permissions='{}', updated_at=now() WHERE user_id=$1",
                    user_id, row["position"] if row["source"] == "manual" else None,
                )
            else:
                await conn.execute(
                    "INSERT INTO staff_profiles (user_id, position, department, source, needs_initial_id) "
                    "VALUES ($1,'sentinel_official','Sentinel Official','discord_role',$2)",
                    user_id, not ever_id,
                )
            await self._audit(conn, None, "staff.official_granted", "user", user_id,
                              {"previous": row["position"] if row else None, "granted_by_discord_id": granted_by},
                              actor_label="authorization sync")
        return True

    async def revoke_official(self, user_id: int, reason: str) -> bool:
        """Drop a role-driven Sentinel Official profile (restoring a prior manual position). Never touches manual or owner profiles."""
        async with self.pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow(
                "SELECT position, source, prior_position FROM staff_profiles WHERE user_id=$1 FOR UPDATE", user_id)
            if not row or row["source"] != "discord_role" or row["position"] != "sentinel_official":
                return False
            await self._end_sessions(conn, user_id, "revoked", f"Sentinel Official revoked: {reason}"[:300])
            if row["prior_position"]:
                await conn.execute(
                    "UPDATE staff_profiles SET position=prior_position, source='manual', prior_position=NULL, "
                    "department='General', updated_at=now() WHERE user_id=$1", user_id)
            else:
                await conn.execute("UPDATE staff_ids SET status='revoked', changed_at=now(), status_reason='official revoked' "
                                   "WHERE user_id=$1 AND status <> 'revoked'", user_id)
                await conn.execute("DELETE FROM staff_profiles WHERE user_id=$1", user_id)
            await self._audit(conn, None, "staff.official_revoked", "user", user_id,
                              {"reason": reason, "restored": row["prior_position"]},
                              actor_label="authorization sync")
        return True

    async def reset_owner_id(self, user_id: int, key: str) -> bool:
        """Deployment-level recovery for a lost Owner ID: lets the Owner issue a fresh ID at /portal/unlock.

        Runs once per distinct `key`; the old ID stays valid until the new one is issued.
        """
        async with self.pool.acquire() as conn, conn.transaction():
            if await conn.fetchval(
                "SELECT 1 FROM staff_audit_log WHERE action='staff.owner_id_reset' AND detail->>'key'=$1", key
            ):
                return False
            updated = await conn.fetchval(
                "UPDATE staff_profiles SET needs_initial_id=TRUE, updated_at=now() "
                "WHERE user_id=$1 AND position='owner' RETURNING 1", user_id)
            if not updated:
                return False
            await self._audit(conn, None, "staff.owner_id_reset", "user", user_id,
                              {"key": key, "note": "Owner Staff ID reset by deployment configuration"},
                              actor_label="bootstrap")
        return True

    async def find_user(self, username: str) -> dict | None:
        row = await self.pool.fetchrow(
            "SELECT id, username, is_active FROM users WHERE lower(username)=lower($1)", username.strip()
        )
        return dict(row) if row else None

    async def list_staff(self) -> list[dict]:
        rows = await self.pool.fetch(
            "SELECT p.*, u.username, u.discord_username, u.last_login_at, "
            "(SELECT status FROM staff_ids i WHERE i.user_id=p.user_id AND i.status <> 'revoked' "
            " ORDER BY i.id DESC LIMIT 1) AS id_status, "
            "(SELECT last4 FROM staff_ids i WHERE i.user_id=p.user_id AND i.status <> 'revoked' "
            " ORDER BY i.id DESC LIMIT 1) AS id_last4, "
            "(SELECT count(*) FROM staff_sessions s WHERE s.user_id=p.user_id AND s.status='active' "
            " AND s.expires_at > now() AND s.last_seen_at > now() - interval '30 minutes') AS live_sessions "
            "FROM staff_profiles p JOIN users u ON u.id=p.user_id "
            "ORDER BY CASE p.position WHEN 'owner' THEN 0 WHEN 'sentinel_official' THEN 1 WHEN 'co_owner' THEN 2 "
            "WHEN 'assistant_owner' THEN 3 WHEN 'admin' THEN 4 WHEN 'moderator' THEN 5 ELSE 6 END, "
            "lower(u.username)"
        )
        return [dict(r) for r in rows]

    async def _target(self, conn, actor: Actor, user_id: int, lock: bool = False) -> dict:
        row = await conn.fetchrow(
            "SELECT * FROM staff_profiles WHERE user_id=$1" + (" FOR UPDATE" if lock else ""), user_id
        )
        if row is None:
            raise StaffError("That account is not a staff member.")
        if actor.user_id != user_id and self.protected_discord_ids:
            discord_id = await conn.fetchval("SELECT discord_id FROM users WHERE id=$1", user_id)
            if discord_id in self.protected_discord_ids:
                raise EscalationError("The bot owner's access cannot be changed from the portal.")
        return dict(row)

    async def add_staff(self, actor: Actor, username: str, position: str, department: str, ip: str | None) -> int:
        if not actor.can("permissions.grant"):
            raise EscalationError("permissions.grant required")
        rbac.check_can_assign_position(actor.position, position)
        department = (department.strip() or "General")[:60]
        user = await self.find_user(username)
        if user is None or not user["is_active"]:
            raise StaffError("No active Sentinel account has that username. They must register first.")
        async with self.pool.acquire() as conn, conn.transaction():
            if await conn.fetchval("SELECT 1 FROM staff_profiles WHERE user_id=$1", user["id"]):
                raise StaffError("That account is already a staff member.")
            await conn.execute(
                "INSERT INTO staff_profiles (user_id, position, department, created_by) VALUES ($1,$2,$3,$4)",
                user["id"], position, department, actor.user_id,
            )
            await self._audit(conn, actor, "staff.add", "user", user["id"],
                              {"username": user["username"], "position": position, "department": department}, ip)
        return user["id"]

    async def update_staff(
        self, actor: Actor, user_id: int, position: str | None, department: str | None,
        extra: list[str], denied: list[str], ip: str | None,
    ) -> None:
        if not actor.can("permissions.grant"):
            raise EscalationError("permissions.grant required")
        async with self.pool.acquire() as conn, conn.transaction():
            target = await self._target(conn, actor, user_id, lock=True)
            rbac.check_can_manage(actor.position, actor.user_id, target["position"], user_id)
            if user_id == actor.user_id and (position and position != target["position"]):
                raise EscalationError("You cannot change your own position.")
            new_position = position or target["position"]
            if new_position != target["position"]:
                rbac.check_can_assign_position(actor.position, new_position)
            if user_id == actor.user_id:
                # Self-edit may never add anything new.
                if set(extra) - set(target["extra_permissions"]):
                    raise EscalationError("You cannot grant yourself additional permissions.")
            added = set(extra) - set(target["extra_permissions"])
            rbac.check_can_grant(actor, added)
            denied = [p for p in denied if p in rbac.PERMISSIONS]
            if rbac.is_ownership(new_position):
                extra, denied = [], []
            await conn.execute(
                "UPDATE staff_profiles SET position=$2, department=$3, extra_permissions=$4, "
                "denied_permissions=$5, updated_at=now() WHERE user_id=$1",
                user_id, new_position, ((department or target["department"]).strip() or "General")[:60],
                sorted(set(extra)), sorted(set(denied)),
            )
            await self._audit(conn, actor, "staff.update", "user", user_id, {
                "position": [target["position"], new_position],
                "extra": sorted(set(extra)), "denied": sorted(set(denied)),
            }, ip)

    async def set_account_status(self, actor: Actor, user_id: int, status: str, reason: str, ip: str | None) -> None:
        """Manual lock/unlock/disable by ownership."""
        if not actor.can("staff_ids.manage"):
            raise EscalationError("staff_ids.manage required")
        if status not in {"active", "locked", "disabled"}:
            raise StaffError("Unknown status.")
        async with self.pool.acquire() as conn, conn.transaction():
            target = await self._target(conn, actor, user_id, lock=True)
            if user_id == actor.user_id:
                raise StaffError("You cannot change your own account status.")
            if status == "active":
                if rbac.rank(target["position"]) > actor.rank:
                    raise EscalationError("You can only restore staff at or below your position.")
            else:
                rbac.check_can_manage(actor.position, actor.user_id, target["position"], user_id)
            await conn.execute(
                "UPDATE staff_profiles SET status=$2, locked_until=NULL, lock_reason=$3, updated_at=now() "
                "WHERE user_id=$1", user_id, status, None if status == "active" else (reason or "Set by ownership")[:300],
            )
            if status != "active":
                await self._end_sessions(conn, user_id, "revoked", f"account {status} by {actor.username}")
            await self._audit(conn, actor, f"staff.account_{status}", "user", user_id, {"reason": reason}, ip)

    async def remove_staff(self, actor: Actor, user_id: int, ip: str | None) -> None:
        if not actor.can("permissions.grant"):
            raise EscalationError("permissions.grant required")
        async with self.pool.acquire() as conn, conn.transaction():
            target = await self._target(conn, actor, user_id, lock=True)
            if user_id == actor.user_id:
                raise StaffError("You cannot remove yourself.")
            rbac.check_can_manage(actor.position, actor.user_id, target["position"], user_id)
            await self._end_sessions(conn, user_id, "revoked", "staff access removed")
            await conn.execute("UPDATE staff_ids SET status='revoked', changed_at=now(), changed_by=$2, "
                               "status_reason='staff removed' WHERE user_id=$1 AND status <> 'revoked'",
                               user_id, actor.user_id)
            await conn.execute("UPDATE permits SET status='revoked', updated_at=now() WHERE assignee_user_id=$1 "
                               "AND status IN ('pending','active','disabled')", user_id)
            await conn.execute("DELETE FROM staff_profiles WHERE user_id=$1", user_id)
            await self._audit(conn, actor, "staff.remove", "user", user_id, {"position": target["position"]}, ip)

    async def _end_sessions(self, conn, user_id: int, status: str, reason: str) -> int:
        result = await conn.execute(
            "UPDATE staff_sessions SET status=$2, end_reason=$3 WHERE user_id=$1 AND status='active'",
            user_id, status, reason,
        )
        return int(result.split()[-1])

    # -------------------------------------------------------------- staff IDs
    async def _live_id(self, conn, user_id: int) -> dict | None:
        row = await conn.fetchrow(
            "SELECT * FROM staff_ids WHERE user_id=$1 AND status IN ('pending','active','suspended') "
            "FOR UPDATE", user_id,
        )
        return dict(row) if row else None

    def _fingerprint(self, raw: str) -> str:
        return hmac.new(self.pepper, raw.encode(), hashlib.sha256).hexdigest()

    async def generate_id(
        self, actor: Actor, user_id: int, replace: bool, reason: str, ip: str | None,
        initial_owner: bool = False,
    ) -> str:
        """Create a new PENDING Staff ID and return it once. It is never stored in plain text."""
        if not initial_owner and not actor.can("staff_ids.manage"):
            raise EscalationError("staff_ids.manage required")
        raw = generate_staff_id()
        digest = await asyncio.to_thread(hash_password, raw)
        async with self.pool.acquire() as conn, conn.transaction():
            target = await self._target(conn, actor, user_id, lock=True)
            if not initial_owner and user_id != actor.user_id:
                rbac.check_can_manage(actor.position, actor.user_id, target["position"], user_id)
            if target["status"] == "disabled":
                raise StaffError("This staff account is disabled.")
            live = await self._live_id(conn, user_id)
            if live and not replace:
                raise StaffError("This staff member already has an ID. Use Replace to issue a new one.")
            if live is None and replace:
                replace = False
            status = "pending"
            if initial_owner:
                status = "active"
            while True:
                fingerprint = self._fingerprint(raw)
                if not await conn.fetchval("SELECT 1 FROM staff_ids WHERE id_fingerprint=$1", fingerprint):
                    break
                raw = generate_staff_id()
                digest = await asyncio.to_thread(hash_password, raw)
            if live:
                await conn.execute(
                    "UPDATE staff_ids SET status='revoked', changed_by=$2, changed_at=now(), "
                    "status_reason=$3 WHERE id=$1",
                    live["id"], actor.user_id, f"replaced: {reason or 'no reason given'}"[:300],
                )
                await self._end_sessions(conn, user_id, "revoked", "Staff ID replaced")
            new_id = await conn.fetchval(
                "INSERT INTO staff_ids (user_id, id_hash, id_fingerprint, last4, status, created_by, "
                "activated_by, activated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id",
                user_id, digest, fingerprint, raw[-4:], status, actor.user_id,
                actor.user_id if initial_owner else None, now() if initial_owner else None,
            )
            if live:
                await conn.execute("UPDATE staff_ids SET replaced_by=$2 WHERE id=$1", live["id"], new_id)
            if initial_owner:
                await conn.execute("UPDATE staff_profiles SET needs_initial_id=FALSE WHERE user_id=$1", user_id)
            await self._audit(
                conn, actor, "staff_id.replace" if live else
                ("staff_id.initial_owner_issue" if initial_owner else "staff_id.generate"),
                "staff_id", new_id,
                {"user_id": user_id, "last4": raw[-4:], "replaced": live["id"] if live else None, "reason": reason},
                ip,
            )
        return raw

    async def set_id_status(self, actor: Actor, id_ref: int, action: str, reason: str, ip: str | None) -> None:
        """action: activate | suspend | revoke. Ownership only, with rank checks."""
        if not actor.can("staff_ids.manage"):
            raise EscalationError("staff_ids.manage required")
        async with self.pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow("SELECT * FROM staff_ids WHERE id=$1 FOR UPDATE", id_ref)
            if row is None:
                raise StaffError("Unknown Staff ID.")
            target = await self._target(conn, actor, row["user_id"], lock=True)
            self_target = row["user_id"] == actor.user_id
            current = row["status"]
            if current == "revoked":
                raise StaffError("A revoked ID is permanently dead; generate a replacement instead.")
            if action == "activate":
                if current == "active":
                    raise StaffError("Already active.")
                if target["status"] == "disabled":
                    raise StaffError("This staff account is disabled.")
                allowed = actor.rank > rbac.rank(target["position"]) or (self_target and actor.position == "owner")
                if not allowed:
                    raise EscalationError("Only a higher-ranked owner can activate this ID.")
                new = "active"
            elif action == "suspend":
                if current == "suspended":
                    raise StaffError("Already suspended.")
                new = "suspended"  # emergency stop: any ownership account may suspend any ID
            elif action == "revoke":
                if not (self_target or actor.rank > rbac.rank(target["position"])):
                    raise EscalationError("You can only revoke IDs of staff ranked below you.")
                new = "revoked"
            else:
                raise StaffError("Unknown action.")
            await conn.execute(
                "UPDATE staff_ids SET status=$2, changed_by=$3, changed_at=now(), status_reason=$4, "
                "activated_by=CASE WHEN $2='active' THEN $3 ELSE activated_by END, "
                "activated_at=CASE WHEN $2='active' THEN now() ELSE activated_at END WHERE id=$1",
                id_ref, new, actor.user_id, (reason or "")[:300],
            )
            ended = 0
            if new in {"suspended", "revoked"}:
                ended = await self._end_sessions(conn, row["user_id"], "revoked", f"Staff ID {new}")
            await self._audit(conn, actor, f"staff_id.{action}", "staff_id", id_ref,
                              {"user_id": row["user_id"], "from": current, "to": new,
                               "reason": reason, "sessions_ended": ended}, ip)

    async def list_ids(self) -> list[dict]:
        rows = await self.pool.fetch(
            "SELECT i.id, i.user_id, i.last4, i.status, i.created_at, i.activated_at, i.changed_at, "
            "i.status_reason, i.last_used_at, i.replaced_by, u.username, p.position, "
            "cb.username AS created_by_name, ab.username AS activated_by_name, "
            "(SELECT count(*) FROM staff_sessions s WHERE s.staff_id_ref=i.id AND s.status='active' "
            " AND s.expires_at > now() AND s.last_seen_at > now() - interval '30 minutes') AS live_sessions, "
            "(SELECT s.ip FROM staff_sessions s WHERE s.staff_id_ref=i.id AND s.status='active' "
            " AND s.expires_at > now() ORDER BY s.last_seen_at DESC LIMIT 1) AS live_ip, "
            "(SELECT count(*) FROM staff_access_log l WHERE l.staff_id_ref=i.id) AS uses "
            "FROM staff_ids i JOIN users u ON u.id=i.user_id "
            "LEFT JOIN staff_profiles p ON p.user_id=i.user_id "
            "LEFT JOIN users cb ON cb.id=i.created_by LEFT JOIN users ab ON ab.id=i.activated_by "
            "ORDER BY (i.status='revoked'), i.id DESC LIMIT 300"
        )
        return [dict(r) for r in rows]

    async def live_id_ref(self, user_id: int) -> int | None:
        return await self.pool.fetchval(
            "SELECT id FROM staff_ids WHERE user_id=$1 AND status IN ('pending','active','suspended')", user_id
        )

    async def id_history(self, id_ref: int, limit: int = 50) -> list[dict]:
        rows = await self.pool.fetch(
            "SELECT event, detail, ip, user_agent, at FROM staff_access_log WHERE staff_id_ref=$1 "
            "ORDER BY id DESC LIMIT $2", id_ref, limit,
        )
        return [dict(r) for r in rows]

    # ------------------------------------------------------------ access log
    async def log_access(self, event: str, user_id: int | None, ip: str | None, ua: str | None,
                         detail: str = "", id_ref: int | None = None) -> None:
        await self.pool.execute(
            "INSERT INTO staff_access_log (user_id, staff_id_ref, event, detail, ip, user_agent) "
            "VALUES ($1,$2,$3,$4,$5,$6)", user_id, id_ref, event, detail[:300], ip, (ua or "")[:200],
        )

    async def access_history(self, user_id: int | None = None, limit: int = 60) -> list[dict]:
        rows = await self.pool.fetch(
            "SELECT l.event, l.detail, l.ip, l.user_agent, l.at, u.username FROM staff_access_log l "
            "LEFT JOIN users u ON u.id=l.user_id WHERE ($1::bigint IS NULL OR l.user_id=$1) "
            "ORDER BY l.id DESC LIMIT $2", user_id, limit,
        )
        return [dict(r) for r in rows]

    # -------------------------------------------------------------- verifying
    async def verify_id(self, user_id: int, raw: str, ip: str | None, ua: str | None) -> tuple[str, str | None]:
        """Check an entered Staff ID for the signed-in account.

        Returns (outcome, session token). Outcomes: ok, invalid, inactive, rate_limited, locked.
        """
        profile = await self.get_profile(user_id)
        if profile is None:
            return "invalid", None
        if profile["status"] != "active":
            return "locked", None
        window = timedelta(minutes=detection.ID_FAILURE_WINDOW_MINUTES)
        user_failures = await self.pool.fetchval(
            "SELECT count(*) FROM staff_access_log WHERE user_id=$1 AND event IN "
            "('id_failed','id_foreign') AND at > now() - $2::interval", user_id, window,
        )
        ip_failures = await self.pool.fetchval(
            "SELECT count(*) FROM staff_access_log WHERE ip=$1 AND event IN ('id_failed','id_foreign') "
            "AND at > now() - $2::interval", ip, window,
        ) if ip else 0
        if user_failures >= detection.ID_FAILURE_LIMIT or ip_failures >= detection.IP_FAILURE_LIMIT:
            await self.log_access("id_rate_limited", user_id, ip, ua)
            return "rate_limited", None

        raw = raw.strip().replace(" ", "").replace("-", "")
        fail = lambda: self._id_failed(user_id, user_failures, ip, ua)  # noqa: E731
        if not ID_PATTERN.fullmatch(raw):
            await asyncio.to_thread(verify_password, raw[:64], DUMMY_HASH)
            return await fail(), None

        match = await self.pool.fetchrow("SELECT * FROM staff_ids WHERE id_fingerprint=$1", self._fingerprint(raw))
        if match and match["user_id"] != user_id:
            owner = await self.pool.fetchrow(
                "SELECT u.username, p.position FROM users u LEFT JOIN staff_profiles p ON p.user_id=u.id "
                "WHERE u.id=$1", match["user_id"])
            await self.log_access("id_foreign", user_id, ip, ua, f"entered ID of user {match['user_id']}", match["id"])
            await self.open_incident(
                user_id=user_id, id_ref=match["id"], severity="critical", kind="foreign_id_used",
                action="Entered another staff member's Staff ID",
                expected_permission="Own Staff ID only",
                reason=f"Entered Staff ID ••••{match['last4']} which belongs to "
                       f"{owner['username'] if owner else 'another account'} "
                       f"({rbac.label(owner['position']) if owner else 'staff'}).",
                ip=ip, ua=ua, lock_account=True,
            )
            return "locked", None

        if match and match["status"] == "revoked":
            await self.log_access("id_revoked_used", user_id, ip, ua, "Revoked Staff ID presented", match["id"])
            await self.open_incident(
                user_id=user_id, id_ref=match["id"], severity="high", kind="revoked_id_used",
                action="Presented a revoked Staff ID", expected_permission="A currently valid Staff ID",
                reason=f"Staff ID ••••{match['last4']} was revoked "
                       f"({match['status_reason'] or 'no reason recorded'}) but was entered again.",
                ip=ip, ua=ua, lock_account=False, end_sessions=False)
            return await fail(), None

        mine = await self.pool.fetchrow(
            "SELECT * FROM staff_ids WHERE user_id=$1 AND status <> 'revoked' ORDER BY id DESC LIMIT 1", user_id
        )
        if match is None or mine is None:
            await asyncio.to_thread(verify_password, raw, DUMMY_HASH)
            return await fail(), None
        valid = await asyncio.to_thread(verify_password, raw, mine["id_hash"])
        if not valid:
            return await fail(), None
        if mine["status"] != "active":
            await self.log_access("id_inactive", user_id, ip, ua, f"ID is {mine['status']}", mine["id"])
            return "inactive", None
        token = secrets.token_urlsafe(32)
        await self.pool.execute(
            "INSERT INTO staff_sessions (token_hash, user_id, staff_id_ref, ip, user_agent, expires_at) "
            "VALUES ($1,$2,$3,$4,$5,$6)", _hash_token(token), user_id, mine["id"], ip, (ua or "")[:200],
            now() + SESSION_ABSOLUTE,
        )
        await self.pool.execute("UPDATE staff_ids SET last_used_at=now() WHERE id=$1", mine["id"])
        await self.log_access("session_started", user_id, ip, ua, "Staff ID verified", mine["id"])
        return "ok", token

    async def _id_failed(self, user_id: int, previous_failures: int, ip: str | None, ua: str | None) -> str:
        ref = await self.live_id_ref(user_id)
        await self.log_access("id_failed", user_id, ip, ua, "Incorrect Staff ID", ref)
        # A revoked ID being replayed is a stolen-credential signal.
        if previous_failures + 1 >= detection.ID_FAILURE_LIMIT:
            await self.pool.execute(
                "UPDATE staff_profiles SET status='locked', locked_until=now() + interval '15 minutes', "
                "lock_reason='Too many incorrect Staff ID attempts' WHERE user_id=$1 AND status='active'",
                user_id,
            )
            await self.open_incident(
                user_id=user_id, id_ref=ref, severity="medium", kind="id_bruteforce",
                action="Repeated incorrect Staff ID entries",
                expected_permission="Own Staff ID only",
                reason=f"{previous_failures + 1} incorrect Staff ID attempts within "
                       f"{detection.ID_FAILURE_WINDOW_MINUTES} minutes. Account paused for 15 minutes.",
                ip=ip, ua=ua, lock_account=False, end_sessions=False,
            )
            return "rate_limited"
        return "invalid"

    # --------------------------------------------------------------- sessions
    async def get_staff_session(self, token: str) -> dict | None:
        h = _hash_token(token)
        row = await self.pool.fetchrow(
            "SELECT s.*, i.status AS id_status FROM staff_sessions s "
            "LEFT JOIN staff_ids i ON i.id=s.staff_id_ref WHERE s.token_hash=$1", h)
        if row is None or row["status"] != "active":
            return None
        if row["expires_at"] <= now() or row["last_seen_at"] < now() - SESSION_IDLE:
            reason = "expired" if row["expires_at"] <= now() else "idle timeout"
            await self.pool.execute(
                "UPDATE staff_sessions SET status='ended', end_reason=$2 WHERE token_hash=$1", h, reason)
            await self.log_access("session_ended", row["user_id"], row["ip"], row["user_agent"], reason, row["staff_id_ref"])
            return None
        if row["id_status"] != "active":
            return None
        await self.pool.execute("UPDATE staff_sessions SET last_seen_at=now() WHERE token_hash=$1", h)
        return dict(row)

    async def end_session(self, token: str, reason: str = "signed out") -> None:
        row = await self.pool.fetchrow(
            "UPDATE staff_sessions SET status='ended', end_reason=$2 WHERE token_hash=$1 AND status='active' "
            "RETURNING user_id, ip, user_agent, staff_id_ref", _hash_token(token), reason)
        if row:
            await self.log_access("session_ended", row["user_id"], row["ip"], row["user_agent"], reason, row["staff_id_ref"])

    async def list_sessions(self, user_id: int | None) -> list[dict]:
        rows = await self.pool.fetch(
            "SELECT substr(s.token_hash,1,16) AS handle, s.user_id, u.username, s.ip, s.user_agent, "
            "s.created_at, s.last_seen_at, s.expires_at, s.status, s.end_reason FROM staff_sessions s "
            "JOIN users u ON u.id=s.user_id WHERE ($1::bigint IS NULL OR s.user_id=$1) "
            "AND (s.status='active' AND s.expires_at > now() OR s.created_at > now() - interval '7 days') "
            "ORDER BY (s.status='active') DESC, s.last_seen_at DESC LIMIT 100", user_id)
        return [dict(r) for r in rows]

    async def revoke_session(self, actor: Actor, handle: str, ip: str | None) -> None:
        if not re.fullmatch(r"[0-9a-f]{16}", handle):
            raise StaffError("Invalid session.")
        async with self.pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow(
                "SELECT token_hash, user_id FROM staff_sessions WHERE token_hash LIKE $1 AND status='active' "
                "FOR UPDATE", handle + "%")
            if row is None:
                raise StaffError("Session not found or already ended.")
            if row["user_id"] != actor.user_id:
                if not actor.can("staff_ids.manage"):
                    raise EscalationError("Only ownership can revoke other staff sessions.")
                target = await self._target(conn, actor, row["user_id"])
                rbac.check_can_manage(actor.position, actor.user_id, target["position"], row["user_id"])
            await conn.execute("UPDATE staff_sessions SET status='revoked', end_reason=$2 WHERE token_hash=$1",
                               row["token_hash"], f"revoked by {actor.username}")
            await self._audit(conn, actor, "session.revoke", "user", row["user_id"], {"handle": handle}, ip)

    # --------------------------------------------------------------- activity
    async def record_activity(self, user_id: int, action: str, category: str, risk: str,
                              allowed: bool, detail: str, ip: str | None) -> None:
        await self.pool.execute(
            "INSERT INTO staff_activity (user_id, action, category, risk, allowed, detail, ip) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7)", user_id, action[:120], category, risk, allowed, detail[:300], ip)

    async def activity_history(self, user_id: int | None, limit: int = 50) -> list[dict]:
        rows = await self.pool.fetch(
            "SELECT a.action, a.category, a.risk, a.allowed, a.detail, a.ip, a.at, u.username "
            "FROM staff_activity a JOIN users u ON u.id=a.user_id WHERE ($1::bigint IS NULL OR a.user_id=$1) "
            "ORDER BY a.id DESC LIMIT $2", user_id, limit)
        return [dict(r) for r in rows]

    async def activity_by_day(self, user_id: int | None, days: int = 14) -> list[tuple[str, int, int]]:
        """(day, allowed count, denied count) for the last N days, oldest first."""
        rows = await self.pool.fetch(
            "SELECT d::date AS day, "
            "count(a.id) FILTER (WHERE a.allowed) AS ok, count(a.id) FILTER (WHERE NOT a.allowed) AS denied "
            "FROM generate_series(current_date - ($2::int - 1), current_date, interval '1 day') d "
            "LEFT JOIN staff_activity a ON a.at::date = d::date AND ($1::bigint IS NULL OR a.user_id=$1) "
            "GROUP BY d ORDER BY d", user_id, days)
        return [(r["day"].strftime("%b %d"), r["ok"], r["denied"]) for r in rows]

    async def evaluate_request(
        self, actor: Actor, permission: str, action: str, risk: str, mutate: bool,
        ip: str | None, ua: str | None, session_handle: str | None,
    ) -> int | None:
        """Record activity and run detection. Returns an incident id when the session was suspended."""
        category = permission.split(".")[0]
        allowed = actor.can(permission)
        if allowed:
            history = await self.pool.fetchrow(
                "SELECT count(*) AS total, count(*) FILTER (WHERE category=$2) AS cat, "
                "count(*) FILTER (WHERE risk='high' AND at > now() - $3::interval) AS burst "
                "FROM staff_activity WHERE user_id=$1 AND allowed AND at > now() - interval '90 days'",
                actor.user_id, category, timedelta(minutes=detection.BURST_WINDOW_MINUTES))
            await self.record_activity(actor.user_id, action, category, risk, True, "", ip)
            if not mutate:
                return None
            verdict = detection.evaluate_allowed(
                category, risk, action, actor.is_ownership, history["total"], history["cat"], history["burst"])
        else:
            recent = await self.pool.fetchval(
                "SELECT count(*) FROM staff_activity WHERE user_id=$1 AND NOT allowed AND at > now() - $2::interval",
                actor.user_id, timedelta(minutes=detection.DENIAL_WINDOW_MINUTES))
            await self.record_activity(actor.user_id, action, category, risk, False, f"needs {permission}", ip)
            verdict = detection.evaluate_denial(permission, action, recent)
            if verdict is None:
                await self.notify(actor.user_id, "warning", "Blocked action",
                                  f"'{action}' needs {permission}, which your account does not have. "
                                  "Repeated attempts will lock your account for review.")
        if verdict is None:
            return None
        return await self.open_incident(
            user_id=actor.user_id, id_ref=await self.live_id_ref(actor.user_id),
            severity=verdict.severity, kind=verdict.kind, action=action,
            expected_permission=permission if not allowed else
            f"{permission} (held, but out of pattern)", reason=verdict.reason, ip=ip, ua=ua,
            lock_account=verdict.lock_account, session_ref=session_handle)

    async def baseline(self, user_id: int) -> dict:
        rows = await self.pool.fetch(
            "SELECT category, count(*) AS n FROM staff_activity WHERE user_id=$1 AND allowed "
            "AND at > now() - interval '90 days' GROUP BY category ORDER BY n DESC", user_id)
        return {r["category"]: r["n"] for r in rows}

    # -------------------------------------------------------------- incidents
    async def open_incident(
        self, user_id: int | None, id_ref: int | None, severity: str, kind: str, action: str,
        expected_permission: str | None, reason: str, ip: str | None, ua: str | None,
        lock_account: bool, session_ref: str | None = None, end_sessions: bool = True,
    ) -> int:
        async with self.pool.acquire() as conn, conn.transaction():
            existing = await conn.fetchval(
                "SELECT id FROM security_incidents WHERE user_id IS NOT DISTINCT FROM $1 AND kind=$2 "
                "AND status IN ('open','under_review') AND created_at > now() - interval '10 minutes'",
                user_id, kind)
            if existing:
                return existing
            preserved = {
                "activity": [dict(r) for r in await conn.fetch(
                    "SELECT action, category, risk, allowed, detail, ip, at FROM staff_activity "
                    "WHERE user_id=$1 ORDER BY id DESC LIMIT 40", user_id)],
                "access": [dict(r) for r in await conn.fetch(
                    "SELECT event, detail, ip, at FROM staff_access_log WHERE user_id=$1 "
                    "ORDER BY id DESC LIMIT 25", user_id)],
            }
            actions = []
            ended = 0
            if user_id is not None and end_sessions:
                ended = await self._end_sessions(conn, user_id, "suspended", f"incident: {kind}")
                actions.append("Staff session suspended")
            if user_id is not None and lock_account:
                await conn.execute(
                    "UPDATE staff_profiles SET status='locked', locked_until=NULL, "
                    "lock_reason='Locked pending ownership verification', updated_at=now() "
                    "WHERE user_id=$1 AND status='active'", user_id)
                await conn.execute("DELETE FROM sessions WHERE user_id=$1", user_id)
                actions.append("Account locked pending verification, dashboard sign-in revoked")
            actions.append("Activity and security logs preserved")
            actions.append("Ownership notified")
            incident_id = await conn.fetchval(
                "INSERT INTO security_incidents (user_id, staff_id_ref, severity, kind, action, "
                "expected_permission, reason, ip, user_agent, session_ref, response, lock_applied, preserved_log) "
                "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb) RETURNING id",
                user_id, id_ref, severity, kind, action[:200], expected_permission, reason, ip, (ua or "")[:200],
                session_ref, "; ".join(actions), lock_account, json.dumps(preserved, default=str))
            who = await conn.fetchval("SELECT username FROM users WHERE id=$1", user_id) if user_id else "unknown"
            owners = await conn.fetch(
                "SELECT user_id FROM staff_profiles WHERE position IN ('owner','co_owner','assistant_owner') "
                "AND status <> 'disabled'")
            for owner in owners:
                await conn.execute(
                    "INSERT INTO staff_notifications (user_id, kind, title, body, incident_id) VALUES ($1,'incident',$2,$3,$4)",
                    owner["user_id"], f"Security incident #{incident_id} ({severity})",
                    f"{who}: {action}. {reason}", incident_id)
            await self._audit(conn, None, "incident.open", "incident", incident_id,
                              {"user": who, "kind": kind, "severity": severity, "locked": lock_account,
                               "sessions_suspended": ended}, ip, actor_label="sentinel-detection")
        if self.notifier:
            try:
                discord_ids = [r["discord_id"] for r in await self.pool.fetch(
                    "SELECT u.discord_id FROM staff_profiles p JOIN users u ON u.id=p.user_id "
                    "WHERE p.position IN ('owner','co_owner','assistant_owner') AND u.discord_id IS NOT NULL")]
                await self.notifier(
                    {"id": incident_id, "severity": severity, "user": who, "action": action, "reason": reason},
                    discord_ids)
            except Exception:  # notification must never break the response flow
                pass
        return incident_id

    async def list_incidents(self, status: str | None = None, user_id: int | None = None, limit: int = 100, incident_id: int | None = None) -> list[dict]:
        rows = await self.pool.fetch(
            "SELECT i.id, i.user_id, i.staff_id_ref, i.severity, i.kind, i.action, i.expected_permission, "
            "i.reason, i.ip, i.user_agent, i.session_ref, i.response, i.lock_applied, i.status, "
            "i.resolution_note, i.created_at, i.reviewed_at, i.resolved_at, u.username, p.position, "
            "p.status AS account_status, s.last4, s.status AS id_status, rb.username AS resolved_by_name, "
            "vb.username AS reviewed_by_name FROM security_incidents i "
            "LEFT JOIN users u ON u.id=i.user_id LEFT JOIN staff_profiles p ON p.user_id=i.user_id "
            "LEFT JOIN staff_ids s ON s.id=i.staff_id_ref LEFT JOIN users rb ON rb.id=i.resolved_by "
            "LEFT JOIN users vb ON vb.id=i.reviewed_by "
            "WHERE ($1::text IS NULL OR i.status=$1) AND ($2::bigint IS NULL OR i.user_id=$2) "
            "AND ($4::bigint IS NULL OR i.id=$4) "
            "ORDER BY (i.status IN ('open','escalated')) DESC, i.id DESC LIMIT $3", status, user_id, limit, incident_id)
        return [dict(r) for r in rows]

    async def get_incident(self, incident_id: int) -> dict | None:
        incident = next(iter(await self.list_incidents(incident_id=incident_id)), None)
        if incident:
            raw = await self.pool.fetchval("SELECT preserved_log FROM security_incidents WHERE id=$1", incident_id)
            incident["preserved"] = json.loads(raw) if isinstance(raw, str) else raw
        return incident

    async def resolve_incident(self, actor: Actor, incident_id: int, decision: str, note: str, ip: str | None) -> None:
        """decision: review | confirm | false_positive | escalate | restore."""
        if not actor.can("incidents.resolve"):
            raise EscalationError("incidents.resolve required")
        if decision not in {"review", "confirm", "false_positive", "escalate", "restore"}:
            raise StaffError("Unknown decision.")
        async with self.pool.acquire() as conn, conn.transaction():
            inc = await conn.fetchrow("SELECT * FROM security_incidents WHERE id=$1 FOR UPDATE", incident_id)
            if inc is None:
                raise StaffError("Incident not found.")
            if inc["user_id"] == actor.user_id:
                others = await conn.fetchval(
                    "SELECT count(*) FROM staff_profiles p WHERE p.user_id <> $1 AND p.status='active' AND "
                    "p.position IN ('owner','co_owner','assistant_owner')", actor.user_id)
                if others:
                    raise EscalationError("You cannot resolve an incident about your own account; another owner must.")
            target = await conn.fetchrow("SELECT * FROM staff_profiles WHERE user_id=$1 FOR UPDATE", inc["user_id"]) if inc["user_id"] else None
            if target and inc["user_id"] != actor.user_id and rbac.rank(target["position"]) > actor.rank:
                raise EscalationError("This incident concerns a higher-ranked account.")
            if inc["status"] in {"confirmed", "false_positive"} and decision not in {"restore"}:
                raise StaffError("This incident is already closed.")
            status = inc["status"]
            extra = ""
            if decision == "review":
                status = "under_review"
            elif decision == "escalate":
                status = "escalated"
                await conn.execute("UPDATE security_incidents SET severity='critical' WHERE id=$1", incident_id)
            elif decision == "confirm":
                status = "confirmed"
                if inc["user_id"]:
                    await self._end_sessions(conn, inc["user_id"], "revoked", f"incident {incident_id} confirmed")
                    if target and target["status"] == "active":
                        await conn.execute("UPDATE staff_profiles SET status='locked', locked_until=NULL, "
                                           "lock_reason=$2 WHERE user_id=$1", inc["user_id"], f"Incident #{incident_id} confirmed")
                        extra = " Account locked."
            elif decision == "false_positive":
                status = "false_positive"
                if target and target["status"] == "locked":
                    await conn.execute("UPDATE staff_profiles SET status='active', locked_until=NULL, lock_reason=NULL "
                                       "WHERE user_id=$1", inc["user_id"])
                    extra = " Account access restored."
            elif decision == "restore":
                if not target:
                    raise StaffError("No staff account to restore.")
                if target["status"] == "disabled":
                    raise StaffError("This account was disabled; re-enable it from Staff Management.")
                await conn.execute("UPDATE staff_profiles SET status='active', locked_until=NULL, lock_reason=NULL "
                                   "WHERE user_id=$1", inc["user_id"])
                if status == "open":
                    status = "under_review"
                extra = " Account access restored; the staff member must enter their Staff ID again."
            closed = status in {"confirmed", "false_positive"}
            await conn.execute(
                "UPDATE security_incidents SET status=$2, reviewed_by=COALESCE(reviewed_by,$3), "
                "reviewed_at=COALESCE(reviewed_at, now()), resolved_by=CASE WHEN $4 THEN $3 ELSE resolved_by END, "
                "resolved_at=CASE WHEN $4 THEN now() ELSE resolved_at END, "
                "resolution_note=COALESCE(NULLIF($5,''), resolution_note) WHERE id=$1",
                incident_id, status, actor.user_id, closed, note[:500])
            await self._audit(conn, actor, f"incident.{decision}", "incident", incident_id,
                              {"status": status, "note": note, "result": extra.strip()}, ip)
            if decision == "escalate":
                for owner in await conn.fetch("SELECT user_id FROM staff_profiles WHERE position IN "
                                              "('owner','co_owner','assistant_owner') AND user_id <> $1", actor.user_id):
                    await conn.execute(
                        "INSERT INTO staff_notifications (user_id, kind, title, body, incident_id) "
                        "VALUES ($1,'incident',$2,$3,$4)", owner["user_id"],
                        f"Incident #{incident_id} escalated", f"{actor.username} escalated this incident.", incident_id)
            if inc["user_id"] and decision in {"restore", "false_positive", "confirm"}:
                await conn.execute(
                    "INSERT INTO staff_notifications (user_id, kind, title, body, incident_id) VALUES ($1,'security',$2,$3,$4)",
                    inc["user_id"], f"Incident #{incident_id}: {decision.replace('_', ' ')}",
                    "Ownership reviewed a security alert on your account." + extra, incident_id)

    # ---------------------------------------------------------- notifications
    async def notify(self, user_id: int, kind: str, title: str, body: str) -> None:
        await self.pool.execute(
            "INSERT INTO staff_notifications (user_id, kind, title, body) VALUES ($1,$2,$3,$4)",
            user_id, kind, title[:120], body[:500])

    async def notifications(self, user_id: int, limit: int = 30) -> list[dict]:
        rows = await self.pool.fetch(
            "SELECT id, kind, title, body, incident_id, created_at, read_at FROM staff_notifications "
            "WHERE user_id=$1 ORDER BY id DESC LIMIT $2", user_id, limit)
        return [dict(r) for r in rows]

    async def unread_count(self, user_id: int) -> int:
        return await self.pool.fetchval(
            "SELECT count(*) FROM staff_notifications WHERE user_id=$1 AND read_at IS NULL", user_id)

    async def mark_read(self, user_id: int) -> None:
        await self.pool.execute("UPDATE staff_notifications SET read_at=now() WHERE user_id=$1 AND read_at IS NULL", user_id)

    # ----------------------------------------------------------------- permits
    _PERMIT_SELECT = (
        "SELECT p.id, p.code, p.discord_rule_id, p.assignee_user_id, p.action, p.bypass_rules, p.reason, "
        "p.issued_by, p.approved_by, p.created_at, p.expires_at, p.status AS raw_status, "
        "CASE WHEN p.status IN ('pending','active','disabled') AND p.expires_at <= now() THEN 'expired' "
        "ELSE p.status END AS status, a.username AS assignee, i.username AS issuer, ap.username AS approver "
        "FROM permits p JOIN users a ON a.id=p.assignee_user_id LEFT JOIN users i ON i.id=p.issued_by "
        "LEFT JOIN users ap ON ap.id=p.approved_by "
    )

    async def list_permits(self, user_id: int | None = None, limit: int = 200) -> list[dict]:
        rows = await self.pool.fetch(
            self._PERMIT_SELECT + "WHERE ($1::bigint IS NULL OR p.assignee_user_id=$1) ORDER BY p.id DESC LIMIT $2",
            user_id, limit)
        return [dict(r) for r in rows]

    async def permit_history(self, permit_id: int | None = None, limit: int = 80) -> list[dict]:
        rows = await self.pool.fetch(
            "SELECT h.event, h.detail, h.at, p.code, u.username AS actor FROM permit_history h "
            "JOIN permits p ON p.id=h.permit_id LEFT JOIN users u ON u.id=h.actor_id "
            "WHERE ($1::bigint IS NULL OR h.permit_id=$1) ORDER BY h.id DESC LIMIT $2", permit_id, limit)
        return [dict(r) for r in rows]

    async def _permit_event(self, conn, permit_id: int, event: str, actor: Actor, detail: str, ip: str | None) -> None:
        await conn.execute("INSERT INTO permit_history (permit_id, event, actor_id, detail) VALUES ($1,$2,$3,$4)",
                           permit_id, event, actor.user_id, detail[:300])
        await self._audit(conn, actor, f"permit.{event}", "permit", permit_id, {"detail": detail}, ip)

    async def create_permit(
        self, actor: Actor, assignee_user_id: int, action: str, rule_id: str, bypass_rules: list[str],
        reason: str, expires_at: datetime, ip: str | None,
    ) -> int:
        if not actor.can("permits.create"):
            raise EscalationError("permits.create required")
        if action not in rbac.PERMIT_ACTIONS:
            raise StaffError("Unknown permit action.")
        required = rbac.PERMIT_ACTIONS[action][1]
        if required in rbac.OWNERSHIP_ONLY or not actor.can(required):
            raise EscalationError(f"You cannot issue a permit for '{action}' because you do not hold {required}.")
        rule_id = rule_id.strip()
        if rule_id and not RULE_ID_PATTERN.fullmatch(rule_id):
            raise StaffError("Discord rule IDs are 5 to 20 digits.")
        bypass_rules = sorted({r for r in bypass_rules if r in rbac.BYPASS_RULES})
        if action == "rule_bypass" and not (bypass_rules or rule_id):
            raise StaffError("A rule-bypass permit needs a Discord rule ID or at least one bypassable rule.")
        if not reason.strip():
            raise StaffError("A reason is required.")
        if expires_at <= now():
            raise StaffError("The expiration date must be in the future.")
        limit_days = rbac.MAX_PERMIT_DAYS if actor.is_ownership else rbac.MAX_PERMIT_DAYS_NON_OWNERSHIP
        if expires_at > now() + timedelta(days=limit_days):
            raise StaffError(f"You can issue permits for at most {limit_days} days.")
        async with self.pool.acquire() as conn, conn.transaction():
            target = await conn.fetchrow("SELECT * FROM staff_profiles WHERE user_id=$1", assignee_user_id)
            if target is None:
                raise StaffError("Permits can only be assigned to staff members.")
            if assignee_user_id != actor.user_id and not actor.is_ownership and \
                    rbac.rank(target["position"]) >= actor.rank:
                raise EscalationError("You can only issue permits to staff ranked below you.")
            if assignee_user_id == actor.user_id and not actor.is_ownership:
                raise EscalationError("You cannot issue permits to yourself.")
            auto = actor.is_ownership and actor.can("permits.approve") and (
                assignee_user_id != actor.user_id or actor.position == "owner")
            permit_id = await conn.fetchval(
                "INSERT INTO permits (code, discord_rule_id, assignee_user_id, action, bypass_rules, reason, "
                "issued_by, approved_by, status, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id",
                "PRM-" + secrets.token_hex(4).upper(), rule_id or None, assignee_user_id, action, bypass_rules,
                reason.strip()[:500], actor.user_id, actor.user_id if auto else None,
                "active" if auto else "pending", expires_at)
            await self._permit_event(conn, permit_id, "create", actor,
                                     f"{action} for user {assignee_user_id}; {'auto-approved' if auto else 'awaiting approval'}", ip)
        return permit_id

    async def decide_permit(self, actor: Actor, permit_id: int, decision: str, ip: str | None) -> None:
        """decision: approve | reject | enable | disable | revoke."""
        async with self.pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow("SELECT * FROM permits WHERE id=$1 FOR UPDATE", permit_id)
            if row is None:
                raise StaffError("Permit not found.")
            if row["status"] in {"revoked", "rejected"}:
                raise StaffError("This permit is closed.")
            expired = row["expires_at"] <= now()
            required = rbac.PERMIT_ACTIONS.get(row["action"], ("", "ownership.center"))[1]
            if decision in {"approve", "reject"}:
                if not actor.can("permits.approve"):
                    raise EscalationError("permits.approve required")
                if row["status"] != "pending":
                    raise StaffError("Only pending permits can be approved or rejected.")
                if row["issued_by"] == actor.user_id:
                    raise EscalationError("You cannot approve a permit you issued yourself.")
                if decision == "approve" and (expired or not actor.can(required)):
                    raise EscalationError("This permit is expired or exceeds what you may approve.")
                new = "active" if decision == "approve" else "rejected"
                await conn.execute("UPDATE permits SET status=$2, approved_by=CASE WHEN $2='active' THEN $3 "
                                   "ELSE approved_by END, updated_at=now() WHERE id=$1", permit_id, new, actor.user_id)
            elif decision in {"enable", "disable", "revoke"}:
                if not (actor.can("permits.revoke") and (actor.is_ownership or row["issued_by"] == actor.user_id)):
                    raise EscalationError("Only the issuer or ownership can change this permit.")
                if decision == "enable":
                    if row["status"] != "disabled" or expired:
                        raise StaffError("Only a disabled, unexpired permit can be enabled.")
                    new = "active"
                elif decision == "disable":
                    if row["status"] != "active":
                        raise StaffError("Only an active permit can be disabled.")
                    new = "disabled"
                else:
                    new = "revoked"
                await conn.execute("UPDATE permits SET status=$2, updated_at=now() WHERE id=$1", permit_id, new)
            else:
                raise StaffError("Unknown permit action.")
            await self._permit_event(conn, permit_id, decision, actor, f"status -> {new}", ip)

    async def has_active_permit(self, discord_id: int, action: str, rule: str | None = None) -> bool:
        """Used by the bot: does this Discord user hold a live permit for the action (and rule)?"""
        return bool(await self.pool.fetchval(
            "SELECT 1 FROM permits p JOIN users u ON u.id=p.assignee_user_id "
            "JOIN staff_profiles sp ON sp.user_id=u.id WHERE u.discord_id=$1 AND p.action=$2 "
            "AND p.status='active' AND p.expires_at > now() AND sp.status='active' "
            "AND ($3::text IS NULL OR $3 = ANY(p.bypass_rules) OR p.discord_rule_id = $3) LIMIT 1",
            discord_id, action, rule))

    # ----------------------------------------------------------------- reports
    async def counts(self) -> dict:
        row = await self.pool.fetchrow(
            "SELECT (SELECT count(*) FROM staff_profiles) AS staff, "
            "(SELECT count(*) FROM staff_profiles WHERE status='locked') AS locked, "
            "(SELECT count(*) FROM staff_ids WHERE status='active') AS active_ids, "
            "(SELECT count(*) FROM staff_ids WHERE status='pending') AS pending_ids, "
            "(SELECT count(*) FROM staff_ids WHERE status='suspended') AS suspended_ids, "
            "(SELECT count(*) FROM staff_sessions WHERE status='active' AND expires_at > now() "
            " AND last_seen_at > now() - interval '30 minutes') AS live_sessions, "
            "(SELECT count(*) FROM security_incidents WHERE status IN ('open','escalated')) AS open_incidents, "
            "(SELECT count(*) FROM security_incidents WHERE status='under_review') AS reviewing, "
            "(SELECT count(*) FROM permits WHERE status='active' AND expires_at > now()) AS active_permits, "
            "(SELECT count(*) FROM permits WHERE status='pending' AND expires_at > now()) AS pending_permits, "
            "(SELECT count(*) FROM staff_access_log WHERE event IN ('id_failed','id_foreign') "
            " AND at > now() - interval '24 hours') AS failed_24h")
        return dict(row)

    async def security_report(self, days: int = 30) -> dict:
        interval = timedelta(days=days)
        by_sev = await self.pool.fetch(
            "SELECT severity, count(*) AS n FROM security_incidents WHERE created_at > now() - $1::interval "
            "GROUP BY severity", interval)
        by_kind = await self.pool.fetch(
            "SELECT kind, count(*) AS n FROM security_incidents WHERE created_at > now() - $1::interval "
            "GROUP BY kind ORDER BY n DESC LIMIT 8", interval)
        outcomes = await self.pool.fetch(
            "SELECT status, count(*) AS n FROM security_incidents WHERE created_at > now() - $1::interval "
            "GROUP BY status", interval)
        top_users = await self.pool.fetch(
            "SELECT u.username, count(*) AS n FROM security_incidents i JOIN users u ON u.id=i.user_id "
            "WHERE i.created_at > now() - $1::interval GROUP BY u.username ORDER BY n DESC LIMIT 5", interval)
        return {
            "days": days,
            "severity": {r["severity"]: r["n"] for r in by_sev},
            "kinds": [(r["kind"], r["n"]) for r in by_kind],
            "outcomes": {r["status"]: r["n"] for r in outcomes},
            "top_users": [(r["username"], r["n"]) for r in top_users],
        }
