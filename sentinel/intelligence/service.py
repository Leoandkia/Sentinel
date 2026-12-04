from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import wraps
from typing import Any

from sentinel.intelligence.store import (
    APPEAL_STATUSES,
    CATEGORIES,
    VERIFICATION_STATUSES,
    IntelStore,
)

logger = logging.getLogger(__name__)

_DISCORD_EPOCH_MS = 1420070400000
_UNVERIFIED_GROUP = ("unverified", "pending_review", "disputed")
_STAFF_ACTIONS = ("verify", "blacklist_add", "blacklist_lift", "appeal_resolve", "join_alert", "report_withdrawn")
UNAVAILABLE = "Global Intelligence is temporarily unavailable. Nothing was changed; try again shortly."


@dataclass
class Result:
    ok: bool
    message: str
    data: Any = None


@dataclass
class Lookup:
    user_id: int
    identity: dict[str, Any] | None
    verified: list[dict[str, Any]] = field(default_factory=list)
    unverified: list[dict[str, Any]] = field(default_factory=list)
    blacklist: list[dict[str, Any]] = field(default_factory=list)
    # Servers Sentinel is in where this account is a member. Staff views only.
    servers: list[dict[str, Any]] | None = None


class RateLimiter:
    def __init__(self, limit: int, window_seconds: int) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[tuple[str, int], deque[float]] = defaultdict(deque)

    def allow(self, kind: str, actor_id: int, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        hits = self._hits[(kind, actor_id)]
        while hits and current - hits[0] >= self.window:
            hits.popleft()
        if len(hits) >= self.limit:
            return False
        hits.append(current)
        return True


def parse_user_id(value: str) -> int | None:
    value = value.strip().removeprefix("<@").removeprefix("!").removesuffix(">")
    return int(value) if value.isdigit() and 15 <= len(value) <= 20 else None


def snowflake_created(user_id: int) -> datetime:
    return datetime.fromtimestamp(((user_id >> 22) + _DISCORD_EPOCH_MS) / 1000, tz=timezone.utc)


def _safe(default_factory: Callable[[], Any]):
    """Database failures must never crash the bot: log, then return a harmless default."""

    def decorate(function):
        @wraps(function)
        async def wrapper(self, *args, **kwargs):
            if not self.enabled:
                return default_factory(disabled=True) if _takes_disabled(default_factory) else default_factory()
            try:
                return await function(self, *args, **kwargs)
            except Exception:
                logger.exception("Global Intelligence operation failed: %s", function.__name__)
                return default_factory()

        return wrapper

    return decorate


def _takes_disabled(factory: Callable) -> bool:
    return getattr(factory, "takes_disabled", False)


def _fail(disabled: bool = False) -> Result:
    return Result(False, "Global Intelligence is disabled on this Sentinel." if disabled else UNAVAILABLE)


_fail.takes_disabled = True  # type: ignore[attr-defined]


class IntelService:
    def __init__(
        self,
        store: IntelStore,
        *,
        enabled: bool = True,
        default_expiration_days: int = 365,
        report_rate_limit: int = 5,
        rate_window_seconds: int = 3600,
        retention_days: int = 730,
        fetch_user: Callable[[int], Awaitable[Any]] | None = None,
        guilds: Callable[[], list[Any]] | None = None,
    ) -> None:
        self.guilds = guilds
        self.store = store
        self.enabled = enabled
        self.default_expiration_days = default_expiration_days
        self.retention_days = retention_days
        self.fetch_user = fetch_user
        self.report_limiter = RateLimiter(report_rate_limit, rate_window_seconds)
        self.lookup_limiter = RateLimiter(report_rate_limit * 6, rate_window_seconds)
        self.available = False

    async def initialize(self) -> bool:
        """Create tables. On failure the service stays up but inert."""
        if not self.enabled:
            return False
        try:
            await self.store.initialize()
            self.available = True
        except Exception:
            logger.exception("Global Intelligence database unavailable; feature disabled until restart")
            self.enabled = False
        return self.available

    # ------------------------------------------------------------------ identity
    async def lookup_identity(self, user_id: int) -> dict[str, Any] | None:
        """Look the account up through Discord's official API (never a user token)."""
        created = snowflake_created(user_id)
        identity: dict[str, Any] = {"id": user_id, "name": None, "bot": None, "created_at": created}
        if self.fetch_user is None:
            return identity
        try:
            user = await self.fetch_user(user_id)
        except Exception as error:
            if type(error).__name__ == "NotFound":
                return None
            logger.warning("Discord identity lookup failed: %s", type(error).__name__)
            return identity
        identity["name"] = getattr(user, "name", None)
        identity["display_name"] = getattr(user, "display_name", None)
        identity["bot"] = bool(getattr(user, "bot", False))
        return identity

    async def mutual_servers(self, user_id: int) -> list[dict[str, Any]]:
        """Every server Sentinel is in that this account is a member of."""
        found: list[dict[str, Any]] = []
        for guild in list(self.guilds() if self.guilds else []):
            member = guild.get_member(user_id)
            if member is None:
                try:
                    member = await guild.fetch_member(user_id)
                except Exception:
                    continue  # not a member, or Discord refused: skip this server
            found.append({
                "id": guild.id,
                "name": str(guild.name),
                "members": guild.member_count or 0,
                "joined_at": member.joined_at.isoformat(timespec="seconds") if getattr(member, "joined_at", None) else None,
            })
        return sorted(found, key=lambda s: s["name"].lower())

    # ----------------------------------------------------------------- privacy
    @staticmethod
    def present(report: dict[str, Any], viewer_guild_id: int | None, staff: bool) -> dict[str, Any] | None:
        """Apply sharing preferences. Returns None when the viewer must not see the report."""
        own = viewer_guild_id is not None and report["reporter_guild_id"] == viewer_guild_id
        if report["withdrawn"] and not staff:
            return None
        if report["verification_status"] in ("expired", "rejected") and not (staff or own):
            return None
        global_record = report["reporter_guild_id"] == 0
        if not (staff or own or global_record) and report.get("reporter_share_reports") == 0:
            return None
        shown = dict(report)
        if global_record:
            shown["reporter_display"] = "Sentinel staff"
        elif staff or own or report.get("reporter_share_name") != 0:
            shown["reporter_display"] = report.get("reporter_guild_name") or f"Community {report['reporter_guild_id']}"
        else:
            shown["reporter_display"] = "Anonymous community"
        if not (staff or own):
            for hidden in ("evidence", "reporter_user_id", "reporter_guild_id", "verified_by", "verification_note"):
                shown.pop(hidden, None)
        return shown

    # ------------------------------------------------------------------- lookups
    @_safe(_fail)
    async def lookup(
        self, user_id: int, actor_id: int, viewer_guild_id: int | None = None, staff: bool = False
    ) -> Result:
        if not self.lookup_limiter.allow("lookup", actor_id):
            return Result(False, "You are looking up users too quickly. Try again later.")
        found = await self._build_lookup(user_id, viewer_guild_id, staff, audit_actor=actor_id)
        return Result(True, "", found)

    async def _build_lookup(
        self, user_id: int, viewer_guild_id: int | None, staff: bool, audit_actor: int | None = None
    ) -> Lookup:
        identity = await self.lookup_identity(user_id)
        result = Lookup(user_id, identity)
        for report in await self.store.reports_for_user(user_id, include_withdrawn=staff):
            shown = self.present(report, viewer_guild_id, staff)
            if shown is None:
                continue
            if shown["blacklist_status"] == "active":
                result.blacklist.append(shown)
            if shown["verification_status"] == "verified":
                result.verified.append(shown)
            elif shown["verification_status"] in _UNVERIFIED_GROUP:
                result.unverified.append(shown)
        if staff:
            result.servers = await self.mutual_servers(user_id)
        if audit_actor is not None:
            await self.store.add_audit(audit_actor, viewer_guild_id, "lookup", str(user_id))
        return result

    async def lookup_for_dashboard(self, user_id: int, actor_id: int) -> Lookup | None:
        """Staff view: everything, no per-actor lookup limit (still audited)."""
        if not self.enabled:
            return None
        try:
            return await self._build_lookup(user_id, None, True, audit_actor=actor_id)
        except Exception:
            logger.exception("Global Intelligence lookup failed")
            return None

    # ---------------------------------------------------------------- communities
    @_safe(_fail)
    async def register_community(self, guild_id: int, guild_name: str, actor_id: int) -> Result:
        existing = await self.store.get_community(guild_id)
        await self.store.upsert_community(guild_id, guild_name, actor_id)
        await self.store.add_audit(actor_id, guild_id, "community_register", str(guild_id))
        return Result(True, "Community is already registered." if existing and existing["active"] else "Community registered.")

    @_safe(_fail)
    async def set_sharing(
        self,
        guild_id: int,
        actor_id: int,
        share_guild_name: bool | None = None,
        share_reports: bool | None = None,
        alerts_enabled: bool | None = None,
    ) -> Result:
        if await self.store.get_community(guild_id) is None:
            return Result(False, "This community is not registered. Run /intel register first.")
        changed = await self.store.set_community_prefs(guild_id, share_guild_name, share_reports, alerts_enabled)
        if not changed:
            return Result(False, "Nothing to change.")
        await self.store.add_audit(
            actor_id, guild_id, "sharing_update",
            str(guild_id), f"name={share_guild_name} reports={share_reports} alerts={alerts_enabled}",
        )
        return Result(True, "Sharing preferences updated.")

    @_safe(_fail)
    async def leave(self, guild_id: int, actor_id: int) -> Result:
        if not await self.store.deactivate_community(guild_id):
            return Result(False, "This community is not registered.")
        await self.store.add_audit(actor_id, guild_id, "community_leave", str(guild_id))
        return Result(True, "Community removed from Global Intelligence. Its existing reports stay until withdrawn.")

    # -------------------------------------------------------------------- reports
    @_safe(_fail)
    async def submit_report(
        self, guild_id: int, reporter_id: int, target_id: int, category: str, summary: str, evidence: str = ""
    ) -> Result:
        community = await self.store.get_community(guild_id)
        if community is None or not community["active"]:
            return Result(False, "Register this community with /intel register before reporting.")
        if category not in CATEGORIES:
            return Result(False, "Unknown incident category.")
        if target_id == reporter_id or target_id <= 0:
            return Result(False, "That is not a valid report target.")
        if not summary.strip():
            return Result(False, "A short summary of the incident is required.")
        if not self.report_limiter.allow("report", reporter_id):
            return Result(False, "You are submitting reports too quickly. Try again later.")
        report_id = await self.store.add_report(
            target_id, guild_id, reporter_id, category, summary.strip(), evidence.strip(),
            expires_in_days=self.default_expiration_days,
        )
        if report_id is None:
            return Result(False, "Your community has already reported this user for this category.")
        await self.store.add_audit(reporter_id, guild_id, "report", str(target_id), f"#{report_id} {category}")
        return Result(True, f"Report #{report_id} submitted. It stays unverified until Sentinel staff review it.", report_id)

    @_safe(_fail)
    async def verify(
        self, report_id: int, status: str, actor_id: int, note: str = "", *, staff: bool
    ) -> Result:
        if not staff:
            return Result(False, "Only Sentinel staff can verify reports.")
        if status not in VERIFICATION_STATUSES or status == "expired":
            return Result(False, "Unknown verification status.")
        if await self.store.get_report(report_id) is None:
            return Result(False, "Report not found.")
        await self.store.set_verification(report_id, status, actor_id, note)
        await self.store.add_audit(actor_id, None, "verify", f"#{report_id}", f"{status} {note}".strip())
        return Result(True, f"Report #{report_id} marked {VERIFICATION_STATUSES[status].lower()}.")

    @_safe(_fail)
    async def withdraw(self, report_id: int, actor_id: int, guild_id: int | None, *, staff: bool = False) -> Result:
        report = await self.store.get_report(report_id)
        if report is None or report["withdrawn"]:
            return Result(False, "Report not found.")
        if not staff and report["reporter_guild_id"] != guild_id:
            return Result(False, "Only the reporting community or Sentinel staff can withdraw a report.")
        await self.store.withdraw_report(report_id)
        await self.store.add_audit(actor_id, guild_id, "report_withdrawn", f"#{report_id}")
        return Result(True, f"Report #{report_id} withdrawn.")

    @_safe(lambda: [])
    async def history(self, user_id: int, viewer_guild_id: int | None, staff: bool = False) -> list[dict[str, Any]]:
        reports = await self.store.reports_for_user(user_id, include_withdrawn=staff)
        return [s for r in reports if (s := self.present(r, viewer_guild_id, staff)) is not None]

    # ------------------------------------------------------------------ blacklist
    @_safe(_fail)
    async def blacklist_add(
        self, target_id: int, category: str, reason: str, actor_id: int, *, staff: bool
    ) -> Result:
        if not staff:
            return Result(False, "Only Sentinel staff can add blacklist records.")
        if category not in CATEGORIES:
            return Result(False, "Unknown incident category.")
        if not reason.strip():
            return Result(False, "A reason is required.")
        existing = [r for r in await self.store.active_blacklist(target_id) if r["category"] == category]
        if existing:
            return Result(False, f"Already blacklisted under this category (report #{existing[0]['id']}).")
        report_id = await self.store.add_report(
            target_id, 0, actor_id, category, reason.strip(),
            verification_status="verified", blacklist_status="active", verified_by=actor_id,
        )
        if report_id is None:
            # A closed-but-present global record cannot collide; this is a live non-blacklist one.
            for report in await self.store.reports_for_user(target_id):
                if report["reporter_guild_id"] == 0 and report["category"] == category:
                    await self.store.set_verification(report["id"], "verified", actor_id, reason)
                    await self.store.set_blacklist(report["id"], "active")
                    report_id = report["id"]
                    break
        await self.store.add_audit(actor_id, None, "blacklist_add", str(target_id), f"#{report_id} {category}")
        return Result(True, f"User {target_id} blacklisted ({CATEGORIES[category]}).", report_id)

    @_safe(_fail)
    async def blacklist_lift(self, target_id: int, actor_id: int, note: str = "", *, staff: bool) -> Result:
        if not staff:
            return Result(False, "Only Sentinel staff can lift blacklist records.")
        active = await self.store.active_blacklist(target_id)
        if not active:
            return Result(False, "That user has no active blacklist record.")
        for record in active:
            await self.store.set_blacklist(record["id"], "lifted")
        await self.store.add_audit(actor_id, None, "blacklist_lift", str(target_id), note)
        return Result(True, f"Lifted {len(active)} blacklist record(s) for {target_id}.")

    @_safe(lambda: [])
    async def blacklist(self, limit: int = 200) -> list[dict[str, Any]]:
        return await self.store.list_reports(blacklist="active", include_withdrawn=False, limit=limit)

    # -------------------------------------------------------------------- appeals
    @_safe(_fail)
    async def appeal(self, report_id: int, appellant_id: int, statement: str) -> Result:
        report = await self.store.get_report(report_id)
        if report is None or report["withdrawn"] or report["target_user_id"] != appellant_id:
            return Result(False, "You can only appeal a report that names you.")
        if not statement.strip():
            return Result(False, "Explain why the report is wrong.")
        if not self.report_limiter.allow("appeal", appellant_id):
            return Result(False, "You are submitting appeals too quickly. Try again later.")
        appeal_id = await self.store.add_appeal(report_id, appellant_id, statement.strip())
        if appeal_id is None:
            return Result(False, "You already have a pending appeal for this report.")
        await self.store.add_audit(appellant_id, None, "appeal", f"#{report_id}", f"appeal #{appeal_id}")
        return Result(True, f"Appeal #{appeal_id} submitted for report #{report_id}.", appeal_id)

    @_safe(_fail)
    async def resolve_appeal(self, appeal_id: int, approve: bool, actor_id: int, note: str = "", *, staff: bool) -> Result:
        if not staff:
            return Result(False, "Only Sentinel staff can resolve appeals.")
        appeal = await self.store.get_appeal(appeal_id)
        if appeal is None or appeal["status"] != "pending":
            return Result(False, "No pending appeal with that ID.")
        status = "approved" if approve else "denied"
        assert status in APPEAL_STATUSES
        await self.store.resolve_appeal(appeal_id, status, actor_id, note)
        if approve:
            await self.store.set_verification(appeal["report_id"], "rejected", actor_id, f"Appeal #{appeal_id} approved")
            await self.store.set_blacklist(appeal["report_id"], "lifted")
        await self.store.add_audit(actor_id, None, "appeal_resolve", f"#{appeal['report_id']}", f"appeal #{appeal_id} {status}")
        return Result(True, f"Appeal #{appeal_id} {status}." + (" The report was rejected." if approve else ""))

    # ------------------------------------------------------------- alerts / upkeep
    @_safe(lambda: [])
    async def join_alert_reports(self, guild_id: int, user_id: int) -> list[dict[str, Any]]:
        """Verified reports to announce when a member joins. Opt-in per community."""
        community = await self.store.get_community(guild_id)
        if not community or not community["active"] or not community["alerts_enabled"]:
            return []
        reports = await self.history(user_id, guild_id)
        verified = [r for r in reports if r["verification_status"] == "verified"]
        if verified:
            await self.store.add_audit(None, guild_id, "join_alert", str(user_id), f"{len(verified)} verified report(s)")
        return verified

    @_safe(lambda: 0)
    async def sweep_expired(self) -> int:
        expired = await self.store.expire_reports()
        if expired:
            await self.store.add_audit(None, None, "expiry_sweep", "", f"{expired} report(s) expired")
        return expired

    @_safe(lambda: 0)
    async def purge_retention(self) -> int:
        removed = await self.store.purge_old(self.retention_days)
        if removed:
            await self.store.add_audit(None, None, "retention_purge", "", f"{removed} report(s) deleted")
        return removed

    @_safe(lambda: {})
    async def overview(self) -> dict[str, int]:
        return await self.store.counts()

    @_safe(lambda: [])
    async def audit_entries(self, notifications_only: bool = False, limit: int = 100) -> list[dict[str, Any]]:
        return await self.store.list_audit(_STAFF_ACTIONS if notifications_only else None, limit)

    @_safe(lambda: [])
    async def communities(self) -> list[dict[str, Any]]:
        return await self.store.list_communities()

    @_safe(lambda: [])
    async def reports(self, **filters: Any) -> list[dict[str, Any]]:
        return await self.store.list_reports(**filters)

    @_safe(lambda: None)
    async def report(self, report_id: int) -> dict[str, Any] | None:
        return await self.store.get_report(report_id)

    @_safe(lambda: [])
    async def appeals(self, status: str | None = None) -> list[dict[str, Any]]:
        return await self.store.list_appeals(status)

    @_safe(lambda: None)
    async def community(self, guild_id: int) -> dict[str, Any] | None:
        return await self.store.get_community(guild_id)
