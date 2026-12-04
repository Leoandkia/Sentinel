"""Staff positions, permissions and the rules that stop privilege escalation."""
from __future__ import annotations

from dataclasses import dataclass

POSITIONS: dict[str, tuple[int, str]] = {
    "owner": (100, "Owner"),
    "sentinel_official": (95, "Sentinel Official"),
    "co_owner": (90, "Co-Owner"),
    "assistant_owner": (80, "Assistant Owner"),
    "admin": (60, "Administrator"),
    "moderator": (40, "Moderator"),
    "helper": (20, "Helper"),
}
OWNERSHIP_POSITIONS = frozenset({"owner", "sentinel_official", "co_owner", "assistant_owner"})

# permission -> (label, high risk?)
PERMISSIONS: dict[str, tuple[str, bool]] = {
    "overview.view": ("View the overview", False),
    "security.view": ("View security alerts", False),
    "staff.view": ("View staff directory", False),
    "staff.manage": ("Manage lower-ranked staff", True),
    "permits.view": ("View permits", False),
    "permits.create": ("Issue permits", True),
    "permits.approve": ("Approve permits", True),
    "permits.revoke": ("Revoke permits", True),
    "audit.view": ("View audit logs", False),
    "bot.view": ("View bot configuration", False),
    "bot.config": ("Change bot configuration", True),
    "servers.manage": ("Manage servers", True),
    "commands.basic": ("Use basic bot commands", False),
    "commands.moderation": ("Use moderation commands", True),
    "commands.security": ("Use security commands", True),
    # Ownership-only: can never be delegated through extra permissions or permits.
    "ownership.center": ("Ownership Control Center", True),
    "staff_ids.manage": ("Generate, activate, suspend and revoke Staff IDs", True),
    "incidents.resolve": ("Resolve security incidents", True),
    "permissions.grant": ("Change staff permissions and positions", True),
}
OWNERSHIP_ONLY = frozenset(
    {"ownership.center", "staff_ids.manage", "incidents.resolve", "permissions.grant"}
)

_HELPER = {"overview.view", "commands.basic"}
_MODERATOR = _HELPER | {"commands.moderation", "permits.view", "bot.view"}
_ADMIN = _MODERATOR | {
    "security.view", "staff.view", "permits.create", "permits.revoke",
    "audit.view", "bot.config", "servers.manage", "commands.security",
}
DEFAULT_PERMISSIONS: dict[str, frozenset[str]] = {
    "helper": frozenset(_HELPER),
    "moderator": frozenset(_MODERATOR),
    "admin": frozenset(_ADMIN),
    "assistant_owner": frozenset(PERMISSIONS),
    "co_owner": frozenset(PERMISSIONS),
    "owner": frozenset(PERMISSIONS),
    # Everything except changing other people's positions and permissions: that stays with the Owner.
    "sentinel_official": frozenset(PERMISSIONS) - {"permissions.grant"},
}
# Positions that follow a Discord role or the deployment config, never the portal's assign dropdown.
AUTOMATIC_POSITIONS = frozenset({"owner", "sentinel_official"})

# What a permit may authorise. Each action needs the issuer to hold `requires` themselves.
PERMIT_ACTIONS: dict[str, tuple[str, str]] = {
    "rule_bypass": ("Bypass a Sentinel/Discord rule", "commands.security"),
    "moderation_commands": ("Use moderation commands", "commands.moderation"),
    "security_commands": ("Use security commands", "commands.security"),
    "bot_config": ("Change bot configuration", "bot.config"),
    "server_management": ("Manage servers", "servers.manage"),
}
BYPASS_RULES: dict[str, str] = {
    "anti_spam": "Anti-spam automod",
    "anti_raid": "Raid-burst alerts",
    "anti_nuke": "Anti-nuke signals",
    "new_account_timeout": "New-account review timeout",
}
MAX_PERMIT_DAYS_NON_OWNERSHIP = 30
MAX_PERMIT_DAYS = 365

BOT_COMMANDS: list[tuple[str, str, str]] = [
    # (command, description, permission needed)
    ("/sentinel-status", "Show Sentinel monitoring status", "commands.basic"),
    ("/sentinel-report", "Show recent security incidents", "commands.basic"),
    ("/sentinel-settings", "Show protection thresholds", "commands.basic"),
    ("/sentinel-staff-add", "Authorize a staff member", "commands.security"),
    ("/sentinel-staff-remove", "Revoke Sentinel staff access", "commands.security"),
]


def rank(position: str | None) -> int:
    return POSITIONS.get(position or "", (0, ""))[0]


def label(position: str | None) -> str:
    return POSITIONS.get(position or "", (0, "Member"))[1]


def is_ownership(position: str | None) -> bool:
    return position in OWNERSHIP_POSITIONS


def effective_permissions(
    position: str, extra: list[str] | tuple[str, ...] = (), denied: list[str] | tuple[str, ...] = ()
) -> frozenset[str]:
    base = set(DEFAULT_PERMISSIONS.get(position, frozenset()))
    if not is_ownership(position):
        base |= {p for p in extra if p in PERMISSIONS and p not in OWNERSHIP_ONLY}
    base -= set(denied)
    return frozenset(base)


def is_high_risk(permission: str) -> bool:
    return PERMISSIONS.get(permission, ("", False))[1]


@dataclass(frozen=True)
class Actor:
    """The authenticated staff member behind a request."""

    user_id: int
    username: str
    position: str
    department: str
    permissions: frozenset[str]

    @property
    def rank(self) -> int:
        return rank(self.position)

    @property
    def is_ownership(self) -> bool:
        return is_ownership(self.position)

    def can(self, permission: str) -> bool:
        return permission in self.permissions


class EscalationError(PermissionError):
    pass


def check_can_manage(actor_position: str, actor_id: int, target_position: str, target_id: int) -> None:
    """Staff may only manage people strictly below their own position (or themselves)."""
    if actor_id == target_id:
        return
    if rank(target_position) >= rank(actor_position):
        raise EscalationError("You can only manage staff ranked below you.")


def check_can_assign_position(actor_position: str, new_position: str) -> None:
    if new_position not in POSITIONS or new_position in AUTOMATIC_POSITIONS:
        raise EscalationError("That position cannot be assigned.")
    if rank(new_position) >= rank(actor_position):
        raise EscalationError("You cannot assign a position equal to or above your own.")


def check_can_grant(actor: Actor, permissions: list[str] | set[str]) -> None:
    for permission in permissions:
        if permission not in PERMISSIONS:
            raise EscalationError(f"Unknown permission {permission!r}.")
        if permission in OWNERSHIP_ONLY:
            raise EscalationError(f"{permission} is ownership-only and cannot be delegated.")
        if not actor.can(permission):
            raise EscalationError(f"You do not hold {permission}, so you cannot grant it.")
