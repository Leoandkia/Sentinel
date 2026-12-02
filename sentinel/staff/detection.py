"""Pure policy for deciding when staff activity is suspicious.

An unfamiliar-but-allowed action only suspends the session for review; the account is
locked only for genuine authorization violations, and every lock is reversible by ownership.
"""
from __future__ import annotations

from dataclasses import dataclass

from sentinel.staff.rbac import OWNERSHIP_ONLY

DENIAL_WINDOW_MINUTES = 10
DENIAL_THRESHOLD = 3
BASELINE_MIN_ACTIONS = 15
BURST_WINDOW_MINUTES = 5
BURST_THRESHOLD = 6
ID_FAILURE_WINDOW_MINUTES = 15
ID_FAILURE_LIMIT = 5
IP_FAILURE_LIMIT = 10

# Denied attempts at these are never "curiosity": they are privilege-escalation attempts.
CRITICAL_PERMISSIONS = OWNERSHIP_ONLY | {"staff.manage"}


@dataclass(frozen=True)
class Verdict:
    severity: str
    kind: str
    reason: str
    lock_account: bool


def evaluate_denial(permission: str, action: str, recent_denials: int) -> Verdict | None:
    """`recent_denials` counts earlier denied attempts in the window (excluding this one)."""
    if permission in CRITICAL_PERMISSIONS:
        return Verdict(
            "critical",
            "privilege_escalation",
            f"Attempted '{action}' which requires {permission}, an ownership-level "
            "permission this account does not hold.",
            True,
        )
    if recent_denials + 1 >= DENIAL_THRESHOLD:
        return Verdict(
            "high",
            "repeated_unauthorized",
            f"{recent_denials + 1} unauthorized attempts within {DENIAL_WINDOW_MINUTES} minutes; "
            f"latest was '{action}' requiring {permission}.",
            True,
        )
    return None


def evaluate_allowed(
    category: str,
    risk: str,
    action: str,
    is_ownership: bool,
    historical_total: int,
    historical_in_category: int,
    recent_high_risk: int,
) -> Verdict | None:
    """Judge a permitted action against the staff member's own history."""
    if is_ownership or risk != "high":
        return None
    if recent_high_risk + 1 >= BURST_THRESHOLD:
        return Verdict(
            "medium",
            "high_risk_burst",
            f"{recent_high_risk + 1} high-risk actions within {BURST_WINDOW_MINUTES} minutes "
            f"(latest: '{action}'), far above normal pace.",
            False,
        )
    if historical_total >= BASELINE_MIN_ACTIONS and historical_in_category == 0:
        return Verdict(
            "medium",
            "unusual_function",
            f"First-ever use of the '{category}' function ('{action}') after "
            f"{historical_total} previous actions, none of them in this area.",
            False,
        )
    return None
