from __future__ import annotations

from datetime import datetime, timedelta, timezone

import discord


class ThreatDetector:
    def __init__(self, minimum_account_age_days: int) -> None:
        self.minimum_age = timedelta(days=minimum_account_age_days)

    def inspect_member(self, member: discord.Member) -> list[str]:
        reasons: list[str] = []
        if member.bot:
            reasons.append("Bot account joined; verify the bot and its granted permissions")
        created_at = member.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        age = datetime.now(timezone.utc) - created_at
        if age < self.minimum_age:
            reasons.append(f"Account is less than {self.minimum_age.days} days old")
        return reasons
