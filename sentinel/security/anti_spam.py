from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass(frozen=True)
class SpamSignal:
    kind: str
    messages_in_five_seconds: int
    mentions_in_five_seconds: int
    mentions_in_ten_seconds: int
    mention_everyone: bool

    @property
    def severe(self) -> bool:
        return self.kind == "mass_ping"


class AntiSpamDetector:
    def __init__(
        self,
        message_threshold: int,
        message_window_seconds: int,
        mention_threshold: int,
        mention_window_seconds: int,
        mass_mention_threshold: int,
        mass_mention_window_seconds: int,
    ) -> None:
        self.message_threshold = message_threshold
        self.message_window_seconds = message_window_seconds
        self.mention_threshold = mention_threshold
        self.mention_window_seconds = mention_window_seconds
        self.mass_mention_threshold = mass_mention_threshold
        self.mass_mention_window_seconds = mass_mention_window_seconds
        self._messages: dict[
            tuple[int, int], deque[tuple[float, frozenset[int]]]
        ] = defaultdict(deque)
        self._active_level: dict[tuple[int, int], int] = {}

    def record_message(
        self,
        guild_id: int,
        user_id: int,
        mention_ids: set[int],
        mention_everyone: bool,
        now: float | None = None,
    ) -> SpamSignal | None:
        current = time.monotonic() if now is None else now
        key = (guild_id, user_id)
        messages = self._messages[key]
        messages.append((current, frozenset(mention_ids)))
        max_window = max(
            self.message_window_seconds,
            self.mention_window_seconds,
            self.mass_mention_window_seconds,
        )
        while messages and current - messages[0][0] > max_window:
            messages.popleft()

        recent_five = [
            item for item in messages
            if current - item[0] <= self.mass_mention_window_seconds
        ]
        recent_ten = [
            item for item in messages
            if current - item[0] <= self.mention_window_seconds
        ]
        message_count = sum(
            current - item[0] <= self.message_window_seconds for item in messages
        )
        mentions_five = set().union(*(item[1] for item in recent_five))
        mentions_ten = set().union(*(item[1] for item in recent_ten))

        severe = mention_everyone or len(mentions_five) >= self.mass_mention_threshold
        regular_spam = (
            message_count >= self.message_threshold
            or len(mentions_ten) >= self.mention_threshold
        )
        if not severe and not regular_spam:
            self._active_level.pop(key, None)
            return None

        level = 2 if severe else 1
        if level <= self._active_level.get(key, 0):
            return None
        self._active_level[key] = level

        kind = (
            "mass_ping"
            if severe
            else "rapid_messages"
            if message_count >= self.message_threshold
            else "mention_spam"
        )
        return SpamSignal(
            kind=kind,
            messages_in_five_seconds=message_count,
            mentions_in_five_seconds=len(mentions_five),
            mentions_in_ten_seconds=len(mentions_ten),
            mention_everyone=mention_everyone,
        )

    def forget_member(self, guild_id: int, user_id: int) -> None:
        key = (guild_id, user_id)
        self._messages.pop(key, None)
        self._active_level.pop(key, None)

    def forget_guild(self, guild_id: int) -> None:
        for key in [key for key in self._messages if key[0] == guild_id]:
            self._messages.pop(key, None)
            self._active_level.pop(key, None)


def timeout_seconds_for_strike(strike_count: int) -> int:
    if strike_count < 1:
        raise ValueError("strike_count must be at least 1")
    schedule = (5, 10, 15, 20)
    if strike_count <= len(schedule):
        return schedule[strike_count - 1] * 60
    if strike_count >= 15:
        return 28 * 24 * 60 * 60
    return 20 * 60 * (2 ** (strike_count - 4))
