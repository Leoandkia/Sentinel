from __future__ import annotations

import time
from collections import defaultdict, deque


class AntiRaidDetector:
    def __init__(self, threshold: int, window_seconds: int) -> None:
        self.threshold = threshold
        self.window_seconds = window_seconds
        self._joins: dict[int, deque[float]] = defaultdict(deque)
        self._last_alert: dict[int, float] = {}

    def record_join(self, guild_id: int, now: float | None = None) -> int:
        current = time.monotonic() if now is None else now
        joins = self._joins[guild_id]
        joins.append(current)
        while joins and current - joins[0] > self.window_seconds:
            joins.popleft()
        return len(joins)

    def should_alert(self, guild_id: int, join_count: int, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        if join_count < self.threshold:
            return False
        if current - self._last_alert.get(guild_id, float("-inf")) < self.window_seconds:
            return False
        self._last_alert[guild_id] = current
        return True

    def forget_guild(self, guild_id: int) -> None:
        self._joins.pop(guild_id, None)
        self._last_alert.pop(guild_id, None)
