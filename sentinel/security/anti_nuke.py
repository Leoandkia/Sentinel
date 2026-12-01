from __future__ import annotations

import time
from collections import defaultdict, deque


class AntiNukeDetector:
    def __init__(self, threshold: int, window_seconds: int) -> None:
        self.threshold = threshold
        self.window_seconds = window_seconds
        self._actions: dict[tuple[int, int], deque[float]] = defaultdict(deque)
        self._last_alert: dict[tuple[int, int], float] = {}

    def record_action(
        self, guild_id: int, actor_id: int, now: float | None = None
    ) -> tuple[int, bool]:
        current = time.monotonic() if now is None else now
        key = (guild_id, actor_id)
        actions = self._actions[key]
        actions.append(current)
        while actions and current - actions[0] > self.window_seconds:
            actions.popleft()

        count = len(actions)
        alert = count >= self.threshold and (
            current - self._last_alert.get(key, float("-inf")) >= self.window_seconds
        )
        if alert:
            self._last_alert[key] = current
        return count, alert

    def forget_guild(self, guild_id: int) -> None:
        for key in [key for key in self._actions if key[0] == guild_id]:
            self._actions.pop(key, None)
            self._last_alert.pop(key, None)
