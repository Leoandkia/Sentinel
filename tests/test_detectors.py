from __future__ import annotations

import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from sentinel.security.anti_nuke import AntiNukeDetector
from sentinel.security.anti_raid import AntiRaidDetector
from sentinel.security.anti_spam import AntiSpamDetector, timeout_seconds_for_strike
from sentinel.security.threat_detection import ThreatDetector


class AntiRaidDetectorTests(unittest.TestCase):
    def test_alerts_at_threshold_and_cools_down(self) -> None:
        detector = AntiRaidDetector(threshold=3, window_seconds=10)
        count = detector.record_join(1, now=0)
        count = detector.record_join(1, now=1)
        count = detector.record_join(1, now=2)

        self.assertEqual(count, 3)
        self.assertTrue(detector.should_alert(1, count, now=2))
        self.assertFalse(detector.should_alert(1, count, now=3))

    def test_joins_outside_window_are_pruned(self) -> None:
        detector = AntiRaidDetector(threshold=2, window_seconds=10)
        detector.record_join(1, now=0)

        self.assertEqual(detector.record_join(1, now=11), 1)

    def test_forget_guild_starts_a_fresh_join_window(self) -> None:
        detector = AntiRaidDetector(threshold=2, window_seconds=10)
        detector.record_join(1, now=0)
        detector.forget_guild(1)

        self.assertEqual(detector.record_join(1, now=1), 1)


class AntiNukeDetectorTests(unittest.TestCase):
    def test_sensitive_actions_alert_once_per_window(self) -> None:
        detector = AntiNukeDetector(threshold=2, window_seconds=10)

        self.assertEqual(detector.record_action(1, 5, now=0), (1, False))
        self.assertEqual(detector.record_action(1, 5, now=1), (2, True))
        self.assertEqual(detector.record_action(1, 5, now=2), (3, False))
        self.assertEqual(detector.record_action(1, 6, now=2), (1, False))

    def test_actions_expire_outside_window(self) -> None:
        detector = AntiNukeDetector(threshold=2, window_seconds=10)
        detector.record_action(1, 5, now=0)

        self.assertEqual(detector.record_action(1, 5, now=11), (1, False))

    def test_forget_guild_clears_its_action_window_only(self) -> None:
        detector = AntiNukeDetector(threshold=3, window_seconds=10)
        detector.record_action(1, 5, now=0)
        detector.record_action(2, 5, now=0)
        detector.forget_guild(1)

        self.assertEqual(detector.record_action(1, 5, now=1), (1, False))
        self.assertEqual(detector.record_action(2, 5, now=1), (2, False))


class AntiSpamDetectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = AntiSpamDetector(
            message_threshold=6,
            message_window_seconds=5,
            mention_threshold=5,
            mention_window_seconds=10,
            mass_mention_threshold=10,
            mass_mention_window_seconds=5,
        )

    def test_detects_rapid_messages_once_per_burst_and_rearms_after_quiet(self) -> None:
        for timestamp in range(5):
            self.assertIsNone(
                self.detector.record_message(1, 2, set(), False, now=timestamp)
            )
        signal = self.detector.record_message(1, 2, set(), False, now=5)

        self.assertIsNotNone(signal)
        self.assertEqual(signal.kind, "rapid_messages")
        self.assertIsNone(
            self.detector.record_message(1, 2, set(), False, now=6)
        )

        self.assertIsNone(
            self.detector.record_message(1, 2, set(), False, now=20)
        )
        for timestamp in range(21, 26):
            signal = self.detector.record_message(1, 2, set(), False, now=timestamp)
        self.assertIsNotNone(signal)
        self.assertEqual(signal.kind, "rapid_messages")

    def test_detects_unique_mentions_and_upgrades_to_mass_ping(self) -> None:
        signal = None
        for target_id in range(100, 105):
            signal = self.detector.record_message(
                1, 2, {target_id}, False, now=1
            )
        self.assertIsNotNone(signal)
        self.assertEqual(signal.kind, "mention_spam")

        for target_id in range(105, 110):
            signal = self.detector.record_message(
                1, 2, {target_id}, False, now=2
            )
        self.assertIsNotNone(signal)
        self.assertEqual(signal.kind, "mass_ping")
        self.assertTrue(signal.severe)

    def test_everyone_mention_is_immediately_severe_and_users_are_isolated(self) -> None:
        signal = self.detector.record_message(1, 2, set(), True, now=1)
        self.assertIsNotNone(signal)
        self.assertEqual(signal.kind, "mass_ping")

        self.assertIsNone(
            self.detector.record_message(1, 3, set(), False, now=1)
        )
        self.assertIsNone(
            self.detector.record_message(2, 2, set(), False, now=1)
        )

    def test_forget_guild_clears_its_message_window(self) -> None:
        for timestamp in range(5):
            self.detector.record_message(1, 2, set(), False, now=timestamp)
        self.detector.forget_guild(1)

        self.assertIsNone(
            self.detector.record_message(1, 2, set(), False, now=5)
        )

    def test_timeout_schedule_doubles_after_twenty_minutes_and_caps_at_28_days(self) -> None:
        self.assertEqual(
            [timeout_seconds_for_strike(i) // 60 for i in range(1, 7)],
            [5, 10, 15, 20, 40, 80],
        )
        self.assertEqual(timeout_seconds_for_strike(15), 28 * 86400)
        self.assertEqual(timeout_seconds_for_strike(100), 28 * 86400)


class ThreatDetectorTests(unittest.TestCase):
    def test_bot_join_is_flagged_for_review_without_automatic_action(self) -> None:
        detector = ThreatDetector(minimum_account_age_days=7)
        bot_member = SimpleNamespace(
            bot=True, created_at=datetime.now(timezone.utc)
        )

        reasons = detector.inspect_member(bot_member)

        self.assertTrue(any("Bot account joined" in reason for reason in reasons))


if __name__ == "__main__":
    unittest.main()
