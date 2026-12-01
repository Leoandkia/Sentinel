from __future__ import annotations

import unittest

from sentinel.security.auth import DashboardLoginLimiter


class DashboardLoginLimiterTests(unittest.TestCase):
    def test_limit_applies_per_client_and_expires(self) -> None:
        limiter = DashboardLoginLimiter(maximum_attempts=2, window_seconds=10)
        limiter.record_failure("127.0.0.1", now=0)
        self.assertFalse(limiter.is_limited("127.0.0.1", now=1))
        limiter.record_failure("127.0.0.1", now=1)

        self.assertTrue(limiter.is_limited("127.0.0.1", now=2))
        self.assertFalse(limiter.is_limited("127.0.0.1", now=11))
        self.assertFalse(limiter.is_limited("127.0.0.2", now=2))

    def test_success_can_clear_failed_attempts(self) -> None:
        limiter = DashboardLoginLimiter(maximum_attempts=1)
        limiter.record_failure("client", now=0)
        limiter.clear("client")

        self.assertFalse(limiter.is_limited("client", now=1))


if __name__ == "__main__":
    unittest.main()
