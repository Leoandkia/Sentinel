from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from config import Settings


class SettingsTests(unittest.TestCase):
    def test_railway_port_configures_dashboard_binding(self) -> None:
        with (
            patch.dict(
                os.environ,
                {
                    "DISCORD_TOKEN": "test-token-not-used",
                    "PORT": "4567",
                    "DASHBOARD_ENABLED": "false",
                },
                clear=True,
            ),
            patch("config.load_dotenv"),
        ):
            settings = Settings.from_env()

        self.assertEqual(settings.dashboard_host, "0.0.0.0")
        self.assertEqual(settings.dashboard_port, 4567)

    def test_explicit_dashboard_settings_override_railway_port(self) -> None:
        with (
            patch.dict(
                os.environ,
                {
                    "DISCORD_TOKEN": "test-token-not-used",
                    "PORT": "4567",
                    "DASHBOARD_HOST": "127.0.0.1",
                    "DASHBOARD_PORT": "8081",
                    "DASHBOARD_ENABLED": "false",
                },
                clear=True,
            ),
            patch("config.load_dotenv"),
        ):
            settings = Settings.from_env()

        self.assertEqual(settings.dashboard_host, "127.0.0.1")
        self.assertEqual(settings.dashboard_port, 8081)


if __name__ == "__main__":
    unittest.main()
