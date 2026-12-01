from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from config import Settings
from sentinel.administration.dashboard import create_dashboard_app
from sentinel.database.manager import Database


class DashboardTests(unittest.TestCase):
    def test_dashboard_renders_responsive_server_and_incident_views_safely(self) -> None:
        with (
            patch.dict(
                os.environ,
                {
                    "DISCORD_TOKEN": "test-token-not-used",
                    "DASHBOARD_ENABLED": "true",
                    "DASHBOARD_USERNAME": "operator",
                    "DASHBOARD_PASSWORD": "test-password-long-enough",
                },
                clear=True,
            ),
            patch("config.load_dotenv"),
        ):
            settings = Settings.from_env()

        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Database(Path(temporary_directory) / "sentinel.sqlite3")
            asyncio.run(database.initialize())
            asyncio.run(
                database.create_incident(
                    42,
                    "high",
                    '<img src=x onerror="alert(1)">',
                    "Suspicious activity <script>alert(1)</script>",
                )
            )
            guild = SimpleNamespace(id=42, name="<script>Server</script>")
            bot = SimpleNamespace(guilds=[guild])
            app = create_dashboard_app(bot, database, settings)
            dashboard_endpoint = next(
                route.endpoint
                for route in app.routes
                if getattr(route, "path", None) == "/"
            )

            with (
                patch(
                    "sentinel.administration.dashboard.guild_snapshot",
                    return_value={
                        "guild_id": 42,
                        "name": guild.name,
                        "member_count": 1234,
                        "role_count": 12,
                        "channel_count": 8,
                        "bot_count": 2,
                    },
                ),
                patch(
                    "sentinel.administration.dashboard.system_snapshot",
                    return_value={"cpu_percent": 23.4, "memory_percent": 56.7},
                ),
            ):
                response = asyncio.run(
                    dashboard_endpoint(_="operator", guild_id=42)
                )

        document = response.body.decode("utf-8")
        self.assertIn("Security dashboard", document)
        self.assertIn("grid-template-columns", document)
        self.assertIn("max-width: 520px", document)
        self.assertIn("1,234", document)
        self.assertIn("Recent security events", document)
        self.assertIn("&lt;script&gt;Server&lt;/script&gt;", document)
        self.assertIn("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;", document)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", document)
        self.assertNotIn("<script>Server</script>", document)
        self.assertNotIn("<img src=x", document)


if __name__ == "__main__":
    unittest.main()
