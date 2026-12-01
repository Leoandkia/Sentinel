from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode

from fastapi import HTTPException
from starlette.requests import Request

from sentinel.administration.dashboard import create_dashboard_app
from sentinel.database.manager import Database


class _DashboardBot:
    def __init__(self, database: Database) -> None:
        self.database = database
        self.guilds = [
            SimpleNamespace(
                id=10,
                name="<Test server>",
                member_count=4,
                roles=[],
                channels=[],
                members=[],
                text_channels=[],
                get_channel=lambda channel_id: None,
            )
        ]

    async def protection_enabled(self, guild_id: int, feature: str) -> bool:
        defaults = {
            "anti_raid": True,
            "anti_nuke": True,
            "anti_spam": True,
            "suspicious_account_timeout": True,
        }
        return (await self.database.get_protection_overrides(guild_id)).get(
            feature, defaults[feature]
        )

    async def set_protection_enabled(
        self, guild_id: int, feature: str, enabled: bool
    ) -> None:
        await self.database.set_protection_enabled(guild_id, feature, enabled)


def _form_request(path: str, values: dict[str, str], origin: str = "http://testserver") -> Request:
    body = urlencode(values).encode()
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [
            (b"host", b"testserver"),
            (b"origin", origin.encode()),
            (b"content-type", b"application/x-www-form-urlencoded"),
        ],
        "client": ("127.0.0.1", 1234),
        "server": ("testserver", 80),
    }

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(scope, receive)


class DashboardTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database = Database(Path(self.temporary_directory.name) / "sentinel.sqlite3")
        await self.database.initialize()
        self.bot = _DashboardBot(self.database)
        self.app = create_dashboard_app(
            self.bot,
            self.database,
            SimpleNamespace(dashboard_username="operator", dashboard_password="secret"),
        )

    async def asyncTearDown(self) -> None:
        self.temporary_directory.cleanup()

    async def test_dashboard_renders_escaped_server_and_protection_controls(self) -> None:
        route = next(
            route
            for route in self.app.routes
            if getattr(route, "path", None) == "/dashboard"
        )
        response = await route.endpoint("operator", 10, None)
        page = response.body.decode()

        self.assertIn("<h1>&lt;Test server&gt;</h1>", page)
        self.assertIn("Anti-spam automod", page)
        self.assertIn("Recent incidents", page)
        self.assertNotIn("@@", page)

    async def test_public_website_links_to_protected_dashboard(self) -> None:
        route = next(route for route in self.app.routes if getattr(route, "path", None) == "/")
        response = await route.endpoint()
        page = response.body.decode()

        self.assertIn("Open dashboard", page)
        self.assertIn('href="/dashboard"', page)
        dashboard_route = next(
            route
            for route in self.app.routes
            if getattr(route, "path", None) == "/dashboard"
        )
        self.assertTrue(dashboard_route.dependant.dependencies)

    async def test_protection_form_updates_only_selected_server(self) -> None:
        route = next(
            route
            for route in self.app.routes
            if getattr(route, "path", None) == "/settings/protection"
        )
        request = _form_request(
            "/settings/protection",
            {"guild_id": "10", "feature": "anti_spam", "enabled": "false"},
        )

        response = await route.endpoint(request)

        self.assertEqual(response.status_code, 303)
        self.assertEqual(
            response.headers["location"], "/dashboard?guild_id=10&saved=1"
        )
        self.assertEqual(
            await self.database.get_protection_overrides(10), {"anti_spam": False}
        )
        self.assertEqual(await self.database.get_protection_overrides(11), {})

    async def test_protection_form_rejects_cross_origin_submission(self) -> None:
        route = next(
            route
            for route in self.app.routes
            if getattr(route, "path", None) == "/settings/protection"
        )
        request = _form_request(
            "/settings/protection",
            {"guild_id": "10", "feature": "anti_spam", "enabled": "false"},
            origin="https://attacker.example",
        )

        with self.assertRaises(HTTPException) as error:
            await route.endpoint(request)

        self.assertEqual(error.exception.status_code, 403)
        self.assertEqual(await self.database.get_protection_overrides(10), {})

    async def test_channel_form_can_clear_server_routing(self) -> None:
        await self.database.set_channel_routing(
            10, 20, 21, {"anti_spam": 22}
        )
        route = next(
            route
            for route in self.app.routes
            if getattr(route, "path", None) == "/settings/channels"
        )
        response = await route.endpoint(
            _form_request("/settings/channels", {"guild_id": "10"})
        )

        self.assertEqual(response.status_code, 303)
        self.assertIsNone(await self.database.get_alert_channel(10))
        self.assertIsNone(await self.database.get_log_channel(10))
        self.assertEqual(await self.database.get_category_log_channels(10), {})
