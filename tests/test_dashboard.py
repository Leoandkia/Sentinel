from __future__ import annotations

import tempfile
import json
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode

from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from starlette.requests import Request

from sentinel.accounts.store import Session, User
from sentinel.administration.dashboard import (
    OAUTH_LINK_COOKIE,
    SESSION_COOKIE,
    create_dashboard_app,
)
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


ADMIN = Session(User(1, "operator", "admin"), "csrf-ok", None)
LIMITED = Session(User(2, "viewer", "user"), "csrf-ok", frozenset({99}))


def _form_request(
    path: str,
    values: dict[str, str],
    origin: str = "http://testserver",
    csrf: str | None = "csrf-ok",
) -> Request:
    if csrf is not None:
        values = {**values, "csrf_token": csrf}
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
            SimpleNamespace(),
            SimpleNamespace(),
        )

    async def asyncTearDown(self) -> None:
        self.temporary_directory.cleanup()

    async def test_dashboard_renders_escaped_server_and_protection_controls(self) -> None:
        route = next(
            route
            for route in self.app.routes
            if getattr(route, "path", None) == "/dashboard"
        )
        response = await route.endpoint(ADMIN, 10, None)
        page = response.body.decode()

        self.assertIn("<h1>&lt;Test server&gt;</h1>", page)
        self.assertIn("Anti-spam automod", page)
        self.assertIn("Recent incidents", page)
        self.assertIn('name="csrf_token" value="csrf-ok"', page)
        self.assertIn('action="/logout"', page)
        self.assertIn('class="sidebar"', page)
        self.assertNotIn("@@", page)

    async def test_server_overview_renders_system_metrics_and_card_actions(self) -> None:
        route = next(
            route
            for route in self.app.routes
            if getattr(route, "path", None) == "/dashboard"
        )
        response = await route.endpoint(ADMIN, None, None)
        page = response.body.decode()

        self.assertIn("CONNECTED SERVERS", page)
        self.assertIn("MEMBERS COVERED", page)
        self.assertIn('aria-label="Host memory usage"', page)
        self.assertIn("Manage protections", page)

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

        response = await route.endpoint(request, ADMIN)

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
            await route.endpoint(request, ADMIN)

        self.assertEqual(error.exception.status_code, 403)
        self.assertEqual(await self.database.get_protection_overrides(10), {})

    async def test_channel_form_can_clear_server_routing(self) -> None:
        await self.database.set_channel_routing(
            10, 20, 21, {"moderation": 22}
        )
        await self.database.complete_log_migration(
            10, {"moderation": 22, "security": 23, "voice_logs": 24, "audit": 25}, None
        )
        route = next(
            route
            for route in self.app.routes
            if getattr(route, "path", None) == "/settings/channels"
        )
        response = await route.endpoint(
            _form_request("/settings/channels", {"guild_id": "10"}), ADMIN
        )

        self.assertEqual(response.status_code, 303)
        self.assertIsNone(await self.database.get_alert_channel(10))
        self.assertEqual(await self.database.get_log_channel(10), 21)
        self.assertEqual(await self.database.get_category_log_channels(10), {})

    async def test_legacy_channel_deletion_requires_one_time_confirmation(self) -> None:
        await self.database.set_category_log_channel(10, "audit", 22)
        await self.database.complete_log_migration(
            10, {"moderation": 30, "security": 31, "voice_logs": 32, "audit": 33}, None
        )
        confirm = next(route.endpoint for route in self.app.routes if getattr(route, "path", None) == "/settings/legacy-logs/confirm")
        delete = next(route.endpoint for route in self.app.routes if getattr(route, "path", None) == "/settings/legacy-logs/delete")
        with self.assertRaises(HTTPException):
            await delete(_form_request("/settings/legacy-logs/delete", {"confirmation": "forged"}), ADMIN)
        response = await confirm(
            _form_request("/settings/legacy-logs/confirm", {"guild_id": "10", "channel_id": "22"}), ADMIN
        )
        token = re.search(r'name="confirmation" value="([^"]+)"', response.body.decode()).group(1)
        with patch("sentinel.administration.dashboard.delete_legacy_channel", new_callable=AsyncMock, return_value="Deleted") as remove:
            await delete(_form_request("/settings/legacy-logs/delete", {"confirmation": token}), ADMIN)
            remove.assert_awaited_once()
            with self.assertRaises(HTTPException):
                await delete(_form_request("/settings/legacy-logs/delete", {"confirmation": token}), ADMIN)

    async def test_forms_reject_missing_or_wrong_csrf_token(self) -> None:
        route = next(
            route
            for route in self.app.routes
            if getattr(route, "path", None) == "/settings/protection"
        )
        values = {"guild_id": "10", "feature": "anti_spam", "enabled": "false"}
        for csrf in (None, "wrong"):
            with self.assertRaises(HTTPException) as error:
                await route.endpoint(_form_request("/settings/protection", values, csrf=csrf), ADMIN)
            self.assertEqual(error.exception.status_code, 403)
        self.assertEqual(await self.database.get_protection_overrides(10), {})

    async def test_user_without_access_cannot_see_or_change_server(self) -> None:
        dashboard = next(
            route for route in self.app.routes if getattr(route, "path", None) == "/dashboard"
        )
        with self.assertRaises(HTTPException) as error:
            await dashboard.endpoint(LIMITED, 10, None)
        self.assertEqual(error.exception.status_code, 404)
        page = (await dashboard.endpoint(LIMITED, None, None)).body.decode()
        self.assertNotIn("Test server", page)

        route = next(
            route
            for route in self.app.routes
            if getattr(route, "path", None) == "/settings/protection"
        )
        with self.assertRaises(HTTPException) as error:
            await route.endpoint(
                _form_request(
                    "/settings/protection",
                    {"guild_id": "10", "feature": "anti_spam", "enabled": "false"},
                ),
                LIMITED,
            )
        self.assertEqual(error.exception.status_code, 404)
        self.assertEqual(await self.database.get_protection_overrides(10), {})


class RegistrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.created: list[tuple] = []
        created = self.created

        class Accounts:
            async def create_user(self, username, password, role="user", guild_ids=()):
                created.append((username, role))
                return User(3, username, role)

            async def create_session(self, user):
                return "token"

        self.app = create_dashboard_app(
            SimpleNamespace(guilds=[]), SimpleNamespace(), SimpleNamespace(), Accounts()
        )

    def _route(self, path: str, method: str):
        return next(
            route
            for route in self.app.routes
            if getattr(route, "path", None) == path and method in route.methods
        )

    async def test_register_creates_plain_user_and_logs_in(self) -> None:
        request = _form_request(
            "/register",
            {"username": "newbie", "password": "a-long-password", "confirm": "a-long-password", "role": "admin"},
            csrf=None,
        )
        response = await self._route("/register", "POST").endpoint(request)

        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.created, [("newbie", "user")])
        cookie = response.headers["set-cookie"]
        for flag in ("HttpOnly", "Secure", "SameSite=lax"):
            self.assertIn(flag, cookie)

    async def test_register_rejects_mismatched_passwords(self) -> None:
        request = _form_request(
            "/register",
            {"username": "newbie", "password": "a-long-password", "confirm": "different-one"},
            csrf=None,
        )
        response = await self._route("/register", "POST").endpoint(request)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.created, [])

    async def test_login_page_links_to_registration(self) -> None:
        page = (await self._route("/login", "GET").endpoint()).body.decode()
        self.assertIn('href="/register"', page)

class DiscordLoginTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        class Accounts:
            calls: list[tuple] = []
            link_calls: list[tuple] = []

            async def login_with_discord(self, discord_id, name, guild_ids, is_owner):
                self.calls.append((discord_id, set(guild_ids), is_owner))
                return User(4, name, "user")

            async def get_session(self, token):
                if token == "token":
                    return Session(User(4, "normal", "user"), "csrf-ok", frozenset())
                return None

            async def link_discord(self, user_id, discord_id, name, guild_ids, is_owner):
                self.link_calls.append(
                    (user_id, discord_id, name, set(guild_ids), is_owner)
                )
                return User(user_id, "normal", "user", discord_id, name)

            async def create_session(self, user):
                return "token"

        self.accounts = Accounts()
        settings = SimpleNamespace(
            discord_client_id="123",
            discord_client_secret="s",
            discord_redirect_uri="https://x.example/auth/discord/callback",
            owner_user_id=None,
        )
        self.app = create_dashboard_app(
            SimpleNamespace(guilds=[SimpleNamespace(id=10), SimpleNamespace(id=11)]),
            SimpleNamespace(),
            settings,
            self.accounts,
        )

    def _endpoint(self, path: str):
        return next(r for r in self.app.routes if getattr(r, "path", None) == path).endpoint

    async def test_login_redirects_to_discord_with_state_cookie(self) -> None:
        response = await self._endpoint("/auth/discord/login")()
        location = response.headers["location"]
        self.assertTrue(location.startswith("https://discord.com/oauth2/authorize?"))
        self.assertIn("scope=identify+guilds", location)
        self.assertIn("HttpOnly", response.headers["set-cookie"])
        page = (await self._endpoint("/login")()).body.decode()
        self.assertIn("Continue with Discord", page)

    async def test_callback_rejects_bad_state(self) -> None:
        request = _form_request("/auth/discord/callback", {})
        request.scope["headers"].append((b"cookie", b"__Host-sentinel_oauth_state=good"))
        response = await self._endpoint("/auth/discord/callback")(request, "code", "evil")
        self.assertEqual(response.status_code, 400)

    async def test_callback_grants_only_servers_the_bot_is_in(self) -> None:
        from sentinel.accounts.discord_oauth import DiscordIdentity

        request = _form_request("/auth/discord/callback", {})
        request.scope["headers"].append((b"cookie", b"__Host-sentinel_oauth_state=good"))
        identity = DiscordIdentity(77, "me", frozenset({10, 999}))
        with patch(
            "sentinel.administration.dashboard.discord_oauth.fetch_identity",
            AsyncMock(return_value=identity),
        ):
            response = await self._endpoint("/auth/discord/callback")(request, "code", "good")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.accounts.calls, [(77, {10}, False)])

    async def test_account_page_offers_discord_link_for_signed_in_user(self) -> None:
        response = await self._endpoint("/account")(
            Session(User(4, "normal", "user"), "csrf-ok", frozenset()), None, None
        )
        page = response.body.decode()

        self.assertIn("Link Discord", page)
        self.assertIn('action="/account/discord/link"', page)
        self.assertIn('name="csrf_token" value="csrf-ok"', page)

    async def test_link_requires_csrf_and_binds_callback_to_current_session(self) -> None:
        request = _form_request("/account/discord/link", {}, csrf=None)
        request.scope["headers"].append(
            (b"cookie", b"__Host-sentinel_session=token")
        )
        with self.assertRaises(HTTPException) as error:
            await self._endpoint("/account/discord/link")(request, Session(
                User(4, "normal", "user"), "csrf-ok", frozenset()
            ))
        self.assertEqual(error.exception.status_code, 403)

        request = _form_request("/account/discord/link", {})
        request.scope["headers"].append(
            (b"cookie", b"__Host-sentinel_session=token")
        )
        response = await self._endpoint("/account/discord/link")(request, Session(
            User(4, "normal", "user"), "csrf-ok", frozenset()
        ))
        self.assertEqual(response.status_code, 303)
        set_cookies = [
            value.decode()
            for name, value in response.raw_headers
            if name.lower() == b"set-cookie"
        ]
        self.assertTrue(any(OAUTH_LINK_COOKIE in cookie for cookie in set_cookies))

    async def test_callback_links_discord_without_replacing_sentinel_session(self) -> None:
        import hashlib
        import hmac

        from sentinel.accounts.discord_oauth import DiscordIdentity

        state = "good"
        proof = hmac.new(b"token", state.encode(), hashlib.sha256).hexdigest()
        request = _form_request("/auth/discord/callback", {})
        request.scope["headers"].append(
            (
                b"cookie",
                (
                    f"__Host-sentinel_oauth_state={state}; "
                    f"__Host-sentinel_oauth_link={proof}; "
                    "__Host-sentinel_session=token"
                ).encode(),
            )
        )
        identity = DiscordIdentity(77, "me", frozenset({10, 999}))
        with patch(
            "sentinel.administration.dashboard.discord_oauth.fetch_identity",
            AsyncMock(return_value=identity),
        ):
            response = await self._endpoint("/auth/discord/callback")(
                request, "code", state
            )

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/account?status=discord_linked")
        self.assertEqual(
            self.accounts.link_calls, [(4, 77, "me", {10}, False)]
        )
        self.assertNotIn(SESSION_COOKIE, response.headers.get("set-cookie", ""))

    async def test_callback_rejects_link_proof_from_a_different_session(self) -> None:
        import hashlib
        import hmac

        request = _form_request("/auth/discord/callback", {})
        proof = hmac.new(b"old-token", b"good", hashlib.sha256).hexdigest()
        request.scope["headers"].append(
            (
                b"cookie",
                (
                    "__Host-sentinel_oauth_state=good; "
                    f"__Host-sentinel_oauth_link={proof}; "
                    f"{SESSION_COOKIE}=token"
                ).encode(),
            )
        )

        response = await self._endpoint("/auth/discord/callback")(
            request, "code", "good"
        )

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/account?error=discord_link_expired")
        self.assertEqual(self.accounts.link_calls, [])



class PublicStatsTests(unittest.IsolatedAsyncioTestCase):
    async def test_public_stats_has_no_server_count(self) -> None:
        class Db:
            async def public_activity_totals(self, since):
                return {"events": 42, "alerts": 3}

        app = create_dashboard_app(
            SimpleNamespace(guilds=[1, 2, 3], latency=0.05), Db(), SimpleNamespace(), SimpleNamespace()
        )
        route = next(r for r in app.routes if getattr(r, "path", None) == "/api/public-stats")
        response = await route.endpoint()
        data = json.loads(response.body)
        self.assertEqual(data["events_24h"], 42)
        self.assertEqual(data["status"], "operational")
        self.assertNotIn("guilds", json.dumps(data))
        self.assertNotIn("servers", json.dumps(data))
