from __future__ import annotations

import asyncio
import hmac
import html
import logging
import secrets
from contextlib import asynccontextmanager
from typing import AsyncIterator, Protocol
from urllib.parse import parse_qs, urlsplit

import discord
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from config import Settings
from sentinel.accounts import discord_oauth
from sentinel.accounts.store import SESSION_TTL, AccountStore, Session, User
from sentinel.database.manager import Database
from sentinel.logging.categories import LOG_CATEGORIES
from sentinel.monitoring.server import guild_snapshot
from sentinel.monitoring.system import system_snapshot
from sentinel.security.auth import DashboardLoginLimiter

SESSION_COOKIE = "__Host-sentinel_session"
OAUTH_STATE_COOKIE = "__Host-sentinel_oauth_state"
_DISCORD_BUTTON = (
    '<a class="discord" href="/auth/discord/login">Continue with Discord</a>'
    '<p class="alt">or use a username</p>'
)
_PROTECTION_LABELS = {
    "anti_raid": (
        "Raid-burst alerts",
        "Alerts on unusually fast joins; member activity logging stays on.",
    ),
    "anti_nuke": (
        "Anti-nuke burst alerts",
        "Alerts on repeated sensitive changes; audit logging stays on.",
    ),
    "anti_spam": ("Anti-spam automod", "Applies Sentinel's configured spam response."),
    "suspicious_account_timeout": (
        "New-account review timeout",
        "Briefly times out suspicious new human accounts for review.",
    ),
}


class DashboardBot(Protocol):
    guilds: list[discord.Guild]

    async def protection_enabled(self, guild_id: int, feature: str) -> bool: ...

    async def set_protection_enabled(
        self, guild_id: int, feature: str, enabled: bool
    ) -> None: ...


def _escape(value: object) -> str:
    return html.escape(str(value), quote=True)


def _channel_options(
    guild: discord.Guild, selected_id: int | None
) -> str:
    options = ['<option value="">Not configured</option>']
    for channel in guild.text_channels:
        selected = " selected" if channel.id == selected_id else ""
        options.append(
            f'<option value="{channel.id}"{selected}>#{_escape(channel.name)}</option>'
        )
    return "".join(options)


_AUTH_STYLE = """:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;
place-items:center;background:#090d15;color:#e9eef7;font:15px system-ui,sans-serif}
form{width:min(380px,92vw);background:#101722;border:1px solid #222e3d;border-radius:14px;padding:28px}
h1{font-size:22px;margin:0 0 20px}label{display:flex;flex-direction:column;gap:7px;color:#aab6c8;
font-size:12px;margin-bottom:15px}input{background:#0c131d;color:#e5edf8;border:1px solid #222e3d;
border-radius:8px;padding:11px;font:inherit}button{width:100%;background:#65e6b1;border:0;border-radius:8px;
padding:11px;color:#08140f;font-weight:750;cursor:pointer}.error{color:#ff8792;margin:0 0 15px;font-size:13px}
.discord{display:block;text-align:center;background:#5865f2;color:#fff;border-radius:8px;padding:11px;font-weight:750;text-decoration:none;margin-bottom:6px}.alt{margin:18px 0 0;text-align:center;font-size:13px;color:#8793a6}.alt a{color:#65e6b1}"""


def _auth_page(
    title: str, action: str, fields: str, button: str, alt: str, error: str = "", discord: bool = False
) -> HTMLResponse:
    notice = f'<p class="error" role="alert">{_escape(error)}</p>' if error else ""
    return HTMLResponse(
        f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport"
content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark">
<title>{title} · Sentinel</title><style>{_AUTH_STYLE}</style></head><body>
<form method="post" action="{action}"><h1>{title}</h1>{notice}{_DISCORD_BUTTON if discord else ''}{fields}
<button type="submit">{button}</button><p class="alt">{alt}</p></form></body></html>""",
        headers={"Cache-Control": "no-store"},
    )


def _login_page(error: str = "", registration: bool = True, discord: bool = False) -> HTMLResponse:
    return _auth_page(
        "Sign in to Sentinel",
        "/login",
        '<label>Username<input name="username" autocomplete="username" required maxlength="64"></label>'
        '<label>Password<input name="password" type="password" autocomplete="current-password" '
        'required maxlength="256"></label>',
        "Sign in",
        'No account? <a href="/register">Create one</a>' if registration else "",
        error,
        discord,
    )


def _register_page(error: str = "", discord: bool = False) -> HTMLResponse:
    return _auth_page(
        "Create your account",
        "/register",
        '<label>Username<input name="username" autocomplete="username" required minlength="3" '
        'maxlength="64" pattern="[A-Za-z0-9_.\\-]+"></label>'
        '<label>Password (12+ characters)<input name="password" type="password" '
        'autocomplete="new-password" required minlength="12" maxlength="256"></label>'
        '<label>Confirm password<input name="confirm" type="password" '
        'autocomplete="new-password" required minlength="12" maxlength="256"></label>',
        "Create account",
        'Already registered? <a href="/login">Sign in</a>',
        error,
        discord,
    )


def create_dashboard_app(
    bot: DashboardBot,
    database: Database,
    settings: Settings,
    accounts: AccountStore,
) -> FastAPI:
    app = FastAPI(title="Sentinel", docs_url=None, redoc_url=None)
    login_limiter = DashboardLoginLimiter()
    register_limiter = DashboardLoginLimiter(maximum_attempts=5, window_seconds=3600)
    registration_enabled = getattr(settings, "registration_enabled", True)
    discord_enabled = bool(
        getattr(settings, "discord_client_id", "")
        and getattr(settings, "discord_client_secret", "")
        and getattr(settings, "discord_redirect_uri", "")
    )

    async def authenticate(request: Request) -> Session:
        token = request.cookies.get(SESSION_COOKIE)
        session = await accounts.get_session(token) if token else None
        if session is None:
            raise HTTPException(
                status_code=status.HTTP_303_SEE_OTHER,
                detail="Authentication required",
                headers={"Location": "/login"},
            )
        return session

    def require_csrf(session: Session, form: dict[str, str]) -> None:
        supplied = form.get("csrf_token", "")
        if not hmac.compare_digest(supplied.encode(), session.csrf_token.encode()):
            raise HTTPException(status_code=403, detail="Invalid CSRF token")

    def csrf_field(session: Session) -> str:
        return '<input type="hidden" name="csrf_token" value="{}">'.format(
            _escape(session.csrf_token)
        )

    def require_same_origin(request: Request) -> None:
        origin = request.headers.get("origin")
        host = request.headers.get("host", "")
        if not origin or urlsplit(origin).netloc.casefold() != host.casefold():
            raise HTTPException(status_code=403, detail="Invalid request origin")

    async def parse_form(request: Request) -> dict[str, str]:
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != (
            "application/x-www-form-urlencoded"
        ):
            raise HTTPException(status_code=415, detail="Expected a form submission")
        try:
            values = parse_qs(
                (await request.body()).decode("utf-8"),
                keep_blank_values=True,
                strict_parsing=True,
            )
        except (UnicodeDecodeError, ValueError) as error:
            raise HTTPException(status_code=400, detail="Invalid form submission") from error
        return {key: items[-1] for key, items in values.items()}

    def visible_guilds(session: Session) -> list[discord.Guild]:
        return [item for item in bot.guilds if session.can_access(item.id)]

    def get_guild(guild_id: int, session: Session) -> discord.Guild:
        guild = next((item for item in bot.guilds if item.id == guild_id), None)
        if guild is None or not session.can_access(guild_id):
            raise HTTPException(status_code=404, detail="Server not found")
        return guild

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/login", response_class=HTMLResponse)
    async def login_form() -> HTMLResponse:
        return _login_page(registration=registration_enabled, discord=discord_enabled)

    @app.post("/login")
    async def login(request: Request) -> Response:
        require_same_origin(request)
        client = request.client.host if request.client else "unknown"
        if login_limiter.is_limited(client):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts; try again later",
                headers={"Retry-After": "60"},
            )
        form = await parse_form(request)
        user = await accounts.authenticate(
            form.get("username", "")[:64], form.get("password", "")[:256]
        )
        if user is None:
            login_limiter.record_failure(client)
            response = _login_page("Invalid username or password.", registration_enabled, discord_enabled)
            response.status_code = status.HTTP_401_UNAUTHORIZED
            return response
        login_limiter.clear(client)
        return await start_session(user)

    async def start_session(user: User) -> RedirectResponse:
        token = await accounts.create_session(user)
        response = RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
        response.set_cookie(
            SESSION_COOKIE,
            token,
            max_age=int(SESSION_TTL.total_seconds()),
            path="/",
            secure=True,
            httponly=True,
            samesite="lax",
        )
        return response

    @app.get("/auth/discord/login")
    async def discord_login() -> RedirectResponse:
        if not discord_enabled:
            raise HTTPException(status_code=404, detail="Discord login is not configured")
        state = secrets.token_urlsafe(24)
        response = RedirectResponse(
            discord_oauth.authorize_url(
                settings.discord_client_id, settings.discord_redirect_uri, state
            ),
            status_code=status.HTTP_303_SEE_OTHER,
        )
        response.set_cookie(
            OAUTH_STATE_COOKIE, state, max_age=600, path="/",
            secure=True, httponly=True, samesite="lax",
        )
        return response

    @app.get("/auth/discord/callback")
    async def discord_callback(
        request: Request,
        code: str | None = Query(default=None),
        state: str | None = Query(default=None),
    ) -> Response:
        if not discord_enabled:
            raise HTTPException(status_code=404, detail="Discord login is not configured")
        expected = request.cookies.get(OAUTH_STATE_COOKIE, "")
        if not code or not state or not expected or not hmac.compare_digest(
            state.encode(), expected.encode()
        ):
            response = _login_page(
                "Discord sign-in was cancelled or expired. Try again.",
                registration_enabled,
                discord_enabled,
            )
            response.status_code = status.HTTP_400_BAD_REQUEST
            response.delete_cookie(OAUTH_STATE_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
            return response
        try:
            identity = await discord_oauth.fetch_identity(
                settings.discord_client_id,
                settings.discord_client_secret,
                settings.discord_redirect_uri,
                code,
            )
        except Exception:
            logging.getLogger(__name__).exception("Discord OAuth exchange failed")
            response = _login_page(
                "Could not sign in with Discord. Try again.", registration_enabled, discord_enabled
            )
            response.status_code = status.HTTP_502_BAD_GATEWAY
            return response
        bot_guilds = {item.id for item in bot.guilds}
        is_owner = getattr(settings, "owner_user_id", None) == identity.id
        user = await accounts.login_with_discord(
            identity.id,
            identity.username,
            frozenset(identity.managed_guild_ids & bot_guilds),
            is_owner,
        )
        if user is None:
            response = _login_page("This account is disabled.", registration_enabled, discord_enabled)
            response.status_code = status.HTTP_403_FORBIDDEN
            return response
        response = await start_session(user)
        response.delete_cookie(OAUTH_STATE_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        return response

    @app.get("/register", response_class=HTMLResponse)
    async def register_form() -> Response:
        if not registration_enabled:
            raise HTTPException(status_code=404, detail="Registration is disabled")
        return _register_page(discord=discord_enabled)

    @app.post("/register")
    async def register(request: Request) -> Response:
        if not registration_enabled:
            raise HTTPException(status_code=404, detail="Registration is disabled")
        require_same_origin(request)
        client = request.client.host if request.client else "unknown"
        if register_limiter.is_limited(client):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many registrations from this address; try again later",
                headers={"Retry-After": "3600"},
            )
        form = await parse_form(request)
        password = form.get("password", "")[:256]
        error = ""
        if password != form.get("confirm", "")[:256]:
            error = "Passwords do not match."
        else:
            try:
                # Self-registered accounts are always plain users with no servers.
                user = await accounts.create_user(
                    form.get("username", "")[:64], password, role="user"
                )
            except ValueError as problem:
                error = str(problem)
        register_limiter.record_failure(client)
        if error:
            response = _register_page(error, discord_enabled)
            response.status_code = status.HTTP_400_BAD_REQUEST
            return response
        return await start_session(user)

    @app.post("/logout")
    async def logout(
        request: Request, session: Session = Depends(authenticate)
    ) -> RedirectResponse:
        require_same_origin(request)
        require_csrf(session, await parse_form(request))
        token = request.cookies.get(SESSION_COOKIE)
        if token:
            await accounts.delete_session(token)
        response = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        response.delete_cookie(
            SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="lax"
        )
        return response

    def require_admin(session: Session) -> None:
        if not session.user.is_admin:
            raise HTTPException(status_code=403, detail="Admin access required")

    @app.get("/admin/users", response_class=HTMLResponse)
    async def admin_users(session: Session = Depends(authenticate)) -> HTMLResponse:
        require_admin(session)
        names = {item.id: item.name for item in bot.guilds}
        rows = ""
        for user in await accounts.list_users():
            granted = "".join(
                "<form method='post' action='/admin/users/access' style='display:inline'>"
                "{csrf}<input type='hidden' name='user_id' value='{uid}'>"
                "<input type='hidden' name='guild_id' value='{gid}'>"
                "<input type='hidden' name='action' value='revoke'>"
                "{name} <button>remove</button></form> ".format(
                    csrf=csrf_field(session), uid=user["id"], gid=gid,
                    name=_escape(names.get(gid, gid)),
                )
                for gid in user["guild_ids"]
            )
            options = "".join(
                f"<option value='{item.id}'>{_escape(item.name)}</option>"
                for item in bot.guilds
                if item.id not in user["guild_ids"]
            )
            add = (
                "<form method='post' action='/admin/users/access' style='display:inline'>"
                "{csrf}<input type='hidden' name='user_id' value='{uid}'>"
                "<input type='hidden' name='action' value='grant'>"
                "<select name='guild_id'>{options}</select> <button>grant</button></form>"
            ).format(csrf=csrf_field(session), uid=user["id"], options=options) if options else ""
            rows += (
                "<tr><td>{name}</td><td>{role}</td><td>{granted}{add}</td></tr>"
            ).format(
                name=_escape(user["username"]),
                role=_escape(user["role"]),
                granted="all servers" if user["role"] == "admin" else (granted or "none "),
                add="" if user["role"] == "admin" else add,
            )
        return HTMLResponse(
            "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='color-scheme' "
            "content='dark'><title>Users · Sentinel</title><style>body{background:#090d15;color:#e9eef7;"
            "font:14px system-ui;margin:40px}td,th{padding:10px 14px;border-bottom:1px solid #222e3d;"
            "text-align:left}a{color:#65e6b1}select,button{font:inherit}</style></head><body>"
            "<p><a href='/dashboard'>&larr; Dashboard</a></p><h1>Users</h1><table><tr><th>User</th>"
            "<th>Role</th><th>Servers</th></tr>" + rows + "</table></body></html>",
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/admin/users/access")
    async def admin_access(
        request: Request, session: Session = Depends(authenticate)
    ) -> RedirectResponse:
        require_admin(session)
        require_same_origin(request)
        form = await parse_form(request)
        require_csrf(session, form)
        try:
            user_id, guild_id = int(form["user_id"]), int(form["guild_id"])
        except (KeyError, ValueError) as error:
            raise HTTPException(status_code=400, detail="Invalid request") from error
        if form.get("action") not in {"grant", "revoke"}:
            raise HTTPException(status_code=400, detail="Invalid action")
        if form["action"] == "grant":
            get_guild(guild_id, session)
        await accounts.set_guild_access(user_id, guild_id, form["action"] == "grant")
        return RedirectResponse("/admin/users", status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/", response_class=HTMLResponse)
    async def website() -> HTMLResponse:
        return HTMLResponse(
            """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport"
content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark">
<meta name="description" content="Sentinel is a free Discord security and moderation bot.">
<title>Sentinel · Discord security</title>
<style>
:root{color-scheme:dark;--bg:#090d15;--surface:#101722;--border:#222e3d;
--text:#e9eef7;--muted:#9aa7ba;--accent:#65e6b1;--blue:#6ea8fe}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 75% 15%,#122438 0,transparent 36%),
var(--bg);color:var(--text);font:15px system-ui,-apple-system,"Segoe UI",sans-serif}
a{color:inherit;text-decoration:none}.shell{max-width:1180px;margin:auto;padding:0 26px}
header{height:78px;border-bottom:1px solid #ffffff12}.nav{height:100%;display:flex;align-items:center;
justify-content:space-between}.brand{display:flex;gap:11px;align-items:center;font-weight:800;letter-spacing:.7px}
.mark{width:37px;height:37px;border-radius:12px;background:linear-gradient(145deg,var(--accent),#438bff);
display:grid;place-items:center;color:#07120f;font-size:20px}.nav-links{display:flex;gap:23px;align-items:center;
font-size:13px;color:var(--muted)}.nav-links a:hover{color:var(--text)}
.button{display:inline-flex;align-items:center;justify-content:center;gap:9px;padding:12px 17px;
border-radius:9px;background:var(--accent);color:#08140f;font-weight:750;transition:filter .15s,transform .15s}
.button:hover{filter:brightness(1.09);transform:translateY(-1px)}.button.secondary{background:#152231;
color:#dce7f5;border:1px solid var(--border)}.hero{padding:105px 0 79px;max-width:810px}
.eyebrow{color:var(--accent);font-size:11px;font-weight:800;letter-spacing:1.9px}
h1{font-size:clamp(43px,8vw,78px);line-height:1.02;letter-spacing:-3.8px;margin:18px 0 21px}
.hero p{font-size:18px;line-height:1.7;color:var(--muted);max-width:670px;margin:0 0 28px}
.actions{display:flex;flex-wrap:wrap;gap:12px}.section-title{font-size:24px;letter-spacing:-.6px;margin:0 0 8px}
.section-intro{color:var(--muted);line-height:1.6;margin:0 0 24px}.features{display:grid;
grid-template-columns:repeat(4,minmax(0,1fr));gap:13px;margin:0 0 80px}
.feature{border:1px solid var(--border);border-radius:13px;padding:20px;background:#101722cf;min-height:170px}
.icon{height:34px;width:34px;display:grid;place-items:center;border-radius:10px;color:var(--accent);
background:#14271f;margin-bottom:16px;font-weight:850}.feature h3{font-size:14px;margin:0 0 8px}
.feature p{font-size:12px;color:var(--muted);line-height:1.6;margin:0}
.callout{border:1px solid #2a473f;border-radius:16px;padding:28px 30px;background:linear-gradient(100deg,#11231f,#101722);
display:flex;align-items:center;justify-content:space-between;gap:20px;margin:0 0 70px}
.callout h2{margin:0 0 8px;font-size:21px}.callout p{margin:0;color:var(--muted);font-size:13px;line-height:1.5}
footer{border-top:1px solid #ffffff12;padding:22px 0 30px;color:#8592a5;font-size:12px}
footer .shell{display:flex;justify-content:space-between;gap:16px}
@media(max-width:800px){.features{grid-template-columns:repeat(2,minmax(0,1fr))}.hero{padding-top:78px}
.callout{align-items:flex-start;flex-direction:column}}
@media(max-width:520px){.shell{padding:0 18px}.nav-links{gap:12px}.nav-links .community-link{display:none}
h1{letter-spacing:-2.3px}.hero p{font-size:16px}.features{grid-template-columns:1fr;margin-bottom:55px}
.feature{min-height:0}.hero{padding:65px 0 58px}footer .shell{flex-direction:column}}
</style></head>
<body><header><div class="shell nav"><a class="brand" href="/"><span class="mark">S</span>
<span>SENTINEL</span></a><nav class="nav-links"><a class="community-link"
href="https://discord.gg/wT2kntxzqs" target="_blank" rel="noopener noreferrer">Community</a>
<a href="/dashboard">Dashboard <span aria-hidden="true">↗</span></a></nav></div></header>
<main class="shell"><section class="hero"><span class="eyebrow">FREE DISCORD SECURITY</span>
<h1>Keep your community<br>one step safer.</h1>
<p>Sentinel watches for raids, suspicious server changes, spam, and risky new accounts.
Manage your protections and log destinations from one clear control panel.</p>
<div class="actions"><a class="button" href="/dashboard">Open dashboard <span aria-hidden="true">→</span></a>
<a class="button secondary" href="https://discord.gg/wT2kntxzqs" target="_blank"
rel="noopener noreferrer">Join the Discord</a></div></section>
<section><h2 class="section-title">Protection that stays in your hands</h2>
<p class="section-intro">Choose what Sentinel runs in each connected server. Updates apply immediately.</p>
<div class="features"><article class="feature"><div class="icon">↗</div><h3>Raid-burst alerts</h3>
<p>Get notified when member joins spike. Sentinel records activity without automatically restricting joiners.</p></article>
<article class="feature"><div class="icon">◇</div><h3>Anti-nuke signals</h3>
<p>Review alerts for repeated sensitive changes. Sentinel does not roll back or rewrite server configuration.</p></article>
<article class="feature"><div class="icon">✓</div><h3>Spam protection</h3>
<p>Use Sentinel’s configured anti-spam response, with reversible timeouts and escalation limits.</p></article>
<article class="feature"><div class="icon">◷</div><h3>New-account review</h3>
<p>Optionally apply a brief timeout to suspicious new human accounts while staff review them.</p></article>
</div></section><section class="callout"><div><h2>Your server, your settings.</h2>
<p>Sign in with your account to view connected servers and update controls.</p>
</div><a class="button" href="/dashboard">Go to the dashboard <span aria-hidden="true">→</span></a></section>
</main><footer><div class="shell"><span>Sentinel · Free Discord security tools</span>
<span>Remote dashboard access should use HTTPS.</span></div></footer></body></html>"""
        )

    @app.get("/dashboard", response_class=HTMLResponse)
    async def dashboard(
        session: Session = Depends(authenticate),
        guild_id: int | None = Query(default=None),
        saved: str | None = Query(default=None),
    ) -> HTMLResponse:
        guilds = visible_guilds(session)
        selected = get_guild(guild_id, session) if guild_id is not None else None
        server_rows = "".join(
            "<a class='server-link' href='/dashboard?guild_id={guild_id}'>"
            "<span class='server-icon'>{initial}</span>"
            "<span>{name}<small>{members} members</small></span></a>".format(
                guild_id=row["guild_id"],
                initial=_escape(str(row["name"])[:1].upper()),
                name=_escape(row["name"]),
                members=row["member_count"],
            )
            for row in (guild_snapshot(guild) for guild in guilds)
        )
        system = system_snapshot()
        title = _escape(selected.name) if selected else "Your servers"
        notice = (
            '<div class="notice">Changes saved and applied.</div>'
            if saved == "1"
            else ""
        )
        protection_cards = ""
        routing_form = ""
        incident_rows = ""
        guild_summary = ""

        if selected is not None:
            for feature, (label, description) in _PROTECTION_LABELS.items():
                enabled = await bot.protection_enabled(selected.id, feature)
                state = "On" if enabled else "Off"
                protection_cards += (
                    '<article class="control-card"><div><h3>{label}</h3>'
                    '<p>{description}</p></div><form method="post" '
                    'action="/settings/protection">{csrf}<input type="hidden" name="guild_id" '
                    'value="{guild_id}"><input type="hidden" name="feature" '
                    'value="{feature}"><input type="hidden" name="enabled" '
                    'value="{next_value}"><button class="toggle {state_class}" '
                    'type="submit" aria-label="Turn {label} {next_state}">'
                    '<span></span>{state}</button></form></article>'.format(
                        csrf=csrf_field(session),
                        label=_escape(label),
                        description=_escape(description),
                        guild_id=selected.id,
                        feature=feature,
                        next_value="false" if enabled else "true",
                        state_class="enabled" if enabled else "disabled",
                        next_state="off" if enabled else "on",
                        state=state,
                    )
                )

            alert_channel_id = await database.get_alert_channel(selected.id)
            default_log_id = await database.get_log_channel(selected.id)
            category_channels = await database.get_category_log_channels(selected.id)
            alert_options = _channel_options(selected, alert_channel_id)
            default_options = _channel_options(selected, default_log_id)
            category_inputs = "".join(
                "<label>{label}<select name='category_{category}'>{options}</select></label>".format(
                    label=_escape(label),
                    category=category,
                    options=_channel_options(
                        selected, category_channels.get(category)
                    ),
                )
                for category, label in LOG_CATEGORIES
            )
            routing_form = (
                '<section class="panel"><div class="section-heading"><div>'
                '<span class="eyebrow">DESTINATIONS</span><h2>Logs & alerts</h2>'
                '</div></div><form method="post" action="/settings/channels" '
                'class="routing-form">{csrf}<input type="hidden" name="guild_id" '
                'value="{guild_id}"><div class="routing-grid">'
                '<label>Security alert channel<select name="alert_channel_id">'
                '{alert_options}</select></label><label>Default log channel'
                '<select name="log_channel_id">{default_options}</select></label>'
                '{category_inputs}</div><button class="primary" type="submit">'
                'Save destinations</button></form></section>'.format(
                    csrf=csrf_field(session),
                    guild_id=selected.id,
                    alert_options=alert_options,
                    default_options=default_options,
                    category_inputs=category_inputs,
                )
            )
            incidents = await database.recent_incidents(selected.id, 20)
            incident_rows = "".join(
                "<tr><td>{time}</td><td><span class='severity {severity_class}'>"
                "{severity}</span></td><td>{title}</td><td>{details}</td></tr>".format(
                    time=_escape(item["created_at"]),
                    severity_class=_escape(item["severity"]).lower(),
                    severity=_escape(item["severity"]),
                    title=_escape(item["title"]),
                    details=_escape(item["details"]),
                )
                for item in incidents
            )
            if not incident_rows:
                incident_rows = "<tr><td class='empty' colspan='4'>No incidents recorded for this server.</td></tr>"
            guild_summary = (
                "<div class='stats'><div class='stat'><span>MEMBERS</span><strong>{members}</strong>"
                "</div><div class='stat'><span>CHANNELS</span><strong>{channels}</strong>"
                "</div><div class='stat'><span>ROLES</span><strong>{roles}</strong></div></div>"
            ).format(
                members=selected.member_count or 0,
                channels=len(selected.channels),
                roles=len(selected.roles),
            )
        else:
            hint = (
                "Choose a connected Discord server to manage its Sentinel protections and "
                "log destinations."
                if guilds
                else "No servers are assigned to your account yet. Ask a Sentinel admin to grant you access."
            )
            protection_cards = (
                "<div class='empty-state'><div class='empty-mark'>S</div><h2>Select a server</h2>"
                f"<p>{hint}</p></div>"
            )

        incident_panel = (
            "<section class='panel'><div class='section-heading'><div>"
            "<span class='eyebrow'>SECURITY ACTIVITY</span><h2>Recent incidents</h2>"
            "</div><span class='live-label'><i></i> LIVE</span></div>"
            "<div class='table-wrap'><table><thead><tr><th>TIME (UTC)</th><th>LEVEL</th>"
            "<th>INCIDENT</th><th>DETAILS</th></tr></thead><tbody>{rows}</tbody></table>"
            "</div></section>".format(
                rows=incident_rows
                or "<tr><td class='empty' colspan='4'>Select a server to view incidents.</td></tr>"
            )
        )
        body = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport"
content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark">
<title>Sentinel · Security control center</title>
<style>
:root{color-scheme:dark;--bg:#090d15;--surface:#101722;--surface2:#151e2b;--border:#222e3d;
--text:#e9eef7;--muted:#8793a6;--accent:#65e6b1;--blue:#6ea8fe;--red:#ff6b78}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px
Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}a{color:inherit;text-decoration:none}
.layout{min-height:100vh;display:grid;grid-template-columns:252px 1fr}.sidebar{padding:24px 16px;
border-right:1px solid var(--border);background:#0c121c}.brand{display:flex;align-items:center;
gap:12px;padding:3px 8px 26px}.brand-mark{width:37px;height:37px;border-radius:12px;
display:grid;place-items:center;background:linear-gradient(145deg,#65e6b1,#438bff);color:#07120f;
font-size:20px;font-weight:900}.brand strong{display:block;font-size:16px;letter-spacing:.3px}
.brand small,.server-link small{display:block;color:var(--muted);font-size:11px;margin-top:3px}
.eyebrow{font-size:10px;font-weight:750;letter-spacing:1.6px;color:#8291a7}.sidebar-label{padding:10px 9px;
margin:7px 0;color:#77869b;font-size:10px;letter-spacing:1.3px;font-weight:700}
.server-link{display:flex;align-items:center;gap:11px;padding:10px;border-radius:10px;margin:2px 0;
color:#dfe7f3}.server-link:hover{background:#172231}.server-icon{flex:0 0 34px;height:34px;
display:grid;place-items:center;border-radius:10px;background:#1a2938;color:var(--accent);font-weight:750}
.side-bottom{margin-top:30px;padding:15px 10px;border-top:1px solid var(--border);color:var(--muted);
font-size:12px;line-height:1.6}.community{color:var(--accent);font-weight:650}
main{min-width:0;padding:34px clamp(18px,4vw,58px) 55px;max-width:1500px;width:100%;margin:auto}
.topline{display:flex;justify-content:space-between;align-items:center;gap:20px;margin-bottom:32px}
.crumb{color:var(--muted);font-size:12px}.crumb b{color:#dbe5f2;font-weight:600}
.operator{border:1px solid var(--border);border-radius:999px;padding:8px 12px;color:#afbbcc;font-size:12px}
.operator i,.live-label i{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--accent);
margin-right:7px;box-shadow:0 0 12px #65e6b177}.hero{display:flex;justify-content:space-between;
align-items:flex-end;gap:18px;margin-bottom:24px}.hero h1{font-size:clamp(25px,3vw,34px);letter-spacing:-.8px;
margin:7px 0}.hero p,.control-card p{color:var(--muted);margin:7px 0 0;line-height:1.5}
.stats{display:flex;gap:10px}.stat{padding:12px 16px;border:1px solid var(--border);border-radius:11px;
background:var(--surface);min-width:90px}.stat span{font-size:9px;color:var(--muted);letter-spacing:1px}
.stat strong{display:block;font-size:18px;margin-top:5px}.system-row{display:flex;flex-wrap:wrap;gap:9px;
margin:0 0 24px}.system-chip{padding:9px 12px;border:1px solid var(--border);background:var(--surface);
border-radius:9px;color:#aab7ca;font-size:12px}.system-chip b{color:#eef3fa;margin-left:4px}
.panel{border:1px solid var(--border);background:var(--surface);border-radius:14px;margin:18px 0;
overflow:hidden}.section-heading{display:flex;align-items:center;justify-content:space-between;padding:19px 21px;
border-bottom:1px solid var(--border)}h2{font-size:17px;margin:5px 0 0}.live-label{font-size:10px;
color:var(--accent);font-weight:750;letter-spacing:1px}.protection-grid{display:grid;
grid-template-columns:repeat(2,minmax(0,1fr));gap:11px}.control-card{border:1px solid var(--border);
background:var(--surface);border-radius:12px;padding:17px;display:flex;align-items:center;
justify-content:space-between;gap:15px;min-height:105px}.control-card h3{margin:0;font-size:14px}
.control-card p{font-size:12px;max-width:350px}.toggle{border:1px solid var(--border);border-radius:999px;
padding:7px 11px;background:#1c2633;color:#98a6b8;min-width:80px;cursor:pointer;font:650 12px system-ui}
.toggle span{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:6px;background:#748094}
.toggle.enabled{color:var(--accent);border-color:#2b574b;background:#12271f}
.toggle.enabled span{background:var(--accent);box-shadow:0 0 8px #65e6b177}
.toggle:hover,.primary:hover{filter:brightness(1.12)}.routing-form{padding:19px 21px}
.routing-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:15px}
label{display:flex;flex-direction:column;gap:7px;color:#aab6c8;font-size:12px}
select{width:100%;background:#0c131d;color:#e5edf8;border:1px solid var(--border);border-radius:8px;
padding:10px;font:inherit}.primary{margin-top:18px;background:var(--accent);border:0;border-radius:8px;
padding:10px 14px;color:#08140f;font-weight:750;cursor:pointer}
.table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;font-size:12px}th,td{text-align:left;
padding:13px 15px;border-bottom:1px solid var(--border);vertical-align:top}th{font-size:9px;
letter-spacing:1px;color:#8390a3;font-weight:750}td{color:#bec9d8;line-height:1.5}
.severity{display:inline-block;padding:3px 7px;border-radius:20px;background:#1a2937;color:#9eb8d9;
font-size:10px;text-transform:uppercase}.severity.high,.severity.critical{background:#351e28;color:#ff8792}
.empty{padding:25px;text-align:center;color:var(--muted)}.notice{margin:0 0 20px;padding:12px 14px;
border:1px solid #285345;background:#12251f;border-radius:9px;color:var(--accent)}
.empty-state{min-height:250px;display:grid;align-content:center;justify-items:center;text-align:center;
padding:28px;color:var(--muted)}.empty-state h2{color:var(--text)}.empty-state p{max-width:440px;line-height:1.6}
.empty-mark{height:48px;width:48px;border-radius:15px;display:grid;place-items:center;
background:#14251f;color:var(--accent);font-size:22px;font-weight:800}
.footer{margin-top:26px;color:#78869a;font-size:11px;line-height:1.6}
@media(max-width:850px){.layout{grid-template-columns:1fr}.sidebar{border-right:0;border-bottom:1px solid var(--border);
padding:12px 16px}.brand{padding-bottom:10px}.sidebar-label,.side-bottom{display:none}.server-list{display:flex;
gap:5px;overflow:auto}.server-link{flex:0 0 auto;padding:7px}.server-link small{display:none}.server-icon{
flex-basis:30px;height:30px}.topline{margin:16px 0 25px}.hero{align-items:flex-start;flex-direction:column}}
@media(max-width:600px){main{padding-top:15px}.protection-grid,.routing-grid{grid-template-columns:1fr}
.control-card{padding:14px}.stats{width:100%}.stat{flex:1;min-width:0;padding:10px}.section-heading{padding:16px}
.routing-form{padding:16px}.operator{font-size:10px}.system-row{gap:6px}.system-chip{font-size:11px}}
</style></head>
<body><div class="layout"><aside class="sidebar"><a class="brand" href="/">
<span class="brand-mark">S</span><span><strong>SENTINEL</strong><small>Security control center</small></span>
</a><div class="sidebar-label">CONNECTED SERVERS</div><nav class="server-list">@@server_rows@@</nav>
<div class="side-bottom"><a class="community" href="https://discord.gg/wT2kntxzqs"
target="_blank" rel="noopener noreferrer">Join the community ↗</a><br>Sentinel free control panel</div>
@@system_placeholder@@</main></div></body></html>"""
        body = body.replace(
            "@@system_placeholder@@",
            """<div class="topline"><div class="crumb">Control center <span> / </span><b>@@title@@</b></div>
<div class="operator"><i></i>@@username@@ · @@admin_link@@
<form method="post" action="/logout" style="display:inline">@@csrf@@<button type="submit"
style="background:none;border:0;color:inherit;cursor:pointer;font:inherit;text-decoration:underline">Sign out</button></form></div></div>@@notice@@
<div class="hero"><div><span class="eyebrow">SERVER OVERVIEW</span><h1>@@title@@</h1>
<p>Monitor activity and configure Sentinel protections for this server.</p></div>@@guild_summary@@</div>
<div class="system-row"><div class="system-chip">Host CPU <b>@@cpu@@%</b></div>
<div class="system-chip">Memory <b>@@memory@@%</b></div><div class="system-chip">Disk <b>@@disk@@%</b></div></div>
<section><div class="section-heading" style="padding-left:0;padding-right:0;border:0">
<div><span class="eyebrow">PROTECTION CONTROLS</span><h2>Automatic systems</h2></div>
<span class="live-label"><i></i> LIVE SETTINGS</span></div><div class="protection-grid">@@protection_cards@@</div>
</section>@@routing_form@@@@incident_panel@@<p class="footer">Changes apply to this server and are saved persistently.
Protection actions follow Sentinel's configured policy and Discord permissions. Keep dashboard credentials
private and serve the panel over HTTPS when accessed remotely. Host status: connected to @@connected@@ server(s).</p>""",
        )
        replacements = {
            "username": _escape(session.user.username),
            "admin_link": '<a href="/admin/users">Manage users</a> · ' if session.user.is_admin else "",
            "csrf": csrf_field(session),
            "server_rows": server_rows,
            "title": title,
            "notice": notice,
            "guild_summary": guild_summary,
            "cpu": str(system["cpu_percent"]),
            "memory": str(system["memory_percent"]),
            "disk": str(system["disk_percent"]),
            "protection_cards": protection_cards,
            "routing_form": routing_form,
            "incident_panel": incident_panel,
            "connected": str(len(guilds)),
        }
        for key, value in replacements.items():
            body = body.replace(f"@@{key}@@", value)
        return HTMLResponse(body)

    @app.post("/settings/protection")
    async def update_protection(
        request: Request, session: Session = Depends(authenticate)
    ) -> RedirectResponse:
        require_same_origin(request)
        form = await parse_form(request)
        require_csrf(session, form)
        try:
            guild_id = int(form["guild_id"])
        except (KeyError, ValueError) as error:
            raise HTTPException(status_code=400, detail="Invalid server selection") from error
        get_guild(guild_id, session)
        feature = form.get("feature", "")
        if feature not in _PROTECTION_LABELS:
            raise HTTPException(status_code=400, detail="Unknown protection feature")
        raw_enabled = form.get("enabled")
        if raw_enabled not in {"true", "false"}:
            raise HTTPException(status_code=400, detail="Invalid protection state")
        await bot.set_protection_enabled(guild_id, feature, raw_enabled == "true")
        return RedirectResponse(
            f"/dashboard?guild_id={guild_id}&saved=1",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @app.post("/settings/channels")
    async def update_channels(
        request: Request, session: Session = Depends(authenticate)
    ) -> RedirectResponse:
        require_same_origin(request)
        form = await parse_form(request)
        require_csrf(session, form)
        try:
            guild_id = int(form["guild_id"])
        except (KeyError, ValueError) as error:
            raise HTTPException(status_code=400, detail="Invalid server selection") from error
        guild = get_guild(guild_id, session)

        def channel_id_for(field: str) -> int | None:
            value = form.get(field, "")
            if not value:
                return None
            try:
                channel_id = int(value)
            except ValueError as error:
                raise HTTPException(
                    status_code=400, detail=f"Invalid channel for {field}"
                ) from error
            channel = guild.get_channel(channel_id)
            if not isinstance(channel, discord.TextChannel):
                raise HTTPException(
                    status_code=400,
                    detail=f"Select a text channel belonging to {guild.name}",
                )
            return channel_id

        alert_channel_id = channel_id_for("alert_channel_id")
        log_channel_id = channel_id_for("log_channel_id")
        category_channels: dict[str, int | None] = {}
        for category, _ in LOG_CATEGORIES:
            category_channels[category] = channel_id_for(f"category_{category}")
        await database.set_channel_routing(
            guild_id, alert_channel_id, log_channel_id, category_channels
        )
        return RedirectResponse(
            f"/dashboard?guild_id={guild_id}&saved=1",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    return app


@asynccontextmanager
async def serve_dashboard(
    bot: DashboardBot,
    database: Database,
    settings: Settings,
    accounts: AccountStore | None,
) -> AsyncIterator[None]:
    if not settings.dashboard_enabled or accounts is None:
        yield
        return

    server = uvicorn.Server(
        uvicorn.Config(
            create_dashboard_app(bot, database, settings, accounts),
            host=settings.dashboard_host,
            port=settings.dashboard_port,
            log_level="warning",
            access_log=False,
        )
    )
    task = asyncio.create_task(server.serve(), name="sentinel-dashboard")
    try:
        while not server.started and not task.done():
            await asyncio.sleep(0.1)
        if task.done():
            await task
        yield
    finally:
        server.should_exit = True
        await task
