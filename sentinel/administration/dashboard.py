from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import json
import logging
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from contextlib import asynccontextmanager
from typing import AsyncIterator, Protocol
from urllib.parse import parse_qs, urlsplit

import discord
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response

from config import Settings
from sentinel.accounts import discord_oauth
from sentinel.accounts.store import (
    SESSION_TTL,
    AccountStore,
    DiscordAccountConflict,
    Session,
    User,
)
from sentinel.administration import pages
from sentinel.administration.portal import Deps, register_portal
from sentinel.database.manager import Database
from sentinel.intelligence.dashboard import register_intel
from sentinel.logging.categories import LOG_CATEGORIES
from sentinel.integrations.setup_commands import delete_legacy_channel, validate_log_destination
from sentinel.monitoring.system import system_snapshot
from sentinel.security.auth import DashboardLoginLimiter
from sentinel.security.authz import Authorizer, get_authorizer
from sentinel.staff import rbac
from sentinel.staff.store import StaffStore, derive_pepper

STATIC_DIRECTORY = Path(__file__).parent / "static"
SESSION_COOKIE = "__Host-sentinel_session"
OAUTH_STATE_COOKIE = "__Host-sentinel_oauth_state"
OAUTH_LINK_COOKIE = "__Host-sentinel_oauth_link"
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


def _icon_url(guild: object) -> str | None:
    icon = getattr(guild, "icon", None)
    try:
        return str(icon.replace(size=128, format="png").url) if icon else None
    except Exception:
        return None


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


_AUTH_STYLE = """:root{color-scheme:dark;--bg:#08090b;--panel:#101216;--panel2:#15181d;--line:rgba(255,255,255,.09);--muted:#9298a3;--text:#f4f1e9;--gold:#d7bb7f;--gold2:#f0d99f}
*{box-sizing:border-box}
html{min-height:100%;background:var(--bg)}
body{position:relative;isolation:isolate;margin:0;min-height:100vh;display:grid;place-items:center;padding:38px 22px;
background:radial-gradient(ellipse at 16% 15%,rgba(175,132,58,.13),transparent 34%),radial-gradient(ellipse at 88% 82%,rgba(175,132,58,.09),transparent 32%),#08090b;
color:var(--text);font:15px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
body:before{position:fixed;inset:0;z-index:-1;content:"";pointer-events:none;opacity:.22;background-image:linear-gradient(rgba(215,187,127,.045) 1px,transparent 1px),linear-gradient(90deg,rgba(215,187,127,.045) 1px,transparent 1px);background-size:58px 58px;mask-image:linear-gradient(to bottom,black,transparent 85%)}
.auth-shell{width:min(100%,980px);min-height:610px;display:grid;grid-template-columns:1.02fr .98fr;overflow:hidden;border:1px solid rgba(215,187,127,.19);border-radius:24px;background:rgba(13,15,18,.91);box-shadow:0 32px 100px rgba(0,0,0,.55),0 0 80px rgba(177,132,57,.07);backdrop-filter:blur(22px)}
.auth-story{position:relative;display:flex;flex-direction:column;justify-content:space-between;min-height:610px;padding:42px 44px;overflow:hidden;border-right:1px solid var(--line);background:radial-gradient(ellipse at 48% 48%,rgba(185,143,69,.16),transparent 52%),linear-gradient(145deg,rgba(24,24,22,.98),rgba(12,14,17,.98))}
.auth-story:after{position:absolute;inset:0;content:"";pointer-events:none;background:linear-gradient(135deg,transparent 45%,rgba(215,187,127,.035))}
.brand{position:relative;z-index:1;display:flex;align-items:center;gap:12px;color:var(--text);font-size:17px;font-weight:750;letter-spacing:.02em}
.brand img{width:43px;height:43px;object-fit:cover;border:1px solid rgba(215,187,127,.35);border-radius:13px;box-shadow:0 0 28px rgba(215,187,127,.14)}
.story-copy{position:relative;z-index:1;max-width:390px;margin:50px 0}
.eyebrow{display:inline-flex;align-items:center;gap:9px;margin-bottom:19px;color:var(--gold);font-size:10px;font-weight:800;letter-spacing:.2em;text-transform:uppercase}
.eyebrow:before{width:22px;height:1px;background:var(--gold);content:""}
.story-copy h2{margin:0 0 18px;font-size:clamp(35px,4.5vw,52px);line-height:1.04;letter-spacing:-.065em;font-weight:760}
.story-copy h2 span{color:var(--gold)}
.story-copy p{max-width:39ch;margin:0;color:#a6a9ad;font-size:14px;line-height:1.85}
.story-points{display:grid;gap:13px;margin-top:30px}
.story-point{display:flex;align-items:center;gap:11px;color:#d0cec7;font-size:12px}
.point-mark{display:grid;width:25px;height:25px;place-items:center;border:1px solid rgba(215,187,127,.23);border-radius:8px;background:rgba(215,187,127,.07);color:var(--gold);font-size:12px}
.story-foot{position:relative;z-index:1;color:#737983;font-size:10px;letter-spacing:.08em;text-transform:uppercase}
.auth-side{display:flex;align-items:center;justify-content:center;padding:54px 48px;background:linear-gradient(160deg,rgba(18,20,24,.72),rgba(12,14,17,.96))}
form{width:100%;max-width:365px;margin:0;padding:0;border:0;background:none}
.form-kicker{margin:0 0 9px;color:var(--gold);font-size:10px;font-weight:800;letter-spacing:.18em;text-transform:uppercase}
h1{margin:0 0 9px;color:var(--text);font-size:30px;font-weight:750;letter-spacing:-.055em;line-height:1.15}
.form-intro{margin:0 0 29px;color:var(--muted);font-size:13px;line-height:1.7}
.error{margin:0 0 18px;padding:11px 13px;border:1px solid rgba(255,112,124,.25);border-radius:10px;background:rgba(255,92,106,.08);color:#ff9ba4;font-size:12px}
label{display:flex;flex-direction:column;gap:8px;margin:0 0 18px;color:#d0d1d2;font-size:12px;font-weight:650;letter-spacing:.01em}
input{width:100%;min-width:0;padding:13px 14px;border:1px solid rgba(255,255,255,.11);border-radius:10px;outline:none;background:#0b0d10;color:var(--text);font:inherit;font-size:14px;transition:border-color .18s,box-shadow .18s,background .18s}
input::placeholder{color:#5e646e}
input:focus{border-color:rgba(215,187,127,.72);background:#0e1013;box-shadow:0 0 0 3px rgba(215,187,127,.1)}
.password-wrap{position:relative;display:block}
.password-wrap input{padding-right:52px}
.password-toggle{position:absolute;top:50%;right:8px;transform:translateY(-50%);width:36px;height:34px;display:grid;place-items:center;border:1px solid transparent;border-radius:7px;background:transparent;color:#858b95;cursor:pointer}
.password-toggle:hover{border-color:var(--line);background:rgba(255,255,255,.04);color:var(--gold)}
button[type=submit]{width:100%;min-height:48px;margin-top:5px;border:1px solid rgba(255,230,178,.45);border-radius:10px;background:linear-gradient(120deg,#f0d99f,#c6a45e);box-shadow:0 10px 28px rgba(180,135,57,.17);color:#171108;font-family:inherit;font-size:13px;font-weight:750;letter-spacing:.02em;cursor:pointer;transition:transform .18s,filter .18s,box-shadow .18s}
button[type=submit]:hover{transform:translateY(-2px);filter:brightness(1.06);box-shadow:0 14px 34px rgba(180,135,57,.24)}
button:focus-visible,a:focus-visible{outline:2px solid var(--gold2);outline-offset:3px}
.alt{margin:23px 0 0;text-align:center;color:#9298a3;font-size:12px}
.alt a,.legal-links a{color:var(--gold2);font-weight:650;text-decoration:none;text-underline-offset:4px}
.alt a:hover,.legal-links a:hover{text-decoration:underline}
.discord{display:flex;min-height:47px;align-items:center;justify-content:center;gap:10px;margin:0 0 18px;padding:11px 14px;border:1px solid rgba(120,132,255,.35);border-radius:10px;background:linear-gradient(110deg,rgba(88,101,242,.19),rgba(88,101,242,.08));color:#e5e7ff;font-size:13px;font-weight:700;text-decoration:none;transition:background .18s,border-color .18s}
.discord:hover{border-color:rgba(140,150,255,.7);background:rgba(88,101,242,.22)}
.discord:before{content:"";width:17px;height:17px;border-radius:5px;background:#5865f2;box-shadow:inset 0 0 0 4px #5865f2}
.alt:has(+.legal-links){margin-top:16px}
.legal-links{display:flex;justify-content:center;gap:17px;margin-top:27px;color:#6f7580;font-size:10px}
.secure-note{display:flex;align-items:center;justify-content:center;gap:7px;margin-top:26px;color:#747b85;font-size:10px}
.secure-note span{color:#8fc6a1}
@media(max-width:760px){body{padding:18px 13px}.auth-shell{max-width:470px;min-height:0;grid-template-columns:1fr;border-radius:19px}.auth-story{min-height:0;padding:24px 25px 20px;border-right:0;border-bottom:1px solid var(--line)}.story-copy{margin:30px 0 20px}.story-copy h2{max-width:12ch;font-size:35px}.story-copy p{font-size:12px}.story-points{grid-template-columns:1fr 1fr;gap:10px;margin-top:19px}.story-point{font-size:10px}.story-foot{display:none}.auth-side{padding:35px 25px 38px}}
@media(max-width:390px){.story-points{grid-template-columns:1fr}.auth-side{padding:30px 20px}.story-copy h2{font-size:31px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{scroll-behavior:auto!important;transition-duration:.01ms!important;animation-duration:.01ms!important}}
"""


_PASSWORD_TOGGLE_SCRIPT = "<script>\ndocument.querySelectorAll('input[type=\"password\"]').forEach(function(input){\n  var wrap=document.createElement('span');wrap.className='password-wrap';\n  input.parentNode.insertBefore(wrap,input);wrap.appendChild(input);\n  var toggle=document.createElement('button');toggle.type='button';toggle.className='password-toggle';\n  toggle.setAttribute('aria-label','Show password');toggle.setAttribute('aria-pressed','false');\n  toggle.innerHTML='<svg width=\"17\" height=\"17\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.7\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/></svg>';\n  toggle.addEventListener('click',function(){var visible=input.type==='password';input.type=visible?'text':'password';toggle.setAttribute('aria-label',visible?'Hide password':'Show password');toggle.setAttribute('aria-pressed',String(visible));});\n  wrap.appendChild(toggle);\n});\n</script>"


def _auth_page(
    title: str, action: str, fields: str, button: str, alt: str, error: str = "", discord: bool = False
) -> HTMLResponse:
    notice = f'<p class="error" role="alert">{_escape(error)}</p>' if error else ""
    return HTMLResponse(
        f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport"
content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark">
<meta name="theme-color" content="#08090b"><title>{title} · Sentinel</title>
<link rel="icon" href="/static/favicon.png"><style>{_AUTH_STYLE}</style></head><body>
<main class="auth-shell">
<section class="auth-story" aria-label="Sentinel security">
<a class="brand" href="/" aria-label="Sentinel home"><img src="/static/logo.png" alt="">SENTINEL</a>
<div class="story-copy">
<div class="eyebrow">Community security platform</div>
<h2>Stay ahead.<br><span>Stay protected.</span></h2>
<p>Security insights and practical controls for the communities you protect. Your dashboard, your oversight, your call.</p>
<div class="story-points">
<div class="story-point"><span class="point-mark">✓</span>Real-time security signals</div>
<div class="story-point"><span class="point-mark">✓</span>Centralized oversight</div>
<div class="story-point"><span class="point-mark">✓</span>Staff-focused controls</div>
<div class="story-point"><span class="point-mark">✓</span>Protected account access</div>
</div>
</div>
<div class="story-foot">SENTINEL SECURITY SYSTEMS · EST. 2026</div>
</section>
<section class="auth-side">
<div class="auth-content">
<form method="post" action="{action}">
<p class="form-kicker">Secure access</p><h1>{title}</h1>
<p class="form-intro">Enter your account details to continue to your Sentinel workspace.</p>
{notice}{_DISCORD_BUTTON if discord else ''}{fields}
<button type="submit">{button}</button><p class="alt">{alt}</p>
<div class="secure-note"><span>●</span> Secure, encrypted account session</div>
<div class="legal-links"><a href="https://leoandkia.github.io/Sentinel/privacy.html">Privacy</a><a href="https://leoandkia.github.io/Sentinel/terms.html">Terms</a><a href="https://discord.gg/wT2kntxzqs" target="_blank" rel="noopener noreferrer">Support</a></div>
</form>
</div>
</section>
</main>
{_PASSWORD_TOGGLE_SCRIPT}</body></html>""",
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
    legacy_confirmations: dict[str, tuple[int, int, int, float]] = {}
    login_limiter = DashboardLoginLimiter()
    register_limiter = DashboardLoginLimiter(maximum_attempts=5, window_seconds=3600)
    registration_enabled = getattr(settings, "registration_enabled", True)
    discord_enabled = bool(
        getattr(settings, "discord_client_id", "")
        and getattr(settings, "discord_client_secret", "")
        and getattr(settings, "discord_redirect_uri", "")
    )

    authz = getattr(bot, "authz", None) or get_authorizer() or Authorizer.from_settings(
        settings, database, lambda: list(getattr(bot, "guilds", []))
    )

    async def authenticate(request: Request) -> Session:
        token = request.cookies.get(SESSION_COOKIE)
        session = await accounts.get_session(token) if token else None
        if session is not None:
            session = await authz.elevate_session(session)
        if session is None:
            raise HTTPException(
                status_code=status.HTTP_303_SEE_OTHER,
                detail="Authentication required",
                headers={"Location": "/login"},
            )
        return session

    staff = getattr(accounts, "staff", None)
    if staff is None and hasattr(accounts, "pool"):
        staff = StaffStore(accounts.pool, derive_pepper(settings))
        accounts.staff = staff

    if staff is not None:
        authz.attach_staff(staff)

    async def optional_session(request: Request) -> Session | None:
        token = request.cookies.get(SESSION_COOKIE)
        session = await accounts.get_session(token) if token else None
        return await authz.elevate_session(session) if session is not None else None

    async def authenticate_active(request: Request) -> Session:
        """Like authenticate, but refuses staff accounts locked pending a security review."""
        session = await authenticate(request)
        if staff is not None:
            profile = await authz.sync_profile(staff, session.user)
            if profile and profile["status"] != "active":
                raise HTTPException(
                    status_code=403,
                    detail="This staff account is locked pending a security review by ownership.",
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

    def clear_oauth_cookies(response: Response) -> Response:
        for cookie in (OAUTH_STATE_COOKIE, OAUTH_LINK_COOKIE):
            response.delete_cookie(
                cookie, path="/", secure=True, httponly=True, samesite="lax"
            )
        return response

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

    if staff is not None:

        async def notify_discord(incident: dict, discord_ids: list[int]) -> None:
            fetch = getattr(bot, "fetch_user", None)
            if fetch is None:
                return
            for discord_id in discord_ids:
                try:
                    user = await fetch(discord_id)
                    await user.send(
                        f"**Sentinel security incident #{incident['id']} ({incident['severity']})**\n"
                        f"Staff member: {incident['user']}\nAction: {incident['action']}\n"
                        f"Why: {incident['reason']}\nReview it in the Security Center on the website."
                    )
                except Exception:
                    logging.getLogger(__name__).warning("Could not DM incident to %s", discord_id)

        staff.notifier = notify_discord
        register_portal(
            app,
            Deps(
                bot=bot, settings=settings, accounts=accounts, staff=staff, authz=authz,
                authenticate_session=optional_session, parse_form=parse_form,
                require_same_origin=require_same_origin, require_csrf=require_csrf,
            ),
        )

    register_intel(
        app,
        bot=bot,
        settings=settings,
        staff=staff,
        authz=authz,
        authenticate=authenticate_active,
        parse_form=parse_form,
        require_same_origin=require_same_origin,
        require_csrf=require_csrf,
    )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    started_at = time.monotonic()
    public_cache: dict[str, object] = {"at": 0.0, "body": None}

    @app.get("/api/public-stats")
    async def public_stats() -> Response:
        """Aggregate, non-identifying live stats for the public website.

        Deliberately omits server counts and any per-server data.
        """
        now = time.monotonic()
        if public_cache["body"] is None or now - float(public_cache["at"]) > 15:
            totals = {"events": 0, "alerts": 0}
            try:
                since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
                totals = await database.public_activity_totals(since)
            except Exception:  # stats must never break the page
                logging.getLogger(__name__).warning("public stats unavailable", exc_info=True)
            latency = getattr(bot, "latency", None)
            online = isinstance(latency, (int, float)) and latency == latency
            public_cache["body"] = json.dumps({
                "status": "operational" if online else "degraded",
                "latency_ms": round(latency * 1000) if online else None,
                "uptime_seconds": int(now - started_at),
                "events_24h": totals["events"],
                "alerts_24h": totals["alerts"],
            })
            public_cache["at"] = now
        return Response(
            str(public_cache["body"]),
            media_type="application/json",
            headers={
                "Access-Control-Allow-Origin": "*",
                "Cache-Control": "public, max-age=15",
            },
        )

    @app.get("/static/{name}")
    async def static_file(name: str) -> FileResponse:
        if name not in {"logo.png", "favicon.png"}:
            raise HTTPException(status_code=404)
        return FileResponse(
            STATIC_DIRECTORY / name,
            media_type="image/png",
            headers={"Cache-Control": "public, max-age=86400"},
        )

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
        response.delete_cookie(
            OAUTH_LINK_COOKIE, path="/", secure=True, httponly=True, samesite="lax"
        )
        return response

    @app.get("/account", response_class=HTMLResponse)
    async def account_page(
        session: Session = Depends(authenticate),
        status_message: str | None = Query(default=None, alias="status"),
        error: str | None = Query(default=None),
    ) -> HTMLResponse:
        page = pages.Page(
            username=session.user.username,
            csrf=session.csrf_token,
            is_admin=session.user.is_admin,
            system=system_snapshot(),
            connected=len(visible_guilds(session)),
        )
        messages = {
            "discord_linked": ("Discord is now linked to this Sentinel account.", False),
            "discord_link_expired": ("Discord linking expired. Please start again.", True),
            "discord_link_failed": ("Discord could not be verified. Please try again.", True),
            "discord_already_linked": (
                "That Discord identity is already linked to another Sentinel account. "
                "For safety, password-protected accounts cannot be merged.",
                True,
            ),
        }
        message, is_error = messages.get(
            error or status_message or "", ("", False)
        )
        body = pages.account(
            page,
            discord_enabled,
            session.user.discord_id,
            session.user.discord_username,
            message,
            is_error,
        )
        return HTMLResponse(
            pages.shell(page, "Account", body, "account"),
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/account/discord/link")
    async def discord_link(
        request: Request, session: Session = Depends(authenticate)
    ) -> RedirectResponse:
        if not discord_enabled:
            raise HTTPException(status_code=404, detail="Discord login is not configured")
        require_same_origin(request)
        form = await parse_form(request)
        require_csrf(session, form)
        session_token = request.cookies.get(SESSION_COOKIE, "")
        if not session_token:
            raise HTTPException(status_code=401, detail="Authentication required")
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
        link_proof = hmac.new(
            session_token.encode(), state.encode(), hashlib.sha256
        ).hexdigest()
        response.set_cookie(
            OAUTH_LINK_COOKIE, link_proof, max_age=600, path="/",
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
        link_proof = request.cookies.get(OAUTH_LINK_COOKIE)
        if not code or not state or not expected or not hmac.compare_digest(
            state.encode(), expected.encode()
        ):
            if link_proof is not None:
                return clear_oauth_cookies(
                    RedirectResponse(
                        "/account?error=discord_link_expired",
                        status_code=status.HTTP_303_SEE_OTHER,
                    )
                )
            response = _login_page(
                "Discord sign-in was cancelled or expired. Try again.",
                registration_enabled,
                discord_enabled,
            )
            response.status_code = status.HTTP_400_BAD_REQUEST
            return clear_oauth_cookies(response)

        link_session: Session | None = None
        if link_proof is not None:
            session_token = request.cookies.get(SESSION_COOKIE, "")
            expected_proof = (
                hmac.new(session_token.encode(), state.encode(), hashlib.sha256).hexdigest()
                if session_token
                else ""
            )
            if not session_token or not hmac.compare_digest(
                link_proof.encode(), expected_proof.encode()
            ):
                return clear_oauth_cookies(
                    RedirectResponse(
                        "/account?error=discord_link_expired",
                        status_code=status.HTTP_303_SEE_OTHER,
                    )
                )
            link_session = await accounts.get_session(session_token)
            if link_session is None:
                return clear_oauth_cookies(
                    RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
                )
        try:
            identity = await discord_oauth.fetch_identity(
                settings.discord_client_id,
                settings.discord_client_secret,
                settings.discord_redirect_uri,
                code,
            )
        except Exception:
            logging.getLogger(__name__).exception("Discord OAuth exchange failed")
            if link_session is not None:
                return clear_oauth_cookies(
                    RedirectResponse(
                        "/account?error=discord_link_failed",
                        status_code=status.HTTP_303_SEE_OTHER,
                    )
                )
            response = _login_page(
                "Could not sign in with Discord. Try again.", registration_enabled, discord_enabled
            )
            response.status_code = status.HTTP_502_BAD_GATEWAY
            return clear_oauth_cookies(response)
        bot_guilds = {item.id for item in bot.guilds}
        is_owner = identity.id in authz.owner_ids
        guild_ids = frozenset(identity.managed_guild_ids & bot_guilds)
        if link_session is not None:
            try:
                linked = await accounts.link_discord(
                    link_session.user.id,
                    identity.id,
                    identity.username,
                    guild_ids,
                    is_owner,
                )
            except DiscordAccountConflict:
                return clear_oauth_cookies(
                    RedirectResponse(
                        "/account?error=discord_already_linked",
                        status_code=status.HTTP_303_SEE_OTHER,
                    )
                )
            if linked is None:
                return clear_oauth_cookies(
                    RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
                )
            return clear_oauth_cookies(
                RedirectResponse(
                    "/account?status=discord_linked",
                    status_code=status.HTTP_303_SEE_OTHER,
                )
            )
        user = await accounts.login_with_discord(
            identity.id,
            identity.username,
            guild_ids,
            is_owner,
        )
        if user is None:
            response = _login_page("This account is disabled.", registration_enabled, discord_enabled)
            response.status_code = status.HTTP_403_FORBIDDEN
            return clear_oauth_cookies(response)
        response = await start_session(user)
        return clear_oauth_cookies(response)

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
    async def admin_users(session: Session = Depends(authenticate_active)) -> HTMLResponse:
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
            "content='dark'><title>Users · Sentinel</title><style>body{background:#080706;color:#f4efe6;"
            "font:14px system-ui;margin:40px}td,th{padding:10px 14px;border-bottom:1px solid #3a3020;"
            "text-align:left}a{color:#e8b84a}select,button{font:inherit}</style></head><body>"
            "<p><a href='/dashboard'>&larr; Dashboard</a></p><h1>Users</h1><table><tr><th>User</th>"
            "<th>Role</th><th>Servers</th></tr>" + rows + "</table></body></html>",
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/admin/users/access")
    async def admin_access(
        request: Request, session: Session = Depends(authenticate_active)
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
<link rel="icon" href="/static/favicon.png"><meta name="description" content="Sentinel is a free Discord security and moderation bot.">
<title>Sentinel · Discord security</title>
<style>
:root{color-scheme:dark;--bg:#080706;--surface:#100e0b;--border:#3a3020;
--text:#f4efe6;--muted:#a39a88;--accent:#e8b84a;--blue:#c8923a}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 75% 15%,#2a2110 0,transparent 36%),
var(--bg);color:var(--text);font:15px system-ui,-apple-system,"Segoe UI",sans-serif}
a{color:inherit;text-decoration:none}.shell{max-width:1180px;margin:auto;padding:0 26px}
header{height:78px;border-bottom:1px solid #ffffff12}.nav{height:100%;display:flex;align-items:center;
justify-content:space-between}.brand{display:flex;gap:11px;align-items:center;font-weight:800;letter-spacing:.7px}
.mark{width:37px;height:37px;border-radius:12px;object-fit:cover}.nav-links{display:flex;gap:23px;align-items:center;
font-size:13px;color:var(--muted)}.nav-links a:hover{color:var(--text)}
.button{display:inline-flex;align-items:center;justify-content:center;gap:9px;padding:12px 17px;
border-radius:9px;background:var(--accent);color:#140e03;font-weight:750;transition:filter .15s,transform .15s}
.button:hover{filter:brightness(1.09);transform:translateY(-1px)}.button.secondary{background:#1f1a13;
color:#f4efe6;border:1px solid var(--border)}.hero{padding:105px 0 79px;max-width:810px}
.eyebrow{color:var(--accent);font-size:11px;font-weight:800;letter-spacing:1.9px}
h1{font-size:clamp(43px,8vw,78px);line-height:1.02;letter-spacing:-3.8px;margin:18px 0 21px}
.hero p{font-size:18px;line-height:1.7;color:var(--muted);max-width:670px;margin:0 0 28px}
.actions{display:flex;flex-wrap:wrap;gap:12px}.section-title{font-size:24px;letter-spacing:-.6px;margin:0 0 8px}
.section-intro{color:var(--muted);line-height:1.6;margin:0 0 24px}.features{display:grid;
grid-template-columns:repeat(4,minmax(0,1fr));gap:13px;margin:0 0 80px}
.feature{border:1px solid var(--border);border-radius:13px;padding:20px;background:#100e0bcf;min-height:170px}
.icon{height:34px;width:34px;display:grid;place-items:center;border-radius:10px;color:var(--accent);
background:#2a2110;margin-bottom:16px;font-weight:850}.feature h3{font-size:14px;margin:0 0 8px}
.feature p{font-size:12px;color:var(--muted);line-height:1.6;margin:0}
.callout{border:1px solid #6b5424;border-radius:16px;padding:28px 30px;background:linear-gradient(100deg,#2a2110,#100e0b);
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
<body><header><div class="shell nav"><a class="brand" href="/"><img class="mark" src="/static/logo.png" alt="" width="37" height="37">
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
        session: Session = Depends(authenticate_active),
        guild_id: int | None = Query(default=None),
        saved: str | None = Query(default=None),
    ) -> HTMLResponse:
        guilds = visible_guilds(session)
        page = pages.Page(
            username=session.user.username,
            csrf=session.csrf_token,
            is_admin=session.user.is_admin,
            system=system_snapshot(),
            connected=len(guilds),
        )
        profile = await authz.sync_profile(staff, session.user) if staff is not None else None
        if profile or session.user.is_admin:
            page.extra["intel"] = True
        if profile:
            page.extra["staff"] = True
            page.extra["position"] = str(profile["position"]).replace("_", " ").title()
            page.extra["unread"] = await staff.unread_count(session.user.id)
            if rbac.is_ownership(profile["position"]):
                page.extra["open_incidents"] = (await staff.counts())["open_incidents"]

        async def protection_summary(gid: int) -> tuple[int, int]:
            states = [await bot.protection_enabled(gid, f) for f in _PROTECTION_LABELS]
            return sum(1 for x in states if x), len(states)
        headers = {"Cache-Control": "no-store"}
        if guild_id is None:
            servers = [
                pages.ServerCard(
                    guild.id,
                    str(guild.name),
                    guild.member_count or 0,
                    _icon_url(guild),
                    *await protection_summary(guild.id),
                )
                for guild in guilds
            ]
            return HTMLResponse(
                pages.shell(
                    page,
                    "Servers",
                    pages.picker(page, servers, session.guild_ids is not None),
                    "servers",
                    pages.SEARCH_JS,
                ),
                headers=headers,
            )

        selected = get_guild(guild_id, session)
        protections = [
            pages.Protection(
                feature, label, description, await bot.protection_enabled(selected.id, feature)
            )
            for feature, (label, description) in _PROTECTION_LABELS.items()
        ]
        category_channels = await database.get_category_log_channels(selected.id)
        data = pages.DetailData(
            guild_id=selected.id,
            name=str(selected.name),
            icon_url=_icon_url(selected),
            members=selected.member_count or 0,
            channels=len(selected.channels),
            roles=len(selected.roles),
            protections=protections,
            alert_options=_channel_options(
                selected, await database.get_alert_channel(selected.id)
            ),
            categories=[
                (category, label, _channel_options(selected, category_channels.get(category)))
                for category, label in LOG_CATEGORIES
            ],
            incidents=await database.recent_incidents(selected.id, 20),
            saved=saved == "1",
            legacy_channels=await database.legacy_log_channels(selected.id),
        )
        return HTMLResponse(
            pages.shell(page, data.name, pages.detail(page, data), "servers", pages.DETAIL_JS),
            headers=headers,
        )

    @app.post("/settings/protection")
    async def update_protection(
        request: Request, session: Session = Depends(authenticate_active)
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

    @app.post("/settings/protection/all")
    async def update_all_protections(
        request: Request, session: Session = Depends(authenticate_active)
    ) -> RedirectResponse:
        require_same_origin(request)
        form = await parse_form(request)
        require_csrf(session, form)
        try:
            guild_id = int(form["guild_id"])
        except (KeyError, ValueError) as error:
            raise HTTPException(status_code=400, detail="Invalid server selection") from error
        get_guild(guild_id, session)
        raw_enabled = form.get("enabled")
        if raw_enabled not in {"true", "false"}:
            raise HTTPException(status_code=400, detail="Invalid protection state")
        for feature in _PROTECTION_LABELS:
            await bot.set_protection_enabled(guild_id, feature, raw_enabled == "true")
        return RedirectResponse(
            f"/dashboard?guild_id={guild_id}&saved=1",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @app.post("/settings/channels")
    async def update_channels(
        request: Request, session: Session = Depends(authenticate_active)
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
        log_channel_id = await database.get_log_channel(guild_id)
        category_channels: dict[str, int | None] = {}
        for category, _ in LOG_CATEGORIES:
            category_channels[category] = channel_id_for(f"category_{category}")
            channel_id = category_channels[category]
            if channel_id is not None and category != "bot_updates":
                channel = guild.get_channel(channel_id)
                if not isinstance(channel, discord.TextChannel):
                    raise HTTPException(status_code=400, detail="Invalid log destination")
                privacy_error = await validate_log_destination(guild, database, channel)
                if privacy_error:
                    raise HTTPException(status_code=400, detail=privacy_error)
        active = [value for value in category_channels.values() if value is not None]
        if len(active) != len(set(active)):
            raise HTTPException(status_code=400, detail="Choose a different channel for each destination")
        if not await database.log_migration_complete(guild_id):
            raise HTTPException(status_code=409, detail="Log setup must complete before changing destinations")
        await database.set_channel_routing(
            guild_id, alert_channel_id, log_channel_id, category_channels
        )
        return RedirectResponse(
            f"/dashboard?guild_id={guild_id}&saved=1",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @app.post("/settings/legacy-logs/confirm", response_class=HTMLResponse)
    async def confirm_legacy_delete(
        request: Request, session: Session = Depends(authenticate_active)
    ) -> HTMLResponse:
        require_same_origin(request)
        form = await parse_form(request)
        require_csrf(session, form)
        try:
            guild_id, channel_id = int(form["guild_id"]), int(form["channel_id"])
        except (KeyError, ValueError) as error:
            raise HTTPException(status_code=400, detail="Invalid channel selection") from error
        get_guild(guild_id, session)
        if channel_id not in await database.legacy_log_channels(guild_id):
            raise HTTPException(status_code=404, detail="Legacy channel not found")
        now = time.monotonic()
        for token, value in list(legacy_confirmations.items()):
            if value[3] < now:
                del legacy_confirmations[token]
        token = secrets.token_urlsafe(32)
        legacy_confirmations[token] = (session.user.id, guild_id, channel_id, now + 120)
        return HTMLResponse(
            "<h1>Confirm permanent deletion</h1>"
            f"<p>Delete channel {channel_id} and all its messages? This cannot be undone.</p>"
            '<form method="post" action="/settings/legacy-logs/delete">'
            f'{csrf_field(session)}<input type="hidden" name="confirmation" value="{token}">'
            '<button type="submit">Delete channel and messages</button></form>',
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/settings/legacy-logs/delete", response_class=HTMLResponse)
    async def delete_legacy(
        request: Request, session: Session = Depends(authenticate_active)
    ) -> HTMLResponse:
        require_same_origin(request)
        form = await parse_form(request)
        require_csrf(session, form)
        confirmation = legacy_confirmations.pop(form.get("confirmation", ""), None)
        if confirmation is None or confirmation[0] != session.user.id or confirmation[3] < time.monotonic():
            raise HTTPException(status_code=400, detail="Confirmation expired or invalid")
        _, guild_id, channel_id, _ = confirmation
        guild = get_guild(guild_id, session)
        result = await delete_legacy_channel(bot, guild, channel_id)
        return HTMLResponse(
            f"<p>{_escape(result)}</p><a href='/dashboard?guild_id={guild_id}'>Return to server</a>",
            headers={"Cache-Control": "no-store"},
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
