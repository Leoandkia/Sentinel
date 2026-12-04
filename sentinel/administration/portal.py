"""Staff portal routes: Staff ID gate, RBAC-guarded sections, ownership tools, permits, audit."""
from __future__ import annotations

import hashlib
import hmac
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from sentinel.accounts.store import Session
from sentinel.administration import portal_ui as ui
from sentinel.administration.portal_ui import esc, pill, when
from sentinel.monitoring.system import system_snapshot
from sentinel.staff import rbac
from sentinel.staff.rbac import Actor, EscalationError
from sentinel.staff.store import StaffError, StaffStore, mask_id

STAFF_COOKIE = "__Host-sentinel_staff"
logger = logging.getLogger(__name__)

# permission -> (label shown in the editor)
EDITABLE = [p for p in rbac.PERMISSIONS if p not in rbac.OWNERSHIP_ONLY]

# Audit log category filters: label, and the audit actions each one matches (empty = all).
_AUDIT_LABELS = {
    "all": ("All activity", ()),
    "access": ("Staff access", ("Add staff member", "Remove staff member", "Change Staff ID status", "Change account status")),
    "permissions": ("Permissions and permits", ("Update staff permissions", "Create permit", "Change permit state")),
    "incidents": ("Security incidents", ("Resolve incident",)),
}
_AUDIT_CATEGORIES = {key: actions for key, (_, actions) in _AUDIT_LABELS.items()}


class PortalRedirect(Exception):
    def __init__(self, url: str, clear_staff_cookie: bool = False) -> None:
        self.url, self.clear = url, clear_staff_cookie


class PortalDenied(Exception):
    def __init__(self, message: str, status: int = 403) -> None:
        self.message, self.status = message, status


@dataclass
class Ctx:
    session: Session
    profile: dict
    actor: Actor
    handle: str
    ip: str
    ua: str


@dataclass
class Deps:
    bot: Any
    settings: Any
    accounts: Any
    staff: StaffStore
    authenticate_session: Callable[[Request], Awaitable[Session | None]]
    parse_form: Callable[[Request], Awaitable[dict[str, str]]]
    require_same_origin: Callable[[Request], None]
    require_csrf: Callable[[Session, dict], None]
    authz: Any = None
    secure_cookie: bool = True


def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()[:45]
    return request.client.host if request.client else "unknown"


def register_portal(app: FastAPI, deps: Deps) -> None:
    staff = deps.staff

    def sign(message: str) -> str:
        return hmac.new(staff.pepper, b"flash|" + message.encode(), hashlib.sha256).hexdigest()[:16]

    def go(path: str, message: str = "", error: bool = False) -> RedirectResponse:
        if message:
            query = urlencode({"m": message[:200], "e": "1" if error else "0", "s": sign(message[:200] + ("1" if error else "0"))})
            path += ("&" if "?" in path else "?") + query
        return RedirectResponse(path, status_code=303)

    def flash_of(request: Request) -> tuple[str, bool]:
        m, e, s = (request.query_params.get(k, "") for k in ("m", "e", "s"))
        if m and hmac.compare_digest(s, sign(m + e)):
            return m, e == "1"
        return "", False

    @app.exception_handler(PortalRedirect)
    async def _redirect(_: Request, exc: PortalRedirect) -> Response:
        response = RedirectResponse(exc.url, status_code=303)
        if exc.clear:
            response.delete_cookie(STAFF_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return response

    @app.exception_handler(PortalDenied)
    async def _denied(_: Request, exc: PortalDenied) -> Response:
        body = ui.gate_page("Access denied", f'<h1 style="text-align:center">Access denied</h1><p class="muted" style="text-align:center">{esc(exc.message)}</p>'
                            '<div class="row" style="justify-content:center"><a class="btn" href="/portal">Back to the portal</a></div>')
        return HTMLResponse(body, status_code=exc.status, headers={"Cache-Control": "no-store"})

    # ----------------------------------------------------------------- context
    async def base_session(request: Request) -> Session:
        session = await deps.authenticate_session(request)
        if session is None:
            raise PortalRedirect("/login")
        return session

    async def load_profile(session: Session, request: Request) -> dict:
        if deps.authz is not None:
            profile = await deps.authz.sync_profile(staff, session.user)
        else:
            profile = await staff.get_profile(session.user.id)
            owner_id = getattr(deps.settings, "owner_user_id", None)
            if profile is None and owner_id and session.user.discord_id == owner_id:
                await staff.ensure_owner(session.user.id)
                profile = await staff.get_profile(session.user.id)
        if profile is None:
            await staff.log_access("portal_probe", session.user.id, client_ip(request), request.headers.get("user-agent"), request.url.path)
            raise PortalDenied("This area does not exist.", 404)
        return profile

    async def load(request: Request) -> Ctx:
        session = await base_session(request)
        profile = await load_profile(session, request)
        if profile["status"] != "active":
            raise PortalRedirect("/portal/unlock", True)
        token = request.cookies.get(STAFF_COOKIE)
        record = await staff.get_staff_session(token) if token else None
        if record is None or record["user_id"] != session.user.id:
            raise PortalRedirect("/portal/unlock", bool(token))
        return Ctx(session, profile, staff.actor_from_profile(profile),
                   record["token_hash"][:16], client_ip(request), request.headers.get("user-agent", ""))

    async def authorize(ctx: Ctx, permission: str | None, action: str, mutate: bool) -> None:
        if permission is None:
            return
        risk = "high" if mutate and rbac.is_high_risk(permission) else ("medium" if mutate or not ctx.actor.can(permission) else "low")
        incident = await staff.evaluate_request(ctx.actor, permission, action, risk, mutate, ctx.ip, ctx.ua, ctx.handle)
        if incident:
            raise PortalRedirect(f"/portal/unlock?incident={incident}", True)
        if not ctx.actor.can(permission):
            raise PortalDenied("Your staff permissions do not include this section. The attempt has been logged.")

    async def get_ctx(request: Request, permission: str | None, action: str) -> Ctx:
        ctx = await load(request)
        await authorize(ctx, permission, action, mutate=False)
        return ctx

    async def post_ctx(request: Request, permission: str | None, action: str) -> tuple[Ctx, dict[str, str]]:
        ctx = await load(request)
        deps.require_same_origin(request)
        form = await deps.parse_form(request)
        deps.require_csrf(ctx.session, form)
        await authorize(ctx, permission, action, mutate=True)
        return ctx, form

    async def escalation(ctx: Ctx, action: str, error: EscalationError, back: str) -> Response:
        """A rank/hierarchy refusal counts as an unauthorized attempt and feeds detection."""
        incident = await staff.evaluate_request(ctx.actor, "rank.hierarchy", f"{action}: {error}", "high", True,
                                                ctx.ip, ctx.ua, ctx.handle)
        if incident:
            raise PortalRedirect(f"/portal/unlock?incident={incident}", True)
        return go(back, str(error), True)

    async def view_for(ctx: Ctx) -> ui.View:
        open_n = 0
        if ctx.actor.can("security.view"):
            open_n = await staff.pool.fetchval("SELECT count(*) FROM security_incidents WHERE status IN ('open','escalated')")
        return ui.View(ctx.actor.username, ctx.actor.position, ctx.actor.department, ctx.session.csrf_token,
                       ctx.actor.permissions, await staff.unread_count(ctx.actor.user_id), open_n)

    async def page(ctx: Ctx, request: Request, title: str, key: str, body: str) -> HTMLResponse:
        message, error = flash_of(request)
        return HTMLResponse(ui.shell(await view_for(ctx), title, key, body, message, error),
                            headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"})

    def intval(form: dict[str, str], key: str) -> int:
        try:
            return int(form.get(key, ""))
        except ValueError as error:
            raise StaffError("Invalid request.") from error

    async def safely(ctx: Ctx, action: str, back: str, work: Callable[[], Awaitable[str]]) -> Response:
        try:
            return go(back, await work())
        except EscalationError as error:
            return await escalation(ctx, action, error, back)
        except StaffError as error:
            return go(back, str(error), True)

    # -------------------------------------------------------------------- gate
    @app.get("/portal")
    async def portal_root(request: Request) -> Response:
        ctx = await load(request)
        return go("/portal/staff")

    @app.get("/portal/unlock", response_class=HTMLResponse)
    async def unlock_form(request: Request, incident: int | None = Query(default=None)) -> Response:
        session = await base_session(request)
        profile = await load_profile(session, request)
        view = ui.View(session.user.username, profile["position"], profile["department"], session.csrf_token, frozenset())
        return gate(view, profile, request, incident, *flash_of(request))

    def gate(view: ui.View, profile: dict, request: Request, incident: int | None, message: str = "", error: bool = False) -> HTMLResponse:
        note = f'<div class="flash {"err" if error else ""}">{esc(message)}</div>' if message else ""
        open_incident = ""
        if incident:
            open_incident = ('<div class="alert"><b>Your staff session was suspended by Sentinel.</b><br>'
                             f'<span class="muted">Security incident #{int(incident)} was opened and ownership has been notified. '
                             "Access returns after an owner reviews it.</span></div>")
        if profile["status"] != "active":
            until = f" until {when(profile['locked_until'])}" if profile.get("locked_until") else " pending ownership verification"
            body = (f'<h1 style="text-align:center;font-size:22px">Account locked</h1>{note}{open_incident}'
                    f'<p class="muted" style="text-align:center">This staff account is {esc(profile["status"])}{esc(until)}.'
                    f"<br>{esc(profile.get('lock_reason') or '')}</p>"
                    '<div class="row" style="justify-content:center"><a class="btn" href="/portal/unlock">Check again</a>'
                    '<a class="btn" href="/dashboard">Server dashboard</a></div>')
            return HTMLResponse(ui.gate_page("Locked", body), headers={"Cache-Control": "no-store"})
        if profile["needs_initial_id"]:
            body = (f'<h1 style="text-align:center;font-size:22px">Issue your Owner Access ID</h1>{note}'
                    '<p class="muted">You are the designated Owner and no Staff ID exists yet. Generate yours now. '
                    "It is shown exactly once; store it in a password manager.</p>"
                    f'<form method="post" action="/portal/issue-owner-id">{ui.csrf(view)}'
                    '<button class="btn primary" style="width:100%;justify-content:center" type="submit">Generate my Staff ID</button></form>')
            return HTMLResponse(ui.gate_page("Owner setup", body), headers={"Cache-Control": "no-store"})
        body = (f'<h1 style="text-align:center;font-size:22px">Staff Portal</h1>{note}{open_incident}'
                f'<p class="muted" style="text-align:center">Signed in as <b>{esc(view.username)}</b>. Enter your personal 12-digit Staff Access ID.</p>'
                f'<form method="post" action="/portal/unlock" autocomplete="off">{ui.csrf(view)}'
                '<label>Staff Access ID<input class="big mono" name="staff_id" inputmode="numeric" pattern="[0-9 \\-]{12,20}" '
                'maxlength="20" autocomplete="off" required autofocus placeholder="000000000000"></label>'
                '<button class="btn primary" style="width:100%;justify-content:center;margin-top:14px" type="submit">Unlock portal</button></form>'
                '<p class="dim" style="font-size:12px;text-align:center;margin-top:16px">Attempts are logged. Repeated failures lock the account.</p>')
        return HTMLResponse(ui.gate_page("Unlock", body), headers={"Cache-Control": "no-store"})

    @app.post("/portal/unlock")
    async def unlock(request: Request) -> Response:
        session = await base_session(request)
        profile = await load_profile(session, request)
        deps.require_same_origin(request)
        form = await deps.parse_form(request)
        deps.require_csrf(session, form)
        ip, ua = client_ip(request), request.headers.get("user-agent", "")
        outcome, token = await staff.verify_id(session.user.id, form.get("staff_id", "")[:32], ip, ua)
        if outcome == "ok" and token:
            response = go("/portal/staff")
            response.set_cookie(STAFF_COOKIE, token, max_age=int(8 * 3600), path="/",
                                secure=True, httponly=True, samesite="strict")
            return response
        messages = {
            "invalid": "That Staff ID is not valid for this account.",
            "inactive": "Your Staff ID is not active. Ask the Owner, Co-Owner or Assistant Owner to activate it.",
            "rate_limited": "Too many attempts. This account is paused for 15 minutes.",
            "locked": "This account is locked.",
        }
        if outcome == "locked":
            return RedirectResponse("/login", status_code=303) if await deps.authenticate_session(request) is None \
                else go("/portal/unlock", messages[outcome], True)
        return go("/portal/unlock", messages.get(outcome, "Could not verify."), True)

    @app.post("/portal/issue-owner-id", response_class=HTMLResponse)
    async def issue_owner_id(request: Request) -> Response:
        session = await base_session(request)
        profile = await load_profile(session, request)
        deps.require_same_origin(request)
        deps.require_csrf(session, await deps.parse_form(request))
        if not profile["needs_initial_id"] or profile["position"] not in rbac.AUTOMATIC_POSITIONS:
            raise PortalDenied("No initial ID is pending for this account.")
        actor = staff.actor_from_profile(profile)
        raw = await staff.generate_id(actor, actor.user_id, True, "initial owner ID", client_ip(request), initial_owner=True)
        return id_reveal(raw, "Your Owner Staff ID", "/portal/unlock")

    def id_reveal(raw: str, title: str, back: str) -> HTMLResponse:
        grouped = f"{raw[:4]} {raw[4:8]} {raw[8:]}"
        body = (f'<h1 style="text-align:center;font-size:22px">{esc(title)}</h1><div class="idbox mono">{esc(grouped)}</div>'
                '<p class="muted">This ID is shown <b>once</b> and is stored only as a salted hash. Copy it now and send it to the staff member over a private channel.</p>'
                f'<div class="row"><button class="btn primary" data-copy="{esc(raw)}" type="button">Copy ID</button>'
                f'<a class="btn" href="{esc(back)}">I have saved it</a></div>')
        return HTMLResponse(ui.gate_page("Staff ID", body), headers={"Cache-Control": "no-store"})

    @app.post("/portal/signout")
    async def signout(request: Request) -> Response:
        session = await base_session(request)
        deps.require_same_origin(request)
        deps.require_csrf(session, await deps.parse_form(request))
        token = request.cookies.get(STAFF_COOKIE)
        if token:
            await staff.end_session(token)
        response = RedirectResponse("/dashboard", status_code=303)
        response.delete_cookie(STAFF_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return response

    @app.get("/portal/api/status")
    async def api_status(request: Request) -> Response:
        ctx = await load(request)
        data: dict[str, Any] = {"unread": await staff.unread_count(ctx.actor.user_id)}
        if ctx.actor.can("security.view"):
            data["open_incidents"] = await staff.pool.fetchval("SELECT count(*) FROM security_incidents WHERE status IN ('open','escalated')")
            data["latest_incident"] = await staff.pool.fetchval("SELECT max(id) FROM security_incidents")
        return JSONResponse(data, headers={"Cache-Control": "no-store"})

    # ---------------------------------------------------------------- overview
    @app.get("/portal/overview", response_class=HTMLResponse)
    async def overview(request: Request) -> Response:
        ctx = await get_ctx(request, "overview.view", "View overview")
        a = ctx.actor
        c = await staff.counts()
        wide = a.can("audit.view") or a.is_ownership
        days = await staff.activity_by_day(None if wide else a.user_id)
        guilds = list(getattr(deps.bot, "guilds", []))
        members = sum(getattr(g, "member_count", 0) or 0 for g in guilds)
        sysinfo = system_snapshot()
        latency = getattr(deps.bot, "latency", None)
        has_latency = isinstance(latency, float) and latency == latency
        connected = bool(guilds) or has_latency
        hour = datetime.now(timezone.utc).hour
        greeting = "Good morning" if hour < 12 else "Good afternoon" if hour < 18 else "Good evening"
        open_n, failed = c["open_incidents"], c["failed_24h"]

        if not a.can("security.view"):
            status_html = f'{pill("Restricted", "pending")}<p class="muted" style="margin:10px 0 0">Your role cannot view security incidents.</p>'
        elif open_n:
            status_html = f'{pill("Action needed", "critical")}<p style="margin:10px 0 0">{open_n} open incident{"s" if open_n != 1 else ""} waiting for review.</p>'
        elif failed:
            status_html = f'{pill("Monitoring", "pending")}<p style="margin:10px 0 0">No open incidents, but {failed} failed ID attempt{"s" if failed != 1 else ""} in the last 24 hours.</p>'
        else:
            status_html = f'{pill("Secure", "active")}<p style="margin:10px 0 0">No open incidents and no failed ID attempts in the last 24 hours.</p>'

        stats = [ui.stat("Connected servers", len(guilds), "Discord servers Sentinel guards"),
                 ui.stat("Members protected", f"{members:,}", "Across connected servers"),
                 ui.stat("Staff online", c["live_sessions"], f"of {c['staff']} staff accounts")]
        if a.can("security.view"):
            stats.insert(2, ui.stat("Active incidents", open_n, f"{c['reviewing']} under review", "warn" if open_n else "good"))
        else:
            stats.insert(2, ui.stat("Active permits", c["active_permits"], f"{c['pending_permits']} awaiting approval"))

        tools = [(n, h) for k, n, _, h, p in ui.SECTIONS if p and a.can(p) and k != "overview"]
        quick = "".join(f'<a class="btn" href="{h}">{esc(n)}</a>' for n, h in tools[:6])

        body = (f'<div class="card welcome"><div><span class="eyebrow">{esc(rbac.label(a.position))} · {esc(a.department)}</span>'
                f'<h1>{greeting}, {esc(a.username)}</h1><p class="sub">Here is where your Discord communities stand right now.</p></div>'
                f'<div class="row">{quick}</div></div>')
        body += f'<div class="grid g4" style="margin-top:14px">{"".join(stats)}</div>'
        body += '<div class="grid g2" style="margin-top:14px">'
        body += f'<div class="card"><span class="eyebrow">Overall security</span><div style="margin-top:8px">{status_html}</div></div>'
        bot_pill = pill("Connected", "active") if connected else pill("Not connected", "critical")
        latency_txt = f"{latency * 1000:.0f} ms gateway latency" if has_latency else "Gateway latency unavailable"
        body += (f'<div class="card"><span class="eyebrow">Bot and server health</span><div class="row" style="margin:10px 0">{bot_pill}<span class="muted">{esc(latency_txt)}</span></div>'
                 f'<label>CPU · {sysinfo["cpu_percent"]:.0f}%<div class="bar"><i style="width:{min(sysinfo["cpu_percent"], 100):.0f}%"></i></div></label>'
                 f'<label style="margin-top:10px">Memory · {sysinfo["memory_percent"]:.0f}%<div class="bar"><i style="width:{min(sysinfo["memory_percent"], 100):.0f}%"></i></div></label></div>')
        body += "</div>"

        body += '<div class="grid g2" style="margin-top:14px">'
        body += f'<div class="card"><h2>{"Staff activity" if wide else "Your activity"} · 14 days</h2>{ui.chart(days)}<p class="dim" style="font-size:11px;margin:10px 0 0">Gold: permitted actions. Red: blocked attempts.</p></div>'
        if a.can("security.view"):
            incidents = await staff.list_incidents(limit=5)
            rows = [[f'<a href="/portal/security#i{i["id"]}">#{i["id"]}</a>', esc(i["username"]), esc(i["action"]), pill(i["severity"]), pill(i["status"])] for i in incidents]
            body += f'<div class="card"><h2>Recent security incidents</h2>{ui.table(["#", "Staff", "Action", "Severity", "Status"], rows, "No incidents. Everything is quiet.")}</div>'
        else:
            body += '<div class="card"><h2>Your tools</h2><div class="row">' + quick + "</div></div>"
        body += "</div>"

        if a.can("audit.view"):
            recent = await staff.list_audit(6, 0, "", "desc")
            rows = [[esc(when(e["at"])), esc(e["actor_label"]), f'<span class="mono">{esc(e["action"])}</span>',
                     esc(f'{e["target_type"] or ""} {e["target_id"] or ""}'.strip() or "—")] for e in recent]
            body += (f'<div class="card" style="margin-top:14px"><div class="row" style="justify-content:space-between"><h2>Recent audit activity</h2>'
                     f'<a class="btn sm" href="/portal/audit">Open audit log</a></div>{ui.table(["When", "Staff", "Action", "Target"], rows, "No audit activity yet.")}</div>')
        return await page(ctx, request, "Overview", "overview", body)

    # ------------------------------------------------------------ staff portal
    @app.get("/portal/staff", response_class=HTMLResponse)
    async def staff_home(request: Request) -> Response:
        ctx = await get_ctx(request, None, "View staff portal")
        a, p = ctx.actor, ctx.profile
        await staff.mark_read(a.user_id) if request.query_params.get("read") else None
        notes = await staff.notifications(a.user_id, 10)
        activity = await staff.activity_history(a.user_id, 12)
        id_row = await staff.pool.fetchrow("SELECT last4, status, last_used_at FROM staff_ids WHERE user_id=$1 AND status<>'revoked' ORDER BY id DESC LIMIT 1", a.user_id)
        perms = "".join(f'<span class="perm">{esc(rbac.PERMISSIONS[x][0])}</span>' for x in sorted(a.permissions))
        denied = "".join(f'<span class="perm off">{esc(rbac.PERMISSIONS[x][0])}</span>' for x in sorted(set(rbac.PERMISSIONS) - a.permissions) if x not in rbac.OWNERSHIP_ONLY)
        cmds = [[f'<span class="mono">{esc(n)}</span>', esc(d), pill("available", "active") if a.can(pm) else pill("not permitted", "revoked")] for n, d, pm in rbac.BOT_COMMANDS]
        live_tools = "".join(f'<a class="btn" href="{h}">{esc(n)}</a>' for k, n, _, h, pm in ui.SECTIONS if pm and a.can(pm))
        permits = [pt for pt in await staff.list_permits(a.user_id, 20) if pt["status"] == "active"]
        body = ui.header("Staff Portal", f"Welcome back, {a.username}", "Your profile, permissions and tools.")
        body += '<div class="grid g3"><div class="card"><h2>Profile</h2><dl>'
        body += f'<dt>Position</dt><dd>{esc(rbac.label(a.position))}</dd><dt>Department</dt><dd>{esc(a.department)}</dd>'
        body += f'<dt>Account</dt><dd>{pill(p["status"])}</dd><dt>Staff ID</dt><dd class="mono">{esc(mask_id(id_row["last4"]) if id_row else "none")} {pill(id_row["status"]) if id_row else ""}</dd>'
        body += f'<dt>Discord</dt><dd>{esc(p.get("discord_username") or "not linked")}</dd><dt>Staff since</dt><dd>{when(p["created_at"])}</dd></dl>'
        body += f'<a class="btn" href="/portal/account">Manage sessions</a></div>'
        body += f'<div class="card" style="grid-column:span 2"><h2>Your permissions</h2><div>{perms}</div><h3 style="margin-top:14px" class="dim">Not available to you</h3><div>{denied or "<span class=muted>None</span>"}</div></div></div>'
        body += '<div class="grid g2" style="margin-top:14px">'
        body += f'<div class="card"><h2>Administrative tools</h2><div class="row">{live_tools}</div></div>'
        permit_rows = [[esc(pt["code"]), esc(rbac.PERMIT_ACTIONS.get(pt["action"], (pt["action"],))[0]), esc(when(pt["expires_at"]))] for pt in permits]
        body += f'<div class="card"><h2>Your active permits</h2>{ui.table(["Permit", "Action", "Expires"], permit_rows, "No active permits.")}</div></div>'
        body += f'<div class="card" style="margin-top:14px"><h2>Available bot commands</h2>{ui.table(["Command", "Description", "Access"], cmds)}</div>'
        note_rows = [[pill(n["kind"], "high" if n["kind"] == "incident" else "low"), f'<b>{esc(n["title"])}</b><br><span class="muted">{esc(n["body"])}</span>', esc(when(n["created_at"])), "" if n["read_at"] else pill("new", "medium")] for n in notes]
        body += f'<div class="grid g2" style="margin-top:14px"><div class="card"><div class="row" style="justify-content:space-between"><h2>Security notifications</h2><a class="btn sm" href="/portal/staff?read=1">Mark all read</a></div>{ui.table(["", "Message", "When", ""], note_rows, "No notifications.")}</div>'
        act_rows = [[esc(x["action"]), pill("allowed" if x["allowed"] else "blocked", "active" if x["allowed"] else "revoked"), esc(when(x["at"]))] for x in activity]
        body += f'<div class="card"><h2>Your recent activity</h2>{ui.table(["Action", "Result", "When"], act_rows, "No activity yet.")}</div></div>'
        return await page(ctx, request, "Staff Portal", "staff", body)

    # ---------------------------------------------------------- security center
    @app.get("/portal/security", response_class=HTMLResponse)
    async def security(request: Request, status: str | None = Query(default=None)) -> Response:
        ctx = await get_ctx(request, "security.view", "View Security Center")
        a = ctx.actor
        valid = {"open", "under_review", "confirmed", "false_positive", "escalated"}
        incidents = await staff.list_incidents(status if status in valid else None)
        c = await staff.counts()
        filters = "".join(f'<a class="btn sm" href="/portal/security{"?status=" + s if s else ""}">{esc(l)}</a>' for s, l in
                          [("", "All"), ("open", "Open"), ("under_review", "Under review"), ("escalated", "Escalated"), ("confirmed", "Confirmed"), ("false_positive", "False positives")])
        body = ui.header("Security Center", "Security alerts", "Incidents raised automatically by Sentinel's staff activity monitoring.")
        body += f'<div class="grid g4">{ui.stat("Open", c["open_incidents"], "need review", "warn" if c["open_incidents"] else "good")}{ui.stat("Under review", c["reviewing"])}{ui.stat("Locked accounts", c["locked"])}{ui.stat("Failed ID attempts", c["failed_24h"], "last 24 hours")}</div>'
        body += f'<div class="row" style="margin:20px 0 14px">{filters}</div>'
        if not incidents:
            body += '<div class="card"><p class="muted">No incidents match.</p></div>'
        for i in incidents:
            ip_info = f'{esc(i["ip"] or "unknown")} · {esc((i["user_agent"] or "unknown")[:80])}'
            masked = esc(mask_id(i["last4"])) + (" " + pill(i["id_status"]) if i["id_status"] else "") if i["last4"] else "n/a"
            controls = ""
            closed = i["status"] in {"confirmed", "false_positive"}
            if a.can("incidents.resolve"):
                v = ui.View(a.username, a.position, a.department, ctx.session.csrf_token, a.permissions)
                f = {"incident_id": i["id"]}
                btn = lambda d, l, cls="", cf="": ui.post_button(v, "/portal/security/incident", l, {**f, "decision": d}, cls, cf)  # noqa: E731
                if not closed:
                    controls += btn("review", "Review incident") + btn("confirm", "Confirm suspicious activity", "danger", "Confirm this activity as suspicious? The account stays locked and sessions are revoked.") + btn("false_positive", "Mark as false positive", "", "Mark as false positive and restore the account?") + btn("escalate", "Escalate")
                if i["account_status"] in {"locked"}:
                    controls += btn("restore", "Restore account access", "", "Restore access? The staff member must enter their Staff ID again.")
                if i["user_id"] and i["last4"] or i["user_id"]:
                    idf = {"user_id": i["user_id"], "incident_id": i["id"]}
                    controls += ui.post_button(v, "/portal/security/id", "Suspend Staff ID", {**idf, "action": "suspend"}, "danger", "Suspend this staff member's ID?")
                    controls += ui.post_button(v, "/portal/security/id", "Revoke Staff ID", {**idf, "action": "revoke"}, "danger", "Permanently revoke this Staff ID? This cannot be undone.")
                    controls += ui.post_button(v, "/portal/security/id", "Generate replacement ID", {**idf, "action": "replace"}, "", "Revoke the current ID and generate a new pending one?")
            else:
                controls = '<span class="dim">Only ownership can resolve incidents.</span>'
            body += (f'<div class="inc {esc(i["severity"])}" id="i{i["id"]}"><div class="row" style="justify-content:space-between"><h2 style="margin:0">Incident #{i["id"]} · {esc(i["kind"].replace("_", " "))}</h2>'
                     f'<div class="row">{pill(i["severity"])}{pill(i["status"])}</div></div><dl>'
                     f'<dt>Staff member</dt><dd>{esc(i["username"] or "unknown")} {("(" + esc(rbac.label(i["position"])) + ")") if i["position"] else ""}</dd>'
                     f'<dt>Staff ID</dt><dd class="mono">{masked}</dd><dt>When</dt><dd>{when(i["created_at"])}</dd>'
                     f'<dt>Action performed</dt><dd>{esc(i["action"])}</dd><dt>Expected permission</dt><dd class="mono">{esc(i["expected_permission"] or "n/a")}</dd>'
                     f'<dt>Why it was flagged</dt><dd>{esc(i["reason"])}</dd><dt>IP / session</dt><dd>{ip_info} · session {esc(i["session_ref"] or "n/a")}</dd>'
                     f'<dt>Account status</dt><dd>{pill(i["account_status"] or "none")}</dd><dt>Response taken</dt><dd>{esc(i["response"])}</dd>'
                     f'<dt>Review</dt><dd>{pill(i["status"])} {("by " + esc(i["reviewed_by_name"])) if i["reviewed_by_name"] else ""} {esc(i["resolution_note"] or "")}</dd></dl>'
                     f'<a class="btn sm" href="/portal/security/{i["id"]}">Preserved logs</a> <div class="row" style="margin-top:10px">{controls}</div></div>')
        if a.can("incidents.resolve") and incidents:
            body += '<p class="dim">Resolutions accept an optional note via the incident page.</p>'
        return await page(ctx, request, "Security Center", "security", body)

    @app.get("/portal/security/{incident_id}", response_class=HTMLResponse)
    async def incident_detail(request: Request, incident_id: int) -> Response:
        ctx = await get_ctx(request, "security.view", "View incident evidence")
        inc = await staff.get_incident(incident_id)
        if inc is None:
            raise PortalDenied("Incident not found.", 404)
        pres = inc.get("preserved") or {}
        act = [[esc(x["action"]), pill(x["risk"]), pill("allowed" if x["allowed"] else "blocked", "active" if x["allowed"] else "revoked"), esc(x.get("ip") or ""), esc(str(x["at"])[:19])] for x in pres.get("activity", [])]
        acc = [[esc(x["event"]), esc(x.get("detail") or ""), esc(x.get("ip") or ""), esc(str(x["at"])[:19])] for x in pres.get("access", [])]
        v = await view_for(ctx)
        note_form = ""
        if ctx.actor.can("incidents.resolve") and inc["status"] not in {"confirmed", "false_positive"}:
            options = "".join(f'<option value="{d}">{l}</option>' for d, l in [("review", "Review incident"), ("confirm", "Confirm suspicious"), ("false_positive", "Mark false positive"), ("escalate", "Escalate"), ("restore", "Restore account access")])
            note_form = (f'<div class="card" style="margin-bottom:14px"><h2>Resolve with a note</h2><form class="form" method="post" action="/portal/security/incident">{ui.csrf(v)}'
                         f'<input type="hidden" name="incident_id" value="{inc["id"]}"><label>Decision<select name="decision">{options}</select></label>'
                         '<label>Note<input name="note" maxlength="400" placeholder="Verified with the staff member on Discord"></label><button class="btn primary" type="submit">Submit</button></form></div>')
        body = (f'<a class="muted" href="/portal/security">← Security Center</a>{ui.header("Incident", f"Incident #{inc['id']}", inc["reason"])}{note_form}'
                f'<div class="card"><h2>Preserved activity log</h2>{ui.table(["Action", "Risk", "Result", "IP", "At"], act)}</div>'
                f'<div class="card" style="margin-top:14px"><h2>Preserved access log</h2>{ui.table(["Event", "Detail", "IP", "At"], acc)}</div>')
        return await page(ctx, request, f"Incident {inc['id']}", "security", body)

    @app.post("/portal/security/incident")
    async def incident_action(request: Request) -> Response:
        ctx, form = await post_ctx(request, "incidents.resolve", "Resolve security incident")
        back = "/portal/security"

        async def work() -> str:
            await staff.resolve_incident(ctx.actor, intval(form, "incident_id"), form.get("decision", ""), form.get("note", "")[:400], ctx.ip)
            return "Incident updated."
        return await safely(ctx, "Resolve incident", back, work)

    @app.post("/portal/security/id")
    async def incident_id_action(request: Request) -> Response:
        ctx, form = await post_ctx(request, "staff_ids.manage", "Manage Staff ID from incident")
        action, user_id = form.get("action", ""), intval(form, "user_id")
        ref = await staff.live_id_ref(user_id)
        reason = f"Security incident #{form.get('incident_id', '?')}"
        try:
            if action == "replace":
                raw = await staff.generate_id(ctx.actor, user_id, True, reason, ctx.ip)
                return id_reveal(raw, "Replacement Staff ID (pending)", "/portal/staff-management")
            if ref is None:
                raise StaffError("This staff member has no live ID.")
            if action not in {"suspend", "revoke"}:
                raise StaffError("Unknown action.")
            await staff.set_id_status(ctx.actor, ref, action, reason, ctx.ip)
            return go("/portal/security", f"Staff ID {action}d.")
        except EscalationError as error:
            return await escalation(ctx, f"{action} Staff ID", error, "/portal/security")
        except StaffError as error:
            return go("/portal/security", str(error), True)

    # --------------------------------------------------------- staff management
    @app.get("/portal/staff-management", response_class=HTMLResponse)
    async def staff_management(request: Request) -> Response:
        ctx = await get_ctx(request, "staff.view", "View staff management")
        a = ctx.actor
        v = await view_for(ctx)
        members = await staff.list_staff()
        rows = []
        for m in members:
            ids = (f'<span class="mono">{esc(mask_id(m["id_last4"]))}</span> {pill(m["id_status"])}' if m["id_status"] else '<span class="dim">no ID</span>')
            rows.append([f'<a href="/portal/staff-management/{m["user_id"]}"><b>{esc(m["username"])}</b></a><br><span class="dim">{esc(m["discord_username"] or "")}</span>',
                         esc(rbac.label(m["position"])), esc(m["department"]), pill(m["status"]), ids, f'{m["live_sessions"]} live',
                         esc(when(m["last_login_at"]))])
        body = ui.header("Staff Management", "Staff directory", "Everyone with staff access, their position and Staff ID state.")
        body += f'<div class="card">{ui.table(["Staff", "Position", "Department", "Account", "Staff ID", "Sessions", "Last sign-in"], rows)}</div>'
        if a.can("permissions.grant"):
            options = "".join(f'<option value="{k}">{esc(l)}</option>' for k, (r, l) in rbac.POSITIONS.items() if k not in rbac.AUTOMATIC_POSITIONS and r < a.rank)
            body += (f'<div class="card" style="margin-top:14px"><h2>Add a staff member</h2><form class="form" method="post" action="/portal/staff-management/add">{ui.csrf(v)}'
                     '<label>Sentinel username<input name="username" required maxlength="64" placeholder="They must have registered"></label>'
                     f'<label>Position<select name="position">{options}</select></label><label>Department<input name="department" maxlength="60" placeholder="Moderation"></label>'
                     '<button class="btn primary" type="submit">Add staff member</button></form></div>')
        if a.can("staff_ids.manage"):
            ids = await staff.list_ids()
            idrows = []
            for i in ids:
                ctrl = ""
                if i["status"] in {"pending", "suspended"}:
                    ctrl += ui.post_button(v, "/portal/staff-management/id/action", "Activate", {"id_ref": i["id"], "action": "activate"}, "primary")
                if i["status"] in {"pending", "active"}:
                    ctrl += ui.post_button(v, "/portal/staff-management/id/action", "Suspend", {"id_ref": i["id"], "action": "suspend"}, "", "Temporarily suspend this ID and end its sessions?")
                if i["status"] != "revoked":
                    ctrl += ui.post_button(v, "/portal/staff-management/id/action", "Revoke", {"id_ref": i["id"], "action": "revoke"}, "danger", "Permanently revoke this ID?")
                    ctrl += ui.post_button(v, "/portal/staff-management/id/generate", "Replace", {"user_id": i["user_id"], "replace": "1"}, "", "Revoke this ID and generate a new pending one?")
                using = f'{esc(i["username"])} · {esc(i["live_ip"] or "")}' if i["live_sessions"] else '<span class="dim">not in use</span>'
                idrows.append([f'<span class="mono">{esc(mask_id(i["last4"]))}</span><br><span class="dim">#{i["id"]}</span>', f'<b>{esc(i["username"])}</b><br><span class="dim">{esc(rbac.label(i["position"]))}</span>',
                               pill(i["status"]), esc(when(i["created_at"])) + f'<br><span class="dim">by {esc(i["created_by_name"] or "system")}</span>',
                               esc(when(i["activated_at"])) + (f'<br><span class="dim">by {esc(i["activated_by_name"])}</span>' if i["activated_by_name"] else ""),
                               esc(when(i["last_used_at"])) + f'<br><span class="dim">{i["uses"]} log entries</span>', using, f'<div class="row">{ctrl}</div>'])
            gen_opts = "".join(f'<option value="{m["user_id"]}">{esc(m["username"])} ({esc(rbac.label(m["position"]))})</option>'
                               for m in members if (m["user_id"] == a.user_id or rbac.rank(m["position"]) < a.rank) and m["id_status"] is None)
            body += (f'<div class="card" style="margin-top:14px"><h2>Staff Access IDs</h2><p class="muted">IDs are generated pending and never activate on their own. Only a salted hash is stored; the number is displayed once.</p>'
                     f'<form class="form" method="post" action="/portal/staff-management/id/generate">{ui.csrf(v)}<label>Assign a new ID to<select name="user_id">{gen_opts}</select></label>'
                     '<button class="btn primary" type="submit"' + ("" if gen_opts else " disabled") + '>Generate ID</button></form><br>'
                     + ui.table(["ID", "Assigned to", "Status", "Generated", "Activated", "Last used", "In use by", "Controls"], idrows, "No Staff IDs yet.") + "</div>")
        return await page(ctx, request, "Staff Management", "manage", body)

    @app.get("/portal/staff-management/{user_id}", response_class=HTMLResponse)
    async def staff_profile(request: Request, user_id: int) -> Response:
        ctx = await get_ctx(request, "staff.view", "View staff profile")
        a = ctx.actor
        v = await view_for(ctx)
        profile = await staff.get_profile(user_id)
        if profile is None:
            raise PortalDenied("Staff member not found.", 404)
        target = staff.actor_from_profile(profile)
        detail_ok = a.is_ownership or a.user_id == user_id or a.rank > target.rank
        perms = "".join(f'<span class="perm">{esc(rbac.PERMISSIONS[x][0])}</span>' for x in sorted(target.permissions))
        body = f'<a class="muted" href="/portal/staff-management">← Staff directory</a>{ui.header("Staff profile", profile["username"], f"{rbac.label(profile['position'])} · {profile['department']}")}'
        body += f'<div class="grid g2"><div class="card"><h2>Profile</h2><dl><dt>Position</dt><dd>{esc(rbac.label(profile["position"]))}</dd><dt>Department</dt><dd>{esc(profile["department"])}</dd><dt>Account</dt><dd>{pill(profile["status"])} {esc(profile["lock_reason"] or "")}</dd><dt>Discord</dt><dd>{esc(profile["discord_username"] or "not linked")}</dd><dt>Added</dt><dd>{when(profile["created_at"])}</dd></dl></div>'
        body += f'<div class="card"><h2>Effective permissions</h2>{perms}</div></div>'
        if detail_ok:
            base = await staff.baseline(user_id)
            acts = await staff.activity_history(user_id, 15)
            access = await staff.access_history(user_id, 15)
            sessions = [s for s in await staff.list_sessions(user_id) if s["status"] == "active"]
            body += f'<div class="grid g2" style="margin-top:14px"><div class="card"><h2>Activity · 14 days</h2>{ui.chart(await staff.activity_by_day(user_id))}<h3 style="margin-top:14px">Normal pattern (90 days)</h3>{ui.hbars(list(base.items())[:6])}</div>'
            body += f'<div class="card"><h2>Active sessions</h2>{ui.table(["IP", "Started", "Last seen", ""], [[esc(s["ip"]), esc(when(s["created_at"])), esc(when(s["last_seen_at"])), ui.post_button(v, "/portal/sessions/revoke", "Revoke", {"handle": s["handle"], "back": f"/portal/staff-management/{user_id}"}, "danger") if (a.is_ownership or a.user_id == user_id) else ""] for s in sessions], "No live sessions.")}</div></div>'
            body += f'<div class="grid g2" style="margin-top:14px"><div class="card"><h2>Recent activity</h2>{ui.table(["Action", "Result", "When"], [[esc(x["action"]), pill("allowed" if x["allowed"] else "blocked", "active" if x["allowed"] else "revoked"), esc(when(x["at"]))] for x in acts])}</div>'
            body += f'<div class="card"><h2>Access history</h2>{ui.table(["Event", "IP", "When"], [[esc(x["event"].replace("_", " ")), esc(x["ip"] or ""), esc(when(x["at"]))] for x in access])}</div></div>'
        if a.can("permissions.grant") and (user_id == a.user_id or rbac.rank(profile["position"]) < a.rank):
            pos = "".join(f'<option value="{k}"{" selected" if k == profile["position"] else ""}>{esc(l)}</option>' for k, (r, l) in rbac.POSITIONS.items() if k == profile["position"] or (k not in rbac.AUTOMATIC_POSITIONS and r < a.rank))
            extra = "".join(f'<label style="flex-direction:row;align-items:center;gap:8px"><input type="checkbox" name="extra" value="{p}"{" checked" if p in profile["extra_permissions"] else ""}{"" if a.can(p) else " disabled"}> {esc(rbac.PERMISSIONS[p][0])}</label>' for p in EDITABLE)
            deny = "".join(f'<label style="flex-direction:row;align-items:center;gap:8px"><input type="checkbox" name="denied" value="{p}"{" checked" if p in profile["denied_permissions"] else ""}> {esc(rbac.PERMISSIONS[p][0])}</label>' for p in EDITABLE)
            if rbac.is_ownership(profile["position"]):
                extra = deny = '<span class="muted">Ownership positions always hold every permission.</span>'
            body += (f'<div class="card" style="margin-top:14px"><h2>Position and permissions</h2><form method="post" action="/portal/staff-management/update">{ui.csrf(v)}<input type="hidden" name="user_id" value="{user_id}">'
                     f'<div class="form"><label>Position<select name="position">{pos}</select></label><label>Department<input name="department" value="{esc(profile["department"])}" maxlength="60"></label></div>'
                     f'<div class="grid g2" style="margin-top:14px"><div><h3>Extra permissions (beyond the position)</h3>{extra}</div><div><h3>Denied permissions</h3>{deny}</div></div>'
                     '<p class="dim">You can only grant permissions you hold yourself; ownership-only powers can never be delegated.</p><button class="btn primary" type="submit">Save changes</button></form></div>')
        if a.can("staff_ids.manage") and user_id != a.user_id and rbac.rank(profile["position"]) <= a.rank:
            ctrls = ""
            if profile["status"] == "active":
                ctrls += ui.post_button(v, "/portal/staff-management/status", "Lock account", {"user_id": user_id, "status": "locked"}, "danger", "Lock this account?")
            else:
                ctrls += ui.post_button(v, "/portal/staff-management/status", "Restore account", {"user_id": user_id, "status": "active"}, "primary")
            if profile["status"] != "disabled":
                ctrls += ui.post_button(v, "/portal/staff-management/status", "Disable account", {"user_id": user_id, "status": "disabled"}, "danger", "Disable this staff account?")
            if a.can("permissions.grant") and rbac.rank(profile["position"]) < a.rank:
                ctrls += ui.post_button(v, "/portal/staff-management/remove", "Remove from staff", {"user_id": user_id}, "danger", "Remove this person from staff? Their ID is revoked and permits cancelled.")
            body += f'<div class="card" style="margin-top:14px"><h2>Account controls</h2><div class="row">{ctrls}</div></div>'
        return await page(ctx, request, profile["username"], "manage", body)

    @app.post("/portal/staff-management/add")
    async def sm_add(request: Request) -> Response:
        ctx, form = await post_ctx(request, "permissions.grant", "Add staff member")

        async def work() -> str:
            uid = await staff.add_staff(ctx.actor, form.get("username", ""), form.get("position", ""), form.get("department", ""), ctx.ip)
            return f"Staff member added (id {uid}). Generate a Staff ID for them next."
        return await safely(ctx, "Add staff member", "/portal/staff-management", work)

    @app.post("/portal/staff-management/update")
    async def sm_update(request: Request) -> Response:
        ctx, form = await post_ctx(request, "permissions.grant", "Change staff permissions")
        raw = (await request.body()).decode()
        from urllib.parse import parse_qs
        multi = parse_qs(raw, keep_blank_values=True)
        uid = intval(form, "user_id")

        async def work() -> str:
            await staff.update_staff(ctx.actor, uid, form.get("position") or None, form.get("department"),
                                     [p for p in multi.get("extra", []) if p in rbac.PERMISSIONS],
                                     [p for p in multi.get("denied", []) if p in rbac.PERMISSIONS], ctx.ip)
            return "Staff member updated."
        return await safely(ctx, "Update staff permissions", f"/portal/staff-management/{uid}", work)

    @app.post("/portal/staff-management/status")
    async def sm_status(request: Request) -> Response:
        ctx, form = await post_ctx(request, "staff_ids.manage", "Change account status")
        uid = intval(form, "user_id")

        async def work() -> str:
            await staff.set_account_status(ctx.actor, uid, form.get("status", ""), "Set from Staff Management", ctx.ip)
            return "Account status updated."
        return await safely(ctx, "Change account status", f"/portal/staff-management/{uid}", work)

    @app.post("/portal/staff-management/remove")
    async def sm_remove(request: Request) -> Response:
        ctx, form = await post_ctx(request, "permissions.grant", "Remove staff member")

        async def work() -> str:
            await staff.remove_staff(ctx.actor, intval(form, "user_id"), ctx.ip)
            return "Staff member removed."
        return await safely(ctx, "Remove staff member", "/portal/staff-management", work)

    @app.post("/portal/staff-management/id/generate")
    async def sm_id_generate(request: Request) -> Response:
        ctx, form = await post_ctx(request, "staff_ids.manage", "Generate Staff ID")
        try:
            raw = await staff.generate_id(ctx.actor, intval(form, "user_id"), form.get("replace") == "1", "Generated from Staff Management", ctx.ip)
            return id_reveal(raw, "New Staff ID (pending activation)", "/portal/staff-management")
        except EscalationError as error:
            return await escalation(ctx, "Generate Staff ID", error, "/portal/staff-management")
        except StaffError as error:
            return go("/portal/staff-management", str(error), True)

    @app.post("/portal/staff-management/id/action")
    async def sm_id_action(request: Request) -> Response:
        ctx, form = await post_ctx(request, "staff_ids.manage", "Change Staff ID status")

        async def work() -> str:
            await staff.set_id_status(ctx.actor, intval(form, "id_ref"), form.get("action", ""), "From Staff Management", ctx.ip)
            return "Staff ID updated."
        return await safely(ctx, "Change Staff ID status", "/portal/staff-management", work)

    @app.post("/portal/sessions/revoke")
    async def sessions_revoke(request: Request) -> Response:
        ctx, form = await post_ctx(request, None, "Revoke session")
        back = form.get("back", "/portal/account")
        if not back.startswith("/portal/") or "//" in back:
            back = "/portal/account"

        async def work() -> str:
            await staff.revoke_session(ctx.actor, form.get("handle", ""), ctx.ip)
            return "Session revoked."
        try:
            return go(back, await work())
        except EscalationError as error:
            return await escalation(ctx, "Revoke another staff session", error, back)
        except StaffError as error:
            return go(back, str(error), True)

    # ----------------------------------------------------------------- permits
    @app.get("/portal/permits", response_class=HTMLResponse)
    async def permits(request: Request) -> Response:
        ctx = await get_ctx(request, "permits.view", "View permits")
        a = ctx.actor
        v = await view_for(ctx)
        manage = a.is_ownership or a.can("permits.create")
        items = await staff.list_permits(None if (a.is_ownership or a.can("permits.create")) else a.user_id)
        rows = []
        for p in items:
            ctrl = ""
            if p["status"] == "pending" and a.can("permits.approve") and p["issued_by"] != a.user_id:
                ctrl += ui.post_button(v, "/portal/permits/decide", "Approve", {"permit_id": p["id"], "decision": "approve"}, "primary")
                ctrl += ui.post_button(v, "/portal/permits/decide", "Reject", {"permit_id": p["id"], "decision": "reject"}, "danger")
            if a.can("permits.revoke") and (a.is_ownership or p["issued_by"] == a.user_id):
                if p["status"] == "active":
                    ctrl += ui.post_button(v, "/portal/permits/decide", "Disable", {"permit_id": p["id"], "decision": "disable"})
                if p["status"] == "disabled":
                    ctrl += ui.post_button(v, "/portal/permits/decide", "Enable", {"permit_id": p["id"], "decision": "enable"})
                if p["status"] in {"active", "disabled", "pending"}:
                    ctrl += ui.post_button(v, "/portal/permits/decide", "Revoke", {"permit_id": p["id"], "decision": "revoke"}, "danger", "Permanently revoke this permit?")
            rules = ", ".join(rbac.BYPASS_RULES.get(r, r) for r in p["bypass_rules"])
            rows.append([f'<b class="mono">{esc(p["code"])}</b>', f'<span class="mono">{esc(p["discord_rule_id"] or "—")}</span>', esc(p["assignee"]),
                         esc(rbac.PERMIT_ACTIONS.get(p["action"], (p["action"],))[0]) + (f'<br><span class="dim">{esc(rules)}</span>' if rules else ""),
                         esc(p["reason"]), f'{esc(p["issuer"] or "—")}<br><span class="dim">approved: {esc(p["approver"] or "pending")}</span>',
                         esc(when(p["created_at"])), esc(when(p["expires_at"])), pill(p["status"]), f'<div class="row">{ctrl}</div>'])
        body = ui.header("Permit Management", "Permits", "Time-limited permissions to bypass rules or use bot functions, enforced by the bot itself.")
        c = await staff.counts()
        body += f'<div class="grid g3">{ui.stat("Active", c["active_permits"])}{ui.stat("Awaiting approval", c["pending_permits"], "", "warn" if c["pending_permits"] else "")}{ui.stat("Total issued", len(items))}</div>'
        if a.can("permits.create"):
            assignees = [m for m in await staff.list_staff() if a.is_ownership and (m["user_id"] != a.user_id or a.position == "owner") or (m["user_id"] != a.user_id and rbac.rank(m["position"]) < a.rank)]
            actions = "".join(f'<option value="{k}">{esc(l)}</option>' for k, (l, req) in rbac.PERMIT_ACTIONS.items() if a.can(req))
            bypass = "".join(f'<label style="flex-direction:row;align-items:center;gap:8px"><input type="checkbox" name="bypass" value="{k}"> {esc(l)}</label>' for k, l in rbac.BYPASS_RULES.items())
            default_exp = (datetime.now(timezone.utc) + timedelta(days=7)).strftime("%Y-%m-%d")
            body += (f'<div class="card" style="margin-top:14px"><h2>Create a permit</h2><form method="post" action="/portal/permits/create">{ui.csrf(v)}<div class="form">'
                     f'<label>Assign to<select name="assignee">{"".join(f"<option value={m['user_id']}>{esc(m['username'])} ({esc(rbac.label(m['position']))})</option>" for m in assignees)}</select></label>'
                     f'<label>Authorized action<select name="action">{actions}</select></label><label>Discord rule ID (optional)<input name="rule_id" inputmode="numeric" maxlength="20" placeholder="e.g. 1234567890123456"></label>'
                     f'<label>Expires on (UTC)<input type="date" name="expires" value="{default_exp}" required></label></div>'
                     f'<div style="margin:12px 0"><h3>Rules this permit may bypass</h3>{bypass}</div><label>Reason<input name="reason" required maxlength="400" placeholder="Why this permit is needed"></label>'
                     f'<p class="dim">You can only issue permits for actions you hold yourself, up to {rbac.MAX_PERMIT_DAYS if a.is_ownership else rbac.MAX_PERMIT_DAYS_NON_OWNERSHIP} days. '
                     + ("Ownership permits activate immediately." if a.is_ownership else "Your permits need ownership approval before they take effect.") +
                     '</p><button class="btn primary" type="submit">Create permit</button></form></div>')
        body += f'<div class="card" style="margin-top:14px"><h2>All permits</h2>{ui.table(["Permit", "Rule ID", "Assignee", "Authorized action", "Reason", "Issued / approved by", "Created", "Expires", "Status", ""], rows, "No permits yet.")}</div>'
        hist = [[esc(h["code"]), esc(h["event"]), esc(h["actor"] or "system"), esc(h["detail"] or ""), esc(when(h["at"]))] for h in await staff.permit_history(None, 40)]
        if manage:
            body += f'<div class="card" style="margin-top:14px"><h2>Permit history</h2>{ui.table(["Permit", "Event", "By", "Detail", "When"], hist)}</div>'
        return await page(ctx, request, "Permits", "permits", body)

    @app.post("/portal/permits/create")
    async def permit_create(request: Request) -> Response:
        ctx, form = await post_ctx(request, "permits.create", "Create permit")
        from urllib.parse import parse_qs
        multi = parse_qs((await request.body()).decode(), keep_blank_values=True)

        async def work() -> str:
            try:
                expires = datetime.strptime(form.get("expires", ""), "%Y-%m-%d").replace(tzinfo=timezone.utc, hour=23, minute=59)
            except ValueError as error:
                raise StaffError("Choose a valid expiration date.") from error
            pid = await staff.create_permit(ctx.actor, intval(form, "assignee"), form.get("action", ""), form.get("rule_id", ""),
                                            multi.get("bypass", []), form.get("reason", ""), expires, ctx.ip)
            return f"Permit created (#{pid})."
        return await safely(ctx, "Create permit", "/portal/permits", work)

    @app.post("/portal/permits/decide")
    async def permit_decide(request: Request) -> Response:
        ctx, form = await post_ctx(request, "permits.view", "Change permit state")

        async def work() -> str:
            await staff.decide_permit(ctx.actor, intval(form, "permit_id"), form.get("decision", ""), ctx.ip)
            return "Permit updated."
        return await safely(ctx, "Change permit state", "/portal/permits", work)

    # ------------------------------------------------------------------- audit
    @app.get("/portal/audit", response_class=HTMLResponse)
    async def audit(request: Request, q: str = Query(default="", max_length=60), p: int = Query(default=0, ge=0, le=10000),
                    sort: str = Query(default="desc"), cat: str = Query(default="all")) -> Response:
        ctx = await get_ctx(request, "audit.view", "View audit logs")
        sort = "asc" if sort == "asc" else "desc"
        actions = _AUDIT_CATEGORIES.get(cat, ())
        entries = await staff.list_audit(50, p * 50, q, sort, actions)
        qs = f"q={esc(q)}&sort={sort}&cat={cat if cat in _AUDIT_CATEGORIES else 'all'}"
        chips = "".join(
            f'<a class="btn sm {"primary" if cat == key else ""}" href="/portal/audit?cat={key}&sort={sort}&q={esc(q)}">{esc(label)}</a>'
            for key, (label, _) in _AUDIT_LABELS.items())
        sort_toggle = (f'<a class="btn sm" href="/portal/audit?{qs.replace("sort=" + sort, "sort=" + ("desc" if sort == "asc" else "asc"))}">'
                       f'{"Oldest first" if sort == "desc" else "Newest first"}</a>')
        ok, count, bad = await staff.verify_audit_chain()
        rows = [[f'<span class="mono">{e["seq"]}</span>', esc(when(e["at"])), esc(e["actor_label"]), f'<span class="mono">{esc(e["action"])}</span>',
                 esc(f'{e["target_type"] or ""} {e["target_id"] or ""}'), f'<span class="dim mono">{esc(str(e["detail"])[:140])}</span>', f'<span class="dim">{esc(e["ip"] or "")}</span>'] for e in entries]
        integrity = (pill(f"chain intact · {count} entries", "active") if ok else pill(f"TAMPERING DETECTED at entry {bad}", "critical"))
        nav = (f'<a class="btn sm" href="/portal/audit?{qs}&p={max(p - 1, 0)}">Previous page</a> <a class="btn sm" href="/portal/audit?{qs}&p={p + 1}">Next page</a>')
        body = ui.header("Audit Logs", "Immutable audit log", "Every security-relevant action is appended to a hash-chained log. The database rejects edits and deletes.")
        body += (f'<div class="card"><div class="row" style="justify-content:space-between"><form class="row" method="get"><input name="q" value="{esc(q)}" placeholder="Search action, actor or target id" style="min-width:260px">'
                 f'<input type="hidden" name="cat" value="{esc(cat)}"><input type="hidden" name="sort" value="{sort}"><button class="btn" type="submit">Search</button></form>{integrity}</div>'
                 f'<div class="row" style="margin:14px 0">{chips}{sort_toggle}</div>{ui.table(["#", "When", "Actor", "Action", "Target", "Detail", "IP"], rows, "No entries match.")}<div class="row" style="margin-top:12px">{nav}</div></div>')
        return await page(ctx, request, "Audit Logs", "audit", body)

    # ----------------------------------------------------------- bot / servers
    @app.get("/portal/bot", response_class=HTMLResponse)
    async def bot_config(request: Request) -> Response:
        ctx = await get_ctx(request, "bot.view", "View bot configuration")
        a = ctx.actor
        v = await view_for(ctx)
        from sentinel.administration.dashboard import _PROTECTION_LABELS
        guilds = sorted(getattr(deps.bot, "guilds", []), key=lambda g: str(g.name).lower())
        latency = getattr(deps.bot, "latency", None)
        sysinfo = system_snapshot()
        head = "".join(f"<th>{esc(label)}</th>" for label, _ in _PROTECTION_LABELS.values())
        rows = ""
        for g in guilds:
            cells = ""
            for feature in _PROTECTION_LABELS:
                on = await deps.bot.protection_enabled(g.id, feature)
                cells += "<td>" + (ui.post_button(v, "/portal/bot/protection", "On" if on else "Off", {"guild_id": g.id, "feature": feature, "enabled": "false" if on else "true"}, "primary" if on else "") if a.can("bot.config") else pill("on" if on else "off", "active" if on else "revoked")) + "</td>"
            rows += f"<tr><td><b>{esc(g.name)}</b><br><span class='dim'>{g.member_count or 0:,} members</span></td>{cells}</tr>"
        body = ui.header("Bot Configuration", "Bot configuration", "Live protection settings for every connected server." + ("" if a.can("bot.config") else " You have read-only access."))
        body += f'<div class="grid g4">{ui.stat("Servers", len(guilds))}{ui.stat("Gateway latency", f"{latency * 1000:.0f} ms" if isinstance(latency, float) and latency == latency else "n/a")}{ui.stat("CPU", f"{sysinfo["cpu_percent"]:.0f}%")}{ui.stat("Memory", f"{sysinfo["memory_percent"]:.0f}%")}</div>'
        body += f'<div class="card" style="margin-top:14px"><h2>Protections per server</h2><div class="scroll"><table><thead><tr><th>Server</th>{head}</tr></thead><tbody>{rows or "<tr><td>No servers connected.</td></tr>"}</tbody></table></div></div>'
        cmds = [[f'<span class="mono">{esc(n)}</span>', esc(d), f'<span class="mono">{esc(pm)}</span>'] for n, d, pm in rbac.BOT_COMMANDS]
        body += f'<div class="card" style="margin-top:14px"><h2>Bot commands</h2>{ui.table(["Command", "Description", "Needs"], cmds)}</div>'
        return await page(ctx, request, "Bot Configuration", "bot", body)

    @app.post("/portal/bot/protection")
    async def bot_protection(request: Request) -> Response:
        ctx, form = await post_ctx(request, "bot.config", "Change protection setting")
        from sentinel.administration.dashboard import _PROTECTION_LABELS
        gid = intval(form, "guild_id")
        feature, enabled = form.get("feature", ""), form.get("enabled")
        if feature not in _PROTECTION_LABELS or enabled not in {"true", "false"} or not any(g.id == gid for g in deps.bot.guilds):
            return go("/portal/bot", "Invalid protection change.", True)
        await deps.bot.set_protection_enabled(gid, feature, enabled == "true")
        await staff.audit(ctx.actor, "bot.protection", target_type="guild", target_id=gid, detail={"feature": feature, "enabled": enabled}, ip=ctx.ip)
        return go("/portal/bot", "Protection updated.")

    @app.get("/portal/servers", response_class=HTMLResponse)
    async def servers(request: Request) -> Response:
        ctx = await get_ctx(request, "servers.manage", "View server management")
        rows = []
        for g in sorted(getattr(deps.bot, "guilds", []), key=lambda g: str(g.name).lower()):
            link = (f'<a class="btn sm primary" href="/dashboard?guild_id={g.id}">Open settings</a>' if ctx.session.can_access(g.id)
                    else '<span class="dim">No dashboard access to this server</span>')
            rows.append([f"<b>{esc(g.name)}</b><br><span class='dim mono'>{g.id}</span>", f"{g.member_count or 0:,}", len(g.channels), len(g.roles), link])
        body = ui.header("Server Management", "Servers", "Connected Discord servers. Per-server channel routing and protections live in the server dashboard.")
        body += f'<div class="card">{ui.table(["Server", "Members", "Channels", "Roles", ""], [[str(c) for c in r] for r in rows], "Sentinel is not connected to any server.")}</div>'
        return await page(ctx, request, "Server Management", "servers", body)

    # ----------------------------------------------------------------- account
    @app.get("/portal/account", response_class=HTMLResponse)
    async def account(request: Request) -> Response:
        ctx = await get_ctx(request, None, "View account settings")
        v = await view_for(ctx)
        sessions = await staff.list_sessions(ctx.actor.user_id)
        access = await staff.access_history(ctx.actor.user_id, 20)
        rows = [[esc(s["ip"]), esc((s["user_agent"] or "")[:60]), esc(when(s["created_at"])), esc(when(s["last_seen_at"])),
                 pill("this session" if s["handle"] == ctx.handle else s["status"], "good" if s["handle"] == ctx.handle else s["status"]),
                 ui.post_button(v, "/portal/sessions/revoke", "Revoke", {"handle": s["handle"]}, "danger") if s["status"] == "active" and s["handle"] != ctx.handle else ""] for s in sessions]
        body = ui.header("Account Settings", "Your account", "Sessions, sign-in history and linked identity.")
        body += (f'<div class="grid g2"><div class="card"><h2>Identity</h2><dl><dt>Username</dt><dd>{esc(ctx.actor.username)}</dd><dt>Discord</dt><dd>{esc(ctx.profile.get("discord_username") or "not linked")}</dd></dl>'
                 '<div class="row"><a class="btn" href="/account">Sign-in and Discord settings</a></div>'
                 '<p class="dim">Staff sessions end after 30 idle minutes or 8 hours. Your Staff ID can only be changed by ownership.</p></div>'
                 f'<div class="card"><h2>Session security</h2><p class="muted">Sign out every other staff session if you suspect your account is in use elsewhere.</p>'
                 f'{ui.post_button(v, "/portal/sessions/revoke-others", "Revoke all other sessions", {}, "danger", "End all your other staff sessions?")}</div></div>')
        body += f'<div class="card" style="margin-top:14px"><h2>Your staff sessions</h2>{ui.table(["IP", "Device", "Started", "Last seen", "State", ""], rows)}</div>'
        body += f'<div class="card" style="margin-top:14px"><h2>Sign-in history</h2>{ui.table(["Event", "Detail", "IP", "When"], [[esc(x["event"].replace("_", " ")), esc(x["detail"] or ""), esc(x["ip"] or ""), esc(when(x["at"]))] for x in access])}</div>'
        return await page(ctx, request, "Account Settings", "account", body)

    @app.post("/portal/sessions/revoke-others")
    async def sessions_revoke_others(request: Request) -> Response:
        ctx, _ = await post_ctx(request, None, "Revoke other sessions")
        n = 0
        for s in await staff.list_sessions(ctx.actor.user_id):
            if s["status"] == "active" and s["handle"] != ctx.handle:
                await staff.revoke_session(ctx.actor, s["handle"], ctx.ip)
                n += 1
        return go("/portal/account", f"Revoked {n} other session(s).")

    # --------------------------------------------------------------- ownership
    @app.get("/portal/ownership", response_class=HTMLResponse)
    async def ownership(request: Request) -> Response:
        ctx = await get_ctx(request, "ownership.center", "Open Ownership Control Center")
        v = await view_for(ctx)
        c = await staff.counts()
        report = await staff.security_report(30)
        ok, count, bad = await staff.verify_audit_chain()
        pending_ids = [i for i in await staff.list_ids() if i["status"] == "pending"]
        pending_permits = [p for p in await staff.list_permits() if p["status"] == "pending"]
        sessions = [s for s in await staff.list_sessions(None) if s["status"] == "active"]
        body = ui.header("Ownership Control Center", "Ownership Control Center", "Exclusive to the Owner, Co-Owner and Assistant Owner.")
        body += f'<div class="grid g4">{ui.stat("Open incidents", c["open_incidents"], "", "warn" if c["open_incidents"] else "good")}{ui.stat("IDs awaiting activation", c["pending_ids"])}{ui.stat("Permits awaiting approval", c["pending_permits"])}{ui.stat("Locked accounts", c["locked"], "", "warn" if c["locked"] else "")}</div>'
        body += '<div class="grid g4" style="margin-top:14px">' + "".join(f'<a class="card" href="{h}"><b>{esc(n)}</b><br><span class="muted">{esc(d)}</span></a>' for n, h, d in [
            ("Security incidents", "/portal/security", "Review and resolve"), ("Manage staff and IDs", "/portal/staff-management", "Positions, IDs, locks"),
            ("Permits", "/portal/permits", "Approve and revoke"), ("Audit log", "/portal/audit", "Every ownership action")]) + "</div>"
        body += '<div class="grid g2" style="margin-top:14px">'
        body += f'<div class="card"><h2>Security report · {report["days"]} days</h2><h3>By trigger</h3>{ui.hbars(report["kinds"])}<h3 style="margin-top:12px">Outcomes</h3>{ui.hbars(list(report["outcomes"].items()))}<h3 style="margin-top:12px">Most flagged staff</h3>{ui.hbars(report["top_users"])}</div>'
        body += f'<div class="card"><h2>System health</h2><dl><dt>Audit chain</dt><dd>{pill(f"intact · {count} entries", "active") if ok else pill(f"broken at {bad}", "critical")}</dd><dt>Live staff sessions</dt><dd>{c["live_sessions"]}</dd><dt>Active IDs</dt><dd>{c["active_ids"]} ({c["suspended_ids"]} suspended)</dd><dt>Failed ID tries (24h)</dt><dd>{c["failed_24h"]}</dd></dl>'
        body += f'<h3>Staff activity · 14 days</h3>{ui.chart(await staff.activity_by_day(None))}</div></div>'
        rows = [[f'<span class="mono">{esc(mask_id(i["last4"]))}</span>', esc(i["username"]), ui.post_button(v, "/portal/staff-management/id/action", "Activate", {"id_ref": i["id"], "action": "activate"}, "primary")] for i in pending_ids]
        body += f'<div class="grid g2" style="margin-top:14px"><div class="card"><h2>IDs awaiting activation</h2>{ui.table(["ID", "Staff", ""], rows, "None pending.")}</div>'
        prow = [[esc(p["code"]), esc(p["assignee"]), esc(p["issuer"]), '<a class="btn sm" href="/portal/permits">Review</a>'] for p in pending_permits]
        body += f'<div class="card"><h2>Permits awaiting approval</h2>{ui.table(["Permit", "For", "Issued by", ""], prow, "None pending.")}</div></div>'
        srows = [[esc(s["username"]), esc(s["ip"]), esc(when(s["last_seen_at"])), ui.post_button(v, "/portal/sessions/revoke", "Revoke", {"handle": s["handle"], "back": "/portal/ownership"}, "danger")] for s in sessions]
        body += f'<div class="card" style="margin-top:14px"><h2>All live staff sessions</h2>{ui.table(["Staff", "IP", "Last seen", ""], srows, "No live sessions.")}</div>'
        acts = [[esc(x["username"]), esc(x["action"]), pill("allowed" if x["allowed"] else "blocked", "active" if x["allowed"] else "revoked"), esc(when(x["at"]))] for x in await staff.activity_history(None, 15)]
        body += f'<div class="card" style="margin-top:14px"><h2>Latest administrative activity</h2>{ui.table(["Staff", "Action", "Result", "When"], acts)}</div>'
        return await page(ctx, request, "Ownership Control Center", "ownership", body)
