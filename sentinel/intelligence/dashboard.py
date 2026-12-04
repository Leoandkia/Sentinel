"""GLOBAL INTELLIGENCE section of the Sentinel dashboard (server-rendered, no external assets)."""
from __future__ import annotations

from typing import Any, Awaitable, Callable

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from sentinel.administration import pages
from sentinel.administration.pages import esc
from sentinel.intelligence.service import Lookup, parse_user_id
from sentinel.intelligence.store import CATEGORIES, VERIFICATION_STATUSES
from sentinel.monitoring.system import system_snapshot

SECTIONS = [
    ("overview", "Overview", "/intel"),
    ("search", "Global ID search", "/intel/search"),
    ("reports", "Threat reports", "/intel/reports"),
    ("blacklist", "Blacklist", "/intel/blacklist"),
    ("communities", "Communities", "/intel/communities"),
    ("history", "Incident history", "/intel/history"),
    ("verifications", "Pending verifications", "/intel/verifications"),
    ("appeals", "Appeals", "/intel/appeals"),
    ("notifications", "Security notifications", "/intel/notifications"),
    ("settings", "Settings", "/intel/settings"),
]
_BADGES = {
    "verified": "ok", "unverified": "warn", "pending_review": "warn", "disputed": "bad",
    "rejected": "mut", "expired": "mut", "active": "bad", "lifted": "mut", "none": "mut",
    "pending": "warn", "approved": "ok", "denied": "bad", "withdrawn": "mut",
}

CSS = """
.intel{--gold:#d4af37;--gold2:#a8871f}
.intel h1{margin:0 0 4px}.intel .lead{color:#a39a88;margin:0 0 18px}
.intel .tabs{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 22px}
.intel .tabs a{padding:7px 12px;border:1px solid #2a2418;border-radius:9px;color:#a39a88;font-weight:600;font-size:13px}
.intel .tabs a:hover{color:#f4efe6;background:#171410}
.intel .tabs a.on{color:#140e03;background:var(--gold);border-color:var(--gold)}
.intel .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:22px}
.intel .card{background:#100e0b;border:1px solid #2a2418;border-radius:12px;padding:16px}
.intel .card b{display:block;font-size:28px;color:var(--gold);letter-spacing:-.02em}
.intel .card span{color:#a39a88;font-size:12px;text-transform:uppercase;letter-spacing:.12em}
.intel .panel{background:#100e0b;border:1px solid #2a2418;border-radius:12px;padding:18px;margin-bottom:18px}
.intel h2{font-size:15px;margin:0 0 12px;color:var(--gold)}
.intel table{width:100%;border-collapse:collapse;font-size:13px}
.intel th{text-align:left;color:#a39a88;font-size:11px;letter-spacing:.1em;text-transform:uppercase;padding:8px;border-bottom:1px solid #2a2418}
.intel td{padding:9px 8px;border-bottom:1px solid #1d1912;vertical-align:top}
.intel tr:hover td{background:#14110d}
.intel .badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid}
.intel .badge.ok{color:#5fd49a;border-color:#5fd49a55;background:#5fd49a14}
.intel .badge.warn{color:#f5c26b;border-color:#f5c26b55;background:#f5c26b14}
.intel .badge.bad{color:#ff6b7a;border-color:#ff6b7a55;background:#ff6b7a14}
.intel .badge.mut{color:#a39a88;border-color:#3a3020;background:#171410}
.intel input,.intel select,.intel textarea{background:#080706;border:1px solid #3a3020;border-radius:8px;color:#f4efe6;padding:8px 10px;font:inherit}
.intel input:focus,.intel select:focus,.intel textarea:focus{outline:2px solid var(--gold);outline-offset:1px}
.intel .search{width:100%;max-width:360px;margin-bottom:12px}
.intel form.inline{display:inline-flex;gap:6px;align-items:center;flex-wrap:wrap;margin:2px 0}
.intel form.stack{display:grid;gap:10px;max-width:520px}
.intel button{background:linear-gradient(135deg,var(--gold),var(--gold2));color:#140e03;font-weight:700;border:0;border-radius:8px;padding:8px 14px;cursor:pointer}
.intel button.danger{background:#3a1218;color:#ff9aa5;border:1px solid #ff6b7a55}
.intel button.ghost{background:#171410;color:#f4efe6;border:1px solid #3a3020}
.intel .flash{padding:10px 14px;border-radius:10px;border:1px solid #d4af3755;background:#d4af3718;margin-bottom:16px}
.intel .muted{color:#a39a88}.intel .empty{color:#6e6654;padding:18px 0}
.intel dl{display:grid;grid-template-columns:160px 1fr;gap:8px 14px;margin:0}.intel dt{color:#a39a88}.intel dd{margin:0;word-break:break-word}
"""

SEARCH_JS = """
document.querySelectorAll('input.search').forEach(function(box){
  box.addEventListener('input',function(){
    var q=box.value.toLowerCase();
    document.querySelectorAll(box.dataset.table+' tbody tr').forEach(function(row){
      row.style.display=row.textContent.toLowerCase().indexOf(q)>-1?'':'none';
    });
  });
});
"""


def badge(value: str) -> str:
    label = VERIFICATION_STATUSES.get(value, value.replace("_", " ").capitalize())
    return f'<span class="badge {_BADGES.get(value, "mut")}">{esc(label)}</span>'


def table(table_id: str, headers: list[str], rows: list[list[str]], empty: str = "Nothing here yet.") -> str:
    if not rows:
        return f'<p class="empty">{esc(empty)}</p>'
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return (
        f'<input class="search" type="search" placeholder="Search this table" aria-label="Search this table" '
        f'data-table="#{table_id}"><div style="overflow-x:auto"><table id="{table_id}"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def _confirm_form(action: str, csrf: str, label: str, message: str, fields: str = "", cls: str = "danger") -> str:
    return (
        f'<form class="inline" method="post" action="{esc(action)}" onsubmit="return confirm(\'{esc(message)}\')">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf)}">{fields}'
        f'<button class="{cls}" type="submit">{esc(label)}</button></form>'
    )


def _category_options(selected: str = "", blank: str = "") -> str:
    first = f'<option value="">{esc(blank)}</option>' if blank else ""
    return first + "".join(
        f'<option value="{k}"{" selected" if k == selected else ""}>{esc(v)}</option>' for k, v in CATEGORIES.items()
    )


def _status_options(selected: str = "", blank: str = "") -> str:
    first = f'<option value="">{esc(blank)}</option>' if blank else ""
    return first + "".join(
        f'<option value="{k}"{" selected" if k == selected else ""}>{esc(v)}</option>'
        for k, v in VERIFICATION_STATUSES.items()
    )


def _reporter(report: dict[str, Any]) -> str:
    if report["reporter_guild_id"] == 0:
        return "Sentinel staff"
    return esc(report.get("reporter_guild_name") or f"Community {report['reporter_guild_id']}")


def _report_rows(reports: list[dict[str, Any]]) -> list[list[str]]:
    return [
        [
            f'<a href="/intel/reports/{r["id"]}">#{r["id"]}</a>',
            f'<code>{r["target_user_id"]}</code>',
            esc(CATEGORIES.get(r["category"], r["category"])),
            badge(r["verification_status"]) + (badge("active") if r["blacklist_status"] == "active" else "")
            + (badge("withdrawn") if r["withdrawn"] else ""),
            _reporter(r),
            esc(r["created_at"][:10]),
        ]
        for r in reports
    ]


_REPORT_HEADERS = ["Report", "User ID", "Category", "Status", "Reported by", "Date"]


def render_lookup(found: Lookup, csrf: str, manage: bool) -> str:
    identity = found.identity
    meta = [f"<dt>User ID</dt><dd><code>{found.user_id}</code></dd>"]
    if identity is None:
        meta.append("<dt>Discord account</dt><dd>No account exists with this ID.</dd>")
    else:
        if identity.get("name"):
            meta.append(f"<dt>Account</dt><dd>{esc(identity['name'])}{' (bot)' if identity.get('bot') else ''}</dd>")
        meta.append(f"<dt>Created</dt><dd>{esc(identity['created_at'].strftime('%Y-%m-%d'))}</dd>")
    blocks = [f'<div class="panel"><h2>Identity</h2><dl>{"".join(meta)}</dl></div>']
    if found.servers is not None:
        rows = [[esc(s["name"]), f'<code>{s["id"]}</code>', esc(s["members"]), esc((s["joined_at"] or "—")[:10])]
                for s in found.servers]
        blocks.append(f'<div class="panel"><h2>Servers with this account ({len(found.servers)})</h2>'
                      f'{table("t-srv", ["Server", "Server ID", "Members", "Joined"], rows, "Not in any server Sentinel is in.")}</div>')
    if found.blacklist:
        blocks.append(f'<div class="panel"><h2>Blacklisted</h2>{table("t-bl", _REPORT_HEADERS, _report_rows(found.blacklist))}</div>')
    blocks.append(f'<div class="panel"><h2>Verified reports ({len(found.verified)})</h2>'
                  f'{table("t-ver", _REPORT_HEADERS, _report_rows(found.verified), "No verified reports.")}</div>')
    blocks.append(f'<div class="panel"><h2>Unverified reports ({len(found.unverified)})</h2>'
                  '<p class="muted">Not reviewed by Sentinel staff. Do not treat as established fact.</p>'
                  f'{table("t-unv", _REPORT_HEADERS, _report_rows(found.unverified), "No unverified reports.")}</div>')
    return "".join(blocks)


def register_intel(
    app: FastAPI,
    *,
    bot: Any,
    settings: Any,
    staff: Any,
    authz: Any,
    authenticate: Callable[[Request], Awaitable[Any]],
    parse_form: Callable[[Request], Awaitable[dict[str, str]]],
    require_same_origin: Callable[[Request], None],
    require_csrf: Callable[[Any, dict], None],
) -> None:
    def service():
        return getattr(bot, "intel_service", None)

    async def access(session: Any) -> tuple[bool, bool]:
        """(can view, can manage). Admins and active staff view; admins and servers.manage staff act."""
        if staff is None:
            return bool(session.user.is_admin), bool(session.user.is_admin)
        profile = await authz.sync_profile(staff, session.user)
        if profile and profile["status"] == "active":
            return True, staff.actor_from_profile(profile).can("servers.manage")
        return bool(session.user.is_admin), bool(session.user.is_admin)

    async def viewer(session: Any = Depends(authenticate)) -> tuple[Any, bool]:
        can_view, can_manage = await access(session)
        if not can_view:
            raise HTTPException(status_code=404, detail="Not found")
        return session, can_manage

    async def manager(session: Any = Depends(authenticate)) -> Any:
        can_view, can_manage = await access(session)
        if not can_manage:
            raise HTTPException(status_code=403, detail="Your account cannot change Global Intelligence data.")
        return session

    def render(session: Any, active: str, title: str, body: str, message: str = "") -> HTMLResponse:
        page = pages.Page(
            username=session.user.username, csrf=session.csrf_token, is_admin=session.user.is_admin,
            system=system_snapshot(), connected=len(getattr(bot, "guilds", [])),
        )
        page.extra["intel"] = True
        tabs = "".join(
            f'<a href="{href}" class="{"on" if key == active else ""}">{esc(label)}</a>' for key, label, href in SECTIONS
        )
        flash = f'<div class="flash" role="status">{esc(message)}</div>' if message else ""
        content = (
            f'<div class="intel"><style>{CSS}</style><div class="eyebrow">GLOBAL INTELLIGENCE</div>'
            f"<h1>{esc(title)}</h1><nav class=\"tabs\" aria-label=\"Global Intelligence\">{tabs}</nav>{flash}{body}</div>"
        )
        return HTMLResponse(
            pages.shell(page, "Global Intelligence", content, "intel", SEARCH_JS),
            headers={"Cache-Control": "no-store"},
        )

    def unavailable(session: Any) -> HTMLResponse:
        return render(session, "overview", "Overview", '<p class="empty">Global Intelligence is disabled or its database is unavailable.</p>')

    def go(path: str, message: str, ok: bool = True) -> RedirectResponse:
        from urllib.parse import quote

        return RedirectResponse(f"{path}{'&' if '?' in path else '?'}m={quote(message[:200])}", status_code=303)

    def flash_of(request: Request) -> str:
        return request.query_params.get("m", "")[:200]

    async def post(request: Request, session: Any) -> dict[str, str]:
        require_same_origin(request)
        form = await parse_form(request)
        require_csrf(session, form)
        return form

    # ------------------------------------------------------------------- pages
    @app.get("/intel", response_class=HTMLResponse)
    async def intel_overview(request: Request, who: tuple = Depends(viewer)) -> HTMLResponse:
        session, _ = who
        svc = service()
        if svc is None or not svc.enabled:
            return unavailable(session)
        counts = await svc.overview()
        labels = [("communities", "Communities"), ("reports", "Reports"), ("verified", "Verified"),
                  ("pending", "Awaiting review"), ("blacklisted", "Blacklisted"), ("appeals", "Open appeals")]
        cards = "".join(f'<div class="card"><b>{counts.get(k, 0)}</b><span>{label}</span></div>' for k, label in labels)
        recent = table("t-recent", _REPORT_HEADERS, _report_rows((await svc.reports(limit=8))), "No reports yet.")
        body = f'<div class="cards">{cards}</div><div class="panel"><h2>Latest reports</h2>{recent}</div>'
        return render(session, "overview", "Overview", body, flash_of(request))

    @app.get("/intel/search", response_class=HTMLResponse)
    async def intel_search(request: Request, who: tuple = Depends(viewer)) -> HTMLResponse:
        session, manage = who
        svc = service()
        if svc is None or not svc.enabled:
            return unavailable(session)
        raw = request.query_params.get("q", "")
        form = (
            '<form class="inline" method="get" action="/intel/search"><input name="q" placeholder="Discord user ID" '
            f'value="{esc(raw)}" aria-label="Discord user ID" required><button type="submit">Search</button></form>'
        )
        body = f'<div class="panel">{form}</div>'
        if raw:
            target = parse_user_id(raw)
            if target is None:
                body += '<p class="empty">Enter a numeric Discord user ID.</p>'
            else:
                found = await svc.lookup_for_dashboard(target, session.user.id)
                body += render_lookup(found, session.csrf_token, manage) if found else '<p class="empty">Lookup failed.</p>'
        return render(session, "search", "Global ID search", body)

    @app.get("/intel/reports", response_class=HTMLResponse)
    async def intel_reports(request: Request, who: tuple = Depends(viewer)) -> HTMLResponse:
        session, _ = who
        svc = service()
        if svc is None or not svc.enabled:
            return unavailable(session)
        status, category = request.query_params.get("status", ""), request.query_params.get("category", "")
        reports = await svc.reports(
            status=status if status in VERIFICATION_STATUSES else None,
            category=category if category in CATEGORIES else None, limit=300,
        )
        filters = (
            '<form class="inline" method="get" action="/intel/reports">'
            f'<select name="status" aria-label="Status">{_status_options(status, "Any status")}</select>'
            f'<select name="category" aria-label="Category">{_category_options(category, "Any category")}</select>'
            '<button class="ghost" type="submit">Filter</button></form>'
        )
        body = f'<div class="panel">{filters}{table("t-reports", _REPORT_HEADERS, _report_rows(reports), "No matching reports.")}</div>'
        return render(session, "reports", "Threat reports", body)

    @app.get("/intel/reports/{report_id}", response_class=HTMLResponse)
    async def intel_report(report_id: int, request: Request, who: tuple = Depends(viewer)) -> HTMLResponse:
        session, manage = who
        svc = service()
        if svc is None or not svc.enabled:
            return unavailable(session)
        report = await svc.report(report_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Report not found")
        facts = [
            ("Target user", f'<code>{report["target_user_id"]}</code>'),
            ("Category", esc(CATEGORIES.get(report["category"], report["category"]))),
            ("Verification", badge(report["verification_status"])),
            ("Blacklist", badge(report["blacklist_status"])),
            ("Reported by", _reporter(report)),
            ("Summary", esc(report["summary"])),
            ("Evidence", esc(report["evidence"]) or '<span class="muted">None supplied</span>'),
            ("Submitted", esc(report["created_at"])),
            ("Expires", esc(report["expires_at"] or "Never")),
            ("Staff note", esc(report["verification_note"]) or '<span class="muted">None</span>'),
        ]
        if report["withdrawn"]:
            facts.append(("Withdrawn", esc(report["withdrawn_at"])))
        body = '<div class="panel"><dl>' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in facts) + "</dl></div>"
        if manage:
            csrf = session.csrf_token
            verify = (
                f'<form class="stack" method="post" action="/intel/reports/{report_id}/verify" '
                f'onsubmit="return confirm(\'Change this report&#39;s verification status?\')">'
                f'<input type="hidden" name="csrf_token" value="{esc(csrf)}">'
                f'<select name="status" aria-label="New status">{_status_options(report["verification_status"])}</select>'
                '<textarea name="note" rows="2" maxlength="500" placeholder="Staff note (optional)"></textarea>'
                '<button type="submit">Update verification</button></form>'
            )
            actions = verify
            if not report["withdrawn"]:
                actions += _confirm_form(f"/intel/reports/{report_id}/withdraw", csrf, "Withdraw report",
                                         "Withdraw this report? It will no longer be shown to communities.")
            body += f'<div class="panel"><h2>Staff actions</h2>{actions}</div>'
        return render(session, "reports", f"Report #{report_id}", body, flash_of(request))

    @app.get("/intel/blacklist", response_class=HTMLResponse)
    async def intel_blacklist(request: Request, who: tuple = Depends(viewer)) -> HTMLResponse:
        session, manage = who
        svc = service()
        if svc is None or not svc.enabled:
            return unavailable(session)
        records = await svc.blacklist(300)
        rows = []
        for r in records:
            row = [f'<a href="/intel/reports/{r["id"]}">#{r["id"]}</a>', f'<code>{r["target_user_id"]}</code>',
                   esc(CATEGORIES.get(r["category"], r["category"])), esc(r["summary"][:120]), esc(r["created_at"][:10])]
            if manage:
                row.append(_confirm_form("/intel/blacklist/lift", session.csrf_token, "Lift",
                                         "Lift this blacklist record?",
                                         f'<input type="hidden" name="user_id" value="{r["target_user_id"]}">', "ghost"))
            rows.append(row)
        headers = ["Report", "User ID", "Category", "Reason", "Since"] + (["Action"] if manage else [])
        body = f'<div class="panel">{table("t-black", headers, rows, "No active blacklist records.")}</div>'
        if manage:
            body += (
                '<div class="panel"><h2>Add blacklist record</h2>'
                '<form class="stack" method="post" action="/intel/blacklist/add" '
                'onsubmit="return confirm(\'Blacklist this account? Every participating community will see it.\')">'
                f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
                '<input name="user_id" placeholder="Discord user ID" required pattern="[0-9]{15,20}">'
                f'<select name="category" aria-label="Category">{_category_options()}</select>'
                '<textarea name="reason" rows="2" maxlength="500" placeholder="Reason" required></textarea>'
                '<button type="submit">Blacklist</button></form></div>'
            )
        return render(session, "blacklist", "Blacklist database", body, flash_of(request))

    @app.get("/intel/communities", response_class=HTMLResponse)
    async def intel_communities(request: Request, who: tuple = Depends(viewer)) -> HTMLResponse:
        session, _ = who
        svc = service()
        if svc is None or not svc.enabled:
            return unavailable(session)
        rows = [
            [esc(c["guild_name"]), f'<code>{c["guild_id"]}</code>', esc(c["registered_at"][:10]),
             badge("verified") if c["share_reports"] else badge("withdrawn"),
             "Shown" if c["share_guild_name"] else "Anonymous",
             "On" if c["alerts_enabled"] else "Off"]
            for c in await svc.communities()
        ]
        body = '<div class="panel">' + table(
            "t-comm", ["Community", "Server ID", "Joined", "Shares reports", "Name", "Join alerts"], rows,
            "No communities have joined yet.",
        ) + "</div>"
        return render(session, "communities", "Participating communities", body)

    @app.get("/intel/history", response_class=HTMLResponse)
    async def intel_history(request: Request, who: tuple = Depends(viewer)) -> HTMLResponse:
        session, _ = who
        svc = service()
        if svc is None or not svc.enabled:
            return unavailable(session)
        raw = request.query_params.get("user_id", "")
        form = (
            '<form class="inline" method="get" action="/intel/history"><input name="user_id" '
            f'placeholder="Filter by user ID (optional)" value="{esc(raw)}" aria-label="User ID"><button type="submit">Show</button></form>'
        )
        target = parse_user_id(raw) if raw else None
        reports = await svc.history(target, None, True) if target else await svc.reports(limit=300)
        body = f'<div class="panel">{form}{table("t-hist", _REPORT_HEADERS, _report_rows(reports), "No incidents recorded.")}</div>'
        return render(session, "history", "Incident history", body)

    @app.get("/intel/verifications", response_class=HTMLResponse)
    async def intel_verifications(request: Request, who: tuple = Depends(viewer)) -> HTMLResponse:
        session, manage = who
        svc = service()
        if svc is None or not svc.enabled:
            return unavailable(session)
        pending = [r for r in await svc.reports(include_withdrawn=False, limit=300)
                   if r["verification_status"] in ("unverified", "pending_review")]
        rows = []
        for r in pending:
            row = _report_rows([r])[0]
            if manage:
                row.append(
                    f'<form class="inline" method="post" action="/intel/reports/{r["id"]}/verify" '
                    f'onsubmit="return confirm(\'Apply this decision to report #{r["id"]}?\')">'
                    f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
                    '<select name="status" aria-label="Decision"><option value="verified">Verify</option>'
                    '<option value="rejected">Reject</option><option value="disputed">Dispute</option>'
                    '<option value="pending_review">Needs review</option></select>'
                    '<button type="submit">Apply</button></form>'
                )
            rows.append(row)
        headers = _REPORT_HEADERS + (["Decision"] if manage else [])
        body = f'<div class="panel">{table("t-pend", headers, rows, "Nothing is waiting for verification.")}</div>'
        return render(session, "verifications", "Pending verifications", body, flash_of(request))

    @app.get("/intel/appeals", response_class=HTMLResponse)
    async def intel_appeals(request: Request, who: tuple = Depends(viewer)) -> HTMLResponse:
        session, manage = who
        svc = service()
        if svc is None or not svc.enabled:
            return unavailable(session)
        rows = []
        for a in await svc.appeals():
            row = [f"#{a['id']}", f'<a href="/intel/reports/{a["report_id"]}">#{a["report_id"]}</a>',
                   f'<code>{a["appellant_user_id"]}</code>', esc(a["statement"][:200]), badge(a["status"]),
                   esc(a["created_at"][:10])]
            if manage:
                row.append(
                    f'<form class="inline" method="post" action="/intel/appeals/{a["id"]}/resolve" '
                    f'onsubmit="return confirm(\'Resolve appeal #{a["id"]}?\')">'
                    f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
                    '<input name="note" maxlength="500" placeholder="Note">'
                    '<select name="decision" aria-label="Decision"><option value="approve">Approve</option>'
                    '<option value="deny">Deny</option></select><button type="submit">Resolve</button></form>'
                    if a["status"] == "pending" else esc(a["resolution_note"] or "—")
                )
            rows.append(row)
        headers = ["Appeal", "Report", "Appellant", "Statement", "Status", "Filed"] + (["Resolution"] if manage else [])
        body = f'<div class="panel">{table("t-app", headers, rows, "No appeals filed.")}</div>'
        return render(session, "appeals", "Appeals", body, flash_of(request))

    @app.get("/intel/notifications", response_class=HTMLResponse)
    async def intel_notifications(request: Request, who: tuple = Depends(viewer)) -> HTMLResponse:
        session, _ = who
        svc = service()
        if svc is None or not svc.enabled:
            return unavailable(session)
        rows = [[esc(e["created_at"]), esc(e["action"].replace("_", " ")), esc(e["target"]), esc(e["detail"]),
                 esc(e["actor_id"] if e["actor_id"] is not None else "system")]
                for e in await svc.audit_entries(notifications_only=True, limit=150)]
        body = f'<div class="panel">{table("t-notes", ["When", "Event", "Target", "Detail", "Actor"], rows, "No security notifications.")}</div>'
        return render(session, "notifications", "Security notifications", body)

    @app.get("/intel/settings", response_class=HTMLResponse)
    async def intel_settings(request: Request, who: tuple = Depends(viewer)) -> HTMLResponse:
        session, manage = who
        svc = service()
        if svc is None or not svc.enabled:
            return unavailable(session)
        values = [
            ("Report expiry", f"{svc.default_expiration_days} days"),
            ("Report rate limit", f"{svc.report_limiter.limit} per {svc.report_limiter.window}s per user"),
            ("Retention", f"{svc.retention_days} days after a report closes"),
        ]
        body = '<div class="panel"><h2>Configuration</h2><dl>' + "".join(
            f"<dt>{esc(k)}</dt><dd>{esc(v)}</dd>" for k, v in values
        ) + '</dl><p class="muted">Set with INTEL_* environment variables.</p></div>'
        if manage:
            options = "".join(f'<option value="{esc(g.id)}">{esc(g.name)}</option>' for g in getattr(bot, "guilds", []))
            body += (
                '<div class="panel"><h2>Community sharing</h2>'
                '<form class="stack" method="post" action="/intel/communities/prefs" '
                'onsubmit="return confirm(\'Update sharing preferences for this community?\')">'
                f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
                f'<select name="guild_id" aria-label="Community">{options}</select>'
                '<label><input type="checkbox" name="share_guild_name" value="1"> Show community name on reports</label>'
                '<label><input type="checkbox" name="share_reports" value="1"> Share reports with other communities</label>'
                '<label><input type="checkbox" name="alerts_enabled" value="1"> Alert on join of members with verified reports</label>'
                '<button type="submit">Save</button></form></div>'
            )
        return render(session, "settings", "Settings", body, flash_of(request))

    # ----------------------------------------------------------------- actions
    @app.post("/intel/reports/{report_id}/verify")
    async def intel_verify(report_id: int, request: Request, session: Any = Depends(manager)) -> Response:
        form = await post(request, session)
        svc = service()
        if svc is None:
            raise HTTPException(status_code=503, detail="Global Intelligence is unavailable")
        result = await svc.verify(report_id, form.get("status", ""), session.user.id, form.get("note", ""), staff=True)
        return go(f"/intel/reports/{report_id}", result.message, result.ok)

    @app.post("/intel/reports/{report_id}/withdraw")
    async def intel_withdraw(report_id: int, request: Request, session: Any = Depends(manager)) -> Response:
        await post(request, session)
        svc = service()
        if svc is None:
            raise HTTPException(status_code=503, detail="Global Intelligence is unavailable")
        result = await svc.withdraw(report_id, session.user.id, None, staff=True)
        return go(f"/intel/reports/{report_id}", result.message, result.ok)

    @app.post("/intel/blacklist/add")
    async def intel_blacklist_add(request: Request, session: Any = Depends(manager)) -> Response:
        form = await post(request, session)
        svc = service()
        target = parse_user_id(form.get("user_id", ""))
        if svc is None or target is None:
            return go("/intel/blacklist", "Enter a valid Discord user ID.", False)
        result = await svc.blacklist_add(target, form.get("category", ""), form.get("reason", ""), session.user.id, staff=True)
        return go("/intel/blacklist", result.message, result.ok)

    @app.post("/intel/blacklist/lift")
    async def intel_blacklist_lift(request: Request, session: Any = Depends(manager)) -> Response:
        form = await post(request, session)
        svc = service()
        target = parse_user_id(form.get("user_id", ""))
        if svc is None or target is None:
            return go("/intel/blacklist", "Enter a valid Discord user ID.", False)
        result = await svc.blacklist_lift(target, session.user.id, form.get("note", ""), staff=True)
        return go("/intel/blacklist", result.message, result.ok)

    @app.post("/intel/appeals/{appeal_id}/resolve")
    async def intel_resolve(appeal_id: int, request: Request, session: Any = Depends(manager)) -> Response:
        form = await post(request, session)
        svc = service()
        if svc is None:
            raise HTTPException(status_code=503, detail="Global Intelligence is unavailable")
        result = await svc.resolve_appeal(
            appeal_id, form.get("decision") == "approve", session.user.id, form.get("note", ""), staff=True
        )
        return go("/intel/appeals", result.message, result.ok)

    @app.post("/intel/communities/prefs")
    async def intel_prefs(request: Request, session: Any = Depends(manager)) -> Response:
        form = await post(request, session)
        svc = service()
        try:
            guild_id = int(form.get("guild_id", ""))
        except ValueError:
            return go("/intel/settings", "Choose a community.", False)
        if svc is None:
            raise HTTPException(status_code=503, detail="Global Intelligence is unavailable")
        result = await svc.set_sharing(
            guild_id, session.user.id,
            share_guild_name=form.get("share_guild_name") == "1",
            share_reports=form.get("share_reports") == "1",
            alerts_enabled=form.get("alerts_enabled") == "1",
        )
        return go("/intel/settings", result.message, result.ok)

    # --------------------------------------------------------------------- JSON
    def _json_error(status_code: int, message: str) -> JSONResponse:
        return JSONResponse({"error": message}, status_code=status_code)

    @app.get("/api/intel/overview")
    async def api_overview(who: tuple = Depends(viewer)) -> JSONResponse:
        svc = service()
        if svc is None or not svc.enabled:
            return _json_error(503, "Global Intelligence is unavailable")
        return JSONResponse(await svc.overview(), headers={"Cache-Control": "no-store"})

    @app.get("/api/intel/lookup/{user_id}")
    async def api_lookup(user_id: str, who: tuple = Depends(viewer)) -> JSONResponse:
        session, _ = who
        svc = service()
        target = parse_user_id(user_id)
        if svc is None or not svc.enabled:
            return _json_error(503, "Global Intelligence is unavailable")
        if target is None:
            return _json_error(400, "Invalid user ID")
        found = await svc.lookup_for_dashboard(target, session.user.id)
        if found is None:
            return _json_error(503, "Lookup failed")
        identity = dict(found.identity or {})
        if identity.get("created_at"):
            identity["created_at"] = identity["created_at"].isoformat()
        return JSONResponse(
            {"user_id": str(target), "identity": identity or None, "verified": found.verified,
             "unverified": found.unverified, "blacklist": found.blacklist,
             "servers": found.servers},
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/api/intel/reports")
    async def api_reports(request: Request, who: tuple = Depends(viewer)) -> JSONResponse:
        svc = service()
        if svc is None or not svc.enabled:
            return _json_error(503, "Global Intelligence is unavailable")
        status, category = request.query_params.get("status", ""), request.query_params.get("category", "")
        reports = await svc.reports(
            status=status if status in VERIFICATION_STATUSES else None,
            category=category if category in CATEGORIES else None, limit=200,
        )
        return JSONResponse({"reports": reports}, headers={"Cache-Control": "no-store"})
