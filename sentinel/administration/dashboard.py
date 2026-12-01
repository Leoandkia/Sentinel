from __future__ import annotations

import asyncio
import html
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from string import Template
from typing import AsyncIterator

import discord
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from config import Settings
from sentinel.database.manager import Database
from sentinel.monitoring.server import guild_snapshot
from sentinel.monitoring.system import system_snapshot
from sentinel.security.auth import DashboardLoginLimiter, verify_dashboard_credentials

logger = logging.getLogger(__name__)
basic_auth = HTTPBasic(auto_error=False)


def _render_dashboard_template(values: dict[str, str]) -> str:
    template_path = Path(__file__).parent / "templates" / "dashboard.html"
    try:
        template_source = template_path.read_text(encoding="utf-8")
    except OSError:
        logger.exception("Could not read dashboard template from %s", template_path)
        raise
    return Template(template_source).substitute(values)


def create_dashboard_app(
    bot: discord.Client, database: Database, settings: Settings
) -> FastAPI:
    app = FastAPI(title="Sentinel", docs_url=None, redoc_url=None)
    login_limiter = DashboardLoginLimiter()

    async def authenticate(
        request: Request,
        credentials: HTTPBasicCredentials | None = Depends(basic_auth),
    ) -> str:
        client = request.client.host if request.client else "unknown"
        if login_limiter.is_limited(client):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts; try again later",
                headers={"Retry-After": "60"},
            )
        if credentials is None or not verify_dashboard_credentials(
            credentials.username,
            credentials.password,
            settings.dashboard_username,
            settings.dashboard_password,
        ):
            login_limiter.record_failure(client)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers={"WWW-Authenticate": 'Basic realm="Sentinel"'},
            )
        login_limiter.clear(client)
        return credentials.username

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(
        _: str = Depends(authenticate),
        guild_id: int | None = Query(default=None),
    ) -> HTMLResponse:
        guilds = bot.guilds
        selected = next((guild for guild in guilds if guild.id == guild_id), None)
        if guild_id is not None and selected is None:
            raise HTTPException(status_code=404, detail="Server not found")
        incidents: list[dict[str, object]] = []
        if selected is not None:
            incidents = await database.recent_incidents(selected.id, 20)
        def render_server_row(row: dict[str, int | str]) -> str:
            is_selected = row["guild_id"] == guild_id
            selected_class = " selected" if is_selected else ""
            current_page = ' aria-current="page"' if is_selected else ""
            return (
                f'<a class="server-card{selected_class}" '
                f'href="/?guild_id={row["guild_id"]}"{current_page}>'
                '<span class="server-card-copy">'
                f'<span class="server-name">{html.escape(str(row["name"]))}</span>'
                f'<span class="server-meta">{row["member_count"]:,} members · '
                f'{row["channel_count"]} channels</span></span>'
                '<span class="server-arrow" aria-hidden="true">→</span></a>'
            )

        server_rows = "".join(
            render_server_row(row)
            for row in (guild_snapshot(guild) for guild in guilds)
        )
        incident_rows = "".join(
            "<tr>"
            '<td class="incident-time">'
            f'{html.escape(str(item["created_at"]))}</td>'
            '<td><span class="severity '
            f'{str(item["severity"]).casefold() if str(item["severity"]).casefold() in {"low", "medium", "high", "critical"} else "default"}">'
            f'{html.escape(str(item["severity"]).title())}</span></td>'
            f'<td class="incident-title">{html.escape(str(item["title"]))}</td>'
            f'<td class="incident-details">{html.escape(str(item["details"]))}</td>'
            "</tr>"
            for item in incidents
        )
        system = system_snapshot()
        title = html.escape(selected.name) if selected else "All servers"
        member_total = sum(
            row["member_count"]
            for row in (guild_snapshot(guild) for guild in guilds)
        )
        selected_incidents = (
            f"{len(incidents)} recent" if selected is not None else "Choose a server"
        )
        server_list = (
            server_rows
            if server_rows
            else '<p class="empty-state">Sentinel is not in any servers yet.</p>'
        )
        incident_content = (
            f"<tbody>{incident_rows}</tbody>"
            if selected is not None and incidents
            else ""
        )
        if selected is None:
            incident_empty = (
                '<div class="empty-state"><span class="empty-icon" aria-hidden="true">↗</span>'
                "<strong>Select a server to review its incidents.</strong>"
                "<span>Choose a server from the list to see its latest security events.</span></div>"
            )
        elif not incidents:
            incident_empty = (
                '<div class="empty-state"><span class="empty-icon" aria-hidden="true">✓</span>'
                "<strong>No incidents to show.</strong>"
                "<span>New security events for this server will appear here.</span></div>"
            )
        else:
            incident_empty = ""
        incident_display = (
            f'<div class="table-wrap"><table><thead><tr>'
            '<th scope="col">Time (UTC)</th><th scope="col">Severity</th>'
            '<th scope="col">Event</th><th scope="col">Details</th>'
            f'</tr></thead>{incident_content}</table></div>'
            if incident_rows and selected is not None
            else incident_empty
        )
        body = _render_dashboard_template(
            {
                "refresh_url": f"/?guild_id={selected.id}" if selected else "/",
                "title": title,
                "server_count": f"{len(guilds):,}",
                "member_count": f"{member_total:,}",
                "cpu_percent": f"{system['cpu_percent']:.0f}",
                "memory_percent": f"{system['memory_percent']:.0f}",
                "server_list": server_list,
                "selected_incidents": selected_incidents,
                "incident_display": incident_display,
            }
        )
        return HTMLResponse(body)

    return app


@asynccontextmanager
async def serve_dashboard(
    bot: discord.Client, database: Database, settings: Settings
) -> AsyncIterator[None]:
    if not settings.dashboard_enabled:
        yield
        return

    server = uvicorn.Server(
        uvicorn.Config(
            create_dashboard_app(bot, database, settings),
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
