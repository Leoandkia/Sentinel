"""HTML rendering for the full-page Sentinel dashboard."""
from __future__ import annotations

import html
import unicodedata
from dataclasses import dataclass, field

# Above this many servers the picker groups them under A-Z sections.
GROUP_THRESHOLD = 12


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


@dataclass
class ServerCard:
    guild_id: int
    name: str
    members: int
    icon_url: str | None = None


@dataclass
class Protection:
    feature: str
    label: str
    description: str
    enabled: bool


@dataclass
class DetailData:
    guild_id: int
    name: str
    icon_url: str | None
    members: int
    channels: int
    roles: int
    protections: list[Protection]
    alert_options: str
    default_options: str
    categories: list[tuple[str, str, str]]  # (category, label, options_html)
    incidents: list[dict]
    saved: bool = False


@dataclass
class Page:
    username: str
    csrf: str
    is_admin: bool
    system: dict
    connected: int
    extra: dict = field(default_factory=dict)


def group_letter(name: str) -> str:
    for char in name.strip():
        base = unicodedata.normalize("NFKD", char)[:1].upper()
        if base.isascii() and base.isalpha():
            return base
        if char.isalnum():
            return "#"
    return "#"


CSS = """
:root{color-scheme:dark;--bg:#080706;--s1:#100e0b;--s2:#171410;--s3:#1f1a13;--line:#2a2418;--line2:#3a3020;
--text:#f4efe6;--mut:#a39a88;--dim:#6e6654;--a:#e8b84a;--b:#b8862f;--c:#8a6d3b;--red:#ff6b7a;--amber:#f5c26b;
--grad:linear-gradient(135deg,var(--a),var(--b));--r:16px}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:90px}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);
font:14px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
body:before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;background:
radial-gradient(600px 380px at 8% -5%,#e8b84a1f,transparent 70%),
radial-gradient(700px 440px at 95% 0,#c8923a22,transparent 70%),
radial-gradient(520px 360px at 60% 105%,#8a6d3b17,transparent 70%)}
a{color:inherit;text-decoration:none}button{font:inherit}
.nav{position:sticky;top:0;z-index:20;backdrop-filter:blur(16px);background:#080706cc;border-bottom:1px solid var(--line)}
.nav-in{max-width:1320px;margin:auto;height:66px;padding:0 28px;display:flex;align-items:center;gap:22px}
.brand{display:flex;align-items:center;gap:11px;font-weight:800;letter-spacing:.14em;font-size:13px}
.mark{width:34px;height:34px;border-radius:10px;object-fit:cover;box-shadow:0 0 0 1px #e8b84a55,0 6px 22px #e8b84a33}
.nav-links{display:flex;gap:4px;margin-left:10px}.nav-links a{padding:8px 13px;border-radius:9px;color:var(--mut);font-weight:600}
.nav-links a:hover,.nav-links a.on{color:var(--text);background:var(--s2)}
.nav-right{margin-left:auto;display:flex;align-items:center;gap:14px}
.who{display:flex;align-items:center;gap:9px;padding:5px 6px 5px 5px;border:1px solid var(--line);border-radius:999px;color:var(--mut)}
.who .av{width:26px;height:26px;border-radius:50%;background:var(--grad);display:grid;place-items:center;color:#140e03;font-weight:800;font-size:12px}
.who button{background:none;border:0;color:var(--mut);cursor:pointer;padding:3px 9px;border-radius:999px}.who button:hover{color:var(--text);background:var(--s3)}
.wrap{max-width:1320px;margin:auto;padding:38px 28px 70px}
.eyebrow{font-size:11px;font-weight:800;letter-spacing:.18em;color:var(--a);text-transform:uppercase}
h1{font-size:clamp(28px,4vw,42px);letter-spacing:-.04em;line-height:1.08;margin:8px 0 10px}
.sub{color:var(--mut);max-width:620px;margin:0}
.hero{display:flex;justify-content:space-between;align-items:flex-end;gap:24px;flex-wrap:wrap;margin-bottom:26px}
.stats{display:flex;gap:12px;flex-wrap:wrap}.stat{min-width:118px;padding:14px 18px;border:1px solid var(--line);border-radius:14px;
background:linear-gradient(180deg,var(--s2),var(--s1))}.stat span{display:block;font-size:10px;letter-spacing:.14em;color:var(--dim);font-weight:700}
.stat strong{display:block;font-size:24px;letter-spacing:-.03em;margin-top:3px}
.toolbar{position:sticky;top:66px;z-index:10;padding:14px 0;background:linear-gradient(var(--bg) 70%,transparent);margin-bottom:6px}
.search{position:relative}.search input{width:100%;height:52px;background:var(--s1);border:1px solid var(--line2);border-radius:14px;
padding:0 90px 0 50px;color:var(--text);font:inherit;font-size:16px;outline:none;transition:border-color .15s,box-shadow .15s}
.search input:focus{border-color:var(--a);box-shadow:0 0 0 4px #e8b84a22}.search svg{position:absolute;left:17px;top:16px;color:var(--dim)}
.search kbd{position:absolute;right:15px;top:14px;border:1px solid var(--line2);border-radius:7px;padding:3px 9px;color:var(--dim);font-size:12px}
.rail{display:flex;flex-wrap:wrap;gap:5px;margin-top:12px}
.rail a{min-width:34px;height:34px;display:grid;place-items:center;border-radius:9px;border:1px solid var(--line);background:var(--s1);
color:var(--text);font-weight:700;font-size:13px;transition:.15s}.rail a:hover{border-color:var(--a);color:var(--a);transform:translateY(-1px)}
.rail a.off{opacity:.25;pointer-events:none}.rail small{align-self:center;color:var(--dim);margin-left:8px}
.group{margin:34px 0 0}.group h2{display:flex;align-items:center;gap:12px;margin:0 0 14px;font-size:13px;letter-spacing:.1em;color:var(--mut)}
.group h2 b{width:34px;height:34px;border-radius:10px;background:var(--grad);display:grid;place-items:center;color:#140e03;font-size:16px}
.group h2 i{flex:1;height:1px;background:var(--line)}.group h2 em{font-style:normal;color:var(--dim);font-weight:600}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:14px;margin-top:16px}.group .grid{margin-top:0}
.card{position:relative;display:flex;align-items:center;gap:14px;padding:16px;border:1px solid var(--line);border-radius:var(--r);
background:linear-gradient(180deg,var(--s2),var(--s1));transition:transform .18s,border-color .18s,box-shadow .18s}
.card:hover{transform:translateY(-3px);border-color:#e8b84a55;box-shadow:0 14px 40px #00000066,0 0 0 1px #e8b84a22}
.ico{flex:0 0 52px;height:52px;border-radius:15px;background:var(--s3);display:grid;place-items:center;font-weight:800;font-size:20px;
color:var(--a);overflow:hidden;border:1px solid var(--line2)}.ico img{width:100%;height:100%;object-fit:cover}
.card b{display:block;font-size:15px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.card small{color:var(--mut)}
.card .txt{min-width:0;flex:1}.card .go{color:var(--dim);transition:.18s}.card:hover .go{color:var(--a);transform:translateX(3px)}
.empty{padding:60px 20px;text-align:center;color:var(--mut);border:1px dashed var(--line2);border-radius:var(--r);margin-top:24px}
.empty h2{color:var(--text);margin:0 0 6px}.hide{display:none!important}
.crumb{display:flex;align-items:center;gap:8px;color:var(--mut);margin-bottom:22px;font-weight:600}.crumb a:hover{color:var(--a)}
.srv-hero{display:flex;align-items:center;gap:20px;flex-wrap:wrap;margin-bottom:28px}
.srv-hero .ico{flex-basis:84px;height:84px;font-size:34px;border-radius:24px}.srv-hero .grow{flex:1;min-width:240px}
.srv-hero h1{margin:0}
.notice{margin:0 0 22px;padding:13px 16px;border:1px solid #6b5424;background:#2a2110;border-radius:12px;color:var(--a);font-weight:600}
.sec{display:flex;align-items:center;justify-content:space-between;margin:34px 0 14px}.sec h2{margin:3px 0 0;font-size:20px;letter-spacing:-.02em}
.live{font-size:10px;font-weight:800;letter-spacing:.14em;color:var(--a)}.live:before{content:"";display:inline-block;width:7px;height:7px;border-radius:50%;
background:var(--a);margin-right:7px;box-shadow:0 0 12px var(--a)}
.pgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(460px,1fr));gap:14px}
.pc{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:20px;border:1px solid var(--line);border-radius:var(--r);
background:linear-gradient(180deg,var(--s2),var(--s1))}.pc h3{margin:0 0 5px;font-size:15px}.pc p{margin:0;color:var(--mut);font-size:13px}
.toggle{flex:0 0 auto;display:flex;align-items:center;gap:10px;padding:6px 14px 6px 6px;border-radius:999px;border:1px solid var(--line2);
background:var(--s3);color:var(--mut);cursor:pointer;font-weight:700;font-size:12px;transition:.18s}
.toggle i{width:34px;height:20px;border-radius:999px;background:#3a3222;position:relative;transition:.18s}
.toggle i:after{content:"";position:absolute;left:3px;top:3px;width:14px;height:14px;border-radius:50%;background:#a39a88;transition:.18s}
.toggle.on{color:var(--a);border-color:#6b5424;background:#2a2110}.toggle.on i{background:#7a5f1f}.toggle.on i:after{left:17px;background:var(--a);box-shadow:0 0 10px var(--a)}
.toggle:hover{filter:brightness(1.15)}
.panel{border:1px solid var(--line);border-radius:var(--r);background:linear-gradient(180deg,var(--s2),var(--s1));overflow:hidden}
.panel form{padding:22px}.rgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:16px}
label{display:flex;flex-direction:column;gap:7px;color:var(--mut);font-size:12px;font-weight:600}
select{width:100%;background:var(--bg);color:var(--text);border:1px solid var(--line2);border-radius:10px;padding:11px;font:inherit;outline:none}
select:focus{border-color:var(--a)}
.primary{margin-top:20px;background:var(--grad);color:#140e03;border:0;border-radius:11px;padding:12px 20px;font-weight:800;cursor:pointer;
box-shadow:0 8px 26px #e8b84a22;transition:.15s}.primary:hover{filter:brightness(1.08);transform:translateY(-1px)}
.tw{overflow:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:14px 18px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:10px;letter-spacing:.14em;color:var(--dim);font-weight:800}td{color:#d4cbb8}tr:last-child td{border:0}
.sev{display:inline-block;padding:3px 10px;border-radius:999px;font-size:10px;font-weight:800;letter-spacing:.06em;text-transform:uppercase;
background:#2a2314;color:#d9b866}.sev.medium{background:#3a2c10;color:var(--amber)}.sev.high,.sev.critical{background:#3d1c1a;color:var(--red)}
.none{padding:34px;text-align:center;color:var(--mut)}
.sys{display:flex;gap:10px;flex-wrap:wrap;margin-top:40px;color:var(--dim);font-size:12px}
.sys span{padding:7px 12px;border:1px solid var(--line);border-radius:999px;background:var(--s1)}.sys b{color:var(--text);margin-left:5px}
.account-panel{max-width:760px;padding:24px}.account-panel h2{margin:8px 0;font-size:22px}
.account-panel p{color:var(--mut);max-width:600px}.account-state{display:inline-flex;padding:6px 11px;border:1px solid var(--line2);
border-radius:999px;color:var(--mut);font-size:12px;font-weight:700}.account-state.connected{color:var(--a);border-color:#6b5424;background:#2a2110}
.account-panel form{padding:0}.account-panel .primary{margin-top:8px}
.account-shortcut{display:none;padding:7px 10px;border:1px solid var(--line);border-radius:9px;color:var(--mut);font-weight:600}
@media(max-width:760px){.nav-in{padding:0 16px}.wrap{padding:26px 16px 60px}.nav-links{display:none}.who span.n{display:none}
.nav-right{gap:7px}.account-shortcut{display:inline-flex}.pgrid{grid-template-columns:1fr}.toolbar{top:66px}}
@media(prefers-reduced-motion:reduce){*{transition:none!important;scroll-behavior:auto!important}}
"""

SEARCH_JS = """
(function(){var q=document.getElementById('q');if(!q)return;
var cards=[].slice.call(document.querySelectorAll('[data-name]')),
groups=[].slice.call(document.querySelectorAll('.group')),
letters=[].slice.call(document.querySelectorAll('.rail a[data-l]')),
none=document.getElementById('none'),count=document.getElementById('count');
function run(){var t=q.value.trim().toLowerCase(),shown=0;
cards.forEach(function(c){var m=!t||c.dataset.name.indexOf(t)>-1;c.classList.toggle('hide',!m);if(m)shown++});
groups.forEach(function(g){var any=g.querySelector('[data-name]:not(.hide)');g.classList.toggle('hide',!any);
var n=g.querySelectorAll('[data-name]:not(.hide)').length,e=g.querySelector('em');if(e)e.textContent=n});
letters.forEach(function(a){var g=document.getElementById('g-'+a.dataset.l);a.classList.toggle('off',!g||g.classList.contains('hide'))});
if(none)none.classList.toggle('hide',shown>0);if(count)count.textContent=shown}
q.addEventListener('input',run);
document.addEventListener('keydown',function(e){if(e.key==='/'&&document.activeElement!==q){e.preventDefault();q.focus()}
if(e.key==='Escape'&&document.activeElement===q){q.value='';run();q.blur()}});
q.addEventListener('keydown',function(e){if(e.key==='Enter'){var f=document.querySelector('[data-name]:not(.hide)');if(f)location.href=f.getAttribute('href')}});
run()})();
"""

_SEARCH_ICON = (
    '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>'
)
_ARROW = '<svg class="go" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M5 12h14m-6-6 6 6-6 6"/></svg>'


def shell(page: Page, title: str, body: str, active: str, script: str = "") -> str:
    admin = (
        f'<a href="/admin/users" class="{"on" if active == "users" else ""}">Users</a>'
        if page.is_admin
        else ""
    )
    if page.extra.get("staff"):
        admin += '<a href="/portal" class="staff-link">Staff Portal</a>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark"><meta name="theme-color" content="#080706"><link rel="icon" href="/static/favicon.png">
<title>{esc(title)} · Sentinel</title><style>{CSS}</style></head><body>
<header class="nav"><div class="nav-in"><a class="brand" href="/dashboard"><img class="mark" src="/static/logo.png" alt="" width="34" height="34">SENTINEL</a>
<nav class="nav-links"><a href="/dashboard" class="{"on" if active == "servers" else ""}">Servers</a>
<a href="/account" class="{"on" if active == "account" else ""}">Account</a>{admin}
<a href="https://discord.gg/wT2kntxzqs" target="_blank" rel="noopener noreferrer">Community</a></nav>
<div class="nav-right"><a class="account-shortcut" href="/account">Account</a><div class="who"><span class="av">{esc(page.username[:1].upper())}</span>
<span class="n">{esc(page.username)}</span>
<form method="post" action="/logout" style="margin:0"><input type="hidden" name="csrf_token" value="{esc(page.csrf)}">
<button type="submit">Sign out</button></form></div></div></div></header>
<main class="wrap">{body}</main><script>{script}</script></body></html>"""


def _icon(name: str, url: str | None) -> str:
    if url:
        return f'<span class="ico"><img src="{esc(url)}" alt="" loading="lazy" referrerpolicy="no-referrer"></span>'
    return f'<span class="ico">{esc(name.strip()[:1].upper() or "?")}</span>'


def _card(server: ServerCard) -> str:
    return (
        f'<a class="card" href="/dashboard?guild_id={server.guild_id}" data-name="{esc(server.name.lower())}">'
        f"{_icon(server.name, server.icon_url)}<span class='txt'><b>{esc(server.name)}</b>"
        f"<small>{server.members:,} members</small></span>{_ARROW}</a>"
    )


def picker(page: Page, servers: list[ServerCard], no_access_hint: bool) -> str:
    servers = sorted(servers, key=lambda s: (group_letter(s.name), s.name.lower()))
    total_members = sum(s.members for s in servers)
    stats = (
        f'<div class="stats"><div class="stat"><span>SERVERS</span><strong id="count">{len(servers)}</strong></div>'
        f'<div class="stat"><span>MEMBERS</span><strong>{total_members:,}</strong></div></div>'
    )
    head = (
        f'<div class="hero"><div><span class="eyebrow">Control center</span><h1>Your servers</h1>'
        f'<p class="sub">Pick a server to manage its protections, log destinations and incidents.</p></div>{stats}</div>'
    )
    if not servers:
        hint = (
            "No servers are assigned to your account yet. Ask a Sentinel admin to grant you access."
            if no_access_hint
            else "Sentinel is not connected to any servers yet."
        )
        return head + f'<div class="empty"><h2>Nothing to manage yet</h2><p>{esc(hint)}</p></div>'

    grouped = len(servers) > GROUP_THRESHOLD
    toolbar = (
        f'<div class="toolbar"><div class="search">{_SEARCH_ICON}'
        f'<input id="q" type="search" placeholder="Search {len(servers)} servers…" autocomplete="off" '
        f'aria-label="Search servers" autofocus><kbd>/</kbd></div>'
    )
    if grouped:
        present = {group_letter(s.name) for s in servers}
        order = [chr(c) for c in range(65, 91)] + ["#"]
        toolbar += '<nav class="rail" aria-label="Jump to letter">' + "".join(
            f'<a href="#g-{"hash" if l == "#" else l}" data-l="{"hash" if l == "#" else l}" '
            f'class="{"" if l in present else "off"}">{l}</a>'
            for l in order
        ) + "</nav>"
    toolbar += "</div>"

    if grouped:
        sections = ""
        for letter in [chr(c) for c in range(65, 91)] + ["#"]:
            items = [s for s in servers if group_letter(s.name) == letter]
            if not items:
                continue
            gid = "hash" if letter == "#" else letter
            sections += (
                f'<section class="group" id="g-{gid}"><h2><b>{letter}</b><span>SERVERS</span><i></i>'
                f'<em>{len(items)}</em></h2><div class="grid">{"".join(_card(s) for s in items)}</div></section>'
            )
    else:
        sections = f'<div class="grid">{"".join(_card(s) for s in servers)}</div>'
    none = '<div class="empty hide" id="none"><h2>No matching servers</h2><p>Try a different name.</p></div>'
    return head + toolbar + sections + none


def account(
    page: Page,
    discord_enabled: bool,
    discord_id: int | None,
    discord_username: str | None,
    message: str = "",
    message_is_error: bool = False,
) -> str:
    connected = discord_id is not None
    state = (
        f'<span class="account-state connected">Connected as {esc(discord_username or "Discord user")}</span>'
        if connected
        else '<span class="account-state">Not connected</span>'
    )
    identity = (
        f'<p>Discord user ID: <strong>{discord_id}</strong>. '
        "Continue with Discord will sign you into this Sentinel account.</p>"
        if connected
        else "<p>Connect Discord so that signing in with Discord takes you to this Sentinel account "
        "instead of creating a separate account.</p>"
    )
    if connected or not discord_enabled:
        action = (
            '<p>Discord sign-in is not configured for this service.</p>'
            if not connected and not discord_enabled
            else ""
        )
    else:
        action = (
            f'<form method="post" action="/account/discord/link">'
            f'<input type="hidden" name="csrf_token" value="{esc(page.csrf)}">'
            '<button class="primary" type="submit">Link Discord</button></form>'
        )
    notice = (
        f'<div class="notice" role="{"alert" if message_is_error else "status"}">{esc(message)}</div>'
        if message
        else ""
    )
    return f"""<div class="hero"><div><span class="eyebrow">Account settings</span>
<h1>Your account</h1><p class="sub">Signed in as {esc(page.username)}.</p></div></div>{notice}
<section class="panel account-panel"><span class="eyebrow">Linked identity</span><h2>Discord</h2>
{state}{identity}{action}</section>"""


def detail(page: Page, data: DetailData) -> str:
    csrf = f'<input type="hidden" name="csrf_token" value="{esc(page.csrf)}">'
    cards = "".join(
        f'<article class="pc"><div><h3>{esc(p.label)}</h3><p>{esc(p.description)}</p></div>'
        f'<form method="post" action="/settings/protection" style="margin:0">{csrf}'
        f'<input type="hidden" name="guild_id" value="{data.guild_id}">'
        f'<input type="hidden" name="feature" value="{esc(p.feature)}">'
        f'<input type="hidden" name="enabled" value="{"false" if p.enabled else "true"}">'
        f'<button class="toggle {"on" if p.enabled else ""}" type="submit" '
        f'aria-label="Turn {esc(p.label)} {"off" if p.enabled else "on"}"><i></i>{"On" if p.enabled else "Off"}</button>'
        f"</form></article>"
        for p in data.protections
    )
    categories = "".join(
        f'<label>{esc(label)}<select name="category_{esc(cat)}">{options}</select></label>'
        for cat, label, options in data.categories
    )
    rows = "".join(
        f"<tr><td>{esc(i['created_at'])}</td><td><span class='sev {esc(i['severity']).lower()}'>"
        f"{esc(i['severity'])}</span></td><td>{esc(i['title'])}</td><td>{esc(i['details'])}</td></tr>"
        for i in data.incidents
    ) or "<tr><td class='none' colspan='4'>No incidents recorded for this server.</td></tr>"
    notice = '<div class="notice">Changes saved and applied.</div>' if data.saved else ""
    s = page.system
    return f"""<div class="crumb"><a href="/dashboard">All servers</a><span>/</span><span>{esc(data.name)}</span></div>{notice}
<div class="srv-hero">{_icon(data.name, data.icon_url)}<div class="grow"><span class="eyebrow">Server overview</span>
<h1>{esc(data.name)}</h1></div><div class="stats">
<div class="stat"><span>MEMBERS</span><strong>{data.members:,}</strong></div>
<div class="stat"><span>CHANNELS</span><strong>{data.channels}</strong></div>
<div class="stat"><span>ROLES</span><strong>{data.roles}</strong></div></div></div>
<div class="sec"><div><span class="eyebrow">Protection controls</span><h2>Automatic systems</h2></div><span class="live">LIVE SETTINGS</span></div>
<div class="pgrid">{cards}</div>
<div class="sec"><div><span class="eyebrow">Destinations</span><h2>Logs &amp; alerts</h2></div></div>
<section class="panel"><form method="post" action="/settings/channels">{csrf}
<input type="hidden" name="guild_id" value="{data.guild_id}"><div class="rgrid">
<label>Security alert channel<select name="alert_channel_id">{data.alert_options}</select></label>
<label>Default log channel<select name="log_channel_id">{data.default_options}</select></label>{categories}</div>
<button class="primary" type="submit">Save destinations</button></form></section>
<div class="sec"><div><span class="eyebrow">Security activity</span><h2>Recent incidents</h2></div><span class="live">LIVE</span></div>
<section class="panel"><div class="tw"><table><thead><tr><th>TIME (UTC)</th><th>LEVEL</th><th>INCIDENT</th><th>DETAILS</th></tr></thead>
<tbody>{rows}</tbody></table></div></section>
<div class="sys"><span>Host CPU<b>{esc(s["cpu_percent"])}%</b></span><span>Memory<b>{esc(s["memory_percent"])}%</b></span>
<span>Disk<b>{esc(s["disk_percent"])}%</b></span><span>Connected to<b>{page.connected} server(s)</b></span></div>"""
