"""HTML building blocks for the staff portal (server-rendered, no external assets)."""
from __future__ import annotations

import html
from dataclasses import dataclass
from datetime import datetime, timezone

from sentinel.staff import rbac

CSS = """
:root{color-scheme:dark;--bg:#080706;--s1:#100e0b;--s2:#171410;--s3:#1f1a13;--line:#2a2418;--line2:#3a3020;
--text:#f4efe6;--mut:#a39a88;--dim:#6e6654;--a:#e8b84a;--b:#b8862f;--red:#ff6b7a;--green:#5fd49a;--amber:#f5c26b;--blue:#7fb2ff;
--grad:linear-gradient(135deg,var(--a),var(--b))}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);font:14px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
body:before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;background:radial-gradient(600px 380px at 5% -5%,#e8b84a1c,transparent 70%),radial-gradient(700px 440px at 100% 0,#c8923a1f,transparent 70%)}
a{color:inherit;text-decoration:none}button,input,select,textarea{font:inherit}
.layout{display:grid;grid-template-columns:260px 1fr;min-height:100vh}
.side{position:sticky;top:0;height:100vh;overflow:auto;padding:20px 14px;border-right:1px solid var(--line);background:#0b0a08e6;backdrop-filter:blur(14px);display:flex;flex-direction:column;gap:6px}
.brand{display:flex;align-items:center;gap:11px;font-weight:800;letter-spacing:.14em;font-size:13px;padding:4px 10px 16px}
.brand img{width:34px;height:34px;border-radius:10px;box-shadow:0 0 0 1px #e8b84a55,0 6px 22px #e8b84a33}
.side a.nav{display:flex;align-items:center;gap:11px;padding:10px 12px;border-radius:10px;color:var(--mut);font-weight:600;transition:background .15s,color .15s,transform .15s}
.side a.nav:hover{background:var(--s2);color:var(--text);transform:translateX(2px)}
.side a.nav.on{background:linear-gradient(90deg,#e8b84a24,transparent);color:var(--a);box-shadow:inset 2px 0 0 var(--a)}
.side a.nav svg{width:18px;height:18px;flex:none}
.welcome{display:flex;justify-content:space-between;align-items:center;gap:18px;flex-wrap:wrap;background:radial-gradient(500px 200px at 0 0,#e8b84a1a,transparent 70%),linear-gradient(180deg,var(--s2),var(--s1))}
.welcome h1{margin:2px 0 4px}.welcome .sub{margin:0}
.side .group{font-size:10px;letter-spacing:.16em;text-transform:uppercase;color:var(--dim);font-weight:800;padding:14px 12px 4px}
.side .gap{flex:1}.side .sep{height:1px;background:var(--line);margin:8px 6px}
.badge-n{margin-left:auto;background:var(--red);color:#1a0508;border-radius:999px;font-size:11px;font-weight:800;padding:0 7px;min-width:20px;text-align:center}
.badge-n:empty,.badge-n[data-n="0"]{display:none}
.me{padding:12px;border:1px solid var(--line);border-radius:12px;background:var(--s1);display:flex;gap:10px;align-items:center}
.av{width:36px;height:36px;border-radius:50%;background:var(--grad);display:grid;place-items:center;color:#140e03;font-weight:800;flex:none}
.me b{display:block;font-size:13px}.me small{color:var(--mut);font-size:11px}
.main{padding:30px 34px 70px;max-width:1280px;width:100%}
.top{display:none}
h1{font-size:clamp(24px,3.4vw,34px);letter-spacing:-.035em;margin:4px 0 6px}h2{font-size:16px;margin:0 0 12px;letter-spacing:-.01em}h3{font-size:13px;margin:0 0 8px}
.eyebrow{font-size:11px;font-weight:800;letter-spacing:.18em;color:var(--a);text-transform:uppercase}
.sub{color:var(--mut);margin:0 0 24px;max-width:720px}
.grid{display:grid;gap:14px}.g2{grid-template-columns:repeat(2,minmax(0,1fr))}.g3{grid-template-columns:repeat(3,minmax(0,1fr))}.g4{grid-template-columns:repeat(4,minmax(0,1fr))}
.card{border:1px solid var(--line);border-radius:16px;background:linear-gradient(180deg,var(--s2),var(--s1));padding:18px;animation:rise .35s ease both;min-width:0}
@keyframes rise{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.stat span{display:block;font-size:10px;letter-spacing:.14em;color:var(--dim);font-weight:700;text-transform:uppercase}
.stat strong{display:block;font-size:28px;letter-spacing:-.03em;margin-top:2px}.stat small{color:var(--mut)}
.stat.warn strong{color:var(--red)}.stat.good strong{color:var(--green)}
a.card:hover{border-color:#e8b84a55;transform:translateY(-2px);transition:.18s}
table{width:100%;border-collapse:collapse;font-size:13px}th{font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:var(--dim);text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
td{padding:10px;border-bottom:1px solid var(--line);vertical-align:top}tr:hover td{background:#ffffff05}.scroll{overflow-x:auto}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid var(--line2);color:var(--mut);white-space:nowrap}
.pill.active,.pill.good,.pill.false_positive{color:var(--green);border-color:#5fd49a55;background:#5fd49a12}
.pill.pending,.pill.open,.pill.medium,.pill.under_review,.pill.locked{color:var(--amber);border-color:#f5c26b55;background:#f5c26b12}
.pill.suspended,.pill.high,.pill.escalated,.pill.disabled{color:#ff9f6b;border-color:#ff9f6b55;background:#ff9f6b12}
.pill.revoked,.pill.critical,.pill.confirmed,.pill.rejected,.pill.expired{color:var(--red);border-color:#ff6b7a55;background:#ff6b7a12}
.pill.low{color:var(--blue);border-color:#7fb2ff55}
.btn{display:inline-flex;align-items:center;gap:7px;padding:8px 14px;border-radius:9px;border:1px solid var(--line2);background:var(--s3);color:var(--text);font-weight:650;font-size:13px;cursor:pointer;transition:filter .15s,transform .15s,border-color .15s}
.btn:hover{border-color:var(--a);transform:translateY(-1px)}.btn.primary{background:var(--grad);color:#140e03;border:0}.btn.primary:hover{filter:brightness(1.08)}
.btn.danger{color:var(--red);border-color:#ff6b7a55}.btn.danger:hover{background:#ff6b7a18;border-color:var(--red)}.btn.sm{padding:4px 10px;font-size:12px}
.btn[disabled]{opacity:.4;cursor:not-allowed;transform:none}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}form.inline{display:inline}
label{display:flex;flex-direction:column;gap:6px;color:var(--mut);font-size:12px;font-weight:600}
input,select,textarea{background:#080706;color:var(--text);border:1px solid var(--line2);border-radius:9px;padding:9px 11px;outline:none;min-width:0}
input:focus,select:focus,textarea:focus{border-color:var(--a);box-shadow:0 0 0 3px #e8b84a22}
.form{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));align-items:end}
.flash{padding:11px 14px;border-radius:11px;border:1px solid #5fd49a55;background:#5fd49a12;color:var(--green);margin-bottom:18px}
.flash.err{border-color:#ff6b7a55;background:#ff6b7a12;color:var(--red)}
.muted{color:var(--mut)}.dim{color:var(--dim)}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.chart{display:flex;align-items:flex-end;gap:6px;height:120px}.chart .col{flex:1;display:flex;flex-direction:column;justify-content:flex-end;align-items:stretch;gap:2px;height:100%;position:relative}
.chart .col i{display:block;border-radius:4px 4px 0 0;background:var(--grad);min-height:2px;transition:height .5s}.chart .col i.bad{background:var(--red)}
.chart-x{display:flex;gap:6px;margin-top:6px}.chart-x span{flex:1;text-align:center;font-size:9px;color:var(--dim);overflow:hidden;white-space:nowrap}
.bar{height:8px;border-radius:6px;background:var(--s3);overflow:hidden}.bar i{display:block;height:100%;background:var(--grad)}
.perm{display:inline-flex;margin:2px;padding:3px 9px;border-radius:7px;background:var(--s3);border:1px solid var(--line2);font-size:11.5px}
.perm.off{opacity:.35;text-decoration:line-through}
.alert{border:1px solid #ff6b7a55;background:linear-gradient(90deg,#ff6b7a14,transparent);border-radius:14px;padding:14px 16px;margin-bottom:14px}
.inc{border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:12px;background:var(--s1)}
.inc.critical{border-color:#ff6b7a66}.inc.high{border-color:#ff9f6b55}
dl{display:grid;grid-template-columns:150px 1fr;gap:6px 14px;margin:10px 0;font-size:13px}dt{color:var(--dim)}dd{margin:0;word-break:break-word}
.idbox{font-size:30px;letter-spacing:.14em;font-weight:800;color:var(--a);padding:16px;border:1px dashed var(--a);border-radius:12px;text-align:center;margin:14px 0;user-select:all}
.gate{min-height:100vh;display:grid;place-items:center;padding:20px}.gate .card{width:min(440px,100%);padding:28px}
.gate input.big{font-size:22px;letter-spacing:.3em;text-align:center;width:100%}
.toast{position:fixed;right:18px;bottom:18px;z-index:50;display:grid;gap:8px}.toast a{background:#1a0d10;border:1px solid var(--red);color:var(--text);padding:12px 16px;border-radius:12px;box-shadow:0 10px 40px #000a;animation:rise .3s both;max-width:340px}
@media(max-width:980px){.g4{grid-template-columns:repeat(2,minmax(0,1fr))}.g3{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:820px){.layout{grid-template-columns:1fr}.side{position:fixed;z-index:40;width:270px;transform:translateX(-102%);transition:transform .22s;background:#0b0a08f8}
body.open .side{transform:none}.top{display:flex;align-items:center;gap:12px;position:sticky;top:0;z-index:30;height:56px;padding:0 16px;background:#080706e6;backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
.top button{background:var(--s3);border:1px solid var(--line2);color:var(--text);border-radius:9px;padding:6px 12px}.main{padding:22px 16px 60px}.g2,.g3,.g4{grid-template-columns:1fr}dl{grid-template-columns:1fr}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
"""

_ICONS = {
    "overview": '<path d="M3 12l9-9 9 9M5 10v10h5v-6h4v6h5V10"/>',
    "security": '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
    "staff": '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/>',
    "manage": '<circle cx="9" cy="8" r="3.5"/><path d="M2 20c0-3.5 3-5 7-5s7 1.5 7 5M18 8v6M15 11h6"/>',
    "permits": '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/>',
    "audit": '<path d="M4 5h16M4 10h16M4 15h10M4 20h7"/>',
    "bot": '<rect x="4" y="8" width="16" height="11" rx="3"/><path d="M12 4v4M9 13v1M15 13v1"/>',
    "servers": '<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01"/>',
    "account": '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2"/>',
    "ownership": '<path d="M3 8l4 4 5-8 5 8 4-4-2 11H5z"/>',
}

# key, label, icon, href, permission required (None = any staff)
SECTIONS = [
    ("overview", "Overview", "overview", "/portal/overview", "overview.view"),
    ("security", "Security Center", "security", "/portal/security", "security.view"),
    ("staff", "Staff Portal", "staff", "/portal/staff", None),
    ("manage", "Staff Management", "manage", "/portal/staff-management", "staff.view"),
    ("permits", "Permit Management", "permits", "/portal/permits", "permits.view"),
    ("audit", "Audit Logs", "audit", "/portal/audit", "audit.view"),
    ("bot", "Bot Configuration", "bot", "/portal/bot", "bot.view"),
    ("servers", "Server Management", "servers", "/portal/servers", "servers.manage"),
    ("account", "Account Settings", "account", "/portal/account", None),
    ("ownership", "Ownership Control Center", "ownership", "/portal/ownership", "ownership.center"),
]

# Sidebar groups, in display order. Keys match SECTIONS.
NAV_GROUPS = [
    ("Overview", ["overview"]),
    ("Security Center", ["security"]),
    ("Administration", ["staff", "manage", "permits", "audit", "ownership"]),
    ("Server Management", ["bot", "servers"]),
    ("Account", ["account"]),
]

JS = """
document.querySelectorAll('[data-confirm]').forEach(function(el){el.addEventListener('click',function(e){if(!confirm(el.dataset.confirm))e.preventDefault()})});
var t=document.getElementById('menu');if(t)t.addEventListener('click',function(){document.body.classList.toggle('open')});
document.querySelectorAll('[data-copy]').forEach(function(b){b.addEventListener('click',function(){navigator.clipboard.writeText(b.dataset.copy);b.textContent='Copied'})});
(function(){var seen=null;function poll(){fetch('/portal/api/status',{credentials:'same-origin',cache:'no-store'}).then(function(r){return r.ok?r.json():null}).then(function(d){
if(!d)return;document.querySelectorAll('[data-badge="alerts"]').forEach(function(e){e.textContent=d.open_incidents||'';e.dataset.n=d.open_incidents});
document.querySelectorAll('[data-badge="notes"]').forEach(function(e){e.textContent=d.unread||'';e.dataset.n=d.unread});
if(seen!==null&&d.latest_incident&&d.latest_incident>seen){var b=document.getElementById('toast');var a=document.createElement('a');a.href='/portal/security';a.textContent='New security incident #'+d.latest_incident+' - open Security Center';b.appendChild(a);setTimeout(function(){a.remove()},15000)}
if(d.latest_incident!==undefined&&d.latest_incident!==null)seen=Math.max(seen||0,d.latest_incident);else if(seen===null)seen=0}).catch(function(){})}
poll();setInterval(poll,20000)})();
"""


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def when(value: datetime | None) -> str:
    if value is None:
        return "—"
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def pill(text: str, cls: str | None = None) -> str:
    return f'<span class="pill {esc(cls or text)}">{esc(text.replace("_", " "))}</span>'


def icon(name: str) -> str:
    return f'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{_ICONS[name]}</svg>'


@dataclass
class View:
    username: str
    position: str
    department: str
    csrf: str
    permissions: frozenset[str]
    unread: int = 0
    open_incidents: int = 0

    def can(self, permission: str | None) -> bool:
        return permission is None or permission in self.permissions


def csrf(view: View) -> str:
    return f'<input type="hidden" name="csrf_token" value="{esc(view.csrf)}">'


def post_button(view: View, action: str, label: str, fields: dict, cls: str = "", confirm: str = "") -> str:
    hidden = "".join(f'<input type="hidden" name="{esc(k)}" value="{esc(v)}">' for k, v in fields.items())
    attr = f' data-confirm="{esc(confirm)}"' if confirm else ""
    return (f'<form class="inline" method="post" action="{esc(action)}">{csrf(view)}{hidden}'
            f'<button class="btn sm {cls}" type="submit"{attr}>{esc(label)}</button></form>')


def shell(view: View, title: str, active: str, body: str, flash: str = "", error: bool = False) -> str:
    nav = []
    allowed = {key: (name, ic, href) for key, name, ic, href, permission in SECTIONS if view.can(permission)}
    for group, keys in NAV_GROUPS:
        items = [k for k in keys if k in allowed]
        if not items:
            continue
        nav.append(f'<div class="group">{esc(group)}</div>')
        for key in items:
            name, ic, href = allowed[key]
            badge = ""
            if key == "security":
                badge = f'<span class="badge-n" data-badge="alerts" data-n="{view.open_incidents}">{view.open_incidents or ""}</span>'
            if key == "staff":
                badge = f'<span class="badge-n" data-badge="notes" data-n="{view.unread}">{view.unread or ""}</span>'
            nav.append(f'<a class="nav {"on" if key == active else ""}" href="{href}">{icon(ic)}<span>{name}</span>{badge}</a>')
    notice = f'<div class="flash {"err" if error else ""}" role="status">{esc(flash)}</div>' if flash else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark"><meta name="robots" content="noindex"><title>{esc(title)} · Sentinel Staff</title>
<link rel="icon" href="/static/favicon.png"><style>{CSS}</style></head><body>
<div class="top"><button id="menu" aria-label="Menu">☰ Menu</button><b>SENTINEL</b></div>
<div class="layout"><aside class="side"><a class="brand" href="/portal"><img src="/static/logo.png" alt="" width="34" height="34">SENTINEL</a>
{''.join(nav)}<div class="gap"></div><div class="sep"></div>
<a class="nav" href="/dashboard">{icon("servers")}<span>Server dashboard</span></a>
<div class="me"><span class="av">{esc(view.username[:1].upper())}</span><div><b>{esc(view.username)}</b><small>{esc(rbac.label(view.position))} · {esc(view.department)}</small></div></div>
<form method="post" action="/portal/signout">{csrf(view)}<button class="btn" style="width:100%;justify-content:center" type="submit">End staff session</button></form>
</aside><main class="main">{notice}{body}</main></div><div class="toast" id="toast"></div><script>{JS}</script></body></html>"""


def header(eyebrow: str, title: str, sub: str = "") -> str:
    return f'<span class="eyebrow">{esc(eyebrow)}</span><h1>{esc(title)}</h1><p class="sub">{esc(sub)}</p>'


def stat(label: str, value: object, note: str = "", cls: str = "") -> str:
    return f'<div class="card stat {cls}"><span>{esc(label)}</span><strong>{esc(value)}</strong><small>{esc(note)}</small></div>'


def chart(days: list[tuple[str, int, int]]) -> str:
    peak = max([ok + bad for _, ok, bad in days] + [1])
    cols = "".join(
        f'<div class="col" title="{esc(d)}: {ok} allowed, {bad} blocked">'
        f'<i class="bad" style="height:{bad / peak * 100:.1f}%"></i><i style="height:{ok / peak * 100:.1f}%"></i></div>'
        for d, ok, bad in days)
    labels = "".join(f"<span>{esc(d[-2:] if i % 2 == 0 else '')}</span>" for i, (d, _, _) in enumerate(days))
    return f'<div class="chart" role="img" aria-label="Staff activity per day">{cols}</div><div class="chart-x">{labels}</div>'


def hbars(items: list[tuple[str, int]]) -> str:
    if not items:
        return '<p class="muted">Nothing recorded yet.</p>'
    peak = max(n for _, n in items) or 1
    return "".join(
        f'<div style="margin:0 0 10px"><div class="row" style="justify-content:space-between"><span>{esc(k.replace("_", " "))}</span>'
        f'<b>{n}</b></div><div class="bar"><i style="width:{n / peak * 100:.0f}%"></i></div></div>' for k, n in items)


def table(headers: list[str], rows: list[list[str]], empty: str = "Nothing here yet.") -> str:
    if not rows:
        return f'<p class="muted">{esc(empty)}</p>'
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def gate_page(title: str, body: str) -> str:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark"><meta name="robots" content="noindex"><title>{esc(title)} · Sentinel Staff</title>
<link rel="icon" href="/static/favicon.png"><style>{CSS}</style></head><body><div class="gate"><div class="card">
<img src="/static/logo.png" alt="" width="56" height="56" style="display:block;margin:0 auto 12px;border-radius:14px;box-shadow:0 0 0 1px #e8b84a55,0 8px 30px #e8b84a33">
{body}</div></div><script>{JS.split("(function(){var seen")[0]}</script></body></html>"""
