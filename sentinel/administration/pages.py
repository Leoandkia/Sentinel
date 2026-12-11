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
    protected: int = 0
    total: int = 0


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
    categories: list[tuple[str, str, str]]  # (category, label, options_html)
    incidents: list[dict]
    saved: bool = False
    legacy_channels: list[int] = field(default_factory=list)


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
:root{color-scheme:dark;--bg:#090a0c;--s1:#101216;--s2:#171a20;--s3:#20242c;--line:#292e37;--line2:#3a414c;
--text:#f4f1e9;--mut:#a3a8b2;--dim:#747b87;--a:#d7bb7f;--b:#b88b45;--c:#80683f;--red:#ff6b7a;--amber:#f5c26b;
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

/* Command-center layout */
.app-shell{min-height:100vh}
.sidebar{position:fixed;inset:0 auto 0 0;z-index:30;width:252px;padding:24px 16px 18px;
display:flex;flex-direction:column;background:#0c0b09;border-right:1px solid var(--line)}
.side-top{min-width:0}
.brand{padding:0 10px 24px;font-size:14px}
.mark{width:38px;height:38px;border-radius:12px}
.workspace-badge{display:flex;align-items:center;gap:9px;margin:0 7px 28px;padding:12px 13px;
border:1px solid #6b542455;border-radius:12px;background:linear-gradient(120deg,#2a211088,#171410)}
.workspace-badge i{width:8px;height:8px;border-radius:50%;background:var(--a);box-shadow:0 0 12px #e8b84a88}
.workspace-badge span{font-size:10px;letter-spacing:.11em;font-weight:800;color:#d4cbb8}
.side-label{margin:0 11px 9px;color:var(--dim);font-size:10px;font-weight:800;letter-spacing:.15em}
.sidebar .nav-links{display:grid;gap:5px;margin:0}
.sidebar .nav-links a{display:flex;align-items:center;gap:12px;padding:11px 12px;border:1px solid transparent;
border-radius:11px;color:var(--mut);font-weight:650;transition:background .16s,border-color .16s,color .16s}
.sidebar .nav-links a:hover{color:var(--text);background:var(--s2)}
.sidebar .nav-links a.on{color:var(--a);border-color:#6b542455;background:linear-gradient(100deg,#2a2110,#171410)}
.nav-icon{width:20px;display:grid;place-items:center;color:inherit;font-size:16px}
.nav-divider{height:1px;margin:22px 8px 19px;background:var(--line)}
.sidebar .side-bottom{margin-top:auto;padding-top:16px;border-top:1px solid var(--line)}
.sidebar .who{width:100%;padding:10px;border:0;border-radius:12px;background:var(--s1)}
.user-copy{display:grid;min-width:0;flex:1;line-height:1.35}
.user-copy b{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text);font-size:12px}
.user-copy small{color:var(--mut);font-size:10px}
.sidebar .logout{margin-top:8px}
.sidebar .logout button{width:100%;display:flex;align-items:center;gap:11px;padding:10px 12px;border:1px solid transparent;
border-radius:10px;background:transparent;color:var(--mut);text-align:left;cursor:pointer}
.sidebar .logout button:hover{border-color:var(--line);background:var(--s2);color:var(--text)}
.app-main{min-height:100vh;margin-left:252px}
.topbar{position:sticky;top:0;z-index:20;height:62px;padding:0 40px;display:flex;align-items:center;justify-content:space-between;
border-bottom:1px solid var(--line);background:#080706e8;backdrop-filter:blur(16px)}
.top-context{display:flex;align-items:center;gap:10px;color:var(--mut);font-size:12px}
.top-context strong{color:var(--text);font-weight:650}
.top-context .slash{color:var(--dim)}
.top-status{display:flex;align-items:center;gap:8px;color:var(--mut);font-size:10px;font-weight:800;letter-spacing:.1em}
.top-status i{width:7px;height:7px;border-radius:50%;background:#76c99a;box-shadow:0 0 10px #76c99a66}
.wrap{max-width:1450px;margin:0 auto;padding:40px 42px 44px}
.app-footer{max-width:1450px;margin:0 auto;padding:0 42px 24px;display:flex;justify-content:space-between;gap:12px;
color:var(--dim);font-size:11px}
.skip-link{position:fixed;z-index:100;top:8px;left:8px;padding:10px 14px;transform:translateY(-150%);
border-radius:9px;background:var(--a);color:#140e03;font-weight:800}
.skip-link:focus{transform:translateY(0)}
a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--a);outline-offset:3px}
.dashboard-intro{display:flex;align-items:flex-end;justify-content:space-between;gap:24px;margin:0 0 28px;padding:27px 30px;
border:1px solid #6b542455;border-radius:20px;background:
radial-gradient(ellipse at 86% 12%,#e8b84a20,transparent 42%),
linear-gradient(110deg,#17130d,#100e0b 62%,#15110a)}
.dashboard-intro h1{font-size:clamp(30px,3.8vw,44px);margin:9px 0 9px}
.dashboard-intro .sub{font-size:14px}
.intro-side{display:grid;gap:8px;justify-items:end;color:var(--mut);font-size:12px}
.intro-side b{color:var(--text)}
.session-chip{display:inline-flex;align-items:center;gap:8px;padding:7px 10px;border:1px solid var(--line2);
border-radius:999px;background:#08070677;color:#d4cbb8;font-size:9px;font-weight:800;letter-spacing:.12em}
.session-chip i{width:7px;height:7px;border-radius:50%;background:#76c99a;box-shadow:0 0 10px #76c99a66}
.overview-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:13px;margin:0 0 39px}
.overview-card{position:relative;overflow:hidden;min-width:0;padding:19px;border:1px solid var(--line);border-radius:16px;
background:linear-gradient(145deg,#171410,#100e0b);box-shadow:0 10px 30px #00000014}
.overview-card:after{content:"";position:absolute;inset:0 0 auto;height:1px;background:linear-gradient(90deg,transparent,#e8b84a55,transparent)}
.metric-top{display:flex;align-items:center;justify-content:space-between;gap:10px}
.metric-label{color:var(--mut);font-size:10px;font-weight:800;letter-spacing:.12em}
.metric-mark{width:30px;height:30px;display:grid;place-items:center;border:1px solid #6b542455;border-radius:9px;
background:#2a2110;color:var(--a);font-size:12px;font-weight:850}
.metric-value{display:block;margin:10px 0 2px;color:var(--text);font-size:28px;line-height:1.1;letter-spacing:-.05em}
.metric-note{color:var(--dim);font-size:11px}
.meter{height:4px;margin-top:12px;overflow:hidden;border-radius:99px;background:#29241b}
.meter span{display:block;height:100%;width:var(--value);border-radius:inherit;background:linear-gradient(90deg,var(--b),var(--a))}
.section-heading{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin-bottom:14px}
.section-heading h2{margin:4px 0 0;font-size:21px;letter-spacing:-.03em}
.section-heading p{margin:4px 0 0;color:var(--mut);font-size:12px}
.result-count{display:inline-flex;align-items:center;gap:7px;padding:7px 10px;border:1px solid var(--line);
border-radius:999px;background:var(--s1);color:var(--mut);font-size:11px;font-weight:700;white-space:nowrap}
.result-count strong{color:var(--text)}
.toolbar{position:static;padding:0;margin:0 0 10px;background:none}
.search input{height:48px;padding-left:47px;border-color:var(--line);background:#100e0b;font-size:14px}
.search svg{top:14px}
.search kbd{top:12px}
.rail{gap:6px;margin-top:12px}
.rail a{width:32px;min-width:32px;height:32px;background:#100e0b}
.group{margin-top:28px}
.group h2{margin-bottom:13px}
.group h2 b{width:30px;height:30px;border-radius:9px;font-size:14px}
.grid{grid-template-columns:repeat(auto-fill,minmax(min(100%,260px),1fr));gap:13px}
.card{min-height:153px;align-items:stretch;flex-direction:column;gap:16px;padding:17px;
border-color:#2a2418;background:linear-gradient(145deg,#171410,#100e0b);box-shadow:0 8px 24px #00000018}
.card:hover{transform:translateY(-3px);border-color:#a07a3155;box-shadow:0 18px 36px #00000044,0 0 0 1px #e8b84a18}
.server-card-top{display:flex;align-items:center;justify-content:space-between}
.server-card-top .ico{flex-basis:48px;width:48px;height:48px;border-radius:14px}
.server-state{display:inline-flex;align-items:center;gap:6px;color:#90c6a2;font-size:9px;font-weight:800;letter-spacing:.11em}
.server-state i{width:6px;height:6px;border-radius:50%;background:#76c99a;box-shadow:0 0 9px #76c99a77}
.card .txt{display:block}
.card b{font-size:15px}
.card small{display:flex;align-items:center;gap:6px;margin-top:5px;color:var(--mut);font-size:11px}
.card .go{color:var(--a)}
.server-card-bottom{display:flex;align-items:center;justify-content:space-between;margin-top:auto;padding-top:12px;
border-top:1px solid var(--line);color:var(--mut);font-size:11px;font-weight:650}
.server-card-bottom span:last-child{color:var(--a);font-size:15px;transition:transform .18s}
.card:hover .server-card-bottom span:last-child{transform:translateX(4px)}
.empty{padding:54px 24px;background:linear-gradient(145deg,#14120e,#0f0d0b)}
.empty .empty-mark{width:52px;height:52px;display:grid;place-items:center;margin:0 auto 16px;border:1px solid #6b542455;
border-radius:16px;background:#2a2110;color:var(--a);font-size:21px}
.empty p{max-width:430px;margin:0 auto;line-height:1.7}
.pgrid{grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr))}
.pc,.panel{border-color:var(--line);box-shadow:0 12px 30px #00000014}
.pc{padding:21px}
.panel{border-radius:16px}
.notice{border-color:#6b542477}
.account-panel{max-width:800px}
@media(max-width:1100px){.overview-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.wrap{padding-right:30px;padding-left:30px}}
@media(max-width:760px){
  .sidebar{position:sticky;inset:0 0 auto;width:100%;height:auto;padding:10px 14px;flex-direction:row;align-items:center;
  border-right:0;border-bottom:1px solid var(--line)}
  .side-top{display:flex;align-items:center;gap:12px}
  .sidebar .brand{flex:0 0 auto;padding:0 4px;font-size:12px}
  .sidebar .mark{width:32px;height:32px}
  .workspace-badge,.nav-divider,.side-label,.sidebar .side-bottom{display:none}
  .sidebar .nav-links{display:flex;gap:3px;min-width:0;margin-left:auto;overflow-x:auto;scrollbar-width:none}
  .sidebar nav[aria-label="Community"]{flex:0 0 auto;margin-left:0}
  .sidebar .nav-links::-webkit-scrollbar{display:none}
  .sidebar .nav-links a{flex:0 0 auto;gap:7px;padding:8px 10px;font-size:11px}
  .nav-icon{width:16px;font-size:14px}
  .app-main{margin-left:0}
  .topbar{height:48px;padding:0 18px}
  .wrap{padding:24px 18px 34px}
  .app-footer{padding:0 18px 18px}
  .dashboard-intro{padding:22px 20px}
  .intro-side{justify-items:start}
  .pgrid{grid-template-columns:1fr}
}
@media(max-width:520px){
  .sidebar{padding:9px 10px}
  .sidebar .brand{gap:7px;font-size:10px;letter-spacing:.09em}
  .sidebar .nav-links a{padding:8px;font-size:10px}
  .sidebar nav[aria-label="Community"]{display:none}
  .nav-icon{display:none}
  .top-status{font-size:8px}
  .wrap{padding:19px 14px 28px}
  .app-footer{padding:0 14px 16px;flex-direction:column}
  .dashboard-intro{align-items:flex-start;flex-direction:column;gap:17px;margin-bottom:16px;padding:19px 17px}
  .intro-side{display:flex;align-items:center;justify-content:space-between;width:100%;font-size:11px}
  .overview-grid{gap:9px;margin-bottom:30px}
  .overview-card{padding:14px}
  .metric-label{font-size:9px}
  .metric-value{font-size:24px}
  .section-heading{align-items:flex-start}
  .section-heading h2{font-size:18px}
  .section-heading p{max-width:235px;line-height:1.5}
  .result-count{padding:6px 8px;font-size:10px}
  .toolbar{padding:0}
  .search input{height:46px;font-size:13px}
  .search kbd{display:none}
  .rail{flex-wrap:nowrap;overflow-x:auto;padding-bottom:5px}
  .rail a{flex:0 0 30px;width:30px;min-width:30px;height:30px}
  .rail small{display:none}
  .card{min-height:142px}
}
.staff-link{border-color:#6b542455!important;color:var(--a)!important}
.nav-badge{margin-left:auto;min-width:20px;padding:1px 7px;border-radius:99px;background:var(--red);color:#1a0508;font-size:10px;font-weight:800;text-align:center}
.top-right{display:flex;align-items:center;gap:16px}
.top-staff{display:inline-flex;align-items:center;gap:8px;padding:7px 14px;border-radius:999px;background:var(--grad);color:#140e03;
font-size:12px;font-weight:800;box-shadow:0 6px 20px #e8b84a2a;transition:.15s}.top-staff:hover{filter:brightness(1.1);transform:translateY(-1px)}
.top-staff .nav-badge{margin:0;background:#140e03;color:var(--a)}
.staff-banner{display:flex;align-items:center;justify-content:space-between;gap:20px;flex-wrap:wrap;margin:0 0 28px;padding:20px 24px;
border:1px solid #a07a3166;border-radius:18px;background:radial-gradient(ellipse at 100% 0,#e8b84a2a,transparent 55%),linear-gradient(110deg,#1d1709,#110f0b)}
.staff-banner h2{margin:4px 0 4px;font-size:19px;letter-spacing:-.02em}.staff-banner p{margin:0;color:var(--mut);font-size:13px}
.staff-banner .btn{display:inline-flex;align-items:center;gap:8px;padding:12px 20px;border-radius:11px;background:var(--grad);color:#140e03;font-weight:800;
box-shadow:0 8px 26px #e8b84a22;transition:.15s}.staff-banner .btn:hover{filter:brightness(1.08);transform:translateY(-1px)}
.pills{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}.pill{padding:4px 11px;border:1px solid var(--line2);border-radius:999px;font-size:11px;font-weight:700;color:#d4cbb8;background:#08070666}
.pill.warn{border-color:#7a2f35;color:var(--red);background:#2a1114}
.quick{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:0 0 36px}
.quick a{display:flex;align-items:center;gap:12px;padding:14px 16px;border:1px solid var(--line);border-radius:14px;background:linear-gradient(145deg,#171410,#100e0b);transition:.16s}
.quick a:hover{border-color:#a07a3166;transform:translateY(-2px)}
.quick .qi{width:34px;height:34px;display:grid;place-items:center;border-radius:10px;background:#2a2110;color:var(--a);border:1px solid #6b542455}
.quick b{display:block;font-size:13px}.quick small{color:var(--mut);font-size:11px}
.shield .meter{display:block}.shield small{display:flex;justify-content:space-between;margin:0;color:var(--mut);font-size:11px}.shield .meter{margin-top:6px}
.meter.full span{background:linear-gradient(90deg,#4f9e76,#76c99a)}.meter.low span{background:linear-gradient(90deg,#b8434f,var(--red))}
.score{display:flex;align-items:center;gap:18px;padding:18px 22px;margin:0 0 6px;border:1px solid var(--line);border-radius:16px;background:linear-gradient(145deg,#171410,#100e0b)}
.score strong{font-size:34px;letter-spacing:-.05em}.score .meter{flex:1;height:8px;margin:0}.score .l{color:var(--mut);font-size:12px}
.pc.off{border-color:#4a2a2a}.pc.off h3:after{content:"OFF";margin-left:9px;padding:2px 8px;border-radius:99px;background:#3d1c1a;color:var(--red);font-size:9px;font-weight:800;letter-spacing:.1em}
@media(max-width:520px){.top-staff{padding:6px 10px}.score{flex-wrap:wrap}}
.chips{display:flex;gap:8px;align-items:center;margin-top:10px;flex-wrap:wrap}
.chip{padding:7px 14px;border-radius:99px;border:1px solid var(--line);background:#14110d;color:var(--mut);font:inherit;font-size:12px;font-weight:700;cursor:pointer}
.chip.on,.chip:hover{color:var(--a);border-color:#a07a3166}
.chips select,#sevfilter{padding:7px 12px;border-radius:99px;border:1px solid var(--line);background:#14110d;color:var(--mut);font:inherit;font-size:12px}
.tabs{display:flex;gap:6px;position:sticky;top:60px;z-index:9;padding:10px 0;background:var(--bg);border-bottom:1px solid var(--line)}
.tabs a{padding:7px 14px;border-radius:99px;color:var(--mut);font-size:13px;font-weight:700}.tabs a:hover{color:var(--a);background:#1b160e}
.bulk{display:flex;gap:8px}html{scroll-padding-top:120px}
@media(prefers-reduced-motion:reduce){.card,.sidebar a,.server-card-bottom span:last-child{transition:none!important}}

/* Sentinel charcoal + gold visual refinement */
body:before{background:radial-gradient(680px 420px at 10% -8%,rgba(215,187,127,.10),transparent 70%),radial-gradient(720px 460px at 96% 0,rgba(184,139,69,.09),transparent 70%),radial-gradient(560px 380px at 55% 110%,rgba(128,104,63,.08),transparent 70%)}
.nav,.topbar{background:rgba(9,10,12,.92);border-color:var(--line)}
.sidebar{background:#0d0f12;border-color:var(--line)}
.workspace-badge,.sidebar .nav-links a.on{border-color:rgba(215,187,127,.22);background:linear-gradient(110deg,rgba(215,187,127,.10),rgba(23,26,32,.94))}
.dashboard-intro{border-color:rgba(215,187,127,.22);background:radial-gradient(ellipse at 86% 12%,rgba(215,187,127,.13),transparent 42%),linear-gradient(110deg,#171a20,#101216 62%,#15171b)}
.overview-card,.card,.pc,.panel,.stat,.score{background:linear-gradient(145deg,#171a20,#101216);border-color:var(--line)}
.card:hover{border-color:rgba(215,187,127,.42);box-shadow:0 18px 36px #00000055,0 0 0 1px rgba(215,187,127,.12)}
.search input,.chips select,#sevfilter,select{background:#0d0f12;border-color:#343a44}
.chip{background:#15181d;border-color:#343a44}
.chip.on,.chip:hover,.tabs a:hover{color:var(--a);border-color:rgba(215,187,127,.45);background:rgba(215,187,127,.07)}
.primary{background:linear-gradient(135deg,#f0d99f,#b88b45);color:#17130b;box-shadow:0 8px 26px rgba(184,139,69,.16)}
.primary:hover{filter:brightness(1.08);box-shadow:0 12px 30px rgba(184,139,69,.22)}
.notice{border-color:rgba(215,187,127,.28);background:rgba(215,187,127,.08);color:#e7d3a6}
@media(max-width:760px){.sidebar{background:rgba(13,15,18,.97);border-bottom:1px solid var(--line)}.sidebar .nav-links a.on{background:rgba(215,187,127,.10)}}
@media(prefers-reduced-motion:reduce){.primary,.card,.toggle{transition:none!important}}
"""

DETAIL_JS = """
(function(){var f=document.getElementById('sevfilter');if(!f)return;
f.addEventListener('change',function(){[].slice.call(document.querySelectorAll('tr[data-sev]')).forEach(function(r){
r.style.display=(!f.value||r.dataset.sev===f.value)?'':'none'})})})();
"""

SEARCH_JS = """
(function(){var q=document.getElementById('q');if(!q)return;
var cards=[].slice.call(document.querySelectorAll('[data-name]')),
groups=[].slice.call(document.querySelectorAll('.group')),
letters=[].slice.call(document.querySelectorAll('.rail a[data-l]')),
none=document.getElementById('none'),count=document.getElementById('count');
var filt='all',sort=document.getElementById('sort');
[].slice.call(document.querySelectorAll('.chip')).forEach(function(b){b.addEventListener('click',function(){
filt=b.dataset.f;[].slice.call(document.querySelectorAll('.chip')).forEach(function(x){x.classList.toggle('on',x===b)});run()})});
function order(){var k=sort?sort.value:'name';[].slice.call(document.querySelectorAll('.grid')).forEach(function(g){
var items=[].slice.call(g.children);items.sort(function(a,b){
if(k==='members')return b.dataset.members-a.dataset.members;if(k==='risk')return a.dataset.pct-b.dataset.pct;
return a.dataset.name<b.dataset.name?-1:1});items.forEach(function(i){g.appendChild(i)})})}
if(sort)sort.addEventListener('change',function(){order()});
function run(){var t=q.value.trim().toLowerCase(),shown=0;
cards.forEach(function(c){var m=(!t||c.dataset.name.indexOf(t)>-1)&&(filt!=='attn'||c.dataset.attn==='1');c.classList.toggle('hide',!m);if(m)shown++});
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
        f'<a href="/admin/users" class="{"on" if active == "users" else ""}">'
        '<span class="nav-icon" aria-hidden="true">♙</span><span>Users</span></a>'
        if page.is_admin
        else ""
    )
    intel_nav = (
        '<div class="nav-divider"></div><div class="side-label">INTELLIGENCE</div>'
        '<nav class="nav-links" aria-label="Global Intelligence">'
        f'<a href="/intel" class="{"on" if active == "intel" else ""}">'
        '<span class="nav-icon" aria-hidden="true">◈</span><span>Global Intelligence</span></a></nav>'
        if page.extra.get("intel")
        else ""
    )
    staff_nav = ""
    staff_top = ""
    if page.extra.get("staff"):
        alerts = int(page.extra.get("open_incidents") or 0) + int(page.extra.get("unread") or 0)
        badge = f'<span class="nav-badge" aria-label="{alerts} alerts">{alerts}</span>' if alerts else ""
        staff_nav = (
            '<div class="nav-divider"></div><div class="side-label">STAFF</div>'
            '<nav class="nav-links" aria-label="Staff"><a href="/portal" class="staff-link">'
            f'<span class="nav-icon" aria-hidden="true">✦</span><span>Staff Portal</span>{badge}</a></nav>'
        )
        staff_top = f'<a class="top-staff" href="/portal">Staff Portal{badge}</a>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark"><meta name="theme-color" content="#080706"><link rel="icon" href="/static/favicon.png">
<title>{esc(title)} · Sentinel</title><style>{CSS}</style></head><body>
<a class="skip-link" href="#main">Skip to content</a><div class="app-shell">
<aside class="sidebar" aria-label="Primary navigation"><div class="side-top">
<a class="brand" href="/dashboard"><img class="mark" src="/static/logo.png" alt="" width="38" height="38">SENTINEL</a>
<div class="workspace-badge"><i aria-hidden="true"></i><span>COMMUNITY SECURITY</span></div>
<div class="side-label">WORKSPACE</div><nav class="nav-links" aria-label="Dashboard">
<a href="/dashboard" class="{"on" if active == "servers" else ""}"><span class="nav-icon" aria-hidden="true">⌂</span><span>Servers</span></a>
<a href="/account" class="{"on" if active == "account" else ""}"><span class="nav-icon" aria-hidden="true">◉</span><span>Account</span></a>{admin}
</nav>{intel_nav}{staff_nav}<div class="nav-divider"></div><div class="side-label">COMMUNITY</div>
<nav class="nav-links" aria-label="Community"><a href="https://discord.gg/wT2kntxzqs" target="_blank"
rel="noopener noreferrer"><span class="nav-icon" aria-hidden="true">↗</span><span>Discord support</span></a></nav></div>
<div class="side-bottom"><div class="who"><span class="av">{esc(page.username[:1].upper())}</span>
<span class="user-copy"><b>{esc(page.username)}</b><small>{"Administrator" if page.is_admin else "Sentinel member"}</small></span></div>
<form class="logout" method="post" action="/logout"><input type="hidden" name="csrf_token" value="{esc(page.csrf)}">
<button type="submit"><span aria-hidden="true">↪</span>Sign out</button></form></div></aside>
<div class="app-main"><header class="topbar"><div class="top-context"><span>CONTROL CENTER</span>
<span class="slash">/</span><strong>{esc(title)}</strong></div><span class="top-right">{staff_top}<span class="top-status"><i aria-hidden="true"></i>SESSION ACTIVE</span></span></header>
<main class="wrap" id="main">{body}</main><footer class="app-footer"><span>Sentinel · Community-first security</span>
<span>Manage with confidence. Protect with care.</span></footer></div></div><script>{script}</script></body></html>"""


def _icon(name: str, url: str | None) -> str:
    if url:
        return f'<span class="ico"><img src="{esc(url)}" alt="" loading="lazy" referrerpolicy="no-referrer"></span>'
    return f'<span class="ico">{esc(name.strip()[:1].upper() or "?")}</span>'


def _shield(server: ServerCard) -> str:
    if not server.total:
        return ""
    pct = round(100 * server.protected / server.total)
    tone = "full" if server.protected == server.total else ("low" if pct < 50 else "")
    return (
        f'<span class="shield"><small><span>Protections</span><span>{server.protected}/{server.total} on</span></small>'
        f'<span class="meter {tone}"><span style="--value:{pct}%"></span></span></span>'
    )


def _greeting() -> str:
    from datetime import datetime, timezone
    h = datetime.now(timezone.utc).hour
    return "Good morning" if h < 12 else ("Good afternoon" if h < 18 else "Good evening")


def _staff_banner(page: Page) -> str:
    if not page.extra.get("staff"):
        return ""
    pills = ""
    if page.extra.get("position"):
        pills += f'<span class="pill">{esc(page.extra["position"])}</span>'
    n = int(page.extra.get("open_incidents") or 0)
    if n:
        pills += f'<span class="pill warn">{n} open security incident{"s" if n != 1 else ""}</span>'
    u = int(page.extra.get("unread") or 0)
    if u:
        pills += f'<span class="pill warn">{u} unread notification{"s" if u != 1 else ""}</span>'
    return (
        '<section class="staff-banner"><div><span class="eyebrow">STAFF ACCESS</span><h2>Staff Portal</h2>'
        '<p>Security alerts, staff IDs, permits and the audit log. You will be asked for your Staff Access ID.</p>'
        f'<div class="pills">{pills}</div></div>'
        '<a class="btn" href="/portal">Open Staff Portal <span aria-hidden="true">→</span></a></section>'
    )


def _quick(page: Page) -> str:
    items = [("/account", "◉", "Account", "Link Discord, manage sign-in")]
    if page.is_admin:
        items.append(("/admin/users", "♙", "Users", "Manage who can sign in"))
    if page.extra.get("staff"):
        items.append(("/portal/security", "⚠", "Security alerts", "Review incidents"))
        items.append(("/portal/audit", "☰", "Audit log", "Every staff action"))
    items.append(("https://discord.gg/wT2kntxzqs", "↗", "Support", "Get help on Discord"))
    return '<section class="quick" aria-label="Quick actions">' + "".join(
        f'<a href="{u}"><span class="qi" aria-hidden="true">{i}</span><span><b>{esc(t)}</b><small>{esc(d)}</small></span></a>'
        for u, i, t, d in items
    ) + "</section>"


def _card(server: ServerCard) -> str:
    return (
        f'<a class="card" href="/dashboard?guild_id={server.guild_id}" data-name="{esc(server.name.lower())}" '
        f'data-attn="{1 if server.total and server.protected < server.total else 0}" '
        f'data-members="{server.members}" data-pct="{round(100 * server.protected / server.total) if server.total else 100}" '
        f'aria-label="Manage {esc(server.name)}">'
        f'<span class="server-card-top">{_icon(server.name, server.icon_url)}'
        '<span class="server-state"><i aria-hidden="true"></i>CONNECTED</span></span>'
        f'<span class="txt"><b>{esc(server.name)}</b><small>{server.members:,} members</small></span>'
        + _shield(server)
        + '<span class="server-card-bottom"><span>Manage protections</span><span aria-hidden="true">→</span></span></a>'
    )


def picker(page: Page, servers: list[ServerCard], no_access_hint: bool) -> str:
    servers = sorted(servers, key=lambda s: (group_letter(s.name), s.name.lower()))
    total_members = sum(s.members for s in servers)
    cpu = min(100, max(0, round(float(page.system["cpu_percent"]))))
    memory = min(100, max(0, round(float(page.system["memory_percent"]))))
    head = (
        f'{_staff_banner(page)}<section class="dashboard-intro"><div><span class="eyebrow">SENTINEL · COMMAND CENTER</span>'
        f'<h1>{_greeting()}, {esc(page.username)}.<br>Everything is under control.</h1>'
        f'<p class="sub">One calm place to manage security across {len(servers)} connected '
        f'{"community" if len(servers) == 1 else "communities"}.</p></div>'
        '</section>'
    )
    stats = (
        '<section class="overview-grid" aria-label="System overview">'
        f'<article class="overview-card"><div class="metric-top"><span class="metric-label">CONNECTED SERVERS</span>'
        '<span class="metric-mark" aria-hidden="true">◆</span></div>'
        f'<strong class="metric-value">{len(servers)}</strong><span class="metric-note">Available to your account</span></article>'
        f'<article class="overview-card"><div class="metric-top"><span class="metric-label">MEMBERS COVERED</span>'
        '<span class="metric-mark" aria-hidden="true">◎</span></div>'
        f'<strong class="metric-value">{total_members:,}</strong><span class="metric-note">Across connected communities</span></article>'
        + (
        '<article class="overview-card"><div class="metric-top"><span class="metric-label">HOST CPU</span>'
        '<span class="metric-mark" aria-hidden="true">⌁</span></div>'
        f'<strong class="metric-value">{cpu}<small>%</small></strong><span class="metric-note">Current system usage</span>'
        f'<div class="meter" role="meter" aria-label="Host CPU usage" aria-valuemin="0" aria-valuemax="100" '
        f'aria-valuenow="{cpu}" style="--value:{cpu}%"><span></span></div></article>'
        '<article class="overview-card"><div class="metric-top"><span class="metric-label">HOST MEMORY</span>'
        '<span class="metric-mark" aria-hidden="true">▤</span></div>'
        f'<strong class="metric-value">{memory}<small>%</small></strong><span class="metric-note">Current system usage</span>'
        f'<div class="meter" role="meter" aria-label="Host memory usage" aria-valuemin="0" aria-valuemax="100" '
        f'aria-valuenow="{memory}" style="--value:{memory}%"><span></span></div></article></section>'
        if page.is_admin
        else '</section>')
    )
    section_heading = (
        '<div class="section-heading"><div><span class="eyebrow">COMMUNITY MANAGEMENT</span>'
        '<h2>Your servers</h2><p>Choose a community to review and tune its protection.</p></div>'
        f'<span class="result-count"><strong id="count">{len(servers)}</strong> servers</span></div>'
    )
    if not servers:
        hint = (
            "No servers are assigned to your account yet. Ask a Sentinel admin to grant you access."
            if no_access_hint
            else "Sentinel is not connected to any servers yet."
        )
        return (
            head + stats + _quick(page) + section_heading
            + f'<div class="empty"><div class="empty-mark" aria-hidden="true">◇</div>'
            f'<h2>Nothing to manage yet</h2><p>{esc(hint)}</p></div>'
        )

    grouped = len(servers) > GROUP_THRESHOLD
    toolbar = (
        f'<div class="toolbar"><div class="search">{_SEARCH_ICON}'
        f'<input id="q" type="search" placeholder="Search {len(servers)} servers…" autocomplete="off" '
        f'aria-label="Search servers" autofocus><kbd>/</kbd></div>'
        '<div class="chips" role="group" aria-label="Filter servers"><button type="button" class="chip on" data-f="all">All</button>'
        '<button type="button" class="chip" data-f="attn">Needs attention</button>'
        '<select id="sort" aria-label="Sort servers"><option value="name">Sort: Name</option>'
        '<option value="members">Sort: Members</option><option value="risk">Sort: Least protected</option></select></div>'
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
    return head + stats + _quick(page) + section_heading + toolbar + sections + none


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
        f'<article class="pc{"" if p.enabled else " off"}"><div><h3>{esc(p.label)}</h3><p>{esc(p.description)}</p></div>'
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
        f"<tr data-sev='{esc(i['severity']).lower()}'><td>{esc(i['created_at'])}</td><td><span class='sev {esc(i['severity']).lower()}'>"
        f"{esc(i['severity'])}</span></td><td>{esc(i['title'])}</td><td>{esc(i['details'])}</td></tr>"
        for i in data.incidents
    ) or "<tr><td class='none' colspan='4'>No incidents recorded for this server.</td></tr>"
    notice = '<div class="notice">Changes saved and applied.</div>' if data.saved else ""
    on = sum(1 for p in data.protections if p.enabled)
    tot = len(data.protections) or 1
    pct = round(100 * on / tot)
    tone = "full" if on == tot else ("low" if pct < 50 else "")
    score = (
        f'<div class="score"><div><span class="l">PROTECTION SCORE</span><br><strong>{pct}%</strong></div>'
        f'<div class="meter {tone}" role="meter" aria-label="Protections enabled" aria-valuemin="0" aria-valuemax="100" '
        f'aria-valuenow="{pct}" style="--value:{pct}%"><span></span></div><span class="l">{on} of {tot} systems on</span></div>'
    )
    def bulk_form(enable: bool) -> str:
        return (
            f'<form method="post" action="/settings/protection/all" style="margin:0">{csrf}'
            f'<input type="hidden" name="guild_id" value="{data.guild_id}">'
            f'<input type="hidden" name="enabled" value="{"true" if enable else "false"}">'
            f'<button class="chip" type="submit">{"Enable all" if enable else "Disable all"}</button></form>'
        )

    bulk = f'<div class="bulk">{bulk_form(True)}{bulk_form(False)}</div>'
    legacy = "".join(
        f'<form method="post" action="/settings/legacy-logs/confirm">{csrf}'
        f'<input type="hidden" name="guild_id" value="{data.guild_id}">'
        f'<input type="hidden" name="channel_id" value="{channel_id}">'
        f'<span>Channel ID {channel_id}</span> <button type="submit">Review deletion</button></form>'
        for channel_id in data.legacy_channels
    ) or "<p>No legacy log channels are recorded.</p>"
    staff_crumb = '<a href="/portal">Staff Portal</a><span>/</span>' if page.extra.get("staff") else ""
    s = page.system
    return f"""<div class="crumb">{staff_crumb}<a href="/dashboard">All servers</a><span>/</span><span>{esc(data.name)}</span></div>{notice}
<div class="srv-hero">{_icon(data.name, data.icon_url)}<div class="grow"><span class="eyebrow">Server overview</span>
<h1>{esc(data.name)}</h1></div><div class="stats">
<div class="stat"><span>MEMBERS</span><strong>{data.members:,}</strong></div>
<div class="stat"><span>CHANNELS</span><strong>{data.channels}</strong></div>
<div class="stat"><span>ROLES</span><strong>{data.roles}</strong></div></div></div>
<nav class="tabs" aria-label="Sections"><a href="#protections">Protections</a><a href="#destinations">Logs &amp; alerts</a><a href="#incidents">Incidents</a></nav>
<div class="sec" id="protections"><div><span class="eyebrow">Protection controls</span><h2>Automatic systems</h2></div>{bulk}</div>
{score}<div class="pgrid" style="margin-top:14px">{cards}</div>
<div class="sec" id="destinations"><div><span class="eyebrow">Destinations</span><h2>Logs &amp; alerts</h2></div></div>
<section class="panel"><form method="post" action="/settings/channels">{csrf}
<input type="hidden" name="guild_id" value="{data.guild_id}"><div class="rgrid">
<label>Security alert channel<select name="alert_channel_id">{data.alert_options}</select></label>
{categories}</div>
<button class="primary" type="submit">Save destinations</button></form></section>
<section class="panel"><h2>Legacy log channels</h2><p>Messages remain until a channel is explicitly deleted.</p>{legacy}</section>
<div class="sec" id="incidents"><div><span class="eyebrow">Security activity</span><h2>Recent incidents</h2></div>
<select id="sevfilter" aria-label="Filter incidents by level"><option value="">All levels</option><option value="high">High</option>
<option value="medium">Medium</option><option value="low">Low</option></select></div>
<section class="panel"><div class="tw"><table><thead><tr><th>TIME (UTC)</th><th>LEVEL</th><th>INCIDENT</th><th>DETAILS</th></tr></thead>
<tbody>{rows}</tbody></table></div></section>
<div class="sys"><span>Host CPU<b>{esc(s["cpu_percent"])}%</b></span><span>Memory<b>{esc(s["memory_percent"])}%</b></span>
<span>Disk<b>{esc(s["disk_percent"])}%</b></span><span>Connected to<b>{page.connected} server(s)</b></span></div>"""
