import os, json, re

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "project")

FONTS = '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,500;12..96,600;12..96,700&amp;family=Manrope:wght@400;500;600;700&amp;family=JetBrains+Mono:wght@400;500&amp;display=swap">'

TOKENS = """
[data-theme="dark"]{
--bg:#0b0d11;--rail:#0e1117;--surface:#12151b;--raised:#1f2530;
--text:#f4f5f7;--text-label:#d3d7e0;--text-2:#aeb4c2;--text-3:#8b93a5;--muted:#6f7787;--avatar:#2b3444;
--border:rgba(255,255,255,0.08);--border-strong:rgba(255,255,255,0.12);--hairline:rgba(255,255,255,0.07);--track:rgba(255,255,255,0.06);
--hover:rgba(255,255,255,0.05);--wash:rgba(255,255,255,0.04);--grid:rgba(255,255,255,0.035);--hover-row:rgba(255,255,255,0.025);
--accent-text:#a9c9ff;--accent-text-hover:#cfe2ff;--accent-soft:rgba(91,156,255,0.14);--sel:rgba(91,156,255,0.1);--accent-border:rgba(91,156,255,0.5);--accent-ring:rgba(91,156,255,0.3);--on-accent:#0b0d11;
--good:#34d399;--good-text:#6ee7b7;--good-soft:rgba(52,211,153,0.15);--good-border:rgba(52,211,153,0.45);
--warn:#fbbf24;--warn-text:#fcd34d;--warn-soft:rgba(251,191,36,0.14);--warn-border:rgba(251,191,36,0.45);
--serious:#fb923c;--serious-text:#fdba74;--serious-soft:rgba(251,146,60,0.15);--serious-border:rgba(251,146,60,0.45);
--crit:#f87171;--crit-text:#fca5a5;--crit-soft:rgba(248,113,113,0.15);--crit-border:rgba(248,113,113,0.5);
--neutral:#8b93a5;--neutral-text:#c3c8d2;--neutral-soft:rgba(255,255,255,0.08);
--r1:#2b4f86;--r2:#3568b8;--r3:#4a8ae6;--r4:#9cc4ff;
--r1-ink:#ffffff;--r2-ink:#ffffff;--r3-ink:#0b1b33;--r4-ink:#0b1b33;
--shadow:0 12px 32px rgba(0,0,0,0.45);
color-scheme:dark}
[data-theme="light"]{
--bg:#f3f4f1;--rail:#fafaf8;--surface:#ffffff;--raised:#e9ebef;
--text:#101215;--text-label:#2a2e37;--text-2:#444a57;--text-3:#5b6272;--muted:#6b7280;--avatar:#dfe4ee;
--border:rgba(16,18,21,0.1);--border-strong:rgba(16,18,21,0.16);--hairline:rgba(16,18,21,0.08);--track:rgba(16,18,21,0.07);
--hover:rgba(16,18,21,0.045);--wash:rgba(16,18,21,0.035);--grid:rgba(16,18,21,0.06);--hover-row:rgba(16,18,21,0.03);
--accent-text:#1d5fb0;--accent-text-hover:#174c8c;--accent-soft:rgba(42,120,214,0.16);--sel:rgba(42,120,214,0.12);--accent-border:rgba(42,120,214,0.55);--accent-ring:rgba(42,120,214,0.25);--on-accent:#ffffff;
--good:#16a34a;--good-text:#166534;--good-soft:rgba(22,163,74,0.16);--good-border:rgba(22,163,74,0.5);
--warn:#d97706;--warn-text:#92400e;--warn-soft:rgba(217,119,6,0.17);--warn-border:rgba(217,119,6,0.5);
--serious:#ea580c;--serious-text:#9a3412;--serious-soft:rgba(234,88,12,0.16);--serious-border:rgba(234,88,12,0.5);
--crit:#dc2626;--crit-text:#991b1b;--crit-soft:rgba(220,38,38,0.15);--crit-border:rgba(220,38,38,0.5);
--neutral:#6b7280;--neutral-text:#374151;--neutral-soft:rgba(16,18,21,0.07);
--r1:#86b6ef;--r2:#5598e7;--r3:#2a78d6;--r4:#184f95;
--r1-ink:#0f2a4d;--r2-ink:#0b1b33;--r3-ink:#ffffff;--r4-ink:#ffffff;
--shadow:0 12px 32px rgba(16,18,21,0.14);
color-scheme:light}
"""

BASE_CSS = """
body{margin:0;font-family:"Manrope",system-ui,sans-serif;color:var(--text);-webkit-font-smoothing:antialiased}
a{color:var(--accent-text);text-decoration:none}a:hover{color:var(--accent-text-hover)}
button{font:inherit;cursor:pointer}button:disabled{cursor:not-allowed;opacity:.5}
input,textarea,select{font:inherit;color:inherit}input::placeholder,textarea::placeholder{color:var(--muted)}
select{background:var(--rail);color:var(--text)}option{background:var(--surface);color:var(--text)}
.display{font-family:"Bricolage Grotesque","Manrope",sans-serif;letter-spacing:-0.02em}
.mono{font-family:"JetBrains Mono",ui-monospace,monospace}
.nav a{display:flex;align-items:center;gap:10px;height:32px;padding:0 10px;border-radius:8px;color:var(--text-2);font-size:13px;font-weight:500}
.nav a:hover{background:var(--hover);color:var(--text)}
.nav a[aria-current="page"]{background:var(--accent-soft);color:var(--text)}
.nav .g{display:flex;align-items:center;justify-content:space-between;font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);padding:12px 10px 4px;cursor:pointer}
.nav .g:hover{color:var(--text-2)}
.nav .g svg{transition:transform .15s}
.nav .g[aria-expanded="false"] svg{transform:rotate(-90deg)}
.nav .g .mono{margin-left:0}
.nav svg{flex-shrink:0}
table{border-collapse:collapse;width:100%}
th{text-align:left;font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--text-3);padding:10px 16px;border-bottom:1px solid var(--border);white-space:nowrap}
td{padding:11px 16px;border-bottom:1px solid var(--track);font-size:13px;vertical-align:middle;white-space:nowrap}
tr:last-child td{border-bottom:0}
tbody tr:hover td{background:var(--hover-row)}
tr[aria-selected="true"] td{background:var(--sel)}
tr.clickable{cursor:pointer}
.num{text-align:right;font-variant-numeric:tabular-nums}
table[data-compact="true"] .col-opt{display:none}
.menu{position:absolute;right:0;top:34px;z-index:5;min-width:200px;padding:6px;border-radius:12px;background:var(--surface);border:1px solid var(--border-strong);box-shadow:var(--shadow);display:flex;flex-direction:column;gap:2px}
.menu button{display:flex;align-items:center;gap:8px;width:100%;padding:8px 10px;border:0;border-radius:8px;background:transparent;color:var(--text);font:inherit;font-size:13px;text-align:left;cursor:pointer}
.menu button:hover{background:var(--hover)}
.menu button[data-danger="true"]{color:var(--crit-text)}
.menu hr{border:0;border-top:1px solid var(--border);margin:4px 0}
details.card>summary{list-style:none;display:flex;align-items:center;justify-content:space-between;cursor:pointer}
details.card>summary::-webkit-details-marker{display:none}
details.card>summary::after{content:"Show";font-size:12px;font-weight:600;color:var(--accent-text)}
details.card[open]>summary::after{content:"Hide"}
.chip{display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 10px;border-radius:999px;border:1px solid var(--border-strong);background:var(--surface);color:var(--text-2);font-size:12px;font-weight:600}
.chip:hover{background:var(--hover)}
.chip[aria-pressed="true"]{border-color:var(--accent-border);color:var(--accent-text);background:var(--accent-soft)}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.dot{width:7px;height:7px;border-radius:50%;flex-shrink:0}
.btn{height:36px;padding:0 14px;border-radius:9px;border:1px solid var(--border-strong);background:transparent;color:var(--text);font-size:13px;font-weight:600;display:inline-flex;align-items:center;justify-content:center;gap:8px;white-space:nowrap}
.btn:hover{background:var(--hover)}
.btn-primary{border-color:transparent;color:var(--on-accent)}
.btn-primary:hover{filter:brightness(1.08)}
.btn-danger{border-color:var(--crit-border);color:var(--crit-text)}
.btn-danger:hover{background:var(--crit-soft)}
.btn-sm{height:30px;padding:0 10px;font-size:12px;border-radius:8px}
.btn-icon{width:30px;padding:0}
.seg{display:inline-flex;padding:3px;border-radius:10px;background:var(--surface);border:1px solid var(--border)}
.seg button{height:30px;padding:0 14px;border:0;border-radius:8px;background:transparent;color:var(--text-3);font-size:12.5px;font-weight:600}
.seg button[aria-selected="true"],.seg button[aria-pressed="true"]{background:var(--raised);color:var(--text)}
.field{display:flex;flex-direction:column;gap:6px}
.field label,.lbl{font-size:12.5px;font-weight:600;color:var(--text-label)}
.input{box-sizing:border-box;height:38px;padding:0 12px;border-radius:9px;background:var(--rail);border:1px solid var(--border-strong);color:var(--text);font-size:13.5px;outline:0;width:100%}
.input:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-ring)}
textarea.input{height:auto;padding:10px 12px;resize:none}
.card{box-sizing:border-box;padding:18px 20px;border-radius:14px;background:var(--surface);border:1px solid var(--border);display:flex;flex-direction:column;gap:14px}
.card-flush{padding:0;gap:0;overflow:hidden}
.h1{margin:0;font-size:30px;font-weight:600;line-height:1.1}
.sub{margin:0;font-size:13.5px;color:var(--text-3)}
.h2{margin:0;font-size:14px;font-weight:700}
.eyebrow{margin:0;font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--text-3)}
.tile{box-sizing:border-box;padding:16px 18px;border-radius:14px;background:var(--surface);border:1px solid var(--border);display:flex;flex-direction:column;gap:6px}
.tile .l{font-size:12px;font-weight:600;color:var(--text-3)}
.tile .v{font-size:32px;font-weight:600;line-height:1}
.tile .n{font-size:12px;color:var(--text-3)}
.tile[data-attn="crit"]{border-color:var(--crit-border)}.tile[data-attn="crit"] .l,.tile[data-attn="crit"] .n{color:var(--crit-text)}
.tile[data-attn="warn"]{border-color:var(--warn-border)}.tile[data-attn="warn"] .l,.tile[data-attn="warn"] .n{color:var(--warn-text)}
.notice{box-sizing:border-box;padding:12px 14px;border-radius:10px;font-size:13px;display:flex;gap:10px;align-items:flex-start;border:1px solid}
.notice[data-tone="crit"]{background:var(--crit-soft);border-color:var(--crit-border);color:var(--crit-text)}
.notice[data-tone="warn"]{background:var(--warn-soft);border-color:var(--warn-border);color:var(--warn-text)}
.notice[data-tone="good"]{background:var(--good-soft);border-color:var(--good-border);color:var(--good-text)}
.notice[data-tone="info"]{background:var(--accent-soft);border-color:var(--accent-border);color:var(--accent-text)}
.muted{color:var(--text-3)}
.switch{position:relative;width:38px;height:22px;border-radius:11px;background:var(--border-strong);flex-shrink:0;border:0;padding:0}
.switch[aria-checked="true"]{background:var(--accent)}
.switch span{position:absolute;top:3px;left:3px;width:16px;height:16px;border-radius:50%;background:#fff;transition:left .15s}
.switch[aria-checked="true"] span{left:19px}
.bar{height:8px;border-radius:4px;background:var(--track);overflow:hidden}
.bar span{display:block;height:100%;border-radius:4px}
.kv{display:flex;justify-content:space-between;gap:12px;font-size:13px}
.kv dt{color:var(--text-3)}.kv dd{margin:0;font-weight:600}
.link{background:none;border:0;padding:0;color:var(--accent-text);font-weight:600;font-size:inherit}
.link:hover{text-decoration:underline}
details summary{cursor:pointer;list-style:none}
"""

I16 = 'width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"'
I14 = 'width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"'

ICONS = {
    "bell": '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>',
    "users": '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    "card": '<rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20"/>',
    "code": '<path d="m16 18 6-6-6-6"/><path d="m8 6-6 6 6 6"/>',
    "user": '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
    "copy": '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    "globe": '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
    "webhook": '<path d="M18 16.98h-5.99c-1.1 0-1.95.94-2.48 1.9A4 4 0 0 1 2 17c.01-.7.2-1.4.57-2"/><path d="m6 17 3.13-5.78c.53-.97.1-2.18-.5-3.1a4 4 0 1 1 6.89-4.06"/><path d="m12 6 3.13 5.73C15.66 12.7 16.9 13 18 13a4 4 0 0 1 0 8"/>',
    "grid": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    "shield-alert": '<path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
    "shield-check": '<path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z"/><path d="M9 12l2 2 4-4"/>',
    "clip-check": '<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M9 3h6v3H9z"/><path d="M9 13l2 2 4-4"/>',
    "activity": '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    "db": '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    "branch": '<circle cx="6" cy="4" r="2"/><circle cx="6" cy="20" r="2"/><circle cx="18" cy="8" r="2"/><path d="M6 6v12"/><path d="M18 10c0 4-12 2-12 8"/>',
    "laptop": '<rect x="4" y="5" width="16" height="11" rx="2"/><path d="M2 19h20"/>',
    "user-plus": '<circle cx="9" cy="8" r="4"/><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6"/><path d="M19 8v6"/><path d="M16 11h6"/>',
    "package": '<path d="M12 2l9 5v10l-9 5-9-5V7z"/><path d="M3 7l9 5 9-5"/><path d="M12 12v10"/>',
    "file-cog": '<path d="M6 2h8l5 5v15H6z"/><path d="M14 2v5h5"/><circle cx="12" cy="15" r="3"/>',
    "boxes": '<rect x="3" y="12" width="8" height="8" rx="1"/><rect x="13" y="12" width="8" height="8" rx="1"/><rect x="8" y="4" width="8" height="8" rx="1"/>',
    "table": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18"/><path d="M9 4v16"/>',
    "rocket": '<path d="M5 15l-2 6 6-2"/><path d="M12 3c4 0 8 4 9 9l-5 5c-5-1-9-5-9-9z"/><circle cx="14" cy="10" r="1.5"/>',
    "clip-list": '<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M9 3h6v3H9z"/><path d="M9 12h6"/><path d="M9 16h6"/>',
    "history": '<path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 3v5h5"/><path d="M12 7v5l3 3"/>',
    "radio": '<circle cx="12" cy="12" r="2"/><path d="M8 8a6 6 0 0 0 0 8"/><path d="M16 8a6 6 0 0 1 0 8"/><path d="M5 5a10 10 0 0 0 0 14"/><path d="M19 5a10 10 0 0 1 0 14"/>',
    "ticket": '<path d="M3 9V7a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v2a2 2 0 0 0 0 4v2a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-2a2 2 0 0 0 0-4z"/><path d="M13 5v14"/>',
    "settings": '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
    "x": '<path d="M18 6L6 18M6 6l12 12"/>',
    "chev": '<path d="M6 9l6 6 6-6"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "refresh": '<path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 3v5h5"/>',
    "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    "moon": '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
    "arrow": '<path d="M5 12h14"/><path d="M13 6l6 6-6 6"/>',
    "dots": '<circle cx="5" cy="12" r="1.6" fill="currentColor" stroke="none"/><circle cx="12" cy="12" r="1.6" fill="currentColor" stroke="none"/><circle cx="19" cy="12" r="1.6" fill="currentColor" stroke="none"/>',
    "download": '<path d="M12 3v12"/><path d="M7 10l5 5 5-5"/><path d="M4 21h16"/>',
    "check": '<path d="M5 12l5 5 9-10"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9"/><path d="M17 6l3 3"/><path d="M14 9l3 3"/>',
    "mail": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
}


def tpl(s, *args):
    """Substitute sequential %s markers only; other percent signs are left alone."""
    parts = s.split("%s")
    assert len(parts) == len(args) + 1, "tpl: %d markers, %d args" % (len(parts) - 1, len(args))
    out = parts[0]
    for a, p in zip(args, parts[1:]):
        out += a + p
    return out


def icon(name, attrs=I16, label=None):
    a = 'aria-hidden="true"' if not label else 'role="img" aria-label="%s"' % label
    return '<svg %s %s>%s</svg>' % (a, attrs, ICONS[name])


BADGE = lambda n, tone="neutral": '<span class="mono" style="margin-left: auto; font-size: 11px; padding: 1px 7px; border-radius: 999px; background: var(--%s-soft); color: var(--%s)">%s</span>' % (tone, "crit-text" if tone == "crit" else "warn-text" if tone == "warn" else "text-2", n)

# Pinned entries sit above every group. Groups marked open=True stay open on every page; the
# others fold and open only when they hold the current page. A folded group keeps its badge.
PINNED = [
    ("Overview", "Dashboard.dc.html", "grid", ""),
    ("Incidents", "Incidents.dc.html", "shield-alert", BADGE("12", "crit")),
    ("Approvals", "Approvals.dc.html", "clip-check", BADGE("3")),
]
GROUPS = [
    ("Fleet", True, "", [("Devices", "Devices.dc.html", "laptop", BADGE("11", "warn")), ("Enrollment", "Enrollment.dc.html", "user-plus", ""), ("Events", "Events.dc.html", "activity", ""), ("Data at rest", "DataAtRest.dc.html", "db", "")]),
    ("Protection", True, "", [("Policies", "PolicyEditor.dc.html", "file-cog", ""), ("Bundles", "Bundles.dc.html", "boxes", ""), ("Rollout", "Rollout.dc.html", "rocket", BADGE("held", "crit"))]),
    ("Governance", False, BADGE("3", "warn"), [("Compliance", "Compliance.dc.html", "clip-list", BADGE("3 gaps", "warn")), ("Audit log", "Audit.dc.html", "history", "")]),
    ("Integrations", False, BADGE("1", "crit"), [("SIEM", "Siem.dc.html", "radio", BADGE("1 failing", "crit")), ("Ticketing", "Ticketing.dc.html", "ticket", "")]),
    ("Organization", False, "", [("Members", "Members.dc.html", "users", ""), ("Billing & plan", "Billing.dc.html", "card", ""), ("Developers", "Developers.dc.html", "code", ""), ("Usage", "Usage.dc.html", "activity", ""), ("Sign-in settings", "Settings.dc.html", "settings", "")]),
    ("More", False, "", [("Software", "Software.dc.html", "package", ""), ("Datasets", "Datasets.dc.html", "table", ""), ("Data flow", "DataFlow.dc.html", "branch", ""), ("My activity", "MyActivity.dc.html", "user", "")]),
]
CHEV = 'width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"'


def nav_link(label, href, ic, extra, current):
    cur = ' aria-current="page"' if label == current else ''
    return '<a href="%s"%s>%s%s%s</a>' % (href, cur, icon(ic), label, extra)


def sidebar(current, h):
    out = ['<nav class="nav" aria-label="Sections" style="box-sizing: border-box; height: %dpx; padding: 20px 12px; background: var(--rail); border-right: 1px solid var(--hairline); display: flex; flex-direction: column; gap: 2px">' % h]
    out.append('<div style="display: flex; align-items: center; gap: 10px; padding: 0 6px 16px"><span aria-hidden="true" style="width: 30px; height: 30px; border-radius: 9px; background: {{accent}}; display: inline-flex; align-items: center; justify-content: center; color: var(--on-accent)">%s</span><div style="display: flex; flex-direction: column; line-height: 1.15"><span class="display" style="font-size: 15px; font-weight: 600">Dataspace DLP</span><span class="mono" style="font-size: 10.5px; color: var(--muted)">cloud · ap-south-1</span></div></div>' % icon("shield-check", 'width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"'))
    for label, href, ic, extra in PINNED:
        out.append(nav_link(label, href, ic, extra, current))
    for gname, always, gbadge, items in GROUPS:
        is_open = always or any(it[0] == current for it in items)
        out.append('<div class="g" aria-expanded="%s" title="%s"><span>%s</span><span style="display: inline-flex; align-items: center; gap: 6px">%s%s</span></div>' % ("true" if is_open else "false", "Click to %s" % ("fold" if is_open else "unfold"), gname, "" if is_open else gbadge, icon("chev", CHEV)))
        if is_open:
            for label, href, ic, extra in items:
                out.append(nav_link(label, href, ic, extra, current))
    out.append('<div style="margin-top: auto; display: flex; flex-direction: column; gap: 10px; padding: 12px 6px 0; border-top: 1px solid var(--hairline)"><a href="MyActivity.dc.html" style="height: auto; padding: 4px; gap: 10px" title="See what this console has recorded about your own actions"><span aria-hidden="true" style="width: 30px; height: 30px; border-radius: 50%; background: var(--avatar); color: var(--text-label); display: inline-flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 700">SR</span><span style="display: flex; flex-direction: column; line-height: 1.2; min-width: 0"><span style="font-size: 12.5px; font-weight: 600; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis">samiran@acme.in</span><span style="font-size: 11px; color: var(--text-3)">owner · Acme India</span></span></a><a href="Status.dc.html" class="mono" style="height: auto; padding: 2px 4px; font-size: 10.5px; color: var(--text-3); gap: 6px" title="What changed in this release"><span class="dot" style="background: var(--accent); width: 6px; height: 6px"></span>2026.10.1 · 2 new</a></div>')
    out.append('</nav>')
    return "\n".join(out)


def topbar():
    return """<div style="box-sizing: border-box; height: 56px; padding: 0 32px; display: flex; align-items: center; gap: 12px; border-bottom: 1px solid var(--hairline); background: var(--bg); flex-shrink: 0">
  <a href="Workspaces.dc.html" class="btn" style="height: 34px; gap: 8px; padding: 0 10px 0 8px; font-weight: 600" title="Switch workspace"><span aria-hidden="true" style="width: 20px; height: 20px; border-radius: 6px; background: var(--r3); color: var(--r3-ink); display: inline-flex; align-items: center; justify-content: center; font-size: 10px; font-weight: 700">AI</span>Acme India<span class="mono" style="font-size: 10.5px; font-weight: 500; color: var(--text-3)">Team · 142/150</span>%s</a>
  <label for="gsearch" style="display: flex; align-items: center; gap: 10px; width: 300px; height: 34px; padding: 0 12px; border-radius: 9px; background: var(--surface); border: 1px solid var(--border-strong); color: var(--muted); font-size: 13px">
    %s
    <input id="gsearch" type="search" placeholder="Search devices, users, incidents…" style="flex-grow: 1; border: 0; outline: 0; background: transparent; font-size: 13px; min-width: 0">
    <span class="mono" style="font-size: 11px; padding: 1px 6px; border-radius: 5px; border: 1px solid var(--border-strong)">⌘K</span>
  </label>
  <span style="flex-grow: 1"></span>
  <span style="display: inline-flex; align-items: center; gap: 8px; font-size: 12.5px; color: var(--text-2)"><span class="dot" style="background: var(--good)"></span>Bundle <span class="mono" style="color: var(--text)">v41</span> · signed 2 h ago</span>
  <span class="pill" style="background: var(--warn-soft); color: var(--warn-text); border: 1px solid var(--warn-border)"><span class="dot" style="background: var(--warn)"></span>Monitor only</span>
  <a href="Notifications.dc.html" class="btn btn-sm btn-icon" aria-label="Notifications, 2 unread" title="Notifications" style="position: relative">%s<span aria-hidden="true" style="position: absolute; top: 5px; right: 5px; width: 7px; height: 7px; border-radius: 50%%; background: var(--crit); border: 1.5px solid var(--bg)"></span></a>
  <button type="button" class="btn btn-sm btn-icon" onClick="{{toggleTheme}}" aria-label="{{themeLabel}}" title="{{themeLabel}}"><sc-if value="{{isDark}}" hint-placeholder-val="{{ true }}">%s</sc-if><sc-if value="{{isLight}}" hint-placeholder-val="{{ false }}">%s</sc-if></button>
  <a href="Main.dc.html" class="btn" style="height: 34px">Sign out</a>
</div>
""" % (icon("chev", CHEV), icon("search", 'width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"'), icon("bell", I14), icon("sun", I14), icon("moon", I14))


def page_head(title, subtitle, actions=""):
    return """<div style="display: flex; align-items: flex-end; justify-content: space-between; gap: 24px">
  <div style="display: flex; flex-direction: column; gap: 6px"><h1 class="h1 display">%s</h1><p class="sub">%s</p></div>
  <div style="display: flex; gap: 8px; align-items: center">%s</div>
</div>""" % (title, subtitle, actions)


def pill(path):
    """Badge bound to an object {bg,text,dot,label} at `path`."""
    return '<span class="pill" style="background: {{%s.bg}}; color: {{%s.text}}"><span class="dot" style="background: {{%s.dot}}"></span>{{%s.label}}</span>' % (path, path, path, path)


def pill_static(tone, label, mono=False):
    return '<span class="pill%s" style="background: var(--%s-soft); color: var(--%s-text)"><span class="dot" style="background: var(--%s)"></span>%s</span>' % (" mono" if mono else "", tone, tone, tone, label)


def tile(label, value, note, attn=""):
    a = ' data-attn="%s"' % attn if attn else ""
    return '<div class="tile"%s><span class="l">%s</span><span class="v display">%s</span><span class="n">%s</span></div>' % (a, label, value, note)


def switch(bind_checked, bind_click, label):
    return '<button type="button" role="switch" class="switch" aria-checked="{{%s}}" aria-label="%s" onClick="{{%s}}"><span></span></button>' % (bind_checked, label, bind_click)


JS_PRELUDE = """
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const T = (tone, label) => tone === 'info'
  ? { bg: 'var(--accent-soft)', text: 'var(--accent-text)', dot: 'var(--accent)', label }
  : { bg: 'var(--' + tone + '-soft)', text: 'var(--' + tone + '-text)', dot: 'var(--' + tone + ')', label };
const BAND = (score) => score >= 80 ? 'Critical' : score >= 60 ? 'High' : score >= 40 ? 'Medium' : 'Low';
// Risk is an ordered tier, so it takes the ordinal ramp, not a status tone: a medium-risk
// chip and an 'Investigating' badge no longer share a colour.
const RSTEP = (score) => score >= 80 ? 4 : score >= 60 ? 3 : score >= 40 ? 2 : 1;
const RISK = (score) => ({ bg: 'var(--r' + RSTEP(score) + ')', text: 'var(--r' + RSTEP(score) + '-ink)', dot: 'var(--r' + RSTEP(score) + '-ink)', label: BAND(score) + ' ' + score });
const RISKBAND = (score) => ({ bg: 'var(--r' + RSTEP(score) + ')', text: 'var(--r' + RSTEP(score) + '-ink)', dot: 'var(--r' + RSTEP(score) + '-ink)', label: BAND(score) });
const STATUS = (s) => T(s === 'resolved' ? 'good' : s === 'investigating' ? 'warn' : s === 'dismissed' ? 'neutral' : 'info', cap(s));
const VERDICT = (v, enforced) => {
  const tone = { block: 'crit', quarantine: 'crit', warn: 'warn', justify: 'warn', approve: 'info', encrypt: 'info', allow: 'good', log: 'neutral' }[v] || 'neutral';
  return T(tone, cap(v) + (enforced === false && (v === 'block' || v === 'quarantine') ? ' · monitored' : ''));
};
const MODE = (m, healthy) => m === 'enforce' ? (healthy ? T('good', 'Enforce') : T('crit', 'Not blocking')) : T('warn', 'Monitor');
const HEALTH = (tone, label) => ({ dot: 'var(--' + tone + ')', text: 'var(--' + (tone === 'neutral' ? 'text-3' : tone + '-text') + ')', label });
"""


def board(fname, title, nav, h, body, state_js="{}", vals_js="return {};", extra_css="", theme_default="dark", extra_props=None, w=1440, cols=None):
    props = {
        "theme": {"editor": "enum", "options": ["dark", "light"], "default": theme_default, "section": "Theme"},
        "accent": {"editor": "color", "default": "#2a78d6" if theme_default == "light" else "#5b9cff", "options": ["#5b9cff", "#2a78d6", "#3ecfb2", "#f2a93b"], "section": "Theme"},
        "$preview": {"width": w, "height": h},
    }
    if extra_props:
        props.update(extra_props)
    base = "this.props.theme === 'dark' ? 'dark' : 'light'" if theme_default == "light" else "this.props.theme === 'light' ? 'light' : 'dark'"
    ttl = title + (" (light)" if theme_default == "light" else "")
    shell = (sidebar(nav, h) + '\n<main style="box-sizing: border-box; height: %dpx; display: flex; flex-direction: column; overflow: hidden; min-width: 0">\n' % h + topbar() + body + '\n</main>') if nav else body
    cols = cols if cols is not None else ("grid-template-columns: 240px minmax(0, 1fr);" if nav else "")
    html = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>%s</title>
<script src="./support.js"></script>
</head>
<body>
<x-dc>
<helmet>
%s
<style>%s%s%s</style>
</helmet>
<div data-theme="{{theme}}" style="width: %dpx; height: %dpx; box-sizing: border-box; display: grid; %s background: var(--bg); color: var(--text); overflow: hidden">
%s
</div>
</x-dc>
<script type="text/x-dc" data-dc-script data-props='%s'>
%s
class Component extends DCLogic {
  constructor(props) {
    super(props);
    this.state = Object.assign({ themeOverride: null }, %s);
  }
  renderVals() {
    const base = %s;
    const theme = this.state.themeOverride || base;
    const accent = this.props.accent ?? (theme === 'light' ? '#2a78d6' : '#5b9cff');
    const s = this.state;
    const set = (p) => this.setState(p);
    const toggleTheme = () => this.setState({ themeOverride: theme === 'light' ? 'dark' : 'light' });
    const common = { theme, accent, toggleTheme, isDark: theme === 'dark', isLight: theme === 'light', themeLabel: theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode' };
    const vals = (() => { %s })();
    return Object.assign(common, vals);
  }
}
</script>
</body>
</html>
""" % (ttl, FONTS, TOKENS, BASE_CSS, extra_css, w, h, cols, shell, json.dumps(props).replace("&", "&amp;").replace("'", "&#39;"), JS_PRELUDE, state_js, base, vals_js)
    with open(os.path.join(ROOT, fname), "w") as f:
        f.write(html)


def both(stem, title, nav, h, body, state_js="{}", vals_js="return {};", extra_css="", w=1440):
    board(stem + ".dc.html", title, nav, h, body, state_js, vals_js, extra_css, "dark", w=w)
    board(stem + "Light.dc.html", title, nav, h, body, state_js, vals_js, extra_css, "light", w=w)


def content(inner, pad="28px 32px 28px", gap=18):
    return '<div style="box-sizing: border-box; padding: %s; display: flex; flex-direction: column; gap: %dpx; flex-grow: 1; overflow: hidden; min-height: 0">%s</div>' % (pad, gap, inner)
