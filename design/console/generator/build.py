import os, sys, json, re, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common, screens_a, screens_b, screens_c, screens_d, screens_e, screens_f, screens_g, screens_h, screens_i, screens_j, screens_k
for m in (screens_a, screens_b, screens_c, screens_d, screens_e, screens_f, screens_g, screens_h, screens_i, screens_j, screens_k):
    m.build()

# ---- layout: two pages, three columns
ROWS = [
    [("Cover", "00 · Cover and index", 1000, 1440)],
    [("Main", "01 · Sign in", 900, 1440), ("Dashboard", "02 · Overview", 1120, 1440), ("Incidents", "03 · Incidents + triage", 960, 1440)],
    [("Devices", "04 · Fleet", 1040, 1440), ("Enrollment", "05 · Enrollment", 900, 1440), ("Software", "06 · Software", 900, 1440)],
    [("Approvals", "07 · Approvals", 900, 1440), ("Events", "08 · Events", 1000, 1440), ("DataAtRest", "09 · Data at rest", 960, 1440)],
    [("DataFlow", "10 · Data flow", 900, 1440), ("MyActivity", "11 · My activity", 900, 1440), ("PolicyEditor", "12 · Policy editor", 1040, 1440)],
    [("Bundles", "13 · Bundles", 980, 1440), ("Datasets", "14 · Datasets", 900, 1440), ("Rollout", "15 · Rollout", 1000, 1440)],
    [("Compliance", "16 · Compliance", 1100, 1440), ("Audit", "17 · Audit log", 960, 1440), ("Siem", "18 · SIEM", 860, 1440)],
    [("Ticketing", "19 · Ticketing", 860, 1440), ("Settings", "20 · Sign-in settings", 1060, 1440), ("DesignSystem", "21 · Design system", 1340, 1440)],
    [("States", "22 · States and edge cases", 1100, 1440), ("Onboarding", "23 · First-run setup", 960, 1440)],
    [("PhoneOverview", "24 · Phone · Overview", 844, 390), ("PhoneIncidents", "25 · Phone · Incidents", 844, 390), ("PhoneApprovals", "26 · Phone · Approvals", 844, 390), ("PhoneDevices", "27 · Phone · Fleet", 844, 390), ("PhoneEvents", "28 · Phone · Events", 844, 390), ("PhoneRollout", "29 · Phone · Rollout", 844, 390), ("TabletOverview", "30 · Tablet · Overview", 768, 1024)],
    [("Palette", "31 · Command palette", 900, 1440), ("Endpoint", "32 · Endpoint prompts", 900, 1440), ("SidebarVariant", "33 · Navigation and roles", 1000, 1440)],
    [("Signup", "34 · Create a workspace", 960, 1440), ("Members", "35 · Members and roles", 1000, 1440), ("Billing", "36 · Billing and plan", 1060, 1440)],
    [("Developers", "37 · Developers · API and webhooks", 1000, 1440), ("Workspaces", "38 · All workspaces + switcher", 900, 1440), ("Usage", "39 · Usage and quotas", 1000, 1440)],
    [("Notifications", "40 · Notifications", 1060, 1440), ("Walkthrough", "41 · Walkthrough · sign-up to enforcement", 1000, 1440), ("SaasStates", "42 · Account states", 1100, 1440)],
    [("Status", "43 · Status page + release notes", 1000, 1440), ("Patterns", "44 · Patterns and accessibility", 1180, 1440)],
]
GAPX, GAPY = 80, 120

def layout(suffix, page):
    boards, order = {}, []
    y = 0
    for row in ROWS:
        x = 0
        for stem, title, h, w in row:
            key = stem + suffix + ".dc.html"
            boards[key] = {"x": x, "y": y, "w": w, "h": h, "title": title, "page": page, "is_interactive": True}
            order.append(key)
            x += w + GAPX
        y += max(h for _, _, h, _ in row) + GAPY
    return boards, order

idx_path = os.path.join(common.ROOT, "canvas.json")
idx = json.load(open(idx_path))
bd, od = layout("", "dark")
bl, ol = layout("Light", "light")
idx["boards"] = {**bd, **bl}
idx["order"] = od + ol
idx["pages"] = [{"id": "dark", "name": "Dark mode"}, {"id": "light", "name": "Light mode"}]
idx["launch"] = {"view": "canvas", "page": "dark"}
notes = {}
for page, label in (("dark", "Dark mode"), ("light", "Light mode")):
    notes["t_" + page] = {"x": 1520, "y": 40, "text": "Dataspace DLP · SaaS console · " + label + " · v1.0 final · start at the Cover, then the Walkthrough", "kind": "title1", "maxW": 4480, "page": page}
    notes["s_" + page + "_1"] = {"x": 4640, "y": 0, "w": 380, "page": page, "fill": "blue", "text": "Every board is a working prototype: tabs, filters, chips, toggles, forms and row actions change state in place. The sidebar links walk between screens in Play. Each board has a Theme tweak and a sun/moon button in its top bar."}
    notes["s_" + page + "_2"] = {"x": 4640, "y": 560, "w": 380, "page": page, "fill": "gray", "text": "Colour rules: semantic tones (good, warning, serious, critical, info, neutral) for badges, verdicts and notices; the single-hue ordinal ramp only for distributions and rollout rings; one accent for primary actions, links and selection. Every tone ships with a text label."}
    notes["t3_" + page] = {"x": 0, "y": (bd if page == "dark" else bl)["Signup" + ("" if page == "dark" else "Light") + ".dc.html"]["y"] - 300, "text": "Workspace, team and account: the SaaS layer", "kind": "title1", "maxW": 4480, "page": page}
    notes["t2_" + page] = {"x": 0, "y": (bd if page == "dark" else bl)["States" + ("" if page == "dark" else "Light") + ".dc.html"]["y"] - 300, "text": "States, first run, and small screens", "kind": "title1", "maxW": 4480, "page": page}
    B = bd if page == "dark" else bl
    sfx = "" if page == "dark" else "Light"
    def beside(stem, dy, text, fill, key):
        b = B[stem + sfx + ".dc.html"]
        notes[key + "_" + page] = {"x": b["x"] + b["w"] + 16, "y": b["y"] + dy, "w": 300, "page": page, "fill": fill, "text": text}
    beside("Main", 0, "Build note: split-screen sign-in. SSO, email code and access token tabs. 'Create a workspace' links to board 34 for self-serve sign-up.", "blue", "d_login")
    beside("PolicyEditor", 0, "Build note: the schema already allows several detectors per policy, a destination allowlist, 'any of' groups and a sanitise toggle. The form should expose all of them, as drawn.", "orange", "d_policy")
    beside("Incidents", 0, "Build note: queue flow. Position 'N of M', prev/next, bulk resolve, auto-advance after resolve. Hide the Channel column while the panel is open.", "green", "d_inc")
    beside("Devices", 0, "Build note: one actions menu per row with inline reason confirmations. 'All columns' toggles the Agent and Bundle columns.", "orange", "d_dev")
    beside("Dashboard", 0, "Build note: 'Would block today · monitor mode' while nothing enforces. The 24 h / 7 d / 30 d range needs a range parameter on the summary endpoint.", "orange", "d_dash")
    beside("Palette", 0, "Build note: needs GET /api/v1/search?q= scoped by role. The top-bar search box on every board is the promise; this is what it opens.", "red", "d_pal")
    beside("SidebarVariant", 0, "Applied on every board: grouped, folding sidebar with the Organization group and role-based hiding. Fold state is per person. Flip back to a flat list only if daily users object.", "blue", "d_sb")
    beside("Signup", 0, "SaaS layer: self-serve sign-up, region choice fixed at creation, 14-day trial on 25 devices, team invites, then straight into first-run setup (board 23).", "blue", "d_signup")
    beside("Billing", 0, "SaaS layer: seat-based pricing in INR with GST at invoice. Near-cap banner repeats in the top-bar switcher. Downgrades apply at period end and delete nothing.", "blue", "d_bill")
    beside("Workspaces", 0, "SaaS layer: the switcher menu is drawn open. People in one workspace never see it; partners and MSPs land here. Switching re-scopes every page and every API key.", "blue", "d_ws")
    beside("Notifications", 0, "SaaS layer: personal preferences versus workspace routing. Assigned incidents always notify. Digests carry counts and links, never file names or matches.", "blue", "d_notif")
    beside("SaasStates", 0, "SaaS layer: in every account state the agents keep enforcing the last bundle. Only the console degrades, and it says exactly what still works.", "blue", "d_saas")
    beside("Status", 0, "Public page, no sign-in. Left is status.dataspace.app; right is the in-product release-notes panel. Agent releases live on Software instead.", "blue", "d_status")
    beside("Endpoint", 0, "Agent UI, not console. Windows-native collectors are the M2 target alongside the kernel filter.", "red", "d_ep")
idx["notes"] = notes
json.dump(idx, open(idx_path, "w"), indent=2, ensure_ascii=False)

# ---- checks
SCRIPT_RE = re.compile(r'<script type="text/x-dc" data-dc-script data-props=\'(.*?)\'>(.*?)</script>', re.S)
bad = 0
for key in idx["order"]:
    src = open(os.path.join(common.ROOT, key)).read()
    m = SCRIPT_RE.search(src)
    props = json.loads(m.group(1).replace("&amp;", "&").replace("&#39;", "'"))
    assert props["$preview"]["height"] == idx["boards"][key]["h"], (key, props["$preview"], idx["boards"][key]["h"])
    js = "class DCLogic{constructor(p){this.props=p;this.state={}}setState(p){Object.assign(this.state,p)}}\n" + m.group(2) + "\nconst c=new Component({});const v=c.renderVals();if(typeof v!=='object')throw new Error('no vals');"
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True)
    if r.returncode != 0:
        bad += 1
        print("JS FAIL", key, r.stderr.strip().splitlines()[-1][:200])
    # crude tag balance on the markup
    body = src.split("<x-dc>", 1)[1].split("</x-dc>", 1)[0]
    for tag in ("div", "section", "table", "tbody", "tr", "td", "span", "button", "sc-if", "sc-for", "aside", "main", "nav", "label", "select"):
        o = len(re.findall(r"<%s[\s>]" % tag, body)); cl = len(re.findall(r"</%s>" % tag, body))
        if o != cl:
            bad += 1; print("TAG", key, tag, o, cl)
print("boards", len(idx["order"]), "problems", bad)
