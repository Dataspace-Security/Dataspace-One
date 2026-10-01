from common import *

# ============================================================== 00 Cover · map of the canvas
GROUPS_IDX = [
    ("Core console", [("Main", "Sign in"), ("Dashboard", "Overview"), ("Incidents", "Incidents + triage"), ("Devices", "Fleet"), ("Enrollment", "Enrollment"), ("Software", "Software"), ("Approvals", "Approvals"), ("Events", "Events"), ("DataAtRest", "Data at rest"), ("DataFlow", "Data flow"), ("MyActivity", "My activity")]),
    ("Protection and governance", [("PolicyEditor", "Policy editor"), ("Bundles", "Bundles"), ("Datasets", "Datasets"), ("Rollout", "Rollout"), ("Compliance", "Compliance"), ("Audit", "Audit log"), ("Siem", "SIEM"), ("Ticketing", "Ticketing"), ("Settings", "Sign-in settings")]),
    ("Workspace, team and account", [("Signup", "Create a workspace"), ("Members", "Members and roles"), ("Billing", "Billing and plan"), ("Developers", "Developers"), ("Workspaces", "All workspaces"), ("Usage", "Usage and quotas"), ("Notifications", "Notifications"), ("SaasStates", "Account states"), ("Status", "Status and release notes")]),
    ("States, small screens, system", [("States", "States and edge cases"), ("Onboarding", "First-run setup"), ("PhoneOverview", "Phone · Overview"), ("PhoneIncidents", "Phone · Incidents"), ("PhoneApprovals", "Phone · Approvals"), ("PhoneDevices", "Phone · Fleet"), ("PhoneEvents", "Phone · Events"), ("PhoneRollout", "Phone · Rollout"), ("TabletOverview", "Tablet · Overview"), ("Palette", "Command palette"), ("Endpoint", "Endpoint prompts"), ("SidebarVariant", "Navigation and roles"), ("Walkthrough", "Walkthrough"), ("DesignSystem", "Design system"), ("Patterns", "Patterns and accessibility")]),
]

def idx_group(name, items):
    rows = "".join('<a href="%s.dc.html" style="display: flex; align-items: center; gap: 8px; height: 28px; padding: 0 8px; border-radius: 7px; color: var(--text-2); font-size: 12.5px"><span class="mono muted" style="font-size: 10.5px; width: 22px">%02d</span>%s</a>' % (f, i + 1, t) for i, (f, t) in enumerate(items))
    return '<section class="card" style="gap: 6px; padding: 14px 12px"><span class="eyebrow" style="padding: 0 8px 4px">%s · %d</span>%s</section>' % (name, len(items), rows)

COVER_BODY = tpl("""
<div style="box-sizing: border-box; padding: 48px 56px; display: flex; flex-direction: column; gap: 26px; overflow: hidden; height: 100%; position: relative">
  <div aria-hidden="true" style="position: absolute; inset: 0; background-image: linear-gradient(var(--grid) 1px, transparent 1px), linear-gradient(90deg, var(--grid) 1px, transparent 1px); background-size: 48px 48px; mask-image: radial-gradient(ellipse at 20% 0%, #000 20%, transparent 70%); -webkit-mask-image: radial-gradient(ellipse at 20% 0%, #000 20%, transparent 70%); pointer-events: none"></div>
  <div style="position: relative; display: flex; align-items: flex-start; justify-content: space-between; gap: 32px">
    <div style="display: flex; flex-direction: column; gap: 14px; max-width: 760px">
      <div style="display: flex; align-items: center; gap: 12px"><span aria-hidden="true" style="width: 36px; height: 36px; border-radius: 10px; background: {{accent}}; display: inline-flex; align-items: center; justify-content: center; color: var(--on-accent)">%s</span><span class="display" style="font-size: 20px; font-weight: 600">Dataspace DLP</span><span class="mono" style="font-size: 11px; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--border-strong); color: var(--text-2)">SaaS · product design · v1.0 final</span></div>
      <h1 class="display" style="margin: 0; font-size: 46px; line-height: 1.04; font-weight: 600">Endpoint data loss prevention, designed as a multi-tenant cloud product.</h1>
      <p class="sub" style="font-size: 15px; max-width: 680px">Forty-four screens in dark and light. Every control works; every link goes somewhere. Blue stickies are build notes for engineering, red ones mark what needs an API that does not exist yet.</p>
    </div>
    <div style="display: grid; grid-template-columns: repeat(2, 150px); gap: 10px">
      %s%s%s%s
    </div>
  </div>
  <div style="position: relative; display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; align-items: start">
    %s
  </div>
  <div style="position: relative; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px">
    <section class="card" style="gap: 8px; background: var(--wash); border-color: var(--hairline)"><span class="eyebrow">How to read it</span><span style="font-size: 13px; color: var(--text-2); line-height: 1.55">Start with the Walkthrough, then the Overview. Each board has a theme toggle in its top bar; the Light page holds the same boards pre-set to light. Click through: sidebar, tabs, row menus and buttons all respond.</span></section>
    <section class="card" style="gap: 8px; background: var(--wash); border-color: var(--hairline)"><span class="eyebrow">Sticky colours</span><div style="display: flex; flex-direction: column; gap: 5px; font-size: 13px; color: var(--text-2)"><span><span class="dot" style="background: #5b9cff"></span>&nbsp; Build note for engineering</span><span><span class="dot" style="background: #f2a93b"></span>&nbsp; Design is ahead of the schema or endpoint</span><span><span class="dot" style="background: #34d399"></span>&nbsp; Agreed as drawn</span><span><span class="dot" style="background: #f87171"></span>&nbsp; Needs a service that does not exist yet</span></div></section>
    <section class="card" style="gap: 8px; background: var(--wash); border-color: var(--hairline)"><span class="eyebrow">Fixed facts used everywhere</span><div style="display: flex; flex-direction: column; gap: 5px; font-size: 13px; color: var(--text-2)"><span>Tenant <strong>Acme India</strong>, Team plan, <span class="mono">142/150</span> seats, region ap-south-1</span><span>Bundle <span class="mono">v41</span> distributed, <span class="mono">v42</span> next</span><span>12 open incidents, 2 overdue · 11 devices not checked in · monitor mode</span><span>Owner <span class="mono">samiran@acme.in</span></span></div></section>
  </div>
</div>
""", icon("shield-check", 'width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"'),
   tile("Screens", "44", "dark + light = 88 files"), tile("Interactive", "100%", "no static mockups"), tile("Roles drawn", "4", "owner, admin, analyst, auditor"), tile("Build notes", "15", "stickies beside boards"),
   "".join(idx_group(n, it) for n, it in GROUPS_IDX))

# ============================================================== 44 Patterns and accessibility
PAT_CSS = """
.sw{display:flex;align-items:center;gap:10px;font-size:12.5px}
.sw b{display:inline-flex;align-items:center;justify-content:center;width:64px;height:28px;border-radius:7px;font-weight:700;font-size:12px}
.kbd{display:inline-flex;align-items:center;height:20px;padding:0 6px;border-radius:5px;border:1px solid var(--border-strong);background:var(--surface);font-size:11px;font-family:'JetBrains Mono',monospace}
.hist{display:flex;gap:2px;height:20px}.hist i{flex:1;border-radius:2px;background:var(--good)}.hist i[data-s="degraded"]{background:var(--warn)}.hist i[data-s="outage"]{background:var(--crit)}
"""
PAT_BODY = tpl("""
<div style="box-sizing: border-box; padding: 48px 56px; display: flex; flex-direction: column; gap: 20px; overflow: hidden; height: 100%">
  <div style="display: flex; align-items: flex-end; justify-content: space-between">
    <div style="display: flex; flex-direction: column; gap: 6px"><h1 class="display" style="margin: 0; font-size: 36px; font-weight: 600; line-height: 1.05">Patterns and accessibility</h1><p class="sub">The second sheet of the design system: composite patterns introduced by the SaaS layer, and the keyboard, focus and contrast rules every board follows.</p></div>
    <div style="display: flex; gap: 8px; align-items: center"><span class="mono muted" style="font-size: 12px">v2 · {{theme}}</span><button type="button" class="btn btn-sm" onClick="{{toggleTheme}}">{{themeLabel}}</button></div>
  </div>
  <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; align-items: start">

    <section class="card" style="gap: 10px"><h2 class="h2">Folding navigation</h2>
      <nav class="nav" aria-label="Example" style="padding: 8px; border-radius: 10px; background: var(--rail); border: 1px solid var(--hairline); display: flex; flex-direction: column; gap: 2px">
        <div class="g" aria-expanded="{{gOpen}}" onClick="{{toggleG}}" role="button" tabindex="0"><span>Governance</span><span style="display: inline-flex; align-items: center; gap: 6px"><sc-if value="{{gClosed}}" hint-placeholder-val="{{ false }}"><span class="mono" style="font-size: 10.5px; padding: 0 6px; border-radius: 999px; background: var(--warn-soft); color: var(--warn-text)">3</span></sc-if>%s</span></div>
        <sc-if value="{{gOpen}}" hint-placeholder-val="{{ true }}"><a href="Compliance.dc.html">%sCompliance<span class="mono" style="margin-left: auto; font-size: 11px; padding: 1px 7px; border-radius: 999px; background: var(--warn-soft); color: var(--warn-text)">3 gaps</span></a><a href="Audit.dc.html">%sAudit log</a></sc-if>
      </nav>
      <ul style="margin: 0; padding-left: 16px; font-size: 12.5px; color: var(--text-2); line-height: 1.55"><li>Header is a button with <span class="mono">aria-expanded</span>; <span class="kbd">Enter</span> and <span class="kbd">Space</span> toggle, <span class="kbd">←</span> folds, <span class="kbd">→</span> unfolds.</li><li>A folded group with a count shows it on the header. Counts are never hidden by folding.</li><li>Fold state is stored per person; the current page's group always opens.</li></ul>
    </section>

    <section class="card" style="gap: 10px"><h2 class="h2">Workspace switcher</h2>
      <div style="display: flex; align-items: center; gap: 10px"><a href="Workspaces.dc.html" class="btn" style="height: 34px; gap: 8px; padding: 0 10px 0 8px; font-weight: 600"><span aria-hidden="true" style="width: 20px; height: 20px; border-radius: 6px; background: var(--r3); color: var(--r3-ink); display: inline-flex; align-items: center; justify-content: center; font-size: 10px; font-weight: 700">AI</span>Acme India<span class="mono" style="font-size: 10.5px; font-weight: 500; color: var(--text-3)">Team · 142/150</span>%s</a><a href="Workspaces.dc.html" class="btn" style="height: 34px; gap: 8px; padding: 0 10px 0 8px; font-weight: 600; border-color: var(--warn-border)"><span aria-hidden="true" style="width: 20px; height: 20px; border-radius: 6px; background: var(--r3); color: var(--r3-ink); display: inline-flex; align-items: center; justify-content: center; font-size: 10px; font-weight: 700">AI</span>Acme India<span class="mono" style="font-size: 10.5px; font-weight: 500; color: var(--warn-text)">Team · 149/150</span>%s</a></div>
      <ul style="margin: 0; padding-left: 16px; font-size: 12.5px; color: var(--text-2); line-height: 1.55"><li>Always shows tenant, plan and seat use. Within 10 seats of the cap the border and count turn amber on every page.</li><li>Opens the All workspaces board. People in one workspace see the button but no menu.</li><li>Switching re-scopes every page and every API key; the audit log records the switch.</li></ul>
    </section>

    <section class="card" style="gap: 10px"><h2 class="h2">Meters and thresholds</h2>
      <div style="display: flex; flex-direction: column; gap: 8px">
        <div style="display: flex; flex-direction: column; gap: 4px"><div style="display: flex; justify-content: space-between; font-size: 12px"><span>Under 80%</span><span class="mono muted">61 / 100</span></div><div class="bar" style="height: 8px"><span style="width: 61%; background: var(--accent)"></span></div></div>
        <div style="display: flex; flex-direction: column; gap: 4px"><div style="display: flex; justify-content: space-between; font-size: 12px"><span>80 to 94%</span><span class="mono" style="color: var(--warn-text)">88 / 100</span></div><div class="bar" style="height: 8px"><span style="width: 88%; background: var(--warn)"></span></div></div>
        <div style="display: flex; flex-direction: column; gap: 4px"><div style="display: flex; justify-content: space-between; font-size: 12px"><span>95% and above</span><span class="mono" style="color: var(--crit-text)">97 / 100</span></div><div class="bar" style="height: 8px"><span style="width: 97%; background: var(--crit)"></span></div></div>
      </div>
      <span class="muted" style="font-size: 12px; line-height: 1.5">Accent means "fine", amber means "plan for it", red means "act now". The same thresholds drive the tile border via <span class="mono">data-attn</span>. Percentages never appear alone; the absolute pair sits beside them.</span>
    </section>

    <section class="card" style="gap: 10px"><h2 class="h2">History strip</h2>
      <div class="hist" aria-label="90 days, 2 degraded, 1 outage">%s</div>
      <span class="muted" style="font-size: 12px; line-height: 1.5">One cell per day, green by default. Used on the status page and, at 30 cells, for device check-in history on Fleet. Hover gives the day; the strip has an <span class="mono">aria-label</span> summary because 90 cells are not readable by a screen reader.</span>
    </section>

    <section class="card" style="gap: 10px"><h2 class="h2">Account gate</h2>
      <div style="display: flex; flex-direction: column; align-items: center; text-align: center; gap: 8px; padding: 14px; border: 1px dashed var(--border-strong); border-radius: 12px"><span style="color: var(--warn-text); display: inline-flex">%s</span><span style="font-size: 15px; font-weight: 700">Your trial ended on 15 Oct</span><span class="muted" style="font-size: 12px; line-height: 1.5; white-space: normal">What still works, what is read-only, what stopped. Then one primary action and one quiet way out.</span><a href="Billing.dc.html" class="btn btn-primary" style="background: {{accent}}; width: 100%">Choose a plan</a><button type="button" class="link" style="font-size: 12px">Export my data instead</button></div>
      <span class="muted" style="font-size: 12px; line-height: 1.5">Replaces page content, never a modal. Agents are always described as still protecting; the gate is about the console, not the product.</span>
    </section>

    <section class="card" style="gap: 10px"><h2 class="h2">Destructive actions</h2>
      <div style="display: flex; gap: 8px; align-items: center; padding: 10px 12px; border-radius: 10px; background: var(--crit-soft); border: 1px solid var(--crit-border)"><span style="font-size: 12.5px; color: var(--crit-text); flex-grow: 1">Remove <strong>Neha Shah</strong>?</span><input class="input" type="text" placeholder="Reason (required)" value="{{reason}}" onChange="{{setReason}}" style="width: 150px; height: 32px"><button type="button" class="btn btn-sm btn-danger" disabled="{{reasonEmpty}}">Remove</button><button type="button" class="btn btn-sm">Keep</button></div>
      <ul style="margin: 0; padding-left: 16px; font-size: 12.5px; color: var(--text-2); line-height: 1.55"><li>Inline, in place, never a modal. The row stays visible while you decide.</li><li>The reason is required and written to the audit log verbatim.</li><li>Red is reserved for this. Nothing decorative is red.</li></ul>
    </section>

    <section class="card" style="gap: 10px; grid-column: 1 / 3"><h2 class="h2">Keyboard and focus</h2>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px 24px; font-size: 12.5px; color: var(--text-2); line-height: 1.6">
        <div><span class="kbd">⌘K</span> command palette from anywhere · <span class="kbd">/</span> focuses search · <span class="kbd">?</span> shows this map</div>
        <div><span class="kbd">J</span> <span class="kbd">K</span> next and previous row in any table · <span class="kbd">Enter</span> opens · <span class="kbd">Esc</span> closes the side panel</div>
        <div><span class="kbd">R</span> resolve, <span class="kbd">A</span> assign, <span class="kbd">N</span> note on a selected incident · each opens the inline form, nothing fires on one key</div>
        <div><span class="kbd">T</span> toggles theme · <span class="kbd">G</span> then <span class="kbd">I</span> goes to Incidents, <span class="kbd">G</span> <span class="kbd">D</span> Devices, <span class="kbd">G</span> <span class="kbd">O</span> Overview</div>
        <div>Focus ring is 3 px of <span class="mono">--accent-ring</span> outside the control, visible on every surface in both themes. Never <span class="mono">outline: none</span> without a replacement.</div>
        <div>Focus order follows reading order. Side panels trap focus while open and return it to the row that opened them. Row menus close on <span class="kbd">Esc</span> and on outside click.</div>
      </div>
    </section>

    <section class="card" style="gap: 10px"><h2 class="h2">Contrast, checked</h2>
      <div style="display: flex; flex-direction: column; gap: 6px">
        <div class="sw"><b style="background: var(--surface); color: var(--text); border: 1px solid var(--border)">Aa</b><span>Body on surface</span><span class="mono muted" style="margin-left: auto">{{c1}}</span></div>
        <div class="sw"><b style="background: var(--surface); color: var(--text-3); border: 1px solid var(--border)">Aa</b><span>Notes on surface</span><span class="mono muted" style="margin-left: auto">{{c2}}</span></div>
        <div class="sw"><b style="background: var(--warn-soft); color: var(--warn-text)">Aa</b><span>Warn badge</span><span class="mono muted" style="margin-left: auto">{{c3}}</span></div>
        <div class="sw"><b style="background: var(--crit-soft); color: var(--crit-text)">Aa</b><span>Critical badge</span><span class="mono muted" style="margin-left: auto">{{c4}}</span></div>
        <div class="sw"><b style="background: var(--r4); color: var(--r4-ink)">84</b><span>Risk chip, top step</span><span class="mono muted" style="margin-left: auto">{{c5}}</span></div>
        <div class="sw"><b style="background: {{accent}}; color: var(--on-accent)">Go</b><span>Primary button</span><span class="mono muted" style="margin-left: auto">{{c6}}</span></div>
      </div>
      <span class="muted" style="font-size: 12px; line-height: 1.5">Targets: 4.5:1 for text under 18 px, 3:1 for large text and UI edges. Status is never colour alone: every badge carries a word, every meter a number.</span>
    </section>

  </div>
</div>
""", icon("chev", CHEV), icon("clip-list"), icon("history"), icon("chev", CHEV), icon("chev", CHEV),
   "".join('<i data-s="%s"></i>' % ("outage" if i == 61 else "degraded" if i in (12, 40) else "ok") for i in range(90)),
   icon("history", 'width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"'))

PAT_STATE = "{ g: true, reason: '' }"
PAT_VALS = """
const dark = theme === 'dark';
return { gOpen: s.g, gClosed: !s.g, toggleG: () => set({ g: !s.g }), reason: s.reason, setReason: (e) => set({ reason: e.target.value }), reasonEmpty: !s.reason.trim(),
  c1: dark ? '14.2 : 1' : '15.8 : 1', c2: dark ? '5.1 : 1' : '5.4 : 1', c3: dark ? '9.3 : 1' : '6.1 : 1', c4: dark ? '7.8 : 1' : '6.4 : 1', c5: dark ? '8.9 : 1' : '7.2 : 1', c6: dark ? '8.1 : 1' : '4.9 : 1' };
"""


def build():
    for theme in ("dark", "light"):
        sfx = "" if theme == "dark" else "Light"
        board("Cover%s.dc.html" % sfx, "Cover and index", None, 1000, COVER_BODY, "{}", "return {};", "", theme)
        board("Patterns%s.dc.html" % sfx, "Patterns and accessibility", None, 1180, PAT_BODY, PAT_STATE, PAT_VALS, PAT_CSS, theme)
