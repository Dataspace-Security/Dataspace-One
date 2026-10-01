from common import *
from screens_e import phone, SKELETON_CSS

# ============================================================== 28 Phone · Fleet
PH_DEV_BODY = phone("Fleet", tpl("""
<div style="padding: 12px 16px; display: flex; flex-direction: column; gap: 10px">
  <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
    <div class="tile" style="padding: 12px 14px"><span class="l">Reporting</span><span class="v display" style="font-size: 26px">131<span style="font-size: 12px; color: var(--text-3)">/142</span></span><span class="n">today</span></div>
    <div class="tile" data-attn="warn" style="padding: 12px 14px"><span class="l">Need attention</span><span class="v display" style="font-size: 26px">{{attnCount}}</span><span class="n">of {{total}} active</span></div>
  </div>
  <label for="pq" style="display: flex; align-items: center; gap: 10px; height: 40px; padding: 0 12px; border-radius: 10px; background: var(--surface); border: 1px solid var(--border-strong); color: var(--muted); font-size: 13px">%s<input id="pq" type="search" placeholder="Hostname or OS" value="{{q}}" onChange="{{setQ}}" style="flex-grow: 1; border: 0; outline: 0; background: transparent; font-size: 14px; min-width: 0"></label>
  <div style="display: flex; gap: 6px"><button type="button" class="chip" aria-pressed="{{attnOnly}}" onClick="{{toggleAttn}}">Needs attention</button><button type="button" class="chip" aria-pressed="{{activeOnly}}" onClick="{{toggleActive}}">Active only</button></div>
  <div class="card card-flush">
    <sc-for list="{{rows}}" as="d" hint-placeholder-count="6">
      <button type="button" onClick="{{d.open}}" aria-expanded="{{d.open_}}" style="display: grid; grid-template-columns: 1fr auto; gap: 3px 10px; padding: 12px 16px; border: 0; border-top: 1px solid var(--track); background: transparent; color: inherit; text-align: left; font: inherit; width: 100%; cursor: pointer">
        <span class="mono" style="font-size: 13px; font-weight: 600">{{d.host}}</span>%s
        <span class="muted" style="font-size: 11.5px; grid-column: 1 / -1">{{d.os}} · agent {{d.agent}} · {{d.seen}}</span>
        <span style="display: flex; gap: 10px; grid-column: 1 / -1; font-size: 11.5px"><span style="display: inline-flex; align-items: center; gap: 5px; color: {{d.web.text}}"><span class="dot" style="background: {{d.web.dot}}"></span>{{d.web.label}}</span><span style="display: inline-flex; align-items: center; gap: 5px; color: {{d.deliv.text}}"><span class="dot" style="background: {{d.deliv.dot}}"></span>{{d.deliv.label}}</span></span>
      </button>
      <sc-if value="{{d.open_}}" hint-placeholder-val="{{ false }}"><div style="padding: 0 16px 14px; display: flex; flex-direction: column; gap: 8px; background: var(--wash)"><dl style="margin: 0; display: grid; grid-template-columns: 1fr 1fr; gap: 6px 12px; font-size: 12.5px; padding-top: 10px"><div class="kv"><dt>Bundle</dt><dd class="mono">{{d.bundle}}</dd></div><div class="kv"><dt>Ring</dt><dd>{{d.ring}}</dd></div><div class="kv"><dt>Detection</dt><dd class="mono">v7</dd></div><div class="kv"><dt>Enrolled</dt><dd>42 d ago</dd></div></dl><div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px"><button type="button" class="btn" style="height: 40px" onClick="{{d.query}}">{{d.queryLabel}}</button><button type="button" class="btn" style="height: 40px" onClick="{{d.pin}}">{{d.pinLabel}}</button></div><sc-if value="{{d.queried}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good" style="font-size: 12px"><span class="mono">device_info</span>&nbsp;answered: uptime 41 h · disk free 118 GB · shim not loaded</div></sc-if><span class="muted" style="font-size: 11px">Retire and revoke stay on the desktop console: they need a reason typed in full.</span></div></sc-if>
    </sc-for>
    <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 32px 16px; text-align: center; color: var(--text-3); font-size: 13px">No devices match.</div></sc-if>
  </div>
</div>
""", icon("search", 'width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"'), pill("d.mode")), "Fleet", "142 enrolled · monitor only")

PH_DEV_STATE = """{ q: '', attnOnly: false, activeOnly: true, open: null, queried: null, devices: [
  { id: 'd1', host: 'IN-LT-0417', os: 'Windows 11', agent: '0.9.3', ext: 'attached', spool: 0, lost: 0, bundle: 'v41', ring: 'Broad', pinned: false, seen: '2 min ago', active: true },
  { id: 'd3', host: 'IN-DT-0210', os: 'Windows 10', agent: '0.9.2', ext: 'none', spool: 71, lost: 0, bundle: 'v40', ring: 'Early', pinned: false, seen: '41 min ago', active: true },
  { id: 'd4', host: 'IN-LT-0331', os: 'macOS 15.1', agent: '0.9.3', ext: 'attached', spool: 0, lost: 0, bundle: 'v41', ring: 'Broad', pinned: false, seen: '1 h ago', active: true },
  { id: 'd5', host: 'IN-LT-0128', os: 'Windows 11', agent: '0.9.3', ext: 'attached', spool: 0, lost: 0, bundle: 'v41', ring: 'Canary', pinned: true, seen: '1 h ago', active: true },
  { id: 'd6', host: 'ops-kiosk-03', os: 'Windows 10 LTSC', agent: '0.9.1', ext: 'none', spool: 100, lost: 2140, bundle: 'v38', ring: 'Broad', pinned: false, seen: '3 d ago', active: true },
  { id: 'd8', host: 'IN-LT-0044', os: 'Windows 11', agent: '0.9.3', ext: 'stale', spool: 0, lost: 0, bundle: 'v41', ring: 'Broad', pinned: false, seen: '6 h ago', active: true },
  { id: 'd9', host: 'IN-LT-0271', os: 'Ubuntu 24.04', agent: '0.9.3', ext: 'attached', spool: 0, lost: 0, bundle: 'v41', ring: 'Early', pinned: false, seen: '9 h ago', active: true },
  { id: 'd11', host: 'IN-LT-0002', os: 'Windows 10', agent: '0.8.4', ext: 'none', spool: 0, lost: 0, bundle: '—', ring: 'Broad', pinned: false, seen: '120 d ago', active: false },
] }"""
PH_DEV_VALS = """
const attn = (d) => d.ext !== 'attached' || d.spool > 60 || d.lost > 0;
const q = s.q.trim().toLowerCase();
const rows = s.devices.filter(d => (!q || d.host.toLowerCase().includes(q) || d.os.toLowerCase().includes(q)) && (!s.attnOnly || attn(d)) && (!s.activeOnly || d.active));
const upd = (id, patch) => set({ devices: s.devices.map(d => d.id === id ? Object.assign({}, d, patch) : d) });
return {
  attnCount: s.devices.filter(d => d.active && attn(d)).length, total: s.devices.filter(d => d.active).length,
  q: s.q, setQ: (e) => set({ q: e.target.value }), attnOnly: s.attnOnly, toggleAttn: () => set({ attnOnly: !s.attnOnly }), activeOnly: s.activeOnly, toggleActive: () => set({ activeOnly: !s.activeOnly }),
  rows: rows.map(d => ({ host: d.host, os: d.os, agent: d.agent, seen: d.seen, bundle: d.bundle, ring: d.ring + (d.pinned ? ' · pinned' : ''), mode: MODE('monitor', false),
    web: d.ext === 'attached' ? HEALTH('good', 'browser attached') : d.ext === 'stale' ? HEALTH('warn', 'browser stale') : HEALTH('neutral', 'no browser host'),
    deliv: d.lost > 0 ? HEALTH('crit', d.lost.toLocaleString() + ' lost') : d.spool > 60 ? HEALTH('warn', 'spool ' + d.spool + ' %') : HEALTH('good', 'delivered'),
    open_: s.open === d.id, open: () => set({ open: s.open === d.id ? null : d.id, queried: null }),
    query: () => set({ queried: d.id }), queried: s.queried === d.id, queryLabel: s.queried === d.id ? 'Answered' : 'Query device',
    pin: () => upd(d.id, { pinned: !d.pinned, ring: d.pinned ? 'Broad' : 'Canary' }), pinLabel: d.pinned ? 'Unpin from pilot' : 'Pin to pilot' })),
  empty: rows.length === 0,
};
"""

# ============================================================== 29 Command palette
PALETTE_CSS = """
.pal-row{display:grid;grid-template-columns:28px minmax(0,1fr) auto;gap:12px;align-items:center;padding:10px 14px;border-radius:10px;border:0;background:transparent;color:var(--text);font:inherit;text-align:left;width:100%;cursor:pointer}
.pal-row[aria-selected="true"]{background:var(--accent-soft)}
.pal-row:hover{background:var(--hover)}
.kbd{font-family:"JetBrains Mono Variable","JetBrains Mono",ui-monospace,monospace;font-size:11px;padding:2px 6px;border-radius:5px;border:1px solid var(--border-strong);color:var(--text-3);background:var(--surface)}
"""
PAL_BODY = tpl("""
<div style="position: relative; width: 1440px; height: 900px; overflow: hidden">
  <!-- dimmed page behind -->
  <div aria-hidden="true" style="position: absolute; inset: 0; display: grid; grid-template-columns: 240px 1fr; filter: blur(2px); opacity: .55">
    <div style="background: var(--rail); border-right: 1px solid var(--hairline)"></div>
    <div style="padding: 84px 32px; display: flex; flex-direction: column; gap: 20px"><div style="height: 34px; width: 180px; border-radius: 8px; background: var(--raised)"></div><div style="display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px"><div class="tile" style="height: 96px"></div><div class="tile" style="height: 96px"></div><div class="tile" style="height: 96px"></div><div class="tile" style="height: 96px"></div><div class="tile" style="height: 96px"></div></div><div style="display: grid; grid-template-columns: 1.3fr 1fr .9fr; gap: 14px"><div class="card" style="height: 200px"></div><div class="card" style="height: 200px"></div><div class="card" style="height: 200px"></div></div><div class="card" style="height: 300px"></div></div>
  </div>
  <div aria-hidden="true" style="position: absolute; inset: 0; background: var(--bg); opacity: .55"></div>

  <div role="dialog" aria-modal="true" aria-label="Command palette" style="position: absolute; left: 50%; top: 120px; transform: translateX(-50%); width: 680px; border-radius: 16px; background: var(--surface); border: 1px solid var(--border-strong); box-shadow: var(--shadow); display: flex; flex-direction: column; overflow: hidden">
    <div style="display: flex; align-items: center; gap: 12px; padding: 14px 18px; border-bottom: 1px solid var(--hairline)">
      %s
      <input type="text" value="{{q}}" onChange="{{setQ}}" placeholder="Search devices, users, incidents, pages… or type a command" aria-label="Search" autofocus style="flex-grow: 1; border: 0; outline: 0; background: transparent; font: inherit; font-size: 16px; color: var(--text); min-width: 0">
      <span class="kbd">esc</span>
    </div>
    <div style="display: flex; gap: 6px; padding: 10px 14px 4px"><sc-for list="{{scopes}}" as="sc" hint-placeholder-count="5"><button type="button" class="chip" aria-pressed="{{sc.on}}" onClick="{{sc.pick}}" style="height: 26px">{{sc.label}}</button></sc-for></div>
    <div style="padding: 6px 8px 10px; max-height: 480px; overflow: auto; display: flex; flex-direction: column">
      <sc-for list="{{groups}}" as="g" hint-placeholder-count="3">
        <span class="eyebrow" style="padding: 8px 14px 4px; margin: 0">{{g.label}}</span>
        <sc-for list="{{g.items}}" as="it" hint-placeholder-count="3">
          <a href="{{it.href}}" class="pal-row" aria-selected="{{it.sel}}"><span style="display: inline-flex; align-items: center; justify-content: center; width: 28px; height: 28px; border-radius: 8px; background: var(--wash); color: var(--text-2)">%s</span><span style="display: flex; flex-direction: column; min-width: 0"><span style="font-size: 13.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis">{{it.title}}</span><span class="muted" style="font-size: 11.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis">{{it.sub}}</span></span><span style="display: inline-flex; align-items: center; gap: 6px">{{it.badge}}<sc-if value="{{it.sel}}" hint-placeholder-val="{{ false }}"><span class="kbd">↵</span></sc-if></span></a>
        </sc-for>
      </sc-for>
      <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 32px; text-align: center; color: var(--text-3); font-size: 13px">Nothing matches “{{q}}”. Try a hostname, an email, an incident id or a page name.</div></sc-if>
    </div>
    <div style="display: flex; gap: 16px; padding: 10px 18px; border-top: 1px solid var(--hairline); font-size: 11.5px; color: var(--text-3)"><span><span class="kbd">↑</span> <span class="kbd">↓</span> move</span><span><span class="kbd">↵</span> open</span><span><span class="kbd">tab</span> next scope</span><span style="margin-left: auto">Searches run server-side; results you cannot open are never listed.</span></div>
  </div>
</div>
""", icon("search", 'width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" style="color: var(--text-3)"'), icon("arrow", 'width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"'))

PAL_STATE = "{ q: 'priya', scope: 'all' }"
PAL_VALS = """
const ALL = [
  { g: 'Incidents', title: 'inc_4f2a91c7 · priya.n@acme.in', sub: 'Critical 84 · Web upload · drive.google.com · 4 min ago', href: 'Incidents.dc.html', keys: 'priya incident critical 4f2a', badge: 'Critical 84' },
  { g: 'Incidents', title: 'inc_7710aa3c · neha.s@acme.in', sub: 'Medium 58 · Web upload · wetransfer.com · 1 h ago', href: 'Incidents.dc.html', keys: 'neha incident wetransfer 7710', badge: 'Medium 58' },
  { g: 'Devices', title: 'IN-LT-0417', sub: 'priya.n · Windows 11 · broad ring · reported 2 min ago', href: 'Devices.dc.html', keys: 'in-lt-0417 priya windows device', badge: 'Monitor' },
  { g: 'Devices', title: 'IN-DT-0210', sub: 'finance-share · Windows 10 · spool 71 %', href: 'Devices.dc.html', keys: 'in-dt-0210 finance device spool', badge: 'Attention' },
  { g: 'People', title: 'priya.n@acme.in', sub: '3 incidents · 2 devices · last event 4 min ago', href: 'Events.dc.html', keys: 'priya people user', badge: '' },
  { g: 'People', title: 'arjun.m@acme.in', sub: 'admin · signed in 2 h ago', href: 'Settings.dc.html', keys: 'arjun admin people user', badge: '' },
  { g: 'Policies', title: 'PII exfil via web upload', sub: 'v6 · enabled · high · block', href: 'PolicyEditor.dc.html', keys: 'pii web upload policy', badge: 'Enabled' },
  { g: 'Pages', title: 'Approvals', sub: '3 waiting on a decision', href: 'Approvals.dc.html', keys: 'approvals page', badge: '' },
  { g: 'Pages', title: 'Rollout', sub: 'v41 at the early ring · held back', href: 'Rollout.dc.html', keys: 'rollout page bundle', badge: '' },
  { g: 'Commands', title: 'Publish bundle…', sub: 'Compile and sign the enabled policies', href: 'Bundles.dc.html', keys: 'publish bundle command', badge: 'admin' },
  { g: 'Commands', title: 'Disable enforcement…', sub: 'Tenant-wide kill switch, reason required', href: 'Rollout.dc.html', keys: 'disable enforcement kill switch command', badge: 'admin' },
  { g: 'Commands', title: 'Switch theme', sub: 'Dark, light or match the device', href: 'Dashboard.dc.html', keys: 'theme dark light command', badge: '' },
];
const SCOPES = [['all','All'],['Incidents','Incidents'],['Devices','Devices'],['People','People'],['Commands','Commands']];
const q = s.q.trim().toLowerCase();
const hits = ALL.filter(i => (s.scope === 'all' || i.g === s.scope) && (!q || i.keys.includes(q) || i.title.toLowerCase().includes(q)));
const groups = [];
hits.forEach((h, idx) => { let g = groups.find(x => x.label === h.g); if (!g) { g = { label: h.g, items: [] }; groups.push(g); } g.items.push(Object.assign({}, h, { sel: idx === 0 })); });
return {
  q: s.q, setQ: (e) => set({ q: e.target.value }),
  scopes: SCOPES.map(([k, label]) => ({ label, on: s.scope === k, pick: () => set({ scope: k }) })),
  groups, empty: hits.length === 0,
};
"""

# ============================================================== 30 Endpoint prompts
EP_BODY = tpl("""
<div style="box-sizing: border-box; padding: 40px 48px; display: flex; flex-direction: column; gap: 20px; overflow: hidden">
  <div style="display: flex; align-items: flex-end; justify-content: space-between; gap: 24px">
    <div style="display: flex; flex-direction: column; gap: 6px"><h1 class="h1 display" style="font-size: 34px">What the endpoint user sees</h1><p class="sub">The agent's own prompts, one per verdict. The message is the policy's “Message shown to the user”; the rest is fixed. Matched values are never shown.</p></div>
    <div style="display: flex; gap: 8px; align-items: center"><span class="mono muted" style="font-size: 12px">{{theme}}</span><button type="button" class="btn btn-sm" onClick="{{toggleTheme}}">{{themeLabel}}</button></div>
  </div>
  <div style="display: flex; align-items: center; gap: 12px"><span class="lbl">Verdict</span><div role="group" aria-label="Verdict" class="seg"><sc-for list="{{verdicts}}" as="v" hint-placeholder-count="5"><button type="button" aria-pressed="{{v.on}}" onClick="{{v.pick}}">{{v.label}}</button></sc-for></div><label style="display: flex; align-items: center; gap: 10px; font-size: 13px; margin-left: 8px">%s Enforcement on</label></div>

  <div style="display: grid; grid-template-columns: 420px minmax(0, 1fr); gap: 32px; align-items: start">
    <!-- the prompt as drawn on the endpoint -->
    <div style="display: flex; flex-direction: column; gap: 10px">
      <span class="eyebrow">Windows, bottom-right of the screen</span>
      <div role="alertdialog" aria-label="{{p.title}}" style="box-sizing: border-box; width: 420px; border-radius: 14px; background: var(--surface); border: 1px solid var(--border-strong); box-shadow: var(--shadow); display: flex; flex-direction: column; overflow: hidden">
        <div style="display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-bottom: 1px solid var(--hairline)"><span aria-hidden="true" style="width: 22px; height: 22px; border-radius: 6px; background: {{accent}}; display: inline-flex; align-items: center; justify-content: center; color: var(--on-accent)">%s</span><span style="font-size: 12.5px; font-weight: 700">Dataspace DLP</span><span class="pill" style="margin-left: auto; background: {{p.tone.bg}}; color: {{p.tone.text}}"><span class="dot" style="background: {{p.tone.dot}}"></span>{{p.tone.label}}</span></div>
        <div style="padding: 16px; display: flex; flex-direction: column; gap: 10px">
          <span style="font-size: 15px; font-weight: 700; line-height: 1.3">{{p.title}}</span>
          <span style="font-size: 13px; color: var(--text-2); line-height: 1.5; white-space: normal">{{p.message}}</span>
          <div style="display: flex; flex-direction: column; gap: 4px; padding: 10px 12px; border-radius: 8px; background: var(--wash); font-size: 12px"><span class="mono" style="color: var(--text-label)">kyc_batch_q3.xlsx → drive.google.com</span><span class="muted">Found: Aadhaar ×12, PAN ×4. The values stay on this machine.</span></div>
          <sc-if value="{{p.needsReason}}" hint-placeholder-val="{{ false }}"><div class="field" style="gap: 4px"><label for="ep-r" style="font-size: 12px">Business reason (required)</label><textarea id="ep-r" class="input" rows="2" placeholder="Why does this need to go there?" value="{{reason}}" onChange="{{setReason}}" style="font-size: 13px"></textarea></div></sc-if>
          <sc-if value="{{p.waiting}}" hint-placeholder-val="{{ false }}"><div style="display: flex; align-items: center; gap: 10px; font-size: 12.5px"><span class="sk" style="width: 10px; height: 10px; border-radius: 50%; background: var(--accent)"></span>{{p.waitText}}</div></sc-if>
        </div>
        <div style="display: flex; gap: 8px; padding: 12px 16px 16px; border-top: 1px solid var(--hairline); justify-content: flex-end">
          <sc-if value="{{p.canCancel}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn" style="height: 38px" onClick="{{cancel}}">{{p.cancelLabel}}</button></sc-if>
          <sc-if value="{{p.hasPrimary}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-primary" style="height: 38px; background: {{accent}}" onClick="{{primary}}" disabled="{{p.primaryDisabled}}">{{p.primaryLabel}}</button></sc-if>
        </div>
      </div>
      <sc-if value="{{outcome}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="{{outcomeTone}}">{{outcomeText}}</div></sc-if>
    </div>

    <!-- rules -->
    <div style="display: flex; flex-direction: column; gap: 14px">
      <section class="card" style="gap: 8px"><h2 class="h2">{{p.ruleTitle}}</h2><p style="margin: 0; font-size: 13px; color: var(--text-2); line-height: 1.55; white-space: normal">{{p.rule}}</p></section>
      <section class="card" style="gap: 10px"><h2 class="h2">Every prompt follows these rules</h2>
        <ul style="margin: 0; padding-left: 18px; font-size: 13px; color: var(--text-2); line-height: 1.6; display: flex; flex-direction: column; gap: 4px">
          <li>Says what was found by detector and count, never the matched value. The value is the thing being protected.</li>
          <li>Names the file and the destination so the person can tell a mistake from an intent.</li>
          <li>One primary action, one way out. No third button.</li>
          <li>The policy's message is the only variable copy. Everything else is fixed, so the prompt is recognisable the tenth time.</li>
          <li>In monitor mode the prompt still shows for warn and justify, and the person's answer is recorded. Nothing is stopped.</li>
          <li>A timeout fails open. The agent never strands a user waiting on the control plane.</li>
          <li>The agent is not the console: no risk score, no incident id, no link into triage.</li>
        </ul>
      </section>
      <section class="card" style="gap: 8px; background: var(--wash)"><h2 class="eyebrow">What the console records</h2><span class="mono" style="font-size: 12px; color: var(--text-label); white-space: pre-wrap">{{p.record}}</span></section>
    </div>
  </div>
</div>
""", switch("enforced", "toggleEnforced", "Enforcement on"), icon("shield-check", 'width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"'))

EP_STATE = "{ verdict: 'warn', enforced: false, reason: '', outcome: '' }"
EP_VALS = """
const V = {
  warn: { label: 'Warn', tone: T('warn', 'Warning'), title: 'This upload contains personal data', message: 'This file contains Aadhaar and PAN numbers. Check that drive.google.com is the right place for it before you continue.', cancelLabel: 'Cancel upload', primaryLabel: 'Upload anyway', canCancel: true, hasPrimary: true, needsReason: false, waiting: false, ruleTitle: 'Warn: the person decides, and the decision is recorded', rule: 'The upload is paused until they choose. Either answer is an event: “Upload anyway” records a warn verdict with user_overrode set, “Cancel” records the same verdict with the upload abandoned. Neither creates an incident on its own; the policy decides that.', record: 'verdict: warn\\nenforced: ' + (s.enforced) + '\\nuser_overrode: <their answer>\\nmatches: { aadhaar: 12, pan: 4 }' },
  justify: { label: 'Justify', tone: T('warn', 'Reason required'), title: 'A business reason is needed to continue', message: 'Aadhaar data cannot leave the company without a reason on record. Say why this file needs to go to drive.google.com.', cancelLabel: 'Cancel upload', primaryLabel: 'Continue with this reason', canCancel: true, hasPrimary: true, needsReason: true, waiting: false, ruleTitle: 'Justify: no reason, no continue', rule: 'The primary button stays disabled until something is typed. Declining is a distinct fact from having no reason and is recorded as justification_declined, which the events page shows in its own words: “asked for a reason — declined”.', record: 'verdict: justify\\njustification: "<what they typed>"\\njustification_declined: false' },
  approve: { label: 'Approve', tone: T('info', 'Waiting for approval'), title: 'Sent for approval', message: 'This prompt to chat.openai.com contains customer records. An administrator has been asked to approve it; you will be told here when they decide.', cancelLabel: 'Withdraw', primaryLabel: '', canCancel: true, hasPrimary: false, needsReason: false, waiting: true, waitText: 'Waiting for an administrator · 0:42 · the request is in the Approvals queue', ruleTitle: 'Approve: a remote decision, and the browser holds', rule: 'Only the browser channel (AI prompt and paste) can route here, because answering with a decision needs a synchronous caller. The same content approved once is remembered by its dedupe key, so a retry after approval goes straight through.', record: 'verdict: approve\\napproval: pending → approved | denied\\ndecided_by: <admin email>\\nnote: "<admin note>"' },
  block: { label: 'Block', tone: T('crit', s.enforced ? 'Blocked' : 'Would block'), title: s.enforced ? 'This upload was stopped' : 'This upload would be stopped', message: s.enforced ? 'This file contains Aadhaar numbers and cannot be uploaded here. If you believe this is wrong, contact the security team and quote the file name.' : 'This file contains Aadhaar numbers and would be blocked once enforcement is on. It has been allowed for now and recorded.', cancelLabel: 'OK', primaryLabel: '', canCancel: true, hasPrimary: false, needsReason: false, waiting: false, ruleTitle: s.enforced ? 'Block: no choice, a clear reason, and a way to escalate' : 'Block in monitor mode: tell the truth about what would have happened', rule: s.enforced ? 'The person cannot proceed, so the prompt explains rather than asks. It tells them what to quote when they escalate. The agent fails open if the verdict does not arrive in time: a timeout is never a silent block.' : 'While enforcement is off the agent lets the operation through and says so. Pretending it was stopped teaches people the prompt lies.', record: 'verdict: block\\nenforced: ' + s.enforced + (s.enforced ? '' : '  # monitored: operation proceeded') + '\\nmatches: { aadhaar: 12 }' },
  log: { label: 'Log', tone: T('neutral', 'Recorded'), title: 'No prompt', message: 'A log verdict shows nothing to the person. The event is recorded with its detector counts and that is all.', cancelLabel: '', primaryLabel: '', canCancel: false, hasPrimary: false, needsReason: false, waiting: false, ruleTitle: 'Log: silent by design', rule: 'Most of a fleet\\'s events are log verdicts. Prompting for them would train everyone to dismiss prompts, which would cost the warn and justify prompts their meaning.', record: 'verdict: log\\nnotify_user: false' },
};
const p = V[s.verdict];
const primaryDisabled = p.needsReason && !s.reason.trim();
return {
  verdicts: Object.keys(V).map(k => ({ label: V[k].label, on: s.verdict === k, pick: () => set({ verdict: k, outcome: '', reason: '' }) })),
  enforced: s.enforced, toggleEnforced: () => set({ enforced: !s.enforced, outcome: '' }),
  p: Object.assign({}, p, { primaryDisabled }),
  reason: s.reason, setReason: (e) => set({ reason: e.target.value }),
  primary: () => set({ outcome: s.verdict === 'justify' ? 'Recorded with the reason. The upload continues' + (s.enforced ? '.' : ' (monitor mode).') : 'Recorded: warned, user continued.' }),
  cancel: () => set({ outcome: s.verdict === 'approve' ? 'Request withdrawn. Nothing was sent.' : s.verdict === 'block' ? 'Dismissed. The event is already recorded.' : s.verdict === 'justify' ? 'Recorded: asked for a reason, declined. Upload abandoned.' : 'Recorded: warned, upload abandoned.' }),
  outcome: !!s.outcome, outcomeText: s.outcome, outcomeTone: s.outcome.includes('declined') || s.outcome.includes('abandoned') ? 'warn' : 'good',
};
"""


def build():
    for theme in ("dark", "light"):
        sfx = "" if theme == "dark" else "Light"
        board("PhoneDevices%s.dc.html" % sfx, "Fleet, phone", None, 844, PH_DEV_BODY, PH_DEV_STATE, PH_DEV_VALS, SKELETON_CSS, theme, w=390)
        board("Palette%s.dc.html" % sfx, "Command palette", None, 900, PAL_BODY, PAL_STATE, PAL_VALS, PALETTE_CSS, theme)
        board("Endpoint%s.dc.html" % sfx, "Endpoint prompts", None, 900, EP_BODY, EP_STATE, EP_VALS, SKELETON_CSS, theme)
