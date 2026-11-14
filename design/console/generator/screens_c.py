from common import *

# ============================================================== 12 Enrollment
ENR_BODY = content(page_head("Enrollment", "Tokens an installer presents to enrol a device. Shown once, then only ever as a hash.") + tpl("""
<div style="display: grid; grid-template-columns: 420px minmax(0, 1fr); gap: 16px; flex-grow: 1; min-height: 0; align-items: start">
  <section class="card" style="gap: 12px">
    <h2 class="h2">New token</h2>
    <div class="field"><label for="tl">Label</label><input id="tl" class="input" type="text" placeholder="Finance laptops" value="{{label}}" onChange="{{setLabel}}"></div>
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px">
      <div class="field"><label for="tm">Max uses</label><input id="tm" class="input mono" type="number" min="0" value="{{maxUses}}" onChange="{{setMaxUses}}"><span class="muted" style="font-size: 11.5px">0 = unlimited, for golden images. Prefer a finite cap.</span></div>
      <div class="field"><label for="te">Expires in (days)</label><input id="te" class="input mono" type="number" min="1" max="90" value="{{days}}" onChange="{{setDays}}"></div>
    </div>
    <div class="field"><label for="tg">Device group (optional)</label><select id="tg" class="input" value="{{group}}" onChange="{{setGroup}}"><option value="">Tenant-wide (no group)</option><sc-for list="{{groups}}" as="g" hint-placeholder-count="2"><option value="{{g.name}}">{{g.name}}</option></sc-for></select></div>
    <div style="display: flex; gap: 8px; align-items: flex-end"><div class="field" style="flex-grow: 1"><label for="ng">Or make a new group</label><input id="ng" class="input" type="text" placeholder="branch-laptops" value="{{newGroup}}" onChange="{{setNewGroup}}"></div><button type="button" class="btn" onClick="{{addGroup}}" disabled="{{newGroupEmpty}}">Add group</button></div>
    <span class="muted" style="font-size: 11.5px">A device's group is fixed at enrollment. A grouped token enables group-targeted publishing from the Bundles page.</span>
    <button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{create}}" disabled="{{labelEmpty}}">Create token</button>
    <sc-if value="{{hasNew}}" hint-placeholder-val="{{ false }}">
      <div class="notice" data-tone="good" style="flex-direction: column; gap: 8px; align-items: stretch">
        <strong>Copy this now. It will not be shown again.</strong>
        <div style="display: flex; gap: 8px; align-items: center"><code class="mono" style="flex-grow: 1; padding: 8px 10px; border-radius: 8px; background: var(--surface); color: var(--text); font-size: 12px; overflow: hidden; text-overflow: ellipsis">{{newToken}}</code><button type="button" class="btn btn-sm" onClick="{{copy}}">{{copyLabel}}</button></div>
        <span style="font-size: 12px">Run one of these on the endpoint. It enrols the machine, registers the agent as a service and starts it{{groupSuffix}}.</span>
        <pre class="mono" style="margin: 0; padding: 10px; border-radius: 8px; background: var(--surface); color: var(--text); font-size: 11px; white-space: pre-wrap">Windows  dssone-agent.exe enroll --token {{newTokenShort}} --server https://cp.acme-india.dataspace.app
macOS    sudo dssone-agent enroll --token {{newTokenShort}} --server https://cp.acme-india.dataspace.app
Linux    sudo dssone-agent enroll --token {{newTokenShort}} --server https://cp.acme-india.dataspace.app</pre>
      </div>
    </sc-if>
  </section>
  <section class="card card-flush" style="overflow: auto; max-height: 100%">
    <table>
      <thead><tr><th>Label</th><th>Group</th><th>Status</th><th>Uses</th><th>Expires</th><th>Hash</th><th></th></tr></thead>
      <tbody>
        <sc-for list="{{tokens}}" as="t" hint-placeholder-count="5">
          <tr><td style="font-weight: 600">{{t.label}}</td><td class="muted">{{t.group}}</td><td>%s</td><td class="mono" style="font-size: 12.5px">{{t.uses}}</td><td class="muted">{{t.expires}}</td><td class="mono muted" style="font-size: 11.5px">{{t.hash}}</td><td class="num"><sc-if value="{{t.canRevoke}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-sm btn-danger" onClick="{{t.revoke}}">Revoke</button></sc-if></td></tr>
        </sc-for>
      </tbody>
    </table>
  </section>
</div>
""", pill("t.st")), gap=16)

ENR_STATE = """{ label: '', maxUses: 50, days: 7, group: '', newGroup: '', groups: [{ name: 'finance-desktops' }, { name: 'field-laptops' }], newToken: '', copied: false,
  tokens: [
    { id: 1, label: 'Finance laptops', group: 'finance-desktops', status: 'usable', uses: 12, max: 50, expires: 'in 5 d', hash: 'sha256:8c1f…a90e' },
    { id: 2, label: 'Golden image 2026-09', group: 'tenant-wide', status: 'usable', uses: 96, max: 0, expires: 'in 41 d', hash: 'sha256:2b77…13c4' },
    { id: 3, label: 'Mumbai onboarding', group: 'field-laptops', status: 'spent', uses: 20, max: 20, expires: '3 d ago', hash: 'sha256:e0a1…77f2' },
    { id: 4, label: 'Contractor pilot', group: 'tenant-wide', status: 'revoked', uses: 3, max: 10, expires: '12 d ago', hash: 'sha256:5d92…0b18' },
  ] }"""

ENR_VALS = """
const ST = (t) => t.status === 'usable' ? T('good', 'Usable') : t.status === 'revoked' ? T('crit', 'Revoked') : T('neutral', 'Spent or expired');
return {
  label: s.label, setLabel: (e) => set({ label: e.target.value }), labelEmpty: !s.label.trim(), maxUses: s.maxUses, setMaxUses: (e) => set({ maxUses: Math.max(0, Number(e.target.value) || 0) }), days: s.days, setDays: (e) => set({ days: Math.min(90, Math.max(1, Number(e.target.value) || 1)) }),
  group: s.group, setGroup: (e) => set({ group: e.target.value }), groups: s.groups, newGroup: s.newGroup, setNewGroup: (e) => set({ newGroup: e.target.value }), newGroupEmpty: !s.newGroup.trim(),
  addGroup: () => set({ groups: s.groups.concat([{ name: s.newGroup.trim() }]), group: s.newGroup.trim(), newGroup: '' }),
  create: () => { const tok = 'dsp_' + Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 10); set({ newToken: tok, copied: false, tokens: [{ id: Date.now(), label: s.label.trim(), group: s.group || 'tenant-wide', status: 'usable', uses: 0, max: s.maxUses, expires: 'in ' + s.days + ' d', hash: 'sha256:' + tok.slice(4, 8) + '…' + tok.slice(-4) }].concat(s.tokens), label: '' }); },
  hasNew: !!s.newToken, newToken: s.newToken, newTokenShort: s.newToken.slice(0, 12) + '…', copy: () => set({ copied: true }), copyLabel: s.copied ? 'Copied' : 'Copy', groupSuffix: s.group ? ', into the ' + s.group + ' device group' : '',
  tokens: s.tokens.map(t => ({ label: t.label, group: t.group, st: ST(t), uses: t.uses + ' / ' + (t.max === 0 ? '∞' : t.max), expires: t.expires, hash: t.hash, canRevoke: t.status === 'usable', revoke: () => set({ tokens: s.tokens.map(x => x.id === t.id ? Object.assign({}, x, { status: 'revoked' }) : x) }) })),
};
"""

# ============================================================== 13 Software
SW_BODY = content(page_head("Software", "What every device in the fleet has installed, reported once a day. Fleet visibility's first slice.") + tpl("""
<div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px">
  <div class="tile"><span class="l">Entries</span><span class="v display">{{k.entries}}</span><span class="n">matching this search</span></div>
  <div class="tile"><span class="l">Devices reporting</span><span class="v display">{{k.devices}}</span><span class="n">in the current result set</span></div>
  <div class="tile"><span class="l">Distinct titles</span><span class="v display">{{k.titles}}</span><span class="n">fleet-wide, last 24 h</span></div>
  <div class="tile" data-attn="warn"><span class="l">Unsigned publishers</span><span class="v display">3</span><span class="n">candidates for the CVE slice on the roadmap</span></div>
</div>
<div style="display: flex; align-items: center; gap: 10px">
  <label for="sq" style="display: flex; align-items: center; gap: 10px; width: 360px; height: 34px; padding: 0 12px; border-radius: 9px; background: var(--surface); border: 1px solid var(--border-strong); color: var(--muted); font-size: 13px">%s<input id="sq" type="search" placeholder="Search by name, e.g. chrome" value="{{q}}" onChange="{{setQ}}" aria-label="Search installed software by name" style="flex-grow: 1; border: 0; outline: 0; background: transparent; font-size: 13px; min-width: 0"></label>
  <button type="button" class="chip" aria-pressed="{{groupByName}}" onClick="{{toggleGroup}}">Group by title</button>
  <span class="muted" style="margin-left: auto; font-size: 12.5px">Searches are debounced 300 ms · up to 500 rows</span>
</div>
<div class="card card-flush" style="flex-grow: 1; overflow: auto">
  <table>
    <thead><tr><th>Name</th><th>Version</th><th>Publisher</th><th>{{devCol}}</th><th>First seen</th><th>Last seen</th></tr></thead>
    <tbody>
      <sc-for list="{{rows}}" as="r" hint-placeholder-count="10">
        <tr><td style="font-weight: 600">{{r.name}}</td><td class="mono" style="font-size: 12.5px">{{r.version}}</td><td class="muted">{{r.publisher}}</td><td class="mono" style="font-size: 12.5px">{{r.device}}</td><td class="muted">{{r.first}}</td><td class="muted">{{r.last}}</td></tr>
      </sc-for>
    </tbody>
  </table>
  <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 48px; text-align: center; color: var(--text-3); font-size: 13.5px">No installed software matching “{{q}}”.</div></sc-if>
</div>
""", icon("search", 'width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"')), gap=16)

SW_STATE = """{ q: '', group: false, rows: [
  { name: 'Google Chrome', version: '130.0.6723.92', publisher: 'Google LLC', device: 'IN-LT-0417', first: '90 d ago', last: '2 h ago' },
  { name: 'Google Chrome', version: '130.0.6723.92', publisher: 'Google LLC', device: 'IN-LT-0092', first: '88 d ago', last: '2 h ago' },
  { name: 'Google Chrome', version: '129.0.6668.101', publisher: 'Google LLC', device: 'IN-DT-0210', first: '120 d ago', last: '3 h ago' },
  { name: 'Microsoft 365 Apps', version: '16.0.18025', publisher: 'Microsoft Corporation', device: 'IN-LT-0417', first: '90 d ago', last: '2 h ago' },
  { name: 'Microsoft 365 Apps', version: '16.0.18025', publisher: 'Microsoft Corporation', device: 'IN-LT-0509', first: '60 d ago', last: '5 h ago' },
  { name: 'Tally Prime', version: '5.0', publisher: 'Tally Solutions', device: 'IN-DT-0210', first: '120 d ago', last: '3 h ago' },
  { name: 'AnyDesk', version: '8.0.11', publisher: '—', device: 'IN-LT-0044', first: '9 d ago', last: '6 h ago' },
  { name: 'WhatsApp', version: '2.2440.9', publisher: 'WhatsApp LLC', device: 'IN-LT-0331', first: '30 d ago', last: '1 h ago' },
  { name: 'Dataspace DLP Agent', version: '0.9.3', publisher: 'Dataspace Security', device: 'IN-LT-0417', first: '12 d ago', last: '2 h ago' },
  { name: 'Dataspace DLP Agent', version: '0.9.2', publisher: 'Dataspace Security', device: 'IN-DT-0210', first: '40 d ago', last: '3 h ago' },
  { name: 'Slack', version: '4.41.97', publisher: 'Slack Technologies', device: 'IN-LT-0092', first: '88 d ago', last: '2 h ago' },
  { name: 'uTorrent', version: '3.6.0', publisher: '—', device: 'ops-kiosk-03', first: '4 d ago', last: '3 d ago' },
  { name: 'Zoom', version: '6.2.5', publisher: 'Zoom Video Communications', device: 'IN-LT-0128', first: '70 d ago', last: '1 h ago' },
] }"""

SW_VALS = """
const q = s.q.trim().toLowerCase();
const rows = s.rows.filter(r => !q || r.name.toLowerCase().includes(q) || (r.publisher || '').toLowerCase().includes(q));
let out = rows;
if (s.group) { const m = new Map(); rows.forEach(r => { const k = r.name + '|' + r.version; const g = m.get(k) || Object.assign({}, r, { n: 0 }); g.n += 1; m.set(k, g); }); out = Array.from(m.values()).map(g => Object.assign({}, g, { device: g.n + ' device' + (g.n === 1 ? '' : 's') })); }
return {
  q: s.q, setQ: (e) => set({ q: e.target.value }), groupByName: s.group, toggleGroup: () => set({ group: !s.group }), devCol: s.group ? 'Devices' : 'Device',
  k: { entries: rows.length, devices: new Set(rows.map(r => r.device)).size, titles: new Set(s.rows.map(r => r.name)).size },
  rows: out, empty: out.length === 0,
};
"""

# ============================================================== 14 Bundles
BUN_BODY = content(page_head("Policy bundles", "Compiled from enabled policies, signed, and long-polled by every agent. Versions are monotonic; agents refuse anything not strictly newer.", """
<select class="input" aria-label="Publish scope" value="{{scope}}" onChange="{{setScope}}" style="width: 200px; height: 36px"><option value="">Tenant-wide</option><option value="finance-desktops">finance-desktops</option><option value="field-laptops">field-laptops</option></select>
<button type="button" class="btn" onClick="{{preview}}">Preview effect</button>
<button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{publish}}">%s Publish bundle</button>""" % icon("shield-check", I14)) + tpl("""
<sc-if value="{{published}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">{{publishedText}}</div></sc-if>
<sc-if value="{{previewed}}" hint-placeholder-val="{{ true }}">
<div class="card" style="border-color: var(--accent-border); gap: 12px">
  <div style="display: flex; align-items: baseline; justify-content: space-between"><h2 class="h2">If this bundle were in force</h2><span class="muted" style="font-size: 12px">Against 1,284 recent events, first-match-wins across every enabled policy in order · scope: {{scopeLabel}}</span></div>
  <div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px">
    <div class="tile" style="background: var(--wash)"><span class="l">Would act on</span><span class="v display">{{p.act}}</span><span class="n">events</span></div>
    <div class="tile" style="background: var(--wash)" data-attn="{{p.attn}}"><span class="l">Newly blocked</span><span class="v display">{{p.blocked}}</span><span class="n">{{p.blockedNote}}</span></div>
    <div class="tile" style="background: var(--wash)"><span class="l">People affected</span><span class="v display">{{p.users}}</span><span class="n">on {{p.devices}} devices</span></div>
    <div class="tile" style="background: var(--wash)"><span class="l">Policies included</span><span class="v display">{{enabledCount}}</span><span class="n">of {{policyCount}} defined</span></div>
  </div>
</div>
</sc-if>
<div style="display: grid; grid-template-columns: minmax(0, 1fr) 460px; gap: 16px; flex-grow: 1; min-height: 0; align-items: start">
  <div class="card card-flush" style="overflow: auto">
    <div style="padding: 14px 16px 10px"><h2 class="h2">Enabled policies, in evaluation order</h2></div>
    <table>
      <thead><tr><th class="num">Order</th><th>Name</th><th>Severity</th><th>Verdict</th><th>State</th><th class="num">Version</th><th></th></tr></thead>
      <tbody>
        <sc-for list="{{policies}}" as="p" hint-placeholder-count="8">
          <tr><td class="num mono" style="font-size: 12.5px">{{p.order}}</td><td style="font-weight: 600">{{p.name}}</td><td>%s</td><td>%s</td><td>%s</td><td class="num mono" style="font-size: 12.5px">v{{p.version}}</td><td class="num"><div style="display: inline-flex; gap: 6px"><a href="PolicyEditor.dc.html" class="btn btn-sm">Edit</a><button type="button" class="btn btn-sm" onClick="{{p.toggle}}">{{p.toggleLabel}}</button></div></td></tr>
        </sc-for>
      </tbody>
    </table>
    <div class="muted" style="padding: 10px 16px; font-size: 12px">Enabling a policy changes nothing on an endpoint by itself. Publish a bundle to distribute it.</div>
  </div>
  <div class="card card-flush" style="overflow: auto">
    <div style="padding: 14px 16px 10px"><h2 class="h2">Published bundles</h2></div>
    <table>
      <thead><tr><th>Version</th><th>Scope</th><th class="num">Policies</th><th>Compiled</th><th>Delivered</th></tr></thead>
      <tbody>
        <sc-for list="{{bundles}}" as="b" hint-placeholder-count="5">
          <tr><td class="mono" style="font-weight: 600">v{{b.version}}</td><td class="muted">{{b.scope}}</td><td class="num">{{b.policies}}</td><td class="muted">{{b.compiled}}</td><td><span style="display: inline-flex; align-items: center; gap: 7px; color: {{b.d.text}}"><span class="dot" style="background: {{b.d.dot}}"></span>{{b.d.label}}</span></td></tr>
        </sc-for>
      </tbody>
    </table>
  </div>
</div>
""", pill("p.sev"), pill("p.verdict"), pill("p.st")), gap=16)

BUN_STATE = """{ scope: '', previewed: false, published: '',
  policies: [
    { id: 1, order: 10, name: 'Removable media, unencrypted', severity: 'high', verdict: 'block', enabled: true, version: 4 },
    { id: 2, order: 20, name: 'PII exfil via web upload', severity: 'high', verdict: 'block', enabled: true, version: 6 },
    { id: 3, order: 30, name: 'Customer records in AI prompts', severity: 'high', verdict: 'approve', enabled: true, version: 3 },
    { id: 4, order: 40, name: 'PAN numbers outside finance', severity: 'medium', verdict: 'warn', enabled: true, version: 2 },
    { id: 5, order: 50, name: 'Personal cloud sync', severity: 'medium', verdict: 'warn', enabled: true, version: 5 },
    { id: 6, order: 60, name: 'Attachments to personal mail', severity: 'low', verdict: 'log', enabled: true, version: 1 },
    { id: 7, order: 70, name: 'Print of labelled documents', severity: 'low', verdict: 'log', enabled: true, version: 2 },
    { id: 8, order: 80, name: 'Large clipboard of identifiers', severity: 'low', verdict: 'log', enabled: true, version: 1 },
    { id: 9, order: 90, name: 'Screenshots of RESTRICTED windows', severity: 'medium', verdict: 'warn', enabled: true, version: 1 },
    { id: 10, order: 100, name: 'Source code to public git hosts', severity: 'high', verdict: 'block', enabled: false, version: 2 },
    { id: 11, order: 110, name: 'Archive of many labelled files', severity: 'medium', verdict: 'justify', enabled: false, version: 1 },
  ],
  bundles: [
    { version: 41, scope: 'tenant-wide', policies: 9, compiled: '2 h ago', delivered: 139, of: 142 },
    { version: 40, scope: 'tenant-wide', policies: 9, compiled: '3 d ago', delivered: 142, of: 142 },
    { version: 39, scope: 'finance-desktops', policies: 10, compiled: '6 d ago', delivered: 18, of: 18 },
    { version: 38, scope: 'tenant-wide', policies: 8, compiled: '12 d ago', delivered: 142, of: 142 },
    { version: 37, scope: 'tenant-wide', policies: 8, compiled: '20 d ago', delivered: 142, of: 142 },
  ] }"""

BUN_VALS = """
const SEV = (x) => T(x === 'critical' ? 'crit' : x === 'high' ? 'serious' : x === 'medium' ? 'warn' : 'good', cap(x));
const enabled = s.policies.filter(p => p.enabled);
const blockers = enabled.filter(p => p.verdict === 'block' || p.verdict === 'quarantine').length;
const act = 120 + enabled.length * 14, blocked = blockers * 19;
const scopeLabel = s.scope || 'the whole tenant';
return {
  scope: s.scope, setScope: (e) => set({ scope: e.target.value, previewed: false, published: '' }), scopeLabel,
  preview: () => set({ previewed: true, published: '' }), previewed: s.previewed,
  publish: () => { const v = s.bundles[0].version + 1; set({ published: 'Published v' + v + ' with ' + enabled.length + ' policies (' + (18 + enabled.length * 2) + ' KB) to ' + scopeLabel + '. Waiting agents receive it within seconds; the rest on their next poll.', previewed: false, bundles: [{ version: v, scope: s.scope || 'tenant-wide', policies: enabled.length, compiled: 'just now', delivered: 0, of: s.scope ? 18 : 142 }].concat(s.bundles) }); },
  published: !!s.published, publishedText: s.published,
  p: { act, blocked, attn: blocked > 0 ? 'warn' : '', blockedNote: blocked > 0 ? 'operations permitted today' : 'nothing new would be stopped', users: Math.min(31, Math.ceil(act / 8)), devices: Math.min(44, Math.ceil(act / 6)) },
  enabledCount: enabled.length, policyCount: s.policies.length,
  policies: s.policies.map(p => ({ order: p.order, name: p.name, sev: SEV(p.severity), verdict: VERDICT(p.verdict, true), st: p.enabled ? T('good', 'Enabled') : T('neutral', 'Disabled'), version: p.version, toggleLabel: p.enabled ? 'Disable' : 'Enable', toggle: () => set({ policies: s.policies.map(x => x.id === p.id ? Object.assign({}, x, { enabled: !x.enabled }) : x), previewed: false, published: '' }) })),
  bundles: s.bundles.map(b => ({ version: b.version, scope: b.scope, policies: b.policies, compiled: b.compiled, d: b.delivered === b.of ? HEALTH('good', b.delivered + '/' + b.of) : b.delivered === 0 ? HEALTH('neutral', 'waiting · 0/' + b.of) : HEALTH('warn', b.delivered + '/' + b.of) })),
};
"""

# ============================================================== 15 Datasets
DS_BODY = content(page_head("Exact data matching", "Detect your own records, not anything shaped like a record. The file is hashed into a filter and never stored.") + tpl("""
<div style="display: grid; grid-template-columns: 420px minmax(0, 1fr); gap: 16px; flex-grow: 1; min-height: 0; align-items: start">
  <div style="display: flex; flex-direction: column; gap: 14px">
    <section class="card" style="gap: 12px">
      <h2 class="h2">Index a CSV</h2>
      <div class="field"><label for="dn">Name</label><input id="dn" class="input mono" type="text" placeholder="customers" value="{{name}}" onChange="{{setName}}" pattern="[a-z0-9][a-z0-9_-]{1,62}"><sc-if value="{{nameBad}}" hint-placeholder-val="{{ false }}"><span style="font-size: 11.5px; color: var(--crit-text)">Lower-case letters, digits, _ or -, 2 to 63 characters.</span></sc-if></div>
      <div class="field"><span class="lbl">File</span><label for="df" style="display: flex; flex-direction: column; align-items: center; gap: 6px; padding: 22px; border-radius: 10px; border: 1px dashed var(--border-strong); background: var(--rail); cursor: pointer; text-align: center"><span style="font-size: 13px; font-weight: 600">{{fileLabel}}</span><span class="muted" style="font-size: 11.5px">CSV with a header row · streamed, hashed, discarded</span><input id="df" type="file" accept=".csv" onChange="{{pickFile}}" style="position: absolute; opacity: 0; width: 1px; height: 1px"></label></div>
      <button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{index}}" disabled="{{cantIndex}}">{{indexLabel}}</button>
      <sc-if value="{{result}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">{{resultText}}</div></sc-if>
    </section>
    <details class="card" style="gap: 8px; background: var(--wash)">
      <summary><span class="eyebrow" style="margin: 0">What happens to the file</span></summary>
      <p style="margin: 0; font-size: 12.5px; color: var(--text-2); line-height: 1.55">Each row is normalised and hashed into a filter. A match needs two indexed values from the same record on one line, so a lone phone number that happens to be a customer's never fires. Re-uploading under the same name replaces the index.</p>
    </details>
  </div>
  <section class="card card-flush" style="overflow: auto">
    <table>
      <thead><tr><th>Name</th><th>Columns</th><th class="num">Records</th><th class="num">Index</th><th>Updated</th><th></th></tr></thead>
      <tbody>
        <sc-for list="{{datasets}}" as="d" hint-placeholder-count="3">
          <tr><td class="mono" style="font-weight: 600">{{d.name}}</td><td class="muted" style="white-space: normal">{{d.fields}}</td><td class="num mono">{{d.records}}</td><td class="num mono">{{d.size}}</td><td class="muted">{{d.updated}}</td><td class="num" style="position: relative"><sc-if value="{{d.confirming}}" hint-placeholder-val="{{ false }}"><span style="display: inline-flex; gap: 6px; align-items: center"><span style="font-size: 12px; color: var(--crit-text)">Delete {{d.name}}?</span><button type="button" class="btn btn-sm btn-danger" onClick="{{d.confirm}}">Delete</button><button type="button" class="btn btn-sm" onClick="{{d.cancel}}">Cancel</button></span></sc-if><sc-if value="{{d.idle}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-sm btn-icon" aria-label="Actions for {{d.name}}" aria-expanded="{{d.menuOpen}}" onClick="{{d.toggleMenu}}">%s</button><sc-if value="{{d.menuOpen}}" hint-placeholder-val="{{ false }}"><div class="menu" role="menu"><button type="button" role="menuitem" onClick="{{d.toggleMenu}}">Re-index from a new CSV…</button><button type="button" role="menuitem" onClick="{{d.toggleMenu}}">Show matching policies</button><hr><button type="button" role="menuitem" data-danger="true" onClick="{{d.ask}}">Delete…</button></div></sc-if></sc-if></td></tr>
        </sc-for>
      </tbody>
    </table>
    <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 40px; text-align: center; color: var(--text-3); font-size: 13.5px">No datasets indexed. Policies can still match on detectors; exact matching adds “and it is one of ours”.</div></sc-if>
  </section>
</div>
""", icon("dots", I14)), gap=16)

DS_STATE = """{ name: '', file: '', result: '', confirm: null, menu: null, datasets: [
  { name: 'customer_master', fields: 'customer_id, name, pan, phone, email', records: '184,220', size: '2.1 MB', updated: '3 d ago' },
  { name: 'employee_master', fields: 'emp_id, name, aadhaar, pan, bank_account', records: '1,480', size: '38 KB', updated: '14 d ago' },
  { name: 'vendor_bank', fields: 'vendor_id, gstin, ifsc, account', records: '9,912', size: '190 KB', updated: '20 d ago' },
] }"""

DS_VALS = """
const ok = /^[a-z0-9][a-z0-9_-]{1,62}$/.test(s.name);
return {
  name: s.name, setName: (e) => set({ name: e.target.value, result: '' }), nameBad: s.name.length > 0 && !ok,
  fileLabel: s.file || 'Choose a CSV…', pickFile: (e) => set({ file: e.target.files && e.target.files[0] ? e.target.files[0].name : 'customers.csv', result: '' }),
  cantIndex: !ok || !s.file, indexLabel: s.result ? 'Indexed' : 'Index',
  index: () => set({ result: 'Indexed 12,980 of 13,004 rows across 5 columns (148 KB index). 24 rows contributed nothing. Check the delimiter.', datasets: [{ name: s.name, fields: 'header row detected', records: '12,980', size: '148 KB', updated: 'just now' }].concat(s.datasets.filter(d => d.name !== s.name)), file: '', name: '' }),
  result: !!s.result, resultText: s.result,
  datasets: s.datasets.map(d => ({ name: d.name, fields: d.fields, records: d.records, size: d.size, updated: d.updated, confirming: s.confirm === d.name, idle: s.confirm !== d.name, menuOpen: s.menu === d.name, toggleMenu: () => set({ menu: s.menu === d.name ? null : d.name }), ask: () => set({ confirm: d.name, menu: null }), cancel: () => set({ confirm: null }), confirm: () => set({ confirm: null, datasets: s.datasets.filter(x => x.name !== d.name) }) })),
  empty: s.datasets.length === 0,
};
"""

# ============================================================== 16 Rollout
RO_BODY = content(page_head("Policy rollout", "Every bundle starts on the pilot machines and widens only if the fleet's own telemetry says it is safe.", '<span class="muted" style="font-size: 12px">Updated 18 s ago · polls every 30 s</span>') + tpl("""
<sc-if value="{{msg}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="{{msgTone}}">{{msgText}}</div></sc-if>
<div style="display: grid; grid-template-columns: minmax(0, 1fr) 420px; gap: 16px; align-items: start">
  <div style="display: flex; flex-direction: column; gap: 14px">
    <section class="card" style="gap: 12px; border-color: {{activeBorder}}">
      <div style="display: flex; align-items: center; justify-content: space-between; gap: 12px">
        <div style="display: flex; flex-direction: column; gap: 2px"><h2 class="h2" style="font-size: 16px">Bundle v41 · {{ringName}} ring</h2><span class="muted" style="font-size: 12px">In this ring since {{since}} · started 2 h ago · auto-promote on</span></div>
        %s
      </div>
      <div class="notice" data-tone="{{assessTone}}">{{assessText}}</div>
      <div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px">
        <div class="tile" style="background: var(--wash)"><span class="l">On this bundle</span><span class="v display" style="font-size: 26px">{{h.on}}</span><span class="n">of {{h.devices}} in the ring · {{h.reporting}} reporting</span></div>
        <div class="tile" style="background: var(--wash)" data-attn="{{h.crashAttn}}"><span class="l">Agents that crashed</span><span class="v display" style="font-size: 26px">{{h.crashed}}</span><span class="n">{{h.crashes}} crashes in total</span></div>
        <div class="tile" style="background: var(--wash)"><span class="l">Verdict timeouts</span><span class="v display" style="font-size: 26px">{{h.timeouts}}</span><span class="n">a timeout fails open</span></div>
        <div class="tile" style="background: var(--wash)"><span class="l">Peak memory</span><span class="v display" style="font-size: 26px">{{h.mem}} MB</span><span class="n">{{h.cpu}} % CPU average</span></div>
      </div>
      <sc-if value="{{rolling}}" hint-placeholder-val="{{ true }}">
      <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap">
        <button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{promote}}" disabled="{{cantPromote}}">Promote to {{nextRing}}</button>
        <sc-if value="{{heldBack}}" hint-placeholder-val="{{ false }}"><button type="button" class="btn btn-danger" onClick="{{forcePromote}}">Promote anyway (recorded as an override)</button></sc-if>
        <button type="button" class="btn" onClick="{{askHalt}}" aria-expanded="{{halting}}">Halt this rollout…</button>
        <span class="muted" style="font-size: 12px">Rings that already received the bundle keep it.</span>
      </div>
      <sc-if value="{{halting}}" hint-placeholder-val="{{ false }}"><div style="display: flex; gap: 8px; align-items: center"><input class="input" type="text" placeholder="What did you see? e.g. agents restarting on the finance laptops" value="{{haltReason}}" onChange="{{setHaltReason}}"><button type="button" class="btn btn-danger" onClick="{{halt}}" disabled="{{haltEmpty}}">Halt</button><button type="button" class="btn" onClick="{{cancelHalt}}">Cancel</button></div></sc-if>
      </sc-if>
    </section>
    <section class="card card-flush">
      <div style="padding: 14px 16px 10px; display: flex; align-items: baseline; justify-content: space-between"><h2 class="h2">Rings</h2><span class="muted" style="font-size: 12px">The pilot ring is filled by hand from the Devices page.</span></div>
      <table>
        <thead><tr><th>Ring</th><th class="num">Devices</th><th style="width: 280px">Share of fleet</th><th>Current bundle</th></tr></thead>
        <tbody>
          <sc-for list="{{rings}}" as="r" hint-placeholder-count="5">
            <tr><td style="font-weight: 600">{{r.name}}<span class="muted" style="font-weight: 400"> · {{r.pct}} %{{r.pinned}}</span></td><td class="num mono">{{r.devices}}</td><td><div class="bar" role="img" aria-label="{{r.name}} ring {{r.share}} percent of fleet"><span style="width: {{r.share}}%; background: {{r.color}}"></span></div></td><td>%s</td></tr>
          </sc-for>
        </tbody>
      </table>
    </section>
  </div>
  <div style="display: flex; flex-direction: column; gap: 14px">
    <section class="card" style="gap: 10px; border-color: {{killBorder}}">
      <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Enforcement</h2>%s</div>
      <sc-if value="{{enfOn}}" hint-placeholder-val="{{ true }}">
        <p style="margin: 0; font-size: 12.5px; color: var(--text-2); line-height: 1.5">On. Agents in enforce mode apply verdicts. Turning this off stops blocking across the whole tenant within one heartbeat and is written to the audit log with your reason.</p>
        <div class="field"><label for="kr">Why are you disabling enforcement?</label><input id="kr" class="input" type="text" placeholder="e.g. agents blocking the payroll run" value="{{killReason}}" onChange="{{setKillReason}}"></div>
        <button type="button" class="btn btn-danger" onClick="{{disableEnf}}" disabled="{{killEmpty}}">Disable enforcement</button>
      </sc-if>
      <sc-if value="{{enfOff}}" hint-placeholder-val="{{ false }}">
        <div class="notice" data-tone="crit" style="flex-direction: column; gap: 4px"><strong>Enforcement is off.</strong><span>Reason given: “{{killReasonGiven}}”</span><span>Switched just now by samiran@acme.in</span></div>
        <button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{enableEnf}}">Turn enforcement back on</button>
      </sc-if>
    </section>
    <section class="card card-flush">
      <div style="padding: 14px 16px 10px"><h2 class="h2">History</h2></div>
      <table>
        <thead><tr><th>Bundle</th><th>Status</th><th>Reached</th><th>Started</th></tr></thead>
        <tbody>
          <sc-for list="{{history}}" as="h" hint-placeholder-count="5"><tr><td class="mono" style="font-weight: 600">v{{h.v}}</td><td><div style="display: flex; flex-direction: column; gap: 2px">%s<sc-if value="{{h.hasNote}}" hint-placeholder-val="{{ false }}"><span class="muted" style="font-size: 11px; white-space: normal">{{h.note}}</span></sc-if></div></td><td class="muted">{{h.reached}}</td><td class="muted">{{h.started}}</td></tr></sc-for>
        </tbody>
      </table>
    </section>
  </div>
</div>
""", pill("statusPill"), pill("r.bundle"), pill("enfPill"), pill("h.st")), gap=16)

RO_STATE = """{ ring: 2, status: 'rolling', halting: false, haltReason: '', enforcement: true, killReason: '', killGiven: '', msg: '', msgTone: 'good', forced: false,
  history: [{ v: 40, status: 'complete', reached: 'every ring', started: '3 d ago', note: '' }, { v: 39, status: 'complete', reached: 'every ring', started: '6 d ago', note: '' }, { v: 38, status: 'halted', reached: 'early', started: '12 d ago', note: 'agents restarting on IN-DT-* after the archive rule' }, { v: 37, status: 'complete', reached: 'every ring', started: '20 d ago', note: '' }] }"""

RO_VALS = """
const RINGS = [{ name: 'internal', pct: 0, devices: 2, color: 'var(--r4)' }, { name: 'canary', pct: 1, devices: 7, color: 'var(--r4)' }, { name: 'early', pct: 10, devices: 35, color: 'var(--r3)' }, { name: 'broad', pct: 50, devices: 100, color: 'var(--r2)' }, { name: 'general', pct: 100, devices: 142, color: 'var(--r1)' }];
const cur = RINGS[s.ring];
const health = { on: cur.devices - (s.ring >= 3 ? 3 : 0), devices: cur.devices, reporting: cur.devices - (s.ring >= 3 ? 5 : 0), crashed: s.ring === 2 ? 2 : 0, crashes: s.ring === 2 ? 3 : 0, timeouts: s.ring === 2 ? 14 : 2, mem: 96 + s.ring * 4, cpu: 1.2 };
const held = s.status === 'rolling' && health.crashed > 0 && !s.forced;
const soaked = true;
const done = s.ring >= RINGS.length - 1 || s.status !== 'rolling';
return {
  msg: !!s.msg, msgTone: s.msgTone, msgText: s.msg,
  ringName: cur.name, since: s.ring === 2 ? '40 min ago' : 'just now', activeBorder: s.status === 'halted' ? 'var(--crit-border)' : 'var(--accent-border)',
  statusPill: s.status === 'rolling' ? T('info', 'Rolling') : s.status === 'halted' ? T('crit', 'Halted') : T('good', 'Complete'),
  assessTone: s.status === 'halted' ? 'crit' : held ? 'warn' : soaked ? 'good' : 'info',
  assessText: s.status === 'halted' ? 'Halted: ' + s.haltReason : held ? 'Held back: 2 agents crashed in this ring since the bundle arrived. Promoting anyway is recorded as an override in the audit log.' : done ? 'Complete: every ring holds v41.' : 'Ready to widen: soaked 40 min, no crashes, verdict timeouts within budget.',
  h: Object.assign({}, health, { crashAttn: health.crashed > 0 ? 'crit' : '' }),
  rolling: s.status === 'rolling' && s.ring < RINGS.length - 1, nextRing: s.ring < RINGS.length - 1 ? RINGS[s.ring + 1].name : '—', cantPromote: held, heldBack: held,
  promote: () => set({ ring: s.ring + 1, forced: false, status: s.ring + 1 >= RINGS.length - 1 ? 'complete' : 'rolling', msg: 'Promoted v41 to the ' + RINGS[s.ring + 1].name + ' ring.', msgTone: 'good' }),
  forcePromote: () => set({ ring: s.ring + 1, forced: true, msg: 'Promoted v41 to the ' + RINGS[s.ring + 1].name + ' ring with an override. Recorded in the audit log.', msgTone: 'warn' }),
  askHalt: () => set({ halting: !s.halting }), halting: s.halting, haltReason: s.haltReason, setHaltReason: (e) => set({ haltReason: e.target.value }), haltEmpty: !s.haltReason.trim(), cancelHalt: () => set({ halting: false, haltReason: '' }),
  halt: () => set({ status: 'halted', halting: false, msg: 'Rollout of v41 halted at the ' + cur.name + ' ring. Rings that already hold it keep it.', msgTone: 'crit', history: [{ v: 41, status: 'halted', reached: cur.name, started: '2 h ago', note: s.haltReason }].concat(s.history) }),
  rings: RINGS.map((r, i) => ({ name: r.name, pct: r.pct, devices: r.devices, share: Math.max(1, r.pct), color: r.color, pinned: i === 1 ? ' · 7 pinned' : '', bundle: (i <= s.ring && s.status !== 'halted') || (s.status === 'halted' && i < s.ring) || (s.status === 'halted' && i === s.ring) ? T('good', 'v41 delivered') : i <= s.ring ? T('good', 'v41 delivered') : T('neutral', 'v40 · waiting') })),
  enfOn: s.enforcement, enfOff: !s.enforcement, enfPill: s.enforcement ? T('good', 'On') : T('crit', 'Off'), killBorder: s.enforcement ? 'var(--border)' : 'var(--crit-border)',
  killReason: s.killReason, setKillReason: (e) => set({ killReason: e.target.value }), killEmpty: !s.killReason.trim(), killReasonGiven: s.killGiven,
  disableEnf: () => set({ enforcement: false, killGiven: s.killReason.trim(), killReason: '', msg: 'Enforcement disabled tenant-wide. Agents stop blocking within one heartbeat.', msgTone: 'crit' }),
  enableEnf: () => set({ enforcement: true, msg: 'Enforcement re-enabled. Agents in enforce mode apply verdicts again.', msgTone: 'good' }),
  history: s.history.map(h => ({ v: h.v, st: h.status === 'complete' ? T('good', 'Complete') : h.status === 'halted' ? T('crit', 'Halted') : T('info', 'Rolling'), reached: h.reached, started: h.started, note: h.note, hasNote: !!h.note })),
};
"""


def build():
    both("Enrollment", "Enrollment tokens", "Enrollment", 900, ENR_BODY, ENR_STATE, ENR_VALS)
    both("Software", "Software inventory", "Software", 900, SW_BODY, SW_STATE, SW_VALS)
    both("Bundles", "Policy bundles", "Bundles", 980, BUN_BODY, BUN_STATE, BUN_VALS)
    both("Datasets", "Exact data matching", "Datasets", 900, DS_BODY, DS_STATE, DS_VALS)
    both("Rollout", "Policy rollout", "Rollout", 1000, RO_BODY, RO_STATE, RO_VALS)
