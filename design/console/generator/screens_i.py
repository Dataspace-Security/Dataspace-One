from common import *

# ============================================================== 38 Workspaces · switcher menu + multi-tenant overview
WS_BODY = tpl("""
<div style="box-sizing: border-box; height: 100%; display: flex; flex-direction: column; overflow: hidden">
  <div style="box-sizing: border-box; height: 56px; padding: 0 32px; display: flex; align-items: center; gap: 12px; border-bottom: 1px solid var(--hairline); background: var(--bg); flex-shrink: 0; position: relative">
    <span aria-hidden="true" style="width: 30px; height: 30px; border-radius: 9px; background: {{accent}}; display: inline-flex; align-items: center; justify-content: center; color: var(--on-accent)">%s</span>
    <span class="display" style="font-size: 15px; font-weight: 600">Dataspace DLP</span>
    <div style="position: relative">
      <button type="button" class="btn" style="height: 34px; gap: 8px; padding: 0 10px 0 8px; font-weight: 600" aria-expanded="{{menuOpen}}" onClick="{{toggleMenu}}"><span aria-hidden="true" style="width: 20px; height: 20px; border-radius: 6px; background: var(--r3); color: var(--r3-ink); display: inline-flex; align-items: center; justify-content: center; font-size: 10px; font-weight: 700">{{curInitials}}</span>{{curName}}<span class="mono" style="font-size: 10.5px; font-weight: 500; color: var(--text-3)">{{curMeta}}</span>%s</button>
      <sc-if value="{{menuOpen}}" hint-placeholder-val="{{ true }}">
        <div class="menu" style="left: 0; right: auto; top: 40px; width: 360px; padding: 8px">
          <label style="display: flex; align-items: center; gap: 8px; height: 34px; padding: 0 10px; border-radius: 8px; background: var(--rail); border: 1px solid var(--border-strong); margin-bottom: 6px">%s<input type="search" placeholder="Find a workspace" value="{{q}}" onChange="{{setQ}}" style="flex-grow: 1; border: 0; outline: 0; background: transparent; font-size: 13px; min-width: 0"></label>
          <sc-for list="{{menuRows}}" as="w" hint-placeholder-count="5">
            <button type="button" onClick="{{w.pick}}" aria-current="{{w.cur}}" style="display: grid; grid-template-columns: 24px 1fr auto; gap: 10px; align-items: center; padding: 8px 10px">
              <span aria-hidden="true" style="width: 24px; height: 24px; border-radius: 6px; background: {{w.bg}}; color: {{w.fg}}; display: inline-flex; align-items: center; justify-content: center; font-size: 10px; font-weight: 700">{{w.initials}}</span>
              <span style="display: flex; flex-direction: column; line-height: 1.25; min-width: 0"><span style="font-weight: 600; font-size: 13px">{{w.name}}</span><span class="muted" style="font-size: 11.5px">{{w.plan}} · {{w.region}} · you are {{w.role}}</span></span>
              <span style="display: inline-flex; align-items: center; gap: 6px"><sc-if value="{{w.hasOpen}}" hint-placeholder-val="{{ false }}"><span class="mono" style="font-size: 11px; padding: 1px 7px; border-radius: 999px; background: var(--crit-soft); color: var(--crit-text)">{{w.open}}</span></sc-if><sc-if value="{{w.cur}}" hint-placeholder-val="{{ false }}"><span style="color: var(--accent-text); display: inline-flex">%s</span></sc-if></span>
            </button>
          </sc-for>
          <hr>
          <a href="Signup.dc.html" class="btn" style="height: 36px; justify-content: flex-start; gap: 8px; border: 0">%s Create a workspace</a>
          <button type="button" onClick="{{closeMenu}}">Manage all workspaces</button>
        </div>
      </sc-if>
    </div>
    <span style="flex-grow: 1"></span>
    <button type="button" class="btn btn-sm btn-icon" onClick="{{toggleTheme}}" aria-label="{{themeLabel}}" title="{{themeLabel}}"><sc-if value="{{isDark}}" hint-placeholder-val="{{ true }}">%s</sc-if><sc-if value="{{isLight}}" hint-placeholder-val="{{ false }}">%s</sc-if></button>
    <a href="Main.dc.html" class="btn" style="height: 34px">Sign out</a>
  </div>
  <div style="box-sizing: border-box; padding: 28px 32px; display: flex; flex-direction: column; gap: 18px; flex-grow: 1; overflow: hidden; min-height: 0">
    <div style="display: flex; align-items: flex-end; justify-content: space-between; gap: 24px">
      <div style="display: flex; flex-direction: column; gap: 6px"><h1 class="h1 display">All workspaces</h1><p class="sub">Every tenant you belong to, one row each. For partners and MSPs this is the home page; everyone else lands on Overview and reaches this from the switcher.</p></div>
      <div style="display: flex; gap: 8px; align-items: center"><a href="Signup.dc.html" class="btn btn-primary" style="background: {{accent}}">%s Create a workspace</a></div>
    </div>
    <sc-if value="{{msg}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">{{msgText}}</div></sc-if>
    <div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px">
      %s%s%s%s
    </div>
    <section class="card card-flush" style="flex-grow: 1; min-height: 0; display: flex; flex-direction: column">
      <div style="padding: 12px 16px; display: flex; align-items: center; gap: 10px; border-bottom: 1px solid var(--border)">
        <div role="tablist" class="seg" aria-label="Filter"><sc-for list="{{tabs}}" as="t" hint-placeholder-count="3"><button type="button" role="tab" aria-selected="{{t.on}}" onClick="{{t.pick}}">{{t.label}} <span class="mono muted" style="font-size: 11px">{{t.n}}</span></button></sc-for></div>
        <span style="flex-grow: 1"></span>
        <span class="muted" style="font-size: 12px">Counts refresh every 60 s · {{total}} devices across {{nWs}} workspaces</span>
      </div>
      <div style="overflow: auto; min-height: 0">
        <table><thead><tr><th>Workspace</th><th>Plan · seats</th><th>Region</th><th>Open incidents</th><th>Fleet</th><th>Enforcement</th><th>Your role</th><th></th></tr></thead><tbody>
          <sc-for list="{{rows}}" as="w" hint-placeholder-count="6">
            <tr aria-selected="{{w.cur}}">
              <td><div style="display: flex; align-items: center; gap: 10px"><span aria-hidden="true" style="width: 28px; height: 28px; border-radius: 7px; background: {{w.bg}}; color: {{w.fg}}; display: inline-flex; align-items: center; justify-content: center; font-size: 10px; font-weight: 700">{{w.initials}}</span><span style="display: flex; flex-direction: column; line-height: 1.25"><span style="font-weight: 600">{{w.name}}</span><span class="mono muted" style="font-size: 12px">{{w.slug}}.dataspace.app</span></span></div></td>
              <td><span style="display: flex; flex-direction: column; gap: 4px; min-width: 150px"><span style="font-size: 12.5px">{{w.plan}} · <span class="mono">{{w.used}}/{{w.seats}}</span></span><span class="bar" style="height: 5px"><span style="width: {{w.pct}}%; background: {{w.barColor}}"></span></span></span></td>
              <td class="mono muted" style="font-size: 12px">{{w.region}}</td>
              <td>%s</td>
              <td><span style="font-size: 12.5px">{{w.reporting}}<span class="muted"> / {{w.used}} reporting</span></span></td>
              <td>%s</td>
              <td class="muted">{{w.role}}</td>
              <td style="text-align: right"><a href="Dashboard.dc.html" class="btn btn-sm" onClick="{{w.pick}}">{{w.openLabel}}</a></td>
            </tr>
          </sc-for>
        </tbody></table>
      </div>
    </section>
  </div>
</div>
""", icon("shield-check", 'width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"'), icon("chev", CHEV), icon("search", 'width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"'), icon("check", I14), icon("plus", I14), icon("sun", I14), icon("moon", I14), icon("plus", I14),
   tile("Workspaces", "{{nWs}}", "{{nOwner}} as owner"), tile("Open incidents, all", "{{openAll}}", "{{overdueAll}} overdue", "crit"), tile("Devices, all", "{{total}}", "{{notReporting}} not reporting"), tile("Seats near cap", "{{nearCap}}", "within 10 of the plan limit", "warn"),
   pill("w.inc"), pill("w.enf"))

WS_STATE = """{ cur: 'acme', menu: true, q: '', tab: 'all', msg: '', ws: [
  { id: 'acme', name: 'Acme India', slug: 'acme', plan: 'Team', seats: 150, used: 142, reporting: 131, region: 'ap-south-1', open: 12, overdue: 2, enf: 'monitor', role: 'owner', hue: 3 },
  { id: 'acme-eu', name: 'Acme Europe', slug: 'acme-eu', plan: 'Team', seats: 80, used: 61, reporting: 60, region: 'eu-central-1', open: 3, overdue: 0, enf: 'enforce', role: 'admin', hue: 4 },
  { id: 'nimbus', name: 'Nimbus Finserv', slug: 'nimbus', plan: 'Enterprise', seats: 1200, used: 1134, reporting: 1097, region: 'ap-south-1', open: 41, overdue: 6, enf: 'enforce', role: 'owner', hue: 2 },
  { id: 'kaveri', name: 'Kaveri Hospitals', slug: 'kaveri', plan: 'Starter', seats: 50, used: 49, reporting: 47, region: 'ap-south-1', open: 7, overdue: 1, enf: 'monitor', role: 'analyst', hue: 1 },
  { id: 'lab', name: 'DLP Lab (sandbox)', slug: 'lab', plan: 'Trial', seats: 25, used: 4, reporting: 4, region: 'ap-south-1', open: 0, overdue: 0, enf: 'off', role: 'owner', hue: 2 },
] }"""
WS_VALS = """
const ini = (n) => n.split(/[\\s(]+/).filter(Boolean).map(w => w[0]).join('').slice(0, 2).toUpperCase();
const col = (h) => ({ bg: 'var(--r' + h + ')', fg: 'var(--r' + h + '-ink)' });
const cur = s.ws.find(w => w.id === s.cur);
const q = s.q.toLowerCase();
const TABS = [['all', 'All'], ['owner', 'I own'], ['attention', 'Needs attention']];
const attention = (w) => w.overdue > 0 || w.seats - w.used <= 10 || w.used - w.reporting > 10;
const inTab = (w) => s.tab === 'all' || (s.tab === 'owner' ? w.role === 'owner' : attention(w));
const row = (w) => Object.assign({}, w, col(w.hue), { initials: ini(w.name), cur: w.id === s.cur, pct: Math.round(100 * w.used / w.seats), barColor: w.seats - w.used <= 10 ? 'var(--warn)' : 'var(--accent)', hasOpen: w.open > 0,
  inc: w.open === 0 ? T('neutral', 'None') : w.overdue ? T('crit', w.open + ' · ' + w.overdue + ' overdue') : T('info', String(w.open)),
  enf: w.enf === 'enforce' ? T('good', 'Enforce') : w.enf === 'monitor' ? T('warn', 'Monitor') : T('neutral', 'Off'),
  openLabel: w.id === s.cur ? 'Current' : 'Open', pick: () => set({ cur: w.id, menu: false, msg: 'Switched to ' + w.name + '. Every page now shows that workspace.' }) });
return {
  menuOpen: s.menu, toggleMenu: () => set({ menu: !s.menu }), closeMenu: () => set({ menu: false }), q: s.q, setQ: (e) => set({ q: e.target.value }),
  curName: cur.name, curInitials: ini(cur.name), curMeta: cur.plan + ' · ' + cur.used + '/' + cur.seats,
  menuRows: s.ws.filter(w => !q || w.name.toLowerCase().includes(q)).map(row),
  msg: !!s.msg, msgText: s.msg,
  nWs: s.ws.length, nOwner: s.ws.filter(w => w.role === 'owner').length, openAll: s.ws.reduce((a, w) => a + w.open, 0), overdueAll: s.ws.reduce((a, w) => a + w.overdue, 0), total: s.ws.reduce((a, w) => a + w.used, 0).toLocaleString('en-IN'), notReporting: s.ws.reduce((a, w) => a + (w.used - w.reporting), 0), nearCap: s.ws.filter(w => w.seats - w.used <= 10).length,
  tabs: TABS.map(([k, label]) => ({ label, on: s.tab === k, n: s.ws.filter(w => k === 'all' || (k === 'owner' ? w.role === 'owner' : attention(w))).length, pick: () => set({ tab: k }) })),
  rows: s.ws.filter(inTab).map(row),
};
"""

# ============================================================== 39 Usage and quotas
USE_BODY = content(page_head("Usage & quotas", "What this workspace consumes against what the plan allows. Nothing here is billed by the event; seats are the only meter. Quotas exist to keep one tenant from slowing another.", '<div class="seg" role="tablist" aria-label="Range"><button type="button" role="tab" aria-selected="{{r7}}" onClick="{{go7}}">7 d</button><button type="button" role="tab" aria-selected="{{r30}}" onClick="{{go30}}">30 d</button><button type="button" role="tab" aria-selected="{{r90}}" onClick="{{go90}}">90 d</button></div><button type="button" class="btn" onClick="{{export}}">%s Usage report</button>' % icon("download", I14)) + tpl("""
<sc-if value="{{msg}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">{{msgText}}</div></sc-if>
<div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px">
  <sc-for list="{{meters}}" as="m" hint-placeholder-count="4">
    <div class="tile" data-attn="{{m.attn}}" style="gap: 8px">
      <div style="display: flex; justify-content: space-between; align-items: baseline"><span class="l">{{m.label}}</span><span class="mono muted" style="font-size: 11.5px">{{m.pct}}%</span></div>
      <span class="v display" style="font-size: 26px">{{m.used}}<span style="font-size: 12px; color: var(--text-3)"> / {{m.limit}}</span></span>
      <div class="bar" style="height: 6px"><span style="width: {{m.pct}}%; background: {{m.color}}"></span></div>
      <span class="n">{{m.note}}</span>
    </div>
  </sc-for>
</div>
<div style="display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr); gap: 16px; flex-grow: 1; min-height: 0">
  <section class="card" style="gap: 12px; min-height: 0">
    <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Events ingested per day</h2><span class="muted" style="font-size: 12px">{{rangeLabel}} · peak {{peak}} · detector counts only, no contents</span></div>
    <div style="display: grid; grid-template-columns: 44px 1fr; gap: 8px; flex-grow: 1; min-height: 180px">
      <div style="display: flex; flex-direction: column; justify-content: space-between; font-size: 11px; color: var(--text-3); text-align: right; padding-bottom: 18px"><span>{{yTop}}</span><span>{{yMid}}</span><span>0</span></div>
      <div style="position: relative; display: flex; align-items: flex-end; gap: {{gap}}px; border-left: 1px solid var(--border); border-bottom: 1px solid var(--border); padding: 0 4px; height: 100%">
        <div aria-hidden="true" style="position: absolute; left: 0; right: 0; top: 50%; border-top: 1px dashed var(--border)"></div>
        <sc-for list="{{bars}}" as="b" hint-placeholder-count="14"><div title="{{b.title}}" style="flex: 1; display: flex; flex-direction: column; justify-content: flex-end; height: calc(100% - 18px); gap: 1px"><span style="height: {{b.blockPct}}%; background: var(--crit); border-radius: 2px 2px 0 0; min-height: {{b.blockMin}}px"></span><span style="height: {{b.restPct}}%; background: var(--accent); opacity: 0.75; border-radius: {{b.radius}}"></span></div></sc-for>
      </div>
    </div>
    <div style="display: flex; gap: 16px; font-size: 12px; color: var(--text-3)"><span style="display: inline-flex; align-items: center; gap: 6px"><span class="dot" style="background: var(--accent)"></span>All events</span><span style="display: inline-flex; align-items: center; gap: 6px"><span class="dot" style="background: var(--crit)"></span>Would block</span><span style="margin-left: auto">Totals: {{sumAll}} events · {{sumBlock}} would block</span></div>
  </section>
  <div style="display: flex; flex-direction: column; gap: 16px; min-height: 0; overflow: auto">
    <section class="card" style="gap: 10px">
      <h2 class="h2">By channel</h2>
      <sc-for list="{{channels}}" as="c" hint-placeholder-count="6"><div style="display: grid; grid-template-columns: 110px 1fr 56px; gap: 10px; align-items: center; font-size: 12.5px"><span>{{c.name}}</span><div class="bar" style="height: 8px"><span style="width: {{c.pct}}%; background: var(--r{{c.step}})"></span></div><span class="mono muted" style="text-align: right; font-size: 12px">{{c.n}}</span></div></sc-for>
    </section>
    <section class="card" style="gap: 10px">
      <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Quotas</h2><span class="muted" style="font-size: 12px">per workspace</span></div>
      <table style="font-size: 12.5px"><thead><tr><th style="padding: 6px 8px">Limit</th><th style="padding: 6px 8px">Plan</th><th style="padding: 6px 8px">Peak</th><th style="padding: 6px 8px"></th></tr></thead><tbody>
        <sc-for list="{{quotas}}" as="qt" hint-placeholder-count="6"><tr><td style="padding: 7px 8px; white-space: normal">{{qt.name}}</td><td class="mono" style="padding: 7px 8px">{{qt.limit}}</td><td class="mono" style="padding: 7px 8px">{{qt.peak}}</td><td style="padding: 7px 8px">%s</td></tr></sc-for>
      </tbody></table>
      <span class="muted" style="font-size: 12px">Hitting a quota never drops an event. Agents buffer locally and the console shows a backlog badge on Devices until it drains.</span>
      <a href="Billing.dc.html" style="font-size: 12.5px; font-weight: 600">Raise limits on Billing & plan →</a>
    </section>
  </div>
</div>
""", pill("qt.state")), gap=14)

USE_STATE = "{ range: 30, msg: '' }"
USE_VALS = """
const N = s.range;
const seed = (i) => Math.abs(Math.sin(i * 12.9898 + N) * 43758.5453) % 1;
const days = Array.from({ length: N }, (_, i) => { const base = 1100 + Math.round(seed(i) * 700) + (i % 7 >= 5 ? -600 : 0); const all = Math.max(120, base); return { all, block: Math.round(all * (0.03 + seed(i + 99) * 0.03)) }; });
const peak = Math.max(...days.map(d => d.all));
const yTop = Math.ceil(peak / 500) * 500;
const fmt = (n) => n >= 1000 ? (n / 1000).toFixed(n >= 10000 ? 0 : 1) + 'k' : String(n);
const sumAll = days.reduce((a, d) => a + d.all, 0), sumBlock = days.reduce((a, d) => a + d.block, 0);
const label = (i) => { const d = new Date(2026, 9, 1); d.setDate(d.getDate() - (N - 1 - i)); return d.toLocaleDateString('en-IN', { day: 'numeric', month: 'short' }); };
const CH = [['Browser upload', 14120, 4], ['AI prompt', 9110, 4], ['Clipboard', 6940, 3], ['USB', 4210, 3], ['Email attach', 2380, 2], ['Print', 1460, 1]];
const chMax = CH[0][1];
const meter = (label, used, limit, note, unit) => { const pct = Math.round(100 * used / limit); return { label, used: unit === 'k' ? fmt(used) : used.toLocaleString('en-IN'), limit: unit === 'k' ? fmt(limit) : limit.toLocaleString('en-IN'), pct, note, color: pct >= 95 ? 'var(--crit)' : pct >= 80 ? 'var(--warn)' : 'var(--accent)', attn: pct >= 95 ? 'crit' : pct >= 80 ? 'warn' : '' }; };
return {
  msg: !!s.msg, msgText: s.msg, export: () => set({ msg: 'usage-' + N + 'd.csv is downloading. Finance gets the same file monthly.' }),
  r7: N === 7, r30: N === 30, r90: N === 90, go7: () => set({ range: 7 }), go30: () => set({ range: 30 }), go90: () => set({ range: 90 }),
  rangeLabel: 'Last ' + N + ' days', peak: fmt(peak), yTop: fmt(yTop), yMid: fmt(yTop / 2), gap: N > 60 ? 1 : N > 14 ? 2 : 6,
  bars: days.map((d, i) => ({ title: label(i) + ': ' + d.all.toLocaleString('en-IN') + ' events, ' + d.block + ' would block', blockPct: Math.round(100 * d.block / yTop), blockMin: d.block ? 2 : 0, restPct: Math.round(100 * (d.all - d.block) / yTop), radius: d.block ? '0' : '2px 2px 0 0' })),
  sumAll: sumAll.toLocaleString('en-IN'), sumBlock: sumBlock.toLocaleString('en-IN'),
  meters: [meter('Device seats', 142, 150, '8 left · enrollment pauses 7 days past cap'), meter('Retention used', 312, 365, 'days of events kept · oldest 11 Oct 2025'), meter('EDM fingerprints', 2100000, 5000000, '3 of 10 datasets', 'k'), meter('API requests / min, peak', 184, 600, 'no 429s in ' + N + ' days')],
  channels: CH.map(([name, n, step]) => ({ name, n: fmt(n), pct: Math.round(100 * n / chMax), step })),
  quotas: [
    { name: 'Events per device per hour', limit: '2,000', peak: '1,312', state: T('good', 'OK') }, { name: 'Evidence bytes per event', limit: '64 KB', peak: '61 KB', state: T('warn', 'Near') },
    { name: 'Concurrent event cursors', limit: '10', peak: '3', state: T('good', 'OK') }, { name: 'Webhook deliveries per minute', limit: '300', peak: '48', state: T('good', 'OK') },
    { name: 'Policy bundle size', limit: '4 MB', peak: '1.1 MB', state: T('good', 'OK') }, { name: 'Members', limit: '50', peak: '9', state: T('good', 'OK') },
  ],
};
"""

# ============================================================== 40 Notifications · personal preferences + workspace routing
NOTIF_BODY = content(page_head("Notifications", "What reaches you, where, and how often. Personal preferences on the left apply to your account only. Workspace routing on the right is for owners and admins and reaches everyone on a channel.", '<button type="button" class="btn" onClick="{{sendTest}}">%s Send me a test</button>' % icon("mail", I14)) + tpl("""
<sc-if value="{{msg}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="{{msgTone}}">{{msgText}}</div></sc-if>
<div style="display: grid; grid-template-columns: minmax(0, 1.25fr) minmax(0, 1fr); gap: 16px; flex-grow: 1; min-height: 0; align-items: start">
  <div style="display: flex; flex-direction: column; gap: 16px; min-height: 0; overflow: auto">
    <section class="card card-flush">
      <div style="padding: 14px 16px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--border)"><h2 class="h2">Your preferences</h2><span class="muted" style="font-size: 12px">samiran@acme.in · Acme India</span></div>
      <table><thead><tr><th>Event</th><th style="text-align: center">Email</th><th style="text-align: center">Push</th><th style="text-align: center">Slack DM</th><th>Timing</th></tr></thead><tbody>
        <sc-for list="{{prefs}}" as="p" hint-placeholder-count="8">
          <tr><td><span style="display: flex; flex-direction: column; line-height: 1.3"><span style="font-weight: 600">{{p.name}}</span><span class="muted" style="font-size: 12px; white-space: normal">{{p.note}}</span></span></td>
            <td style="text-align: center">%s</td><td style="text-align: center">%s</td><td style="text-align: center">%s</td>
            <td><select class="input" style="height: 32px; width: 130px; font-size: 12.5px" value="{{p.timing}}" onChange="{{p.setTiming}}" aria-label="Timing" disabled="{{p.timingLocked}}"><option value="instant">Instantly</option><option value="hourly">Hourly digest</option><option value="daily">Daily digest</option></select></td></tr>
        </sc-for>
      </tbody></table>
    </section>
    <section class="card" style="gap: 12px">
      <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Quiet hours</h2>%s</div>
      <sc-if value="{{quiet}}" hint-placeholder-val="{{ true }}">
        <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 10px">
          <div class="field"><label for="q-from">From</label><input id="q-from" class="input" type="time" value="{{qFrom}}" onChange="{{setQFrom}}"></div>
          <div class="field"><label for="q-to">Until</label><input id="q-to" class="input" type="time" value="{{qTo}}" onChange="{{setQTo}}"></div>
          <div class="field"><label for="q-tz">Time zone</label><select id="q-tz" class="input" value="Asia/Kolkata" onChange="{{noop}}"><option value="Asia/Kolkata">Asia/Kolkata (IST)</option><option value="Europe/Berlin">Europe/Berlin</option><option value="UTC">UTC</option></select></div>
        </div>
        <label style="display: flex; align-items: center; gap: 10px; font-size: 13px">%s<span>Still wake me for <strong>critical</strong> incidents and enforcement changes</span></label>
        <span class="muted" style="font-size: 12px">During quiet hours everything else waits and arrives as one digest at {{qTo}}. Digests never include file names or match contents, only counts and links.</span>
      </sc-if>
    </section>
    <section class="card" style="gap: 10px">
      <h2 class="h2">Where to reach you</h2>
      <div class="kv"><dt>Email</dt><dd>samiran@acme.in · verified</dd></div>
      <div class="kv"><dt>Push</dt><dd>{{pushLabel}}</dd></div>
      <div class="kv"><dt>Slack DM</dt><dd>{{slackLabel}}</dd></div>
      <div style="display: flex; gap: 8px"><button type="button" class="btn btn-sm" onClick="{{linkSlack}}">{{slackBtn}}</button><button type="button" class="btn btn-sm" onClick="{{pairPhone}}">{{pushBtn}}</button></div>
    </section>
  </div>
  <div style="display: flex; flex-direction: column; gap: 16px; min-height: 0; overflow: auto">
    <section class="card card-flush">
      <div style="padding: 14px 16px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--border)"><h2 class="h2">Workspace routing</h2><span class="pill" style="background: var(--neutral-soft); color: var(--text-2)">owners and admins</span></div>
      <sc-for list="{{routes}}" as="r" hint-placeholder-count="4">
        <div style="padding: 12px 16px; border-bottom: 1px solid var(--track); display: grid; grid-template-columns: 1fr auto; gap: 4px 12px; align-items: center">
          <span style="display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 600">{{r.icon}} {{r.dest}}</span>%s
          <span class="muted" style="font-size: 12px; grid-column: 1 / -1; white-space: normal">{{r.events}}</span>
          <div style="display: flex; gap: 6px; grid-column: 1 / -1"><button type="button" class="btn btn-sm" onClick="{{r.test}}">Test</button><button type="button" class="btn btn-sm" onClick="{{r.toggle}}">{{r.toggleLabel}}</button><a href="Developers.dc.html" class="btn btn-sm">Edit events</a></div>
        </div>
      </sc-for>
      <div style="padding: 12px 16px; display: flex; flex-direction: column; gap: 8px">
        <sc-if value="{{adding}}" hint-placeholder-val="{{ false }}">
          <div style="display: grid; grid-template-columns: 130px 1fr; gap: 8px"><select class="input" style="height: 36px" value="{{newKind}}" onChange="{{setNewKind}}"><option value="slack">Slack channel</option><option value="teams">Teams channel</option><option value="email">Email list</option><option value="pager">PagerDuty</option></select><input class="input" type="text" style="height: 36px" value="{{newDest}}" onChange="{{setNewDest}}" placeholder="{{newPlaceholder}}"></div>
          <div style="display: flex; gap: 8px"><button type="button" class="btn btn-sm btn-primary" style="background: {{accent}}" onClick="{{addRoute}}" disabled="{{addBlocked}}">Add route</button><button type="button" class="btn btn-sm" onClick="{{cancelAdd}}">Cancel</button></div>
        </sc-if>
        <sc-if value="{{notAdding}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-sm" style="align-self: flex-start" onClick="{{startAdd}}">%s Add a route</button></sc-if>
      </div>
    </section>
    <section class="card" style="gap: 8px; background: var(--wash); border-color: var(--hairline)">
      <span class="eyebrow">What a notification contains</span>
      <ul style="margin: 0; padding-left: 18px; font-size: 13px; color: var(--text-2); line-height: 1.6"><li>Who, which device, which channel, the risk band and a link into the console.</li><li>Never the file name, the matched values or evidence. Those stay behind sign-in.</li><li>Incidents assigned to you always notify you, whatever the row above says. The only exception is quiet hours without the critical override.</li></ul>
    </section>
  </div>
</div>
""", switch("p.email", "p.toggleEmail", "Email"), switch("p.push", "p.togglePush", "Push"), switch("p.slack", "p.toggleSlack", "Slack DM"), switch("quiet", "toggleQuiet", "Quiet hours"), switch("critOverride", "toggleCrit", "Critical override"), pill("r.status"), icon("plus", I14)), gap=14)

NOTIF_STATE = """{ msg: '', msgTone: 'good', quiet: true, qFrom: '22:00', qTo: '07:30', critOverride: true, slackLinked: true, pushPaired: false, adding: false, newKind: 'slack', newDest: '',
  prefs: [
    { id: 'assigned', name: 'Incident assigned to me', note: 'Always on. You can only change where.', email: true, push: true, slack: true, timing: 'instant', locked: true },
    { id: 'critical', name: 'Critical incident opened', note: 'Risk 80 or above, any owner', email: true, push: true, slack: true, timing: 'instant' },
    { id: 'high', name: 'High incident opened', note: 'Risk 60 to 79', email: false, push: false, slack: true, timing: 'hourly' },
    { id: 'approval', name: 'Approval requested', note: 'An employee asked to proceed', email: true, push: false, slack: true, timing: 'instant' },
    { id: 'overdue', name: 'Incident past SLA', note: 'Open longer than the policy allows', email: true, push: false, slack: false, timing: 'daily' },
    { id: 'rollout', name: 'Rollout held or halted', note: 'A ring failed its gate', email: true, push: true, slack: true, timing: 'instant' },
    { id: 'enforcement', name: 'Enforcement turned off', note: 'The tenant-wide kill switch', email: true, push: true, slack: true, timing: 'instant' },
    { id: 'digest', name: 'Weekly summary', note: 'Monday 08:00, counts and trends', email: true, push: false, slack: false, timing: 'daily' },
  ],
  routes: [
    { id: 1, kind: 'slack', dest: '#sec-dlp', events: 'incident.created (high+), rollout.halted, enforcement.disabled', on: true, failing: false },
    { id: 2, kind: 'pager', dest: 'PagerDuty · DLP on-call', events: 'incident.created (critical), enforcement.disabled', on: true, failing: false },
    { id: 3, kind: 'email', dest: 'dpo@acme.in', events: 'Weekly summary, incident past SLA', on: true, failing: false },
    { id: 4, kind: 'teams', dest: 'Teams · Security Ops', events: 'incident.created (high+)', on: false, failing: true },
  ] }"""
NOTIF_VALS = """
const upd = (id, patch) => s.prefs.map(p => p.id === id ? Object.assign({}, p, patch) : p);
const rupd = (id, patch) => s.routes.map(r => r.id === id ? Object.assign({}, r, patch) : r);
const ICON = { slack: '#', teams: 'T', email: '@', pager: '!' };
const PH = { slack: '#channel-name', teams: 'Team › Channel', email: 'list@acme.in', pager: 'Service name' };
return {
  msg: !!s.msg, msgTone: s.msgTone, msgText: s.msg,
  sendTest: () => set({ msg: 'Test sent by email' + (s.slackLinked ? ' and Slack DM' : '') + (s.pushPaired ? ' and push' : '') + '. Arrives within a minute.', msgTone: 'good' }),
  prefs: s.prefs.map(p => ({ name: p.name, note: p.note, email: p.email, push: p.push, slack: p.slack, timing: p.timing, timingLocked: !!p.locked,
    toggleEmail: () => p.locked && p.email && !p.push && !p.slack ? set({ msg: 'Assigned incidents need at least one channel.', msgTone: 'warn' }) : set({ prefs: upd(p.id, { email: !p.email }) }),
    togglePush: () => !s.pushPaired ? set({ msg: 'Pair a phone first. Push stays off until then.', msgTone: 'warn' }) : set({ prefs: upd(p.id, { push: !p.push }) }),
    toggleSlack: () => !s.slackLinked ? set({ msg: 'Link Slack first.', msgTone: 'warn' }) : set({ prefs: upd(p.id, { slack: !p.slack }) }),
    setTiming: (e) => set({ prefs: upd(p.id, { timing: e.target.value }) }) })),
  quiet: s.quiet, toggleQuiet: () => set({ quiet: !s.quiet }), qFrom: s.qFrom, qTo: s.qTo, setQFrom: (e) => set({ qFrom: e.target.value }), setQTo: (e) => set({ qTo: e.target.value }), critOverride: s.critOverride, toggleCrit: () => set({ critOverride: !s.critOverride }), noop: () => set({}),
  pushLabel: s.pushPaired ? 'Pixel 9 · paired' : 'No phone paired', slackLabel: s.slackLinked ? '@samiran in acme.slack.com' : 'Not linked',
  slackBtn: s.slackLinked ? 'Unlink Slack' : 'Link Slack', pushBtn: s.pushPaired ? 'Unpair phone' : 'Pair a phone',
  linkSlack: () => set({ slackLinked: !s.slackLinked, msg: s.slackLinked ? 'Slack unlinked. Slack DM is off for every row.' : 'Slack linked as @samiran.', msgTone: 'good', prefs: s.slackLinked ? s.prefs.map(p => Object.assign({}, p, { slack: false })) : s.prefs }),
  pairPhone: () => set({ pushPaired: !s.pushPaired, msg: s.pushPaired ? 'Phone unpaired. Push is off for every row.' : 'Phone paired. Turn on push per row above.', msgTone: 'good', prefs: s.pushPaired ? s.prefs.map(p => Object.assign({}, p, { push: false })) : s.prefs }),
  routes: s.routes.map(r => ({ icon: ICON[r.kind], dest: r.dest, events: r.events, status: !r.on ? T('neutral', 'Paused') : r.failing ? T('crit', 'Failing') : T('good', 'Healthy'), toggleLabel: r.on ? 'Pause' : 'Resume',
    toggle: () => set({ routes: rupd(r.id, { on: !r.on, failing: false }) }), test: () => set({ routes: rupd(r.id, { failing: false }), msg: 'Test delivered to ' + r.dest + '.', msgTone: 'good' }) })),
  adding: s.adding, notAdding: !s.adding, startAdd: () => set({ adding: true }), cancelAdd: () => set({ adding: false, newDest: '' }), newKind: s.newKind, setNewKind: (e) => set({ newKind: e.target.value }), newDest: s.newDest, setNewDest: (e) => set({ newDest: e.target.value }), newPlaceholder: PH[s.newKind], addBlocked: !s.newDest.trim(),
  addRoute: () => set({ adding: false, newDest: '', routes: s.routes.concat([{ id: Date.now(), kind: s.newKind, dest: s.newDest.trim(), events: 'incident.created (high+)', on: true, failing: false }]), msg: 'Route added. Pick its events on Developers › Webhooks.', msgTone: 'good' }),
};
"""


def build():
    board("Workspaces.dc.html", "All workspaces", None, 900, WS_BODY, WS_STATE, WS_VALS, "", "dark")
    board("WorkspacesLight.dc.html", "All workspaces", None, 900, WS_BODY, WS_STATE, WS_VALS, "", "light")
    both("Usage", "Usage and quotas", "Usage", 1000, USE_BODY, USE_STATE, USE_VALS)
    both("Notifications", "Notifications", "Notifications", 1060, NOTIF_BODY, NOTIF_STATE, NOTIF_VALS)
