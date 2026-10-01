from common import *
from screens_e import phone, SKELETON_CSS

# ============================================================== 31 Phone · Events
PH_EV_BODY = phone("Events", tpl("""
<div style="padding: 12px 16px; display: flex; flex-direction: column; gap: 10px">
  <div style="display: flex; gap: 6px; overflow-x: auto; padding-bottom: 2px">
    <sc-for list="{{windows}}" as="w" hint-placeholder-count="4"><button type="button" class="chip" aria-pressed="{{w.on}}" onClick="{{w.pick}}" style="flex-shrink: 0">{{w.label}}</button></sc-for>
  </div>
  <div style="display: flex; gap: 6px; overflow-x: auto; padding-bottom: 2px">
    <button type="button" class="chip" aria-pressed="{{blockOnly}}" onClick="{{toggleBlock}}" style="flex-shrink: 0">Would block</button>
    <button type="button" class="chip" aria-pressed="{{highOnly}}" onClick="{{toggleHigh}}" style="flex-shrink: 0">Risk ≥ 60</button>
    <sc-for list="{{channels}}" as="c" hint-placeholder-count="4"><button type="button" class="chip" aria-pressed="{{c.on}}" onClick="{{c.pick}}" style="flex-shrink: 0">{{c.label}}</button></sc-for>
  </div>
  <span class="muted" style="font-size: 12px">{{status}}</span>
  <div class="card card-flush">
    <sc-for list="{{rows}}" as="e" hint-placeholder-count="6">
      <button type="button" onClick="{{e.toggle}}" aria-expanded="{{e.open}}" style="display: grid; grid-template-columns: 1fr auto; gap: 3px 10px; padding: 12px 16px; border: 0; border-top: 1px solid var(--track); background: transparent; color: inherit; text-align: left; font: inherit; width: 100%; cursor: pointer">
        <span style="font-size: 13px; font-weight: 600">{{e.op}} <span class="mono muted" style="font-weight: 400; font-size: 12px">{{e.path}}</span></span>%s
        <span class="muted" style="font-size: 11.5px; grid-column: 1 / -1">{{e.user}} · {{e.device}} · → {{e.dest}} · {{e.when}}</span>
        <span style="display: flex; gap: 6px; align-items: center; grid-column: 1 / -1">%s<span class="muted" style="font-size: 11.5px">{{e.detected}}</span></span>
      </button>
      <sc-if value="{{e.open}}" hint-placeholder-val="{{ false }}"><div style="padding: 0 16px 14px; display: flex; flex-direction: column; gap: 8px; background: var(--wash)"><span class="eyebrow" style="margin: 10px 0 0">Why {{e.score}}</span><sc-for list="{{e.factors}}" as="f" hint-placeholder-count="3"><div style="display: flex; justify-content: space-between; gap: 10px; font-size: 12.5px"><span style="white-space: normal">{{f.reason}}</span><span class="mono muted">+{{f.points}}</span></div></sc-for><sc-if value="{{e.hasIncident}}" hint-placeholder-val="{{ false }}"><a href="PhoneIncidents.dc.html" class="btn" style="height: 40px; margin-top: 4px">Open incident</a></sc-if></div></sc-if>
    </sc-for>
    <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 32px 16px; text-align: center; color: var(--text-3); font-size: 13px; white-space: normal">No events match. Widen the window or clear a filter.</div></sc-if>
  </div>
  <button type="button" class="btn" style="height: 44px" onClick="{{more}}" disabled="{{exhausted}}">{{moreLabel}}</button>
</div>
""", pill("e.risk"), pill("e.verdict")), "Events", "detector counts only, never contents")

PH_EV_STATE = """{ window: '24h', channel: '', blockOnly: false, highOnly: false, open: null, pages: 1, events: [
  { id: 1, ago: 0.3, op: 'Upload', path: 'kyc_batch_q3 (1).xlsx', user: 'priya.n', device: 'IN-LT-0417', dest: 'drive.google.com', channel: 'browser_upload', detected: 'aadhaar ×12 · pan ×4', verdict: 'block', score: 84, inc: true, factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: '16 verified identifiers', points: 24 }, { reason: 'Outside approved SaaS', points: 12 }, { reason: 'Repeat within 17 min', points: 8 }] },
  { id: 2, ago: 0.5, op: 'AI prompt', path: 'prompt', user: 'priya.n', device: 'IN-LT-0417', dest: 'chat.openai.com', channel: 'ai_prompt', detected: 'aadhaar ×2', verdict: 'block', score: 72, inc: true, factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: '2 identifiers', points: 20 }, { reason: 'AI destination', points: 12 }] },
  { id: 3, ago: 0.9, op: 'AI prompt', path: 'prompt', user: 'arjun.m', device: 'IN-LT-0092', dest: 'chat.openai.com', channel: 'ai_prompt', detected: 'pan ×6 · EDM 6 records', verdict: 'block', score: 67, inc: true, factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: 'EDM: our own records', points: 20 }, { reason: 'AI destination', points: 7 }] },
  { id: 4, ago: 1.6, op: 'Upload', path: 'onboarding.zip', user: 'neha.s', device: 'IN-LT-0509', dest: 'wetransfer.com', channel: 'browser_upload', detected: 'aadhaar ×5', verdict: 'block', score: 58, inc: true, factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: '5 identifiers', points: 12 }, { reason: 'Personal destination', points: 6 }] },
  { id: 5, ago: 2.2, op: 'Paste', path: '2 PAN numbers', user: 'devika.r', device: 'IN-LT-0331', dest: 'web.whatsapp.com', channel: 'clipboard', detected: 'pan ×2', verdict: 'warn', score: 38, inc: true, factors: [{ reason: 'Policy severity: medium', points: 25 }, { reason: '2 identifiers', points: 8 }, { reason: 'Personal destination', points: 5 }] },
  { id: 6, ago: 3, op: 'Attach', path: 'vendor_list.xlsx', user: 'kiran.b', device: 'IN-LT-0044', dest: 'gmail.com', channel: 'email', detected: 'ifsc ×3', verdict: 'log', score: 29, inc: false, factors: [{ reason: 'Policy severity: low', points: 15 }, { reason: '3 identifiers', points: 8 }, { reason: 'Personal destination', points: 6 }] },
  { id: 7, ago: 16, op: 'Copy to USB', path: 'payroll_sep.xlsx', user: 'finance-share', device: 'IN-DT-0210', dest: 'SanDisk Ultra', channel: 'usb', detected: 'pan ×9 · ifsc ×3', verdict: 'block', score: 61, inc: true, factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: '12 identifiers', points: 15 }, { reason: 'Outside working hours', points: 6 }] },
  { id: 8, ago: 19, op: 'Print', path: 'audit_binder.pdf', user: 'rahul.k', device: 'IN-LT-0128', dest: 'HP LaserJet 4F', channel: 'print', detected: 'nothing specific', verdict: 'log', score: 17, inc: false, factors: [{ reason: 'Policy severity: low', points: 15 }, { reason: 'Label CONFIDENTIAL', points: 2 }] },
  { id: 9, ago: 50, op: 'Copy to USB', path: 'photos/', user: 'rahul.k', device: 'IN-LT-0128', dest: 'Kingston DataTraveler', channel: 'usb', detected: 'nothing specific', verdict: 'allow', score: 0, inc: false, factors: [] },
  { id: 10, ago: 70, op: 'Save to share', path: 'board_pack.pptx', user: 'samiran', device: 'IN-LT-0001', dest: '\\\\\\\\fs01\\\\board', channel: 'network_share', detected: 'nothing specific', verdict: 'log', score: 21, inc: false, factors: [{ reason: 'Policy severity: low', points: 15 }, { reason: 'Label RESTRICTED', points: 6 }] },
] }"""
PH_EV_VALS = """
const W = [['1h', 'Last hour', 1], ['24h', 'Last 24 h', 24], ['7d', 'Last 7 days', 168], ['all', 'All time', Infinity]];
const CH = [['browser_upload', 'Uploads'], ['ai_prompt', 'AI'], ['usb', 'USB'], ['clipboard', 'Paste']];
const hours = W.find(w => w[0] === s.window)[2];
const all = s.events.filter(e => e.ago <= hours && (!s.channel || e.channel === s.channel) && (!s.blockOnly || e.verdict === 'block') && (!s.highOnly || e.score >= 60));
const vis = all.slice(0, 5 * s.pages);
const WHEN = (h) => h < 1 ? Math.round(h * 60) + ' min ago' : h < 24 ? Math.round(h) + ' h ago' : Math.round(h / 24) + ' d ago';
return {
  windows: W.map(([k, label]) => ({ label, on: s.window === k, pick: () => set({ window: k, pages: 1 }) })),
  channels: CH.map(([k, label]) => ({ label, on: s.channel === k, pick: () => set({ channel: s.channel === k ? '' : k, pages: 1 }) })),
  blockOnly: s.blockOnly, toggleBlock: () => set({ blockOnly: !s.blockOnly, pages: 1 }), highOnly: s.highOnly, toggleHigh: () => set({ highOnly: !s.highOnly, pages: 1 }),
  status: 'Showing ' + vis.length + (vis.length < all.length ? ' so far' : '') + ' of ' + all.length + ' · monitor mode, nothing was stopped',
  rows: vis.map(e => ({ op: e.op, path: e.path, user: e.user, device: e.device, dest: e.dest, when: WHEN(e.ago), detected: e.detected, score: e.score, risk: e.score ? RISK(e.score) : T('neutral', '—'), verdict: VERDICT(e.verdict, false), factors: e.factors, hasIncident: e.inc, open: s.open === e.id, toggle: () => set({ open: s.open === e.id ? null : e.id }) })),
  empty: vis.length === 0, exhausted: vis.length >= all.length, moreLabel: vis.length >= all.length ? 'All ' + all.length + ' shown' : 'Load 5 more', more: () => set({ pages: s.pages + 1 }),
};
"""

# ============================================================== 32 Phone · Rollout
PH_RO_BODY = phone("Rollout", tpl("""
<div style="padding: 12px 16px; display: flex; flex-direction: column; gap: 10px">
  <sc-if value="{{msg}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="{{msgTone}}" style="font-size: 12.5px">{{msgText}}</div></sc-if>
  <div class="card" style="padding: 14px 16px; gap: 10px; border-color: {{activeBorder}}">
    <div style="display: flex; justify-content: space-between; align-items: center"><span style="font-size: 15px; font-weight: 700">Bundle v41 · {{ringName}}</span>%s</div>
    <span class="muted" style="font-size: 12px">In this ring {{since}} · auto-promote on</span>
    <div class="notice" data-tone="{{assessTone}}" style="font-size: 12.5px; white-space: normal">{{assessText}}</div>
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
      <div class="tile" style="padding: 10px 12px; background: var(--wash)"><span class="l">On bundle</span><span class="v display" style="font-size: 22px">{{h.on}}<span style="font-size: 12px; color: var(--text-3)">/{{h.devices}}</span></span></div>
      <div class="tile" style="padding: 10px 12px; background: var(--wash)" data-attn="{{h.crashAttn}}"><span class="l">Crashed</span><span class="v display" style="font-size: 22px">{{h.crashed}}</span></div>
      <div class="tile" style="padding: 10px 12px; background: var(--wash)"><span class="l">Timeouts</span><span class="v display" style="font-size: 22px">{{h.timeouts}}</span></div>
      <div class="tile" style="padding: 10px 12px; background: var(--wash)"><span class="l">Peak RSS</span><span class="v display" style="font-size: 22px">{{h.mem}} MB</span></div>
    </div>
    <sc-if value="{{rolling}}" hint-placeholder-val="{{ true }}">
      <button type="button" class="btn btn-primary" style="height: 44px; background: {{accent}}" onClick="{{promote}}" disabled="{{cantPromote}}">Promote to {{nextRing}}</button>
      <sc-if value="{{heldBack}}" hint-placeholder-val="{{ false }}"><button type="button" class="btn btn-danger" style="height: 44px" onClick="{{forcePromote}}">Promote anyway (audited override)</button></sc-if>
      <button type="button" class="btn" style="height: 44px" onClick="{{askHalt}}" aria-expanded="{{halting}}">Halt this rollout…</button>
      <sc-if value="{{halting}}" hint-placeholder-val="{{ false }}"><input class="input" type="text" placeholder="What did you see?" value="{{haltReason}}" onChange="{{setHaltReason}}" style="height: 44px"><div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px"><button type="button" class="btn btn-danger" style="height: 44px" onClick="{{halt}}" disabled="{{haltEmpty}}">Halt</button><button type="button" class="btn" style="height: 44px" onClick="{{cancelHalt}}">Cancel</button></div></sc-if>
    </sc-if>
  </div>
  <div class="card card-flush">
    <div style="padding: 12px 16px 6px"><h2 class="eyebrow">Rings</h2></div>
    <sc-for list="{{rings}}" as="r" hint-placeholder-count="5"><div style="display: grid; grid-template-columns: 1fr auto; gap: 4px 10px; padding: 10px 16px; border-top: 1px solid var(--track); align-items: center"><span style="font-size: 13px; font-weight: 600">{{r.name}} <span class="muted" style="font-weight: 400">· {{r.devices}} devices</span></span>%s<div class="bar" style="grid-column: 1 / -1"><span style="width: {{r.share}}%; background: {{r.color}}"></span></div></div></sc-for>
  </div>
  <div class="card" style="padding: 14px 16px; gap: 10px; border-color: {{killBorder}}">
    <div style="display: flex; justify-content: space-between; align-items: center"><span style="font-size: 14px; font-weight: 700">Enforcement</span>%s</div>
    <sc-if value="{{enfOn}}" hint-placeholder-val="{{ true }}"><span class="muted" style="font-size: 12.5px; white-space: normal">Turning this off stops blocking tenant-wide within one heartbeat. Reason required; written to the audit log.</span><input class="input" type="text" placeholder="Why are you disabling enforcement?" value="{{killReason}}" onChange="{{setKillReason}}" style="height: 44px"><button type="button" class="btn btn-danger" style="height: 44px" onClick="{{disableEnf}}" disabled="{{killEmpty}}">Disable enforcement</button></sc-if>
    <sc-if value="{{enfOff}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="crit" style="font-size: 12.5px; white-space: normal"><strong>Off.</strong> “{{killReasonGiven}}” · just now</div><button type="button" class="btn btn-primary" style="height: 44px; background: {{accent}}" onClick="{{enableEnf}}">Turn enforcement back on</button></sc-if>
  </div>
</div>
""", pill("statusPill"), pill("r.bundle"), pill("enfPill")), "Rollout", "polls every 30 s")

PH_RO_STATE = "{ ring: 2, status: 'rolling', halting: false, haltReason: '', enforcement: true, killReason: '', killGiven: '', msg: '', msgTone: 'good', forced: false }"
PH_RO_VALS = """
const RINGS = [{ name: 'internal', pct: 1, devices: 2, color: 'var(--r4)' }, { name: 'canary', pct: 2, devices: 7, color: 'var(--r4)' }, { name: 'early', pct: 12, devices: 35, color: 'var(--r3)' }, { name: 'broad', pct: 35, devices: 100, color: 'var(--r2)' }, { name: 'general', pct: 50, devices: 142, color: 'var(--r1)' }];
const cur = RINGS[s.ring];
const h = { on: cur.devices, devices: cur.devices, crashed: s.ring === 2 ? 2 : 0, timeouts: s.ring === 2 ? 14 : 2, mem: 96 + s.ring * 4 };
const held = s.status === 'rolling' && h.crashed > 0 && !s.forced;
return {
  msg: !!s.msg, msgTone: s.msgTone, msgText: s.msg,
  ringName: cur.name, since: s.ring === 2 ? '40 min' : 'just now', activeBorder: s.status === 'halted' ? 'var(--crit-border)' : 'var(--accent-border)',
  statusPill: s.status === 'rolling' ? T('info', 'Rolling') : s.status === 'halted' ? T('crit', 'Halted') : T('good', 'Complete'),
  assessTone: s.status === 'halted' ? 'crit' : held ? 'warn' : 'good',
  assessText: s.status === 'halted' ? 'Halted: ' + s.haltReason : held ? 'Held back: 2 agents crashed in this ring. Promoting anyway is recorded as an override.' : s.ring >= 4 ? 'Complete: every ring holds v41.' : 'Ready to widen: soaked, no crashes, timeouts within budget.',
  h: Object.assign({}, h, { crashAttn: h.crashed > 0 ? 'crit' : '' }),
  rolling: s.status === 'rolling' && s.ring < 4, nextRing: s.ring < 4 ? RINGS[s.ring + 1].name : '—', cantPromote: held, heldBack: held,
  promote: () => set({ ring: s.ring + 1, forced: false, status: s.ring + 1 >= 4 ? 'complete' : 'rolling', msg: 'Promoted v41 to ' + RINGS[s.ring + 1].name + '.', msgTone: 'good' }),
  forcePromote: () => set({ ring: s.ring + 1, forced: true, msg: 'Promoted with an override. Recorded in the audit log.', msgTone: 'warn' }),
  askHalt: () => set({ halting: !s.halting }), halting: s.halting, haltReason: s.haltReason, setHaltReason: (e) => set({ haltReason: e.target.value }), haltEmpty: !s.haltReason.trim(), cancelHalt: () => set({ halting: false, haltReason: '' }),
  halt: () => set({ status: 'halted', halting: false, msg: 'Rollout halted at ' + cur.name + '. Rings that hold v41 keep it.', msgTone: 'crit' }),
  rings: RINGS.map((r, i) => ({ name: r.name, devices: r.devices, share: r.pct, color: r.color, bundle: i <= s.ring ? T('good', 'v41') : T('neutral', 'v40') })),
  enfOn: s.enforcement, enfOff: !s.enforcement, enfPill: s.enforcement ? T('good', 'On') : T('crit', 'Off'), killBorder: s.enforcement ? 'var(--border)' : 'var(--crit-border)',
  killReason: s.killReason, setKillReason: (e) => set({ killReason: e.target.value }), killEmpty: !s.killReason.trim(), killReasonGiven: s.killGiven,
  disableEnf: () => set({ enforcement: false, killGiven: s.killReason.trim(), killReason: '', msg: 'Enforcement disabled tenant-wide.', msgTone: 'crit' }),
  enableEnf: () => set({ enforcement: true, msg: 'Enforcement re-enabled.', msgTone: 'good' }),
};
"""

# ============================================================== 33 Navigation model · groups fold, roles hide
SB_CSS = """
.sbv a{display:flex;align-items:center;gap:10px;height:32px;padding:0 10px;border-radius:8px;color:var(--text-2);font-size:13px;font-weight:500}
.sbv a:hover{background:var(--hover);color:var(--text)}
.sbv a[aria-current="page"]{background:var(--accent-soft);color:var(--text)}
.sbv .g{display:flex;align-items:center;justify-content:space-between;width:100%;padding:12px 10px 4px;border:0;background:transparent;color:var(--muted);font:inherit;font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;cursor:pointer;text-align:left}
.sbv .g:hover{color:var(--text-2)}
.sbv .g svg{transition:transform .15s}
.sbv .g[aria-expanded="false"] svg{transform:rotate(-90deg)}
"""

def sbv_pinned():
    return "".join(nav_link(l, h, ic, ex, "Overview") for l, h, ic, ex in PINNED)

def sbv_nav(list_name, label):
    return tpl("""<nav class="sbv" aria-label="%s" style="box-sizing: border-box; padding: 16px 12px; background: var(--rail); border: 1px solid var(--hairline); border-radius: 14px; display: flex; flex-direction: column; gap: 2px">
        %s
        <sc-for list="{{%s}}" as="g" hint-placeholder-count="5">
          <button type="button" class="g" aria-expanded="{{g.open}}" onClick="{{g.toggle}}"><span>{{g.label}}</span><span style="display: inline-flex; align-items: center; gap: 6px"><sc-if value="{{g.closedBadge}}" hint-placeholder-val="{{ false }}"><span class="mono" style="font-size: 10.5px; padding: 0 6px; border-radius: 999px; background: {{g.badgeBg}}; color: {{g.badgeText}}">{{g.badge}}</span></sc-if>%s</span></button>
          <sc-if value="{{g.open}}" hint-placeholder-val="{{ true }}">
            <sc-for list="{{g.items}}" as="it" hint-placeholder-count="3"><a href="{{it.href}}"><span style="display: inline-flex; width: 16px; height: 16px; border-radius: 4px; background: var(--wash)"></span>{{it.label}}<sc-if value="{{it.hasBadge}}" hint-placeholder-val="{{ false }}"><span class="mono" style="margin-left: auto; font-size: 11px; padding: 1px 7px; border-radius: 999px; background: {{it.badgeBg}}; color: {{it.badgeText}}">{{it.badge}}</span></sc-if></a></sc-for>
          </sc-if>
        </sc-for>
      </nav>""", label, sbv_pinned(), list_name, icon("chev", CHEV))

SB_BODY = tpl("""
<div style="box-sizing: border-box; padding: 40px 48px; display: flex; flex-direction: column; gap: 22px; overflow: hidden">
  <div style="display: flex; align-items: flex-end; justify-content: space-between; gap: 24px">
    <div style="display: flex; flex-direction: column; gap: 6px"><h1 class="h1 display" style="font-size: 34px">Navigation: groups fold, roles hide</h1><p class="sub">Three pinned pages, six groups. Fleet and Protection stay open; the rest fold and remember their state per person. A role never sees a group it cannot act in. Click the headers to try it.</p></div>
    <div style="display: flex; gap: 8px; align-items: center"><span class="mono muted" style="font-size: 12px">{{theme}}</span><button type="button" class="btn btn-sm" onClick="{{toggleTheme}}">{{themeLabel}}</button></div>
  </div>
  <div style="display: grid; grid-template-columns: 240px 240px 240px minmax(0, 1fr); gap: 28px; align-items: start">
    <div style="display: flex; flex-direction: column; gap: 10px"><span class="eyebrow">Owner · {{ownerCount}} visible</span>%s</div>
    <div style="display: flex; flex-direction: column; gap: 10px"><span class="eyebrow">Analyst · {{analystCount}} visible</span>%s</div>
    <div style="display: flex; flex-direction: column; gap: 10px"><span class="eyebrow">Auditor · {{auditorCount}} visible</span>%s</div>
    <div style="display: flex; flex-direction: column; gap: 14px">
      <section class="card" style="gap: 8px"><h2 class="h2">Rules</h2><ul style="margin: 0; padding-left: 18px; font-size: 13px; color: var(--text-2); line-height: 1.6"><li><strong>Pinned:</strong> Overview, Incidents, Approvals. The daily path, never folded, badges always live.</li><li><strong>Always open:</strong> Fleet and Protection. Folding them is allowed; they re-open on the next sign-in.</li><li><strong>Folded by default:</strong> Governance, Integrations, Organization, More. A folded group with a count shows it on the header.</li><li><strong>Current page wins:</strong> the group holding the page you are on is open regardless of fold state.</li><li><strong>Roles:</strong> Analysts never see Organization. Auditors see everything, including Billing, read-only. Owners see all.</li></ul></section>
      <section class="card" style="gap: 8px"><h2 class="h2">Why not one flat list</h2><span style="font-size: 13px; color: var(--text-2); line-height: 1.55">The SaaS console has 28 pages. Flat, the list is 1,060 px tall and falls off a 13-inch laptop. Folded, the common case is 14 entries, and the command palette (⌘K) reaches any page by name in two keystrokes.</span></section>
      <section class="card" style="gap: 8px; background: var(--wash)"><span class="eyebrow">Top bar</span><span style="font-size: 13px; color: var(--text-2); line-height: 1.55">The workspace switcher sits left of search on every page. It shows plan and seat use (Team · 142/150) so a near-cap workspace is visible everywhere, not just on Billing. People in one workspace never see the switcher's menu.</span></section>
    </div>
  </div>
</div>
""", sbv_nav("ownerGroups", "Owner sidebar"), sbv_nav("analystGroups", "Analyst sidebar"), sbv_nav("auditorGroups", "Auditor sidebar"))

SB_STATE = "{ open: { fleet: true, protection: true, governance: false, integrations: false, organization: false, more: false } }"
SB_VALS = """
const G = [
  ['fleet', 'Fleet', [['Devices', 'Devices.dc.html', '11'], ['Enrollment', 'Enrollment.dc.html', ''], ['Events', 'Events.dc.html', ''], ['Data at rest', 'DataAtRest.dc.html', '']], '11', 'warn', ['owner', 'analyst', 'auditor']],
  ['protection', 'Protection', [['Policies', 'PolicyEditor.dc.html', ''], ['Bundles', 'Bundles.dc.html', ''], ['Rollout', 'Rollout.dc.html', 'held']], 'held', 'crit', ['owner', 'analyst', 'auditor']],
  ['governance', 'Governance', [['Compliance', 'Compliance.dc.html', '3 gaps'], ['Audit log', 'Audit.dc.html', '']], '3', 'warn', ['owner', 'analyst', 'auditor']],
  ['integrations', 'Integrations', [['SIEM', 'Siem.dc.html', '1 failing'], ['Ticketing', 'Ticketing.dc.html', '']], '1', 'crit', ['owner', 'auditor']],
  ['organization', 'Organization', [['Members', 'Members.dc.html', ''], ['Billing & plan', 'Billing.dc.html', '8 seats'], ['Developers', 'Developers.dc.html', ''], ['Usage', 'Usage.dc.html', ''], ['Sign-in settings', 'Settings.dc.html', '']], '', 'warn', ['owner', 'auditor']],
  ['more', 'More', [['Software', 'Software.dc.html', ''], ['Datasets', 'Datasets.dc.html', ''], ['Data flow', 'DataFlow.dc.html', ''], ['My activity', 'MyActivity.dc.html', '']], '', 'neutral', ['owner', 'analyst', 'auditor']],
];
const tone = (t) => ({ bg: 'var(--' + t + '-soft)', text: t === 'neutral' ? 'var(--text-2)' : 'var(--' + t + '-text)' });
const forRole = (role) => G.filter(g => g[5].includes(role)).map(([k, label, items, badge, bt]) => ({ label, badge, badgeBg: tone(bt).bg, badgeText: tone(bt).text, open: !!s.open[k], closedBadge: !s.open[k] && !!badge, toggle: () => set({ open: Object.assign({}, s.open, { [k]: !s.open[k] }) }),
  items: items.map(([l, href, b]) => ({ label: l, href, badge: b, hasBadge: !!b, badgeBg: /fail|held/.test(b) ? 'var(--crit-soft)' : 'var(--warn-soft)', badgeText: /fail|held/.test(b) ? 'var(--crit-text)' : 'var(--warn-text)' })) }));
const count = (gs) => 3 + gs.reduce((a, g) => a + (g.open ? g.items.length : 0), 0);
const o = forRole('owner'), a = forRole('analyst'), au = forRole('auditor');
return { ownerGroups: o, analystGroups: a, auditorGroups: au, ownerCount: count(o), analystCount: count(a), auditorCount: count(au) };
"""


def build():
    for theme in ("dark", "light"):
        sfx = "" if theme == "dark" else "Light"
        board("PhoneEvents%s.dc.html" % sfx, "Events, phone", None, 844, PH_EV_BODY, PH_EV_STATE, PH_EV_VALS, SKELETON_CSS, theme, w=390)
        board("PhoneRollout%s.dc.html" % sfx, "Rollout, phone", None, 844, PH_RO_BODY, PH_RO_STATE, PH_RO_VALS, SKELETON_CSS, theme, w=390)
        board("SidebarVariant%s.dc.html" % sfx, "Navigation and roles", None, 1000, SB_BODY, SB_STATE, SB_VALS, SB_CSS, theme)
