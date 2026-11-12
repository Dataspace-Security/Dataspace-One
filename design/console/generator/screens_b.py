from common import *

# ============================================================== 05 Policy editor
POL_BODY = tpl("""
<div style="box-sizing: border-box; padding: 24px 32px 0; display: flex; flex-direction: column; gap: 16px; flex-grow: 1; overflow: hidden; min-height: 0">
  <nav aria-label="Breadcrumb" style="display: flex; align-items: center; gap: 8px; font-size: 12.5px; color: var(--text-3)"><a href="Bundles.dc.html" style="color: var(--text-3)">Policies</a><span aria-hidden="true">/</span><span style="color: var(--text)">{{name}}</span></nav>
  <div style="display: flex; align-items: center; justify-content: space-between; gap: 24px">
    <div style="display: flex; align-items: center; gap: 14px; min-width: 0">
      <h1 class="h1 display" style="white-space: nowrap; overflow: hidden; text-overflow: ellipsis">{{name}}</h1>
      %s
      <span class="pill mono" style="background: var(--neutral-soft); color: var(--neutral-text)">{{versionLabel}}</span>
    </div>
    <div style="display: flex; gap: 8px; flex-shrink: 0">
      <button type="button" class="btn" onClick="{{discard}}" disabled="{{clean}}">Discard</button>
      <button type="button" class="btn" onClick="{{saveDraft}}" disabled="{{clean}}">Save draft</button>
      <button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{publish}}">%s Publish v{{nextVersion}} &amp; sign bundle</button>
    </div>
  </div>
  <sc-if value="{{flash}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">{{flashText}}</div></sc-if>
  <sc-if value="{{blockWarn}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="warn">Block or quarantine on an enabled policy will stop people working once enforcement is on. Simulate it first.</div></sc-if>

  <div style="display: grid; grid-template-columns: minmax(0, 1fr) 400px; gap: 16px; flex-grow: 1; overflow: auto; align-items: start; min-height: 0">
    <div style="display: flex; flex-direction: column; gap: 14px">
      <section class="card" style="display: grid; grid-template-columns: 1fr 1fr; gap: 14px 18px">
        <div class="field" style="grid-column: 1 / -1"><label for="pname">Name</label><input id="pname" class="input" type="text" value="{{name}}" onChange="{{setName}}"></div>
        <div class="field"><span class="lbl" id="sevl">Severity</span>
          <div role="group" aria-labelledby="sevl" class="seg" style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr))">
            <button type="button" aria-pressed="{{sevLow}}" onClick="{{setLow}}">Low</button><button type="button" aria-pressed="{{sevMed}}" onClick="{{setMed}}">Medium</button><button type="button" aria-pressed="{{sevHigh}}" onClick="{{setHigh}}">High</button><button type="button" aria-pressed="{{sevCrit}}" onClick="{{setCrit}}">Critical</button>
          </div>
        </div>
        <div class="field"><label for="order">Evaluation order</label><input id="order" class="input mono" type="number" min="1" value="{{order}}" onChange="{{setOrder}}"><span class="muted" style="font-size: 11.5px">Lower runs first. The first policy that matches decides the verdict.</span></div>
      </section>

      <section class="card" style="gap: 10px">
        <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">When <span class="muted" style="font-weight: 500">all of these hold</span></h2><span class="muted" style="font-size: 12px">Leave a group empty to match everything</span></div>
        <div class="field"><span class="lbl">Channels</span><div style="display: flex; flex-wrap: wrap; gap: 6px"><sc-for list="{{channels}}" as="c" hint-placeholder-count="8"><button type="button" class="chip" aria-pressed="{{c.on}}" onClick="{{c.toggle}}">{{c.label}}</button></sc-for></div></div>
        <div class="field"><span class="lbl">Operations</span><div class="seg" style="align-self: flex-start"><button type="button" aria-pressed="{{opAll}}" onClick="{{setOpAll}}">All operations</button><button type="button" aria-pressed="{{opReads}}" onClick="{{setOpReads}}">Reads only</button><button type="button" aria-pressed="{{opWrites}}" onClick="{{setOpWrites}}">Writes only</button><button type="button" aria-pressed="{{opCustom}}" onClick="{{setOpCustom}}">Custom…</button></div>
          <sc-if value="{{opCustom}}" hint-placeholder-val="{{ false }}"><div style="display: flex; flex-wrap: wrap; gap: 6px"><sc-for list="{{ops}}" as="o" hint-placeholder-count="14"><button type="button" class="chip" aria-pressed="{{o.on}}" onClick="{{o.toggle}}">{{o.label}}</button></sc-for></div></sc-if>
          <span class="muted" style="font-size: 11.5px">{{opHint}}</span></div>
        <div style="display: grid; grid-template-columns: 1.4fr 1fr 1fr; gap: 12px">
          <div class="field"><label for="det">Detector</label><select id="det" class="input" value="{{detector}}" onChange="{{setDetector}}"><option value="">any / none</option><option value="aadhaar">aadhaar</option><option value="pan">pan</option><option value="gstin">gstin</option><option value="ifsc">ifsc</option><option value="payment_card">payment_card</option><option value="in_bank_account">in_bank_account</option><option value="upi_vpa">upi_vpa</option><option value="in_mobile">in_mobile</option><option value="email">email</option><option value="aws_access_key">aws_access_key</option><option value="private_key">private_key</option><option value="jwt">jwt</option></select></div>
          <div class="field"><label for="minc">Minimum matches</label><input id="minc" class="input mono" type="number" min="1" value="{{minCount}}" onChange="{{setMinCount}}" disabled="{{noDetector}}"></div>
          <div class="field"><label for="conf">Minimum confidence</label><input id="conf" class="input mono" type="number" min="0" max="1" step="0.05" value="{{minConf}}" onChange="{{setMinConf}}" disabled="{{noDetector}}"></div>
        </div>
        <div class="field"><label for="lab">Classification label</label><select id="lab" class="input" value="{{label}}" onChange="{{setLabel}}" style="max-width: 320px"><option value="">any</option><option value="RESTRICTED">RESTRICTED</option><option value="CONFIDENTIAL">CONFIDENTIAL</option><option value="INTERNAL">INTERNAL</option><option value="PUBLIC">PUBLIC</option></select></div>
      </section>

      <section class="card" style="gap: 10px">
        <h2 class="h2">Then</h2>
        <div class="field"><span class="lbl">Verdict</span><div class="seg" style="display: grid; grid-template-columns: repeat(5, minmax(0, 1fr))"><sc-for list="{{verdicts}}" as="v" hint-placeholder-count="5"><button type="button" aria-pressed="{{v.on}}" onClick="{{v.pick}}">{{v.label}}</button></sc-for></div></div>
        <div class="field"><label for="msg">Message shown to the user</label><input id="msg" class="input" type="text" value="{{message}}" onChange="{{setMessage}}" disabled="{{isLog}}"></div>
        <label style="display: flex; align-items: center; gap: 12px; font-size: 13.5px; font-weight: 600">%s Enabled · included in the next published bundle</label>
        <span class="muted" style="font-size: 11.5px">Redaction, evidence capture and attachment sanitising exist in the policy schema and will appear here once the editor supports them.</span>
      </section>
    </div>

    <div style="display: flex; flex-direction: column; gap: 14px">
      <section class="card" style="border-color: var(--accent-border); gap: 12px">
        <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Simulate against recent events</h2><button type="button" class="btn btn-sm" onClick="{{simulate}}">{{simLabel}}</button></div>
        <sc-if value="{{simNone}}" hint-placeholder-val="{{ false }}"><span class="muted" style="font-size: 12.5px">Replays the stored events through this candidate before you publish it. Nothing changes on any endpoint.</span></sc-if>
        <sc-if value="{{simStale}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="warn">The rule changed since the last run. Re-run to see the effect.</div></sc-if>
        <sc-if value="{{simDone}}" hint-placeholder-val="{{ true }}">
          <span class="muted" style="font-size: 12px">Replayed {{sim.evaluated}} events recorded since 7 days ago.</span>
          <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px">
            <div style="display: flex; flex-direction: column; gap: 2px"><span class="display" style="font-size: 28px; font-weight: 600; line-height: 1">{{sim.matched}}</span><span class="muted" style="font-size: 12px">would match</span></div>
            <div style="display: flex; flex-direction: column; gap: 2px"><span class="display" style="font-size: 28px; font-weight: 600; line-height: 1; color: {{sim.blockedColor}}">{{sim.newlyBlocked}}</span><span class="muted" style="font-size: 12px">newly blocked</span></div>
            <div style="display: flex; flex-direction: column; gap: 2px"><span class="display" style="font-size: 28px; font-weight: 600; line-height: 1">{{sim.users}}</span><span class="muted" style="font-size: 12px">people · {{sim.devices}} devices</span></div>
          </div>
          <table style="font-size: 12px"><thead><tr><th style="padding: 6px 8px">When</th><th style="padding: 6px 8px">User</th><th style="padding: 6px 8px">Recorded</th><th style="padding: 6px 8px">Would be</th></tr></thead><tbody>
            <sc-for list="{{sim.samples}}" as="x" hint-placeholder-count="3"><tr><td class="muted" style="padding: 6px 8px">{{x.when}}</td><td class="mono" style="padding: 6px 8px; font-size: 11.5px">{{x.user}}</td><td style="padding: 6px 8px">%s</td><td style="padding: 6px 8px">%s</td></tr></sc-for>
          </tbody></table>
        </sc-if>
      </section>
      <section class="card card-flush" style="background: var(--rail)">
        <div style="display: flex; align-items: center; justify-content: space-between; padding: 10px 14px; border-bottom: 1px solid var(--hairline)"><span class="eyebrow">Generated rule</span><span class="mono" style="font-size: 11px; color: var(--muted)">{{docHash}}</span></div>
        <pre class="mono" style="margin: 0; padding: 14px; font-size: 11.5px; line-height: 1.55; color: var(--text-label); white-space: pre-wrap">{{doc}}</pre>
      </section>
      <section class="card" style="gap: 8px">
        <h2 class="eyebrow">Versions</h2>
        <sc-for list="{{versions}}" as="v" hint-placeholder-count="3"><div style="display: flex; justify-content: space-between; gap: 10px; font-size: 12.5px"><span><span class="mono">v{{v.n}}</span> · {{v.what}}</span><span class="muted">{{v.who}}</span></div></sc-for>
      </section>
    </div>
  </div>
</div>
""", pill("statePill"), icon("shield-check", I14), switch("enabled", "toggleEnabled", "Enabled"), pill("x.actual"), pill("x.simulated"))

POL_STATE = """{
  name: 'PII exfil via web upload', severity: 'high', order: 20, channels: ['browser_upload', 'clipboard'], opMode: 'custom', ops: ['upload', 'paste_out', 'ai_prompt'],
  detector: 'aadhaar', minCount: 3, minConf: 0.8, label: '', verdict: 'block', message: 'This file contains Aadhaar numbers and cannot be uploaded here.', enabled: true,
  dirty: false, sim: 'fresh', flash: '', versions: [{ n: 6, what: 'in bundle v41', who: 'samiran · 3 d ago' }, { n: 5, what: 'superseded', who: 'arjun · 12 d ago' }, { n: 4, what: 'superseded', who: 'arjun · 20 d ago' }]
}"""

POL_VALS = """
const CH = [['usb','USB'],['print','Print'],['clipboard','Clipboard'],['browser_upload','Browser upload'],['email','Email'],['cloud_sync','Cloud sync'],['network_share','Network share'],['archive','Archive']];
const OPS = [['create','Create'],['modify','Modify'],['file_copy','Copy'],['rename','Rename'],['delete','Delete'],['read','Read'],['clipboard_copy','Clipboard copy'],['print','Print'],['volume_mount','Volume mount'],['upload','Upload'],['ai_prompt','AI prompt'],['paste_out','Paste out'],['file_changed','File changed'],['file_deleted','File deleted']];
const VS = [['log','Log only'],['warn','Warn'],['justify','Justify'],['block','Block'],['quarantine','Quarantine']];
const edit = (p) => set(Object.assign({ dirty: true, sim: s.sim === 'done' ? 'stale' : s.sim, flash: '' }, p));
const opsFor = s.opMode === 'all' ? [] : s.opMode === 'reads' ? ['read'] : s.opMode === 'writes' ? ['create','modify','file_copy','rename','delete'] : s.ops;
const clauses = [];
if (s.channels.length) clauses.push('  - channel: [' + s.channels.join(', ') + ']');
if (opsFor.length) clauses.push('  - operation: [' + opsFor.join(', ') + ']');
if (s.detector) clauses.push('  - data: { detector: ' + s.detector + ', min_count: ' + s.minCount + ', min_confidence: ' + s.minConf + ' }');
if (s.label) clauses.push('  - data: { label: ' + s.label + ' }');
const doc = 'name: ' + s.name + '\\nseverity: ' + s.severity + '\\neval_order: ' + s.order + '\\nenabled: ' + s.enabled + '\\nmatch:\\n  all:\\n' + (clauses.length ? clauses.join('\\n') : '  - {}  # matches every event') + '\\naction:\\n  verdict: ' + s.verdict + '\\n  notify_user: ' + (s.verdict !== 'log') + '\\n  create_incident: ' + (s.verdict !== 'log') + (s.verdict !== 'log' ? '\\n  message: "' + s.message + '"' : '');
let h = 0; for (const ch of doc) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
const strict = (s.detector ? 1 : 0) + (s.channels.length ? 1 : 0) + (opsFor.length ? 1 : 0) + (s.label ? 1 : 0);
const matched = Math.max(0, 128 - strict * 23 - (s.detector ? s.minCount * 4 : 0));
const blocked = (s.verdict === 'block' || s.verdict === 'quarantine') ? Math.round(matched * 0.6) : 0;
const samples = [
  { when: 'Tue 09:14', user: 'priya.n@acme.in', actual: VERDICT('log', true), simulated: VERDICT(s.verdict, true) },
  { when: 'Mon 16:02', user: 'neha.s@acme.in', actual: VERDICT('warn', true), simulated: VERDICT(s.verdict, true) },
  { when: 'Sun 11:48', user: 'arjun.m@acme.in', actual: VERDICT('log', true), simulated: VERDICT(s.verdict, true) },
];
const nextVersion = s.versions[0].n + 1;
return {
  name: s.name, setName: (e) => edit({ name: e.target.value }),
  statePill: s.enabled ? T('good', 'Enabled') : T('neutral', 'Disabled'), versionLabel: 'v' + s.versions[0].n + ' live · editing v' + nextVersion, nextVersion,
  clean: !s.dirty, discard: () => set({ dirty: false, sim: 'fresh', flash: 'Changes discarded. The live v' + s.versions[0].n + ' is unchanged.' }),
  saveDraft: () => set({ dirty: false, flash: 'Draft saved as v' + nextVersion + '. Not in any bundle until published.' }),
  publish: () => set({ dirty: false, sim: 'fresh', versions: [{ n: nextVersion, what: 'in bundle v42 · signed', who: 'samiran · just now' }].concat(s.versions.map(v => Object.assign({}, v, { what: 'superseded' }))), flash: 'Published v' + nextVersion + ' and signed bundle v42. Waiting agents receive it within seconds; the rest on their next poll.' }),
  flash: !!s.flash, flashText: s.flash,
  blockWarn: s.enabled && (s.verdict === 'block' || s.verdict === 'quarantine'),
  sevLow: s.severity === 'low', sevMed: s.severity === 'medium', sevHigh: s.severity === 'high', sevCrit: s.severity === 'critical',
  setLow: () => edit({ severity: 'low' }), setMed: () => edit({ severity: 'medium' }), setHigh: () => edit({ severity: 'high' }), setCrit: () => edit({ severity: 'critical' }),
  order: s.order, setOrder: (e) => edit({ order: Number(e.target.value) || 1 }),
  channels: CH.map(([k, label]) => ({ label, on: s.channels.includes(k), toggle: () => edit({ channels: s.channels.includes(k) ? s.channels.filter(x => x !== k) : s.channels.concat([k]) }) })),
  opAll: s.opMode === 'all', opReads: s.opMode === 'reads', opWrites: s.opMode === 'writes', opCustom: s.opMode === 'custom',
  setOpAll: () => edit({ opMode: 'all' }), setOpReads: () => edit({ opMode: 'reads' }), setOpWrites: () => edit({ opMode: 'writes' }), setOpCustom: () => edit({ opMode: 'custom' }),
  ops: OPS.map(([k, label]) => ({ label, on: s.ops.includes(k), toggle: () => edit({ ops: s.ops.includes(k) ? s.ops.filter(x => x !== k) : s.ops.concat([k]) }) })),
  opHint: opsFor.length ? 'Matches only: ' + opsFor.join(', ') : 'Matches every operation on the selected channels.',
  detector: s.detector, setDetector: (e) => edit({ detector: e.target.value }), noDetector: !s.detector,
  minCount: s.minCount, setMinCount: (e) => edit({ minCount: Math.max(1, Number(e.target.value) || 1) }), minConf: s.minConf, setMinConf: (e) => edit({ minConf: Math.min(1, Math.max(0, Number(e.target.value) || 0)) }),
  label: s.label, setLabel: (e) => edit({ label: e.target.value }),
  verdicts: VS.map(([k, label]) => ({ label, on: s.verdict === k, pick: () => edit({ verdict: k }) })), isLog: s.verdict === 'log',
  message: s.message, setMessage: (e) => edit({ message: e.target.value }),
  enabled: s.enabled, toggleEnabled: () => edit({ enabled: !s.enabled }),
  simulate: () => set({ sim: 'done' }), simLabel: s.sim === 'done' ? 'Re-run' : 'Run', simNone: s.sim === 'fresh', simStale: s.sim === 'stale', simDone: s.sim === 'done',
  sim: { evaluated: 1284, matched, newlyBlocked: blocked, blockedColor: blocked > 0 ? 'var(--crit-text)' : 'var(--text)', users: Math.min(9, Math.ceil(matched / 12)), devices: Math.min(11, Math.ceil(matched / 10)), samples },
  doc, docHash: 'sha256 · ' + h.toString(16).padStart(8, '0') + '…',
  versions: s.versions,
};
"""

# ============================================================== 07 Approvals
APPR_BODY = content(page_head("Approvals", "Browser and AI-prompt operations waiting on a remote decision. The queue refreshes every 10 seconds.", '<span class="muted" style="font-size: 12.5px">{{pendingCount}} waiting · oldest {{oldest}} · updated 4 s ago</span>') + tpl("""
<div class="card card-flush">
  <table>
    <thead><tr><th>Requested</th><th>Channel</th><th>User</th><th>Device</th><th>What they asked for</th><th style="width: 380px">Decision</th></tr></thead>
    <tbody>
      <sc-for list="{{pending}}" as="a" hint-placeholder-count="3">
        <tr>
          <td class="muted">{{a.requested}}</td>
          <td>%s</td>
          <td class="mono" style="font-size: 12.5px">{{a.user}}</td>
          <td class="mono muted" style="font-size: 12.5px">{{a.device}}</td>
          <td style="white-space: normal; max-width: 360px">{{a.message}}</td>
          <td><div style="display: flex; gap: 6px; align-items: center"><input class="input" type="text" placeholder="Note (optional)" value="{{a.note}}" onChange="{{a.setNote}}" style="height: 32px; font-size: 12.5px"><button type="button" class="btn btn-sm" style="border-color: var(--good-border); color: var(--good-text)" onClick="{{a.approve}}">Approve</button><button type="button" class="btn btn-sm btn-danger" onClick="{{a.deny}}">Deny</button></div></td>
        </tr>
      </sc-for>
    </tbody>
  </table>
  <sc-if value="{{noPending}}" hint-placeholder-val="{{ false }}"><div style="padding: 40px; text-align: center; color: var(--text-3); font-size: 13.5px">Nothing is waiting on a decision.</div></sc-if>
</div>
<div class="card card-flush" style="flex-grow: 1; overflow: auto">
  <div style="padding: 14px 16px 10px; display: flex; flex-direction: column; gap: 2px"><h2 class="h2">Recently decided</h2><span class="muted" style="font-size: 12px">What happened to a request once it left the queue, and who decided it. Only the browser and AI-prompt "approve" verdict routes here.</span></div>
  <table>
    <thead><tr><th>Decided</th><th>Outcome</th><th>Channel</th><th>User</th><th>What they asked for</th><th>By</th><th>Note</th></tr></thead>
    <tbody>
      <sc-for list="{{decided}}" as="d" hint-placeholder-count="5">
        <tr><td class="muted">{{d.when}}</td><td>%s</td><td>%s</td><td class="mono" style="font-size: 12.5px">{{d.user}}</td><td style="white-space: normal; max-width: 320px">{{d.message}}</td><td class="mono muted" style="font-size: 12.5px">{{d.by}}</td><td class="muted">{{d.note}}</td></tr>
      </sc-for>
    </tbody>
  </table>
</div>
""", pill("a.ch"), pill("d.outcome"), pill("d.ch")), gap=16)

APPR_STATE = """{
  notes: {},
  pending: [
    { id: 'ap1', requested: '2 min ago', channel: 'ai_prompt', user: 'arjun.m@acme.in', device: 'IN-LT-0092', message: 'Send a prompt to chat.openai.com containing 4 customer_master records (name, PAN, phone) to draft a renewal email.' },
    { id: 'ap2', requested: '11 min ago', channel: 'browser_upload', user: 'neha.s@acme.in', device: 'IN-LT-0509', message: 'Upload onboarding_batch_12.xlsx (Aadhaar ×5, verified) to sharepoint.partner-bank.example.' },
    { id: 'ap3', requested: '34 min ago', channel: 'browser_upload', user: 'kiran.b@acme.in', device: 'IN-LT-0044', message: 'Upload vendor_bank_details.csv (IFSC ×12, in_bank_account ×12) to vendorportal.example.' },
  ],
  decided: [
    { when: '1 h ago', outcome: 'approved', channel: 'browser_upload', user: 'priya.n@acme.in', message: 'Upload kyc_summary_q3.pdf to drive.google.com', by: 'samiran@acme.in', note: 'Shared drive is the audit folder' },
    { when: '3 h ago', outcome: 'denied', channel: 'ai_prompt', user: 'devika.r@acme.in', message: 'Prompt with 2 PAN numbers to gemini.google.com', by: 'arjun.m@acme.in', note: 'Use the redacted template' },
    { when: 'Yesterday', outcome: 'approved', channel: 'ai_prompt', user: 'rahul.k@acme.in', message: 'Prompt with a CONFIDENTIAL policy excerpt to chat.openai.com', by: 'samiran@acme.in', note: '' },
    { when: 'Yesterday', outcome: 'denied', channel: 'browser_upload', user: 'maya.t@acme.in', message: 'Upload payroll_sep.xlsx to wetransfer.com', by: 'arjun.m@acme.in', note: 'Personal transfer service' },
  ]
}"""

APPR_VALS = """
const CH = (c) => c === 'ai_prompt' ? T('info', 'AI prompt') : T('neutral', 'Browser upload');
const decide = (a, approve) => set({
  pending: s.pending.filter(p => p.id !== a.id),
  decided: [{ when: 'just now', outcome: approve ? 'approved' : 'denied', channel: a.channel, user: a.user, message: a.message, by: 'samiran@acme.in', note: s.notes[a.id] || '' }].concat(s.decided),
});
return {
  pendingCount: s.pending.length, oldest: s.pending.length ? s.pending[s.pending.length - 1].requested : '—', noPending: s.pending.length === 0,
  pending: s.pending.map(a => ({ requested: a.requested, ch: CH(a.channel), user: a.user, device: a.device, message: a.message, note: s.notes[a.id] || '', setNote: (e) => set({ notes: Object.assign({}, s.notes, { [a.id]: e.target.value }) }), approve: () => decide(a, true), deny: () => decide(a, false) })),
  decided: s.decided.map(d => ({ when: d.when, outcome: d.outcome === 'approved' ? T('good', 'Approved') : T('crit', 'Denied'), ch: CH(d.channel), user: d.user, message: d.message, by: d.by, note: d.note || '—' })),
};
"""

# ============================================================== 08 Events
EV_BODY = tpl("""
<div style="box-sizing: border-box; display: grid; grid-template-columns: 250px minmax(0, 1fr); flex-grow: 1; overflow: hidden; min-height: 0">
  <aside aria-label="Filters" style="box-sizing: border-box; padding: 24px 20px; border-right: 1px solid var(--hairline); background: var(--rail); display: flex; flex-direction: column; gap: 14px; overflow: auto">
    <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Filters</h2><sc-if value="{{anyFilter}}" hint-placeholder-val="{{ false }}"><button type="button" class="link" style="font-size: 12px" onClick="{{clear}}">clear {{activeCount}}</button></sc-if></div>
    <div class="field"><label for="fw">When</label><select id="fw" class="input" value="{{window}}" onChange="{{setWindow}}"><option value="1h">Last hour</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="30d">Last 30 days</option><option value="all">All time</option></select></div>
    <div class="field"><label for="fc">Channel</label><select id="fc" class="input" value="{{channel}}" onChange="{{setChannel}}"><option value="">Any</option><option value="ai_prompt">ai_prompt</option><option value="archive">archive</option><option value="browser_upload">browser_upload</option><option value="clipboard">clipboard</option><option value="cloud_sync">cloud_sync</option><option value="email">email</option><option value="file">file</option><option value="fim">fim</option><option value="network_share">network_share</option><option value="print">print</option><option value="removable">removable</option><option value="screenshot">screenshot</option><option value="usb">usb</option></select></div>
    <div class="field"><label for="fd">Destination</label><select id="fd" class="input" value="{{dest}}" onChange="{{setDest}}"><option value="">Any</option><option value="external">external</option><option value="internal">internal</option><option value="personal">personal</option><option value="printer">printer</option><option value="removable">removable</option><option value="share">share</option></select></div>
    <div class="field"><label for="fv">Verdict</label><select id="fv" class="input" value="{{verdict}}" onChange="{{setVerdict}}"><option value="">Any</option><option value="allow">allow</option><option value="approve">approve</option><option value="block">block</option><option value="encrypt">encrypt</option><option value="justify">justify</option><option value="log">log</option><option value="quarantine">quarantine</option><option value="warn">warn</option></select></div>
    <div class="field"><label for="fr">Risk at least</label><select id="fr" class="input" value="{{minRisk}}" onChange="{{setMinRisk}}"><option value="0">Any</option><option value="40">40 · medium</option><option value="60">60 · high</option><option value="80">80 · critical</option></select></div>
    <div class="field"><label for="fp">Path contains</label><input id="fp" class="input" type="search" placeholder="customers.csv" value="{{path}}" onChange="{{setPath}}"></div>
    <div class="field"><label for="fu">User</label><input id="fu" class="input mono" type="search" placeholder="exact match" value="{{actor}}" onChange="{{setActor}}"></div>
    <sc-if value="{{hasDevice}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="info" style="align-items: center"><span style="flex-grow: 1">Device: <span class="mono">{{deviceLabel}}</span></span><button type="button" class="link" onClick="{{clearDevice}}" style="color: inherit">remove</button></div></sc-if>
    <details style="margin-top: auto" open="{{estateOpen}}"><summary style="font-size: 12.5px; font-weight: 700; display: flex; align-items: center; gap: 6px" onClick="{{toggleEstate}}">%s Removable media in this fleet</summary>
      <div style="display: flex; flex-direction: column; gap: 4px; margin-top: 8px">
        <sc-for list="{{vendors}}" as="v" hint-placeholder-count="3"><button type="button" class="chip" aria-pressed="{{v.on}}" onClick="{{v.pick}}" style="justify-content: space-between; height: 30px"><span>{{v.name}}</span><span class="mono muted" style="font-size: 11px">{{v.count}} · {{v.endpoints}} endpoints</span></button></sc-for>
        <span class="muted" style="font-size: 11px">unidentified · 2 devices reported no vendor id</span>
      </div>
    </details>
  </aside>
  <div style="box-sizing: border-box; padding: 24px 32px; display: flex; flex-direction: column; gap: 14px; overflow: hidden; min-width: 0">
    %s
    <div class="card card-flush" style="flex-grow: 1; overflow: auto">
      <table>
        <thead><tr><th>When</th><th>Channel</th><th>Object</th><th>Destination</th><th>Label</th><th>Detected</th><th>Verdict</th><th>Risk</th></tr></thead>
        <tbody>
          <sc-for list="{{rows}}" as="e" hint-placeholder-count="10">
            <tr>
              <td class="muted" style="white-space: nowrap">{{e.when}}</td>
              <td class="mono" style="font-size: 12px">{{e.channel}}</td>
              <td><div style="display: flex; flex-direction: column"><span class="mono" style="font-size: 12px">{{e.path}}</span><span class="muted" style="font-size: 11px">{{e.user}} · {{e.device}}</span></div></td>
              <td><button type="button" class="link" style="font-weight: 500; text-align: left" onClick="{{e.pickDevice}}" title="Show everything sent here"><span style="display: flex; flex-direction: column"><span style="font-size: 12.5px">{{e.destKind}}</span><span class="mono muted" style="font-size: 11px">{{e.dest}}</span></span></button></td>
              <td class="mono" style="font-size: 11.5px; color: var(--text-2)">{{e.label}}</td>
              <td style="white-space: normal; min-width: 160px"><span style="font-size: 12px">{{e.detected}}</span><sc-if value="{{e.edm}}" hint-placeholder-val="{{ false }}"><span style="display: block; font-size: 11px; color: var(--serious-text)">{{e.edmText}}</span></sc-if></td>
              <td>%s</td>
              <td><div style="display: flex; flex-direction: column; gap: 3px">%s<span class="muted" style="font-size: 10.5px; white-space: normal; max-width: 180px">{{e.factors}}</span></div></td>
            </tr>
          </sc-for>
        </tbody>
      </table>
      <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 48px; text-align: center; color: var(--text-3); font-size: 13.5px">No events match these filters. Widen the time window or clear a filter.</div></sc-if>
    </div>
    <div style="display: flex; align-items: center; justify-content: space-between">
      <span class="muted" style="font-size: 12px">Paged by timestamp, not by offset, so rows arriving while you read cannot shuffle the page under you.</span>
      <button type="button" class="btn btn-sm" onClick="{{loadMore}}" disabled="{{exhausted}}">{{moreLabel}}</button>
    </div>
  </div>
</div>
""", icon("chev", I14), page_head("Events", "{{status}}", '<button type="button" class="btn" onClick="{{refresh}}">%s Refresh</button>' % icon("refresh", I14)), pill("e.verdict"), pill("e.risk"))

EV_STATE = """{
  window: '7d', channel: '', dest: '', verdict: '', minRisk: 0, path: '', actor: '', device: '', pages: 1, estate: false, tick: 0,
  events: [
    { when: '09:31', ago: 0.3, channel: 'browser_upload', path: 'kyc_batch_q3 (1).xlsx', user: 'priya.n', device: 'IN-LT-0417', destKind: 'external', dest: 'drive.google.com', label: 'RESTRICTED', detected: 'aadhaar 12 · pan 4', edm: false, verdict: 'block', risk: 84, factors: 'severity +40 · identifiers +24 · destination +12 · repeat +8' },
    { when: '09:16', ago: 0.5, channel: 'ai_prompt', path: 'prompt (2 Aadhaar)', user: 'priya.n', device: 'IN-LT-0417', destKind: 'external', dest: 'chat.openai.com', label: '—', detected: 'aadhaar 2', edm: false, verdict: 'block', risk: 72, factors: 'severity +40 · identifiers +20 · AI destination +12' },
    { when: '09:14', ago: 0.5, channel: 'browser_upload', path: 'kyc_batch_q3.xlsx', user: 'priya.n', device: 'IN-LT-0417', destKind: 'external', dest: 'drive.google.com', label: 'RESTRICTED', detected: 'aadhaar 12 · pan 4', edm: false, verdict: 'block', risk: 76, factors: 'severity +40 · identifiers +24 · destination +12' },
    { when: '08:52', ago: 0.9, channel: 'ai_prompt', path: 'prompt (6 rows)', user: 'arjun.m', device: 'IN-LT-0092', destKind: 'external', dest: 'chat.openai.com', label: '—', detected: 'pan 6 · in_mobile 6', edm: true, verdict: 'block', risk: 67, factors: 'severity +40 · EDM +20 · AI destination +7' },
    { when: '08:10', ago: 1.6, channel: 'browser_upload', path: 'onboarding.zip', user: 'neha.s', device: 'IN-LT-0509', destKind: 'personal', dest: 'wetransfer.com', label: 'CONFIDENTIAL', detected: 'aadhaar 5', edm: false, verdict: 'block', risk: 58, factors: 'severity +40 · identifiers +12 · personal +6' },
    { when: '07:31', ago: 2.2, channel: 'clipboard', path: '2 PAN numbers', user: 'devika.r', device: 'IN-LT-0331', destKind: 'personal', dest: 'web.whatsapp.com', label: '—', detected: 'pan 2', edm: false, verdict: 'warn', risk: 38, factors: 'severity +25 · identifiers +8 · personal +5' },
    { when: '06:48', ago: 3, channel: 'email', path: 'vendor_list.xlsx', user: 'kiran.b', device: 'IN-LT-0044', destKind: 'personal', dest: 'gmail.com', label: 'INTERNAL', detected: 'ifsc 3', edm: false, verdict: 'log', risk: 29, factors: 'severity +15 · identifiers +8 · personal +6' },
    { when: 'Yest 22:05', ago: 12, channel: 'cloud_sync', path: 'Reports/…/5 files', user: 'kiosk', device: 'ops-kiosk-03', destKind: 'personal', dest: 'OneDrive personal', label: 'CONFIDENTIAL', detected: 'nothing specific', edm: false, verdict: 'warn', risk: 34, factors: 'severity +25 · personal +6 · after hours +3' },
    { when: 'Yest 17:40', ago: 16, channel: 'usb', path: 'payroll_sep.xlsx', user: 'finance-share', device: 'IN-DT-0210', destKind: 'removable', dest: 'SanDisk Ultra 64GB', label: 'RESTRICTED', detected: 'pan 9 · ifsc 3', edm: false, verdict: 'block', risk: 61, factors: 'severity +40 · identifiers +15 · after hours +6' },
    { when: 'Yest 15:12', ago: 19, channel: 'print', path: 'audit_binder.pdf', user: 'rahul.k', device: 'IN-LT-0128', destKind: 'printer', dest: 'HP LaserJet 4th floor', label: 'CONFIDENTIAL', detected: 'nothing specific', edm: false, verdict: 'log', risk: 17, factors: 'severity +15 · label +2' },
    { when: 'Yest 11:00', ago: 23, channel: 'clipboard', path: '40 rows', user: 'maya.t', device: 'IN-LT-0271', destKind: 'internal', dest: 'crm.acme.in', label: '—', detected: 'in_mobile 40', edm: false, verdict: 'log', risk: 12, factors: 'severity +12' },
    { when: '2 d ago', ago: 50, channel: 'usb', path: 'photos/', user: 'rahul.k', device: 'IN-LT-0128', destKind: 'removable', dest: 'Kingston DataTraveler', label: '—', detected: 'nothing specific', edm: false, verdict: 'allow', risk: 0, factors: '' },
    { when: '3 d ago', ago: 70, channel: 'network_share', path: 'Q3/board_pack.pptx', user: 'samiran', device: 'IN-LT-0001', destKind: 'share', dest: '\\\\\\\\fs01\\\\board', label: 'RESTRICTED', detected: 'nothing specific', edm: false, verdict: 'log', risk: 21, factors: 'severity +15 · label +6' },
    { when: '9 d ago', ago: 220, channel: 'screenshot', path: 'screen capture', user: 'devika.r', device: 'IN-LT-0331', destKind: 'internal', dest: 'local', label: 'CONFIDENTIAL', detected: 'nothing specific', edm: false, verdict: 'warn', risk: 26, factors: 'severity +20 · label +6' },
  ]
}"""

EV_VALS = """
const HOURS = { '1h': 1, '24h': 24, '7d': 168, '30d': 720, 'all': Infinity };
const all = s.events.filter(e => e.ago <= HOURS[s.window] && (!s.channel || e.channel === s.channel) && (!s.dest || e.destKind === s.dest) && (!s.verdict || e.verdict === s.verdict) && e.risk >= Number(s.minRisk) && (!s.path || e.path.toLowerCase().includes(s.path.toLowerCase())) && (!s.actor || e.user === s.actor.replace(/@.*/, '')) && (!s.device || e.dest === s.device));
const pageSize = 8;
const visible = all.slice(0, pageSize * s.pages);
const active = [s.window !== 'all', !!s.channel, !!s.dest, !!s.verdict, Number(s.minRisk) > 0, !!s.path, !!s.actor, !!s.device].filter(Boolean).length;
const vendors = [{ name: 'SanDisk', count: 41, endpoints: 9, key: 'SanDisk Ultra 64GB' }, { name: 'Kingston', count: 12, endpoints: 4, key: 'Kingston DataTraveler' }, { name: 'Samsung', count: 3, endpoints: 1, key: 'Samsung BAR' }];
return {
  window: s.window, setWindow: (e) => set({ window: e.target.value, pages: 1 }), channel: s.channel, setChannel: (e) => set({ channel: e.target.value, pages: 1 }), dest: s.dest, setDest: (e) => set({ dest: e.target.value, pages: 1 }),
  verdict: s.verdict, setVerdict: (e) => set({ verdict: e.target.value, pages: 1 }), minRisk: String(s.minRisk), setMinRisk: (e) => set({ minRisk: Number(e.target.value), pages: 1 }),
  path: s.path, setPath: (e) => set({ path: e.target.value, pages: 1 }), actor: s.actor, setActor: (e) => set({ actor: e.target.value, pages: 1 }),
  hasDevice: !!s.device, deviceLabel: s.device, clearDevice: () => set({ device: '' }),
  anyFilter: active > 0, activeCount: active + (active === 1 ? ' filter' : ' filters'), clear: () => set({ window: 'all', channel: '', dest: '', verdict: '', minRisk: 0, path: '', actor: '', device: '', pages: 1 }),
  estateOpen: s.estate, toggleEstate: (e) => { e.preventDefault(); set({ estate: !s.estate }); },
  vendors: vendors.map(v => ({ name: v.name, count: v.count, endpoints: v.endpoints, on: s.device === v.key, pick: () => set({ device: s.device === v.key ? '' : v.key, dest: '', pages: 1 }) })),
  status: 'Showing ' + visible.length + (visible.length < all.length ? ' so far' : '') + ' of ' + all.length + ' events' + (active ? ' · ' + active + ' filter' + (active === 1 ? '' : 's') + ' active' : '') + ' · file contents never leave the endpoint, only detector counts',
  refresh: () => set({ tick: s.tick + 1 }),
  rows: visible.map(e => ({ when: e.when, channel: e.channel, path: e.path, user: e.user, device: e.device, destKind: e.destKind, dest: e.dest, label: e.label, detected: e.detected, edm: e.edm, edmText: '6 of our own records (customer_master)', verdict: VERDICT(e.verdict, false), risk: e.risk ? RISK(e.risk) : T('neutral', '—'), factors: e.factors || 'derivation not recorded', pickDevice: () => set({ device: e.dest, pages: 1 }) })),
  empty: visible.length === 0,
  exhausted: visible.length >= all.length, moreLabel: visible.length >= all.length ? 'All ' + all.length + ' loaded' : 'Load ' + Math.min(pageSize, all.length - visible.length) + ' more', loadMore: () => set({ pages: s.pages + 1 }),
};
"""

# ============================================================== 09 Data at rest
DAR_BODY = content(page_head("Data at rest", "What the last scan found on the fleet, and where it is sitting. Agents scan weekly in the background and pause while the machine is in use.", '<button type="button" class="btn" onClick="{{refresh}}">%s Refresh</button>' % icon("refresh", I14)) + tpl("""
<div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px">
  <sc-for list="{{labels}}" as="l" hint-placeholder-count="4">
    <button type="button" class="tile" aria-pressed="{{l.on}}" onClick="{{l.pick}}" style="text-align: left; border-color: {{l.border}}; cursor: pointer">
      <span class="l" style="display: flex; align-items: center; gap: 8px"><span class="dot" style="background: {{l.dot}}"></span>{{l.name}}</span>
      <span class="v display">{{l.files}}<span style="font-size: 14px; color: var(--text-3)"> files</span></span>
      <span class="n">{{l.size}} across {{l.devices}} devices</span>
      <sc-if value="{{l.hasEdm}}" hint-placeholder-val="{{ false }}"><span style="font-size: 12px; color: var(--serious-text)">{{l.edm}} hold your own records</span></sc-if>
    </button>
  </sc-for>
</div>
<div style="display: flex; align-items: center; gap: 10px">
  <label for="dq" style="display: flex; align-items: center; gap: 10px; width: 300px; height: 34px; padding: 0 12px; border-radius: 9px; background: var(--surface); border: 1px solid var(--border-strong); color: var(--muted); font-size: 13px">%s<input id="dq" type="search" placeholder="Filter by path or device" value="{{q}}" onChange="{{setQ}}" style="flex-grow: 1; border: 0; outline: 0; background: transparent; font-size: 13px; min-width: 0"></label>
  <button type="button" class="chip" aria-pressed="{{edmOnly}}" onClick="{{toggleEdm}}">Contains our records</button>
  <button type="button" class="chip" aria-pressed="{{truncOnly}}" onClick="{{toggleTrunc}}">Exceeded scan budget</button>
  <span class="muted" style="margin-left: auto; font-size: 12.5px">{{shown}} {{label}} files</span>
</div>
<div class="card card-flush" style="flex-grow: 1; overflow: auto">
  <table>
    <thead><tr><th>File</th><th>Device</th><th class="num">Size</th><th>Contains</th><th>Last modified</th><th>First seen</th></tr></thead>
    <tbody>
      <sc-for list="{{rows}}" as="f" hint-placeholder-count="8">
        <tr>
          <td><div style="display: flex; flex-direction: column"><span class="mono" style="font-size: 12px">{{f.path}}</span><sc-if value="{{f.truncated}}" hint-placeholder-val="{{ false }}"><span style="font-size: 11px; color: var(--warn-text)">counts are a floor; the file exceeded the scan budget</span></sc-if><sc-if value="{{f.userApplied}}" hint-placeholder-val="{{ false }}"><span class="muted" style="font-size: 11px">{{f.label}} via label floor (dssonectl label set)</span></sc-if></div></td>
          <td class="mono muted" style="font-size: 12.5px">{{f.device}}</td>
          <td class="num mono" style="font-size: 12.5px">{{f.size}}</td>
          <td style="white-space: normal; min-width: 180px"><span style="font-size: 12px">{{f.contains}}</span><sc-if value="{{f.hasEdm}}" hint-placeholder-val="{{ false }}"><span style="display: block; font-size: 11px; color: var(--serious-text)">{{f.edm}}</span></sc-if></td>
          <td class="muted">{{f.modified}}</td>
          <td class="muted">{{f.first}}</td>
        </tr>
      </sc-for>
    </tbody>
  </table>
  <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 48px; text-align: center; color: var(--text-3); font-size: 13.5px">No {{label}} files match.</div></sc-if>
</div>
<span class="muted" style="font-size: 12px">A file leaves this list when a completed scan no longer finds it. Scans are rate-limited and resumable.</span>
""", icon("search", 'width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"')), gap=16)

DAR_STATE = """{
  label: 'RESTRICTED', q: '', edmOnly: false, truncOnly: false, tick: 0,
  labels: [
    { name: 'RESTRICTED', files: 412, size: '18.4 GB', devices: 37, edm: 14, dot: 'var(--crit)' },
    { name: 'CONFIDENTIAL', files: 2310, size: '91.2 GB', devices: 112, edm: 3, dot: 'var(--serious)' },
    { name: 'INTERNAL', files: 8804, size: '240 GB', devices: 139, edm: 0, dot: 'var(--warn)' },
    { name: 'PUBLIC', files: 1120, size: '12 GB', devices: 88, edm: 0, dot: 'var(--good)' },
  ],
  files: [
    { label: 'RESTRICTED', path: 'C:\\\\Users\\\\priya.n\\\\Downloads\\\\kyc_batch_q3.xlsx', device: 'IN-LT-0417', size: '4.1 MB', contains: 'aadhaar 412 · pan 388 · in_mobile 402', edm: '388 records from customer_master', truncated: false, userApplied: false, modified: '2 d ago', first: '12 d ago' },
    { label: 'RESTRICTED', path: 'D:\\\\Finance\\\\payroll_sep.xlsx', device: 'IN-DT-0210', size: '1.9 MB', contains: 'pan 212 · ifsc 212 · in_bank_account 212', edm: '', truncated: false, userApplied: false, modified: '1 d ago', first: '30 d ago' },
    { label: 'RESTRICTED', path: '/Users/devika/Documents/vendors_master.csv', device: 'IN-LT-0331', size: '38 MB', contains: 'gstin 1,204 · pan 1,204 · in_bank_account 980', edm: '', truncated: true, userApplied: false, modified: '9 d ago', first: '41 d ago' },
    { label: 'RESTRICTED', path: 'C:\\\\Shared\\\\HR\\\\employee_master_2026.xlsx', device: 'IN-LT-0001', size: '7.7 MB', contains: 'aadhaar 1,480 · pan 1,480 · in_mobile 1,480', edm: '1,480 records from employee_master', truncated: false, userApplied: true, modified: '14 d ago', first: '90 d ago' },
    { label: 'RESTRICTED', path: 'C:\\\\Users\\\\neha.s\\\\Desktop\\\\onboarding_batch_12.xlsx', device: 'IN-LT-0509', size: '640 KB', contains: 'aadhaar 52 · pan 52', edm: '', truncated: false, userApplied: false, modified: '3 d ago', first: '3 d ago' },
    { label: 'RESTRICTED', path: 'C:\\\\Users\\\\kiran.b\\\\Downloads\\\\vendor_bank_details.csv', device: 'IN-LT-0044', size: '210 KB', contains: 'ifsc 120 · in_bank_account 120', edm: '', truncated: false, userApplied: false, modified: '6 d ago', first: '6 d ago' },
    { label: 'CONFIDENTIAL', path: 'C:\\\\Users\\\\rahul.k\\\\Documents\\\\audit_binder.pdf', device: 'IN-LT-0128', size: '22 MB', contains: 'nothing specific', edm: '', truncated: false, userApplied: true, modified: '1 d ago', first: '2 d ago' },
    { label: 'CONFIDENTIAL', path: '/home/maya/reports/board_pack_q3.pptx', device: 'IN-LT-0271', size: '18 MB', contains: 'nothing specific', edm: '', truncated: false, userApplied: false, modified: '4 d ago', first: '4 d ago' },
    { label: 'CONFIDENTIAL', path: 'C:\\\\Users\\\\arjun.m\\\\OneDrive\\\\renewals.xlsx', device: 'IN-LT-0092', size: '2.2 MB', contains: 'pan 96 · in_mobile 96', edm: '96 records from customer_master', truncated: false, userApplied: false, modified: '1 d ago', first: '20 d ago' },
    { label: 'INTERNAL', path: 'C:\\\\Users\\\\samiran\\\\Documents\\\\roadmap.docx', device: 'IN-LT-0001', size: '1.1 MB', contains: 'nothing specific', edm: '', truncated: false, userApplied: false, modified: '5 d ago', first: '60 d ago' },
    { label: 'PUBLIC', path: 'C:\\\\Marketing\\\\brochure_2026.pdf', device: 'IN-LT-0509', size: '9 MB', contains: 'nothing specific', edm: '', truncated: false, userApplied: false, modified: '30 d ago', first: '30 d ago' },
  ]
}"""

DAR_VALS = """
const q = s.q.trim().toLowerCase();
const rows = s.files.filter(f => f.label === s.label && (!q || f.path.toLowerCase().includes(q) || f.device.toLowerCase().includes(q)) && (!s.edmOnly || !!f.edm) && (!s.truncOnly || f.truncated));
return {
  labels: s.labels.map(l => ({ name: l.name, files: l.files.toLocaleString(), size: l.size, devices: l.devices, edm: l.edm, hasEdm: l.edm > 0, dot: l.dot, on: s.label === l.name, border: s.label === l.name ? 'var(--accent-border)' : 'var(--border)', pick: () => set({ label: l.name }) })),
  label: s.label, q: s.q, setQ: (e) => set({ q: e.target.value }), edmOnly: s.edmOnly, toggleEdm: () => set({ edmOnly: !s.edmOnly }), truncOnly: s.truncOnly, toggleTrunc: () => set({ truncOnly: !s.truncOnly }),
  shown: rows.length, empty: rows.length === 0, refresh: () => set({ tick: s.tick + 1 }),
  rows: rows.map(f => Object.assign({}, f, { hasEdm: !!f.edm })),
};
"""

# ============================================================== 10 Data flow
DF_BODY = content(page_head("Data flow", "Where labelled data actually moved, by label, channel and destination. Not just what happened on any one incident.", """
<select class="input" aria-label="Time window" value="{{window}}" onChange="{{setWindow}}" style="width: 160px; height: 34px"><option value="7d">Last 7 days</option><option value="30d">Last 30 days</option><option value="90d">Last 90 days</option><option value="all">All time</option></select>
<button type="button" class="btn" onClick="{{refresh}}">%s Refresh</button>""" % icon("refresh", I14)) + tpl("""
<div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px">
  <div class="tile"><span class="l">Events</span><span class="v display">{{k.events}}</span><span class="n">on labelled data, {{windowLabel}}</span></div>
  <div class="tile"><span class="l">Would block</span><span class="v display">{{k.blocked}}</span><span class="n">{{k.pct}} % of events on these paths</span></div>
  <div class="tile"><span class="l">Paths tracked</span><span class="v display">{{k.paths}}</span><span class="n">label × channel × destination</span></div>
  <div class="tile" data-attn="{{k.attn}}"><span class="l">Highest risk</span><span class="v display">{{k.max}}</span><span class="n">out of 100</span></div>
</div>
<div class="card" style="flex-grow: 1; gap: 12px; overflow: auto">
  <div style="display: flex; align-items: center; justify-content: space-between">
    <h2 class="h2">Events by path</h2>
    <div style="display: flex; gap: 14px; font-size: 12px; color: var(--text-3)"><span style="display: inline-flex; align-items: center; gap: 6px"><span aria-hidden="true" style="width: 10px; height: 10px; border-radius: 2px; background: {{accent}}"></span>Would block</span><span style="display: inline-flex; align-items: center; gap: 6px"><span aria-hidden="true" style="width: 10px; height: 10px; border-radius: 2px; background: var(--r1)"></span>Reached destination</span></div>
  </div>
  <div style="display: flex; gap: 8px">
    <button type="button" class="chip" aria-pressed="{{sortEvents}}" onClick="{{bySortEvents}}">Sort by events</button>
    <button type="button" class="chip" aria-pressed="{{sortRisk}}" onClick="{{bySortRisk}}">Sort by risk</button>
    <button type="button" class="chip" aria-pressed="{{onlyRestricted}}" onClick="{{toggleRestricted}}">RESTRICTED only</button>
  </div>
  <div style="display: grid; grid-template-columns: 300px minmax(0, 1fr) 220px; gap: 0 16px; align-items: center">
    <sc-for list="{{edges}}" as="e" hint-placeholder-count="8">
      <div style="display: flex; flex-direction: column; padding: 7px 0; min-width: 0"><span style="font-size: 12.5px; font-weight: 600; display: flex; align-items: center; gap: 8px"><span class="dot" style="background: {{e.dot}}"></span>{{e.label}} · {{e.channel}}</span><span class="mono muted" style="font-size: 11px">→ {{e.dest}}</span></div>
      <div style="display: flex; height: 18px; border-radius: 4px; overflow: hidden; background: var(--track)" role="img" aria-label="{{e.alt}}"><span style="width: {{e.blockedPct}}%; background: {{accent}}"></span><span style="width: {{e.reachedPct}}%; background: var(--r1)"></span></div>
      <div style="display: flex; flex-direction: column; align-items: flex-end; padding: 7px 0"><span class="mono" style="font-size: 13px; font-weight: 600">{{e.total}}</span><span class="muted" style="font-size: 11px">{{e.blocked}} would block · risk {{e.risk}} · {{e.last}}</span></div>
    </sc-for>
  </div>
  <div class="mono" style="display: flex; justify-content: space-between; font-size: 10.5px; color: var(--muted); padding-left: 316px; padding-right: 236px"><span>0</span><span>{{axis1}}</span><span>{{axis2}}</span><span>{{axis3}}</span><span>{{axisMax}}</span></div>
  <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 32px; text-align: center; color: var(--text-3); font-size: 13.5px">No labelled data moved in this window. Widen it, or nothing has matched a detector yet.</div></sc-if>
</div>
"""), gap=16)

DF_STATE = """{ window: '30d', sort: 'events', restricted: false, tick: 0,
  edges: [
    { label: 'RESTRICTED', channel: 'browser_upload', dest: 'drive.google.com', kind: 'external', d7: [38, 24], d30: [141, 96], d90: [402, 261], risk: 84, last: '4 min ago' },
    { label: 'RESTRICTED', channel: 'usb', dest: 'removable media', kind: 'removable', d7: [12, 9], d30: [66, 48], d90: [180, 139], risk: 61, last: '1 h ago' },
    { label: 'CONFIDENTIAL', channel: 'ai_prompt', dest: 'chat.openai.com', kind: 'external', d7: [21, 14], d30: [88, 51], d90: [210, 122], risk: 72, last: '19 min ago' },
    { label: 'CONFIDENTIAL', channel: 'email', dest: 'personal mail', kind: 'personal', d7: [6, 1], d30: [31, 4], d90: [90, 12], risk: 45, last: '3 h ago' },
    { label: 'CONFIDENTIAL', channel: 'cloud_sync', dest: 'OneDrive personal', kind: 'personal', d7: [9, 0], d30: [40, 0], d90: [131, 2], risk: 34, last: '2 h ago' },
    { label: 'INTERNAL', channel: 'network_share', dest: '\\\\\\\\fs01', kind: 'share', d7: [140, 0], d30: [612, 0], d90: [1804, 0], risk: 21, last: '3 d ago' },
    { label: 'INTERNAL', channel: 'print', dest: 'office printers', kind: 'printer', d7: [44, 0], d30: [190, 0], d90: [560, 0], risk: 17, last: '3 h ago' },
    { label: 'RESTRICTED', channel: 'clipboard', dest: 'web.whatsapp.com', kind: 'personal', d7: [4, 2], d30: [18, 9], d90: [47, 26], risk: 38, last: '2 h ago' },
  ] }"""

DF_VALS = """
const key = s.window === '7d' ? 'd7' : s.window === '90d' || s.window === 'all' ? 'd90' : 'd30';
let edges = s.edges.filter(e => !s.restricted || e.label === 'RESTRICTED').map(e => ({ e, total: e[key][0], blocked: e[key][1] }));
edges.sort((a, b) => s.sort === 'risk' ? b.e.risk - a.e.risk : b.total - a.total);
const max = Math.max(1, ...edges.map(x => x.total));
const nice = Math.ceil(max / 100) * 100 || 100;
const events = edges.reduce((a, x) => a + x.total, 0), blocked = edges.reduce((a, x) => a + x.blocked, 0);
const maxRisk = edges.reduce((a, x) => Math.max(a, x.e.risk), 0);
const DOT = { RESTRICTED: 'var(--crit)', CONFIDENTIAL: 'var(--serious)', INTERNAL: 'var(--warn)' };
return {
  window: s.window, setWindow: (e) => set({ window: e.target.value }), windowLabel: { '7d': 'last 7 days', '30d': 'last 30 days', '90d': 'last 90 days', all: 'all time' }[s.window], refresh: () => set({ tick: s.tick + 1 }),
  sortEvents: s.sort === 'events', sortRisk: s.sort === 'risk', bySortEvents: () => set({ sort: 'events' }), bySortRisk: () => set({ sort: 'risk' }), onlyRestricted: s.restricted, toggleRestricted: () => set({ restricted: !s.restricted }),
  k: { events: events.toLocaleString(), blocked: blocked.toLocaleString(), pct: events ? Math.round(blocked / events * 100) : 0, paths: edges.length, max: maxRisk, attn: maxRisk >= 80 ? 'crit' : maxRisk >= 60 ? 'warn' : '' },
  edges: edges.map(({ e, total, blocked }) => ({ label: e.label, channel: e.channel, dest: e.dest, dot: DOT[e.label], total: total.toLocaleString(), blocked, risk: e.risk, last: e.last, blockedPct: (blocked / nice * 100).toFixed(1), reachedPct: ((total - blocked) / nice * 100).toFixed(1), alt: e.label + ' via ' + e.channel + ' to ' + e.dest + ': ' + blocked + ' would block, ' + (total - blocked) + ' reached' })),
  axis1: nice / 4, axis2: nice / 2, axis3: nice * 3 / 4, axisMax: nice, empty: edges.length === 0,
};
"""

# ============================================================== 11 My activity
MY_BODY = content(page_head("My activity", "Everything this console has recorded about samiran@acme.in's own actions, and why. Nothing about anyone else.", '<button type="button" class="btn" onClick="{{refresh}}">%s Refresh</button>' % icon("refresh", I14)) + tpl("""
<div class="notice" data-tone="info">This page only ever shows your own activity, not the whole fleet. The server pins the actor; the console cannot ask for anyone else.</div>
<div class="card card-flush" style="flex-grow: 1; overflow: auto">
  <table>
    <thead><tr><th>When</th><th>What happened</th><th>Detected</th><th>Outcome</th></tr></thead>
    <tbody>
      <sc-for list="{{rows}}" as="r" hint-placeholder-count="8">
        <tr><td class="muted">{{r.when}}</td><td><div style="display: flex; flex-direction: column"><span>{{r.what}}</span><span class="mono muted" style="font-size: 11.5px">{{r.object}}</span></div></td><td class="muted" style="white-space: normal">{{r.detected}}</td><td><div style="display: flex; align-items: center; gap: 8px">%s<span style="font-size: 12.5px; white-space: normal">{{r.outcome}}</span></div></td></tr>
      </sc-for>
    </tbody>
  </table>
</div>
<div style="display: flex; justify-content: flex-end"><button type="button" class="btn btn-sm" onClick="{{loadMore}}" disabled="{{exhausted}}">{{moreLabel}}</button></div>
""", pill("r.v")), gap=16)

MY_STATE = """{ pages: 1, tick: 0, rows: [
  { when: 'Today 10:02', what: 'Uploaded a file', object: 'board_pack_q3.pptx → sharepoint.acme.in', detected: 'nothing specific · CONFIDENTIAL', v: 'allow' },
  { when: 'Today 09:40', what: 'Copied to clipboard', object: '3 rows from crm.acme.in', detected: 'in_mobile 3', v: 'log' },
  { when: 'Yesterday 18:12', what: 'Printed a document', object: 'vendor_contract.pdf → HP LaserJet 4th floor', detected: 'gstin 1 · CONFIDENTIAL', v: 'warn' },
  { when: 'Yesterday 15:30', what: 'Attached a file to email', object: 'roadmap.docx → outlook.office.com', detected: 'nothing specific · INTERNAL', v: 'allow' },
  { when: 'Mon 11:05', what: 'Pasted into an AI assistant', object: 'chat.openai.com', detected: 'nothing specific', v: 'log' },
  { when: 'Mon 09:15', what: 'Copied files to removable media', object: 'photos/ → Kingston DataTraveler', detected: 'nothing specific', v: 'allow' },
  { when: 'Sun 21:44', what: 'Synced a folder', object: 'Reports/ → OneDrive (work)', detected: 'pan 2 · CONFIDENTIAL', v: 'justify' },
  { when: 'Fri 17:02', what: 'Uploaded a file', object: 'payslip_aug.pdf → wetransfer.com', detected: 'pan 1 · in_bank_account 1', v: 'block' },
  { when: 'Fri 12:30', what: 'Read a labelled file', object: 'employee_master_2026.xlsx', detected: 'aadhaar 1,480 · RESTRICTED', v: 'log' },
  { when: 'Thu 08:50', what: 'Screenshot', object: 'local', detected: 'nothing specific', v: 'allow' },
] }"""

MY_VALS = """
const OUT = { allow: 'Allowed', log: 'Recorded, nothing else happened', warn: 'You were shown a warning', justify: 'You were asked for a reason', approve: 'Approved by someone else before it went through', block: 'Blocked (monitor mode: not actually stopped)', quarantine: 'Quarantined', encrypt: 'Encrypted before it left' };
const size = 6, vis = s.rows.slice(0, size * s.pages);
return { refresh: () => set({ tick: s.tick + 1 }), rows: vis.map(r => Object.assign({}, r, { v: VERDICT(r.v, false), outcome: OUT[r.v] })), exhausted: vis.length >= s.rows.length, moreLabel: vis.length >= s.rows.length ? 'Nothing older' : 'Load more', loadMore: () => set({ pages: s.pages + 1 }) };
"""


def build():
    both("PolicyEditor", "Policy editor", "Policies", 1040, POL_BODY, POL_STATE, POL_VALS)
    both("Approvals", "Approvals queue", "Approvals", 900, APPR_BODY, APPR_STATE, APPR_VALS)
    both("Events", "Events", "Events", 1000, EV_BODY, EV_STATE, EV_VALS)
    both("DataAtRest", "Data at rest", "Data at rest", 960, DAR_BODY, DAR_STATE, DAR_VALS)
    both("DataFlow", "Data flow analytics", "Data flow", 900, DF_BODY, DF_STATE, DF_VALS)
    both("MyActivity", "My activity", "My activity", 900, MY_BODY, MY_STATE, MY_VALS)
