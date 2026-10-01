from common import *

# ============================================================== 17 Compliance
COMP_BODY = content(page_head("Compliance", "Every status here is a query against this deployment's own data, run just now. Not a setting anyone ticked.", """
<a href="https://example.invalid/compliance/export.csv" class="btn">%s CSV</a>
<a href="https://example.invalid/compliance/export.pdf" class="btn">%s PDF</a>
<button type="button" class="btn" onClick="{{reevaluate}}">%s Re-evaluate</button>
<button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{record}}">{{recordLabel}}</button>""" % (icon("download", I14), icon("download", I14), icon("refresh", I14))) + tpl("""
<sc-if value="{{recorded}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">Snapshot filed for today by hand. One is also filed automatically each day.</div></sc-if>
<div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px">
  <div class="tile"><span class="l">Evidenced</span><span class="v display">{{k.sat}}<span style="font-size: 16px; color: var(--text-3)">/{{k.total}}</span></span><span class="n">checked against live data</span></div>
  <div class="tile" data-attn="{{k.gapAttn}}"><span class="l">Gaps</span><span class="v display">{{k.gaps}}</span><span class="n">{{k.gapNote}}</span></div>
  <div class="tile"><span class="l">Not verifiable here</span><span class="v display">{{k.manual}}</span><span class="n">needs evidence from outside this product</span></div>
  <div class="tile" data-attn="{{k.unkAttn}}"><span class="l">Could not check</span><span class="v display">{{k.unknown}}</span><span class="n">{{k.unkNote}}</span></div>
</div>
<div style="display: grid; grid-template-columns: minmax(0, 1fr) 420px; gap: 16px; flex-grow: 1; min-height: 0; align-items: start; overflow: auto">
  <div style="display: flex; flex-direction: column; gap: 14px">
    <div role="tablist" aria-label="Framework" class="seg" style="align-self: flex-start"><sc-for list="{{frameworks}}" as="f" hint-placeholder-count="3"><button type="button" role="tab" aria-selected="{{f.on}}" onClick="{{f.pick}}">{{f.name}} <span class="mono muted">{{f.score}}</span></button></sc-for></div>
    <section class="card card-flush">
      <div style="padding: 14px 16px 10px; display: flex; flex-direction: column; gap: 2px"><h2 class="h2">{{fw.name}}</h2><span class="muted" style="font-size: 12px">{{fw.authority}} · {{fw.sat}} of {{fw.total}} controls evidenced · {{fw.manual}} not verifiable here · {{fw.gaps}} gaps</span></div>
      <table>
        <thead><tr><th>Ref</th><th>Control</th><th>Status</th><th>Evidence</th></tr></thead>
        <tbody>
          <sc-for list="{{controls}}" as="c" hint-placeholder-count="6">
            <tr><td class="mono" style="font-size: 12px">{{c.ref}}</td><td style="white-space: normal; min-width: 260px"><div style="display: flex; flex-direction: column"><span style="font-weight: 600">{{c.title}}</span><span class="muted" style="font-size: 11.5px">{{c.requirement}}</span></div></td><td>%s</td><td><sc-if value="{{c.hasProbes}}" hint-placeholder-val="{{ true }}"><button type="button" class="link" style="font-size: 12.5px" onClick="{{c.toggle}}" aria-expanded="{{c.open}}">{{c.probeLabel}}</button></sc-if><sc-if value="{{c.noProbes}}" hint-placeholder-val="{{ false }}"><span class="muted" style="font-size: 12px; white-space: normal">{{c.note}}</span></sc-if></td></tr>
            <sc-if value="{{c.open}}" hint-placeholder-val="{{ false }}"><tr><td colspan="4" style="background: var(--wash); white-space: normal"><sc-for list="{{c.probes}}" as="p" hint-placeholder-count="2"><div style="display: flex; gap: 10px; align-items: flex-start; padding: 4px 0; font-size: 12.5px"><span class="dot" style="margin-top: 5px; background: {{p.dot}}"></span><span><span class="mono">{{p.id}}</span> · {{p.summary}} <span class="muted">· measured {{p.when}}</span></span></div></sc-for></td></tr></sc-if>
          </sc-for>
        </tbody>
      </table>
    </section>
    <section class="card card-flush">
      <div style="padding: 14px 16px 10px; display: flex; align-items: baseline; justify-content: space-between"><h2 class="h2">What to fix, worst first</h2><a href="https://example.invalid/compliance/gaps/export.csv" style="font-size: 12.5px; font-weight: 600">Export CSV</a></div>
      <table>
        <thead><tr><th>Severity</th><th>Finding</th><th>Unblocks</th></tr></thead>
        <tbody>
          <sc-for list="{{gaps}}" as="g" hint-placeholder-count="3"><tr><td>%s</td><td style="white-space: normal"><div style="display: flex; flex-direction: column"><span>{{g.summary}}</span><span class="mono muted" style="font-size: 11px">check: {{g.probe}}</span></div></td><td class="muted" style="white-space: normal; font-size: 12px">{{g.unblocks}}</td></tr></sc-for>
        </tbody>
      </table>
    </section>
  </div>
  <div style="display: flex; flex-direction: column; gap: 14px">
    <section class="card" style="gap: 10px">
      <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Retention</h2><span class="muted" style="font-size: 11.5px">deletion runs every six hours</span></div>
      <sc-for list="{{retention}}" as="r" hint-placeholder-count="3">
        <div style="display: grid; grid-template-columns: 1fr 110px; gap: 10px; align-items: center"><div style="display: flex; flex-direction: column"><span style="font-size: 13px; font-weight: 600">{{r.cls}}</span><span class="muted" style="font-size: 11.5px">{{r.covers}} · no less than {{r.min}} d</span></div><div style="display: flex; align-items: center; gap: 6px"><input class="input mono" type="number" min="{{r.min}}" max="3650" value="{{r.days}}" onChange="{{r.set}}" aria-label="{{r.cls}} retention in days" style="height: 32px"><span class="muted" style="font-size: 12px">d</span></div></div>
      </sc-for>
      <div style="display: flex; align-items: center; gap: 8px"><button type="button" class="btn btn-sm" onClick="{{saveRetention}}" disabled="{{retClean}}">Save</button><span class="muted" style="font-size: 11.5px">{{retNote}}</span></div>
      <sc-if value="{{retShortened}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="warn">Shortening a window deletes data on the next sweep and cannot be undone.</div></sc-if>
    </section>
    <section class="card" style="gap: 10px">
      <h2 class="h2">Working hours</h2>
      <div style="display: grid; grid-template-columns: 1fr 1fr 1.4fr; gap: 8px"><div class="field"><label for="ws">Start</label><input id="ws" class="input mono" type="time" value="{{whStart}}" onChange="{{setWhStart}}" style="height: 34px"></div><div class="field"><label for="we">End</label><input id="we" class="input mono" type="time" value="{{whEnd}}" onChange="{{setWhEnd}}" style="height: 34px"></div><div class="field"><label for="wt">Timezone</label><input id="wt" class="input" type="text" value="{{tz}}" onChange="{{setTz}}" placeholder="Asia/Kolkata" style="height: 34px"></div></div>
      <div style="display: flex; gap: 4px"><sc-for list="{{days}}" as="d" hint-placeholder-count="7"><button type="button" class="chip" aria-pressed="{{d.on}}" onClick="{{d.toggle}}" style="width: 44px; justify-content: center; padding: 0">{{d.name}}</button></sc-for></div>
      <div style="display: flex; align-items: center; gap: 8px"><button type="button" class="btn btn-sm" onClick="{{saveHours}}" disabled="{{whClean}}">Save</button><span class="muted" style="font-size: 11.5px">{{whNote}}</span></div>
    </section>
    <section class="card" style="gap: 10px">
      <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Privileged users</h2><span class="muted" style="font-size: 11.5px">{{privCount}} identifiers</span></div>
      <div style="display: flex; flex-wrap: wrap; gap: 6px"><sc-for list="{{priv}}" as="p" hint-placeholder-count="3"><span class="chip" style="height: 26px"><span class="mono" style="font-size: 11.5px">{{p.id}}</span><button type="button" class="link" aria-label="Remove {{p.id}}" onClick="{{p.remove}}" style="color: var(--text-3); line-height: 0">%s</button></span></sc-for></div>
      <div style="display: flex; gap: 6px"><input class="input" type="text" placeholder="jane.doe@bank.example" value="{{privDraft}}" onChange="{{setPrivDraft}}" aria-label="Add an identifier" style="height: 34px"><button type="button" class="btn btn-sm" onClick="{{addPriv}}" disabled="{{privDraftEmpty}}">Add</button></div>
      <span class="muted" style="font-size: 11.5px">Events by these actors score higher. Saved together with the list.</span>
    </section>
    <section class="card" style="gap: 10px">
      <h2 class="h2">Data subject request</h2>
      <div style="display: flex; gap: 6px"><input class="input" type="email" placeholder="employee@bank.example" value="{{dsar}}" onChange="{{setDsar}}" aria-label="Subject identifier" style="height: 34px"><button type="button" class="btn btn-sm" onClick="{{searchDsar}}" disabled="{{dsarEmpty}}">Search</button></div>
      <sc-if value="{{dsarDone}}" hint-placeholder-val="{{ false }}">
        <dl style="margin: 0; display: grid; gap: 6px"><div class="kv"><dt>Console account</dt><dd class="mono" style="font-size: 12px">{{dsarAccount}}</dd></div><div class="kv"><dt>Events</dt><dd>{{dsarN.events}}</dd></div><div class="kv"><dt>Incidents</dt><dd>{{dsarN.incidents}}</dd></div><div class="kv"><dt>Incident notes</dt><dd>{{dsarN.notes}}</dd></div><div class="kv"><dt>Approval requests</dt><dd>{{dsarN.approvals}}</dd></div><div class="kv"><dt>Audit entries</dt><dd>{{dsarN.audit}}</dd></div></dl>
        <div style="display: flex; gap: 6px"><button type="button" class="btn btn-sm">%s Download JSON</button><button type="button" class="btn btn-sm btn-danger" onClick="{{askErase}}">Erase this person's data…</button></div>
        <sc-if value="{{erasing}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="crit" style="flex-direction: column; gap: 8px; align-items: stretch"><span>Type <span class="mono">{{dsar}}</span> to confirm. The audit trail is unaffected.</span><div style="display: flex; gap: 6px"><input class="input mono" type="text" value="{{eraseConfirm}}" onChange="{{setEraseConfirm}}" aria-label="Type the identifier to confirm" style="height: 32px"><button type="button" class="btn btn-sm btn-danger" onClick="{{erase}}" disabled="{{eraseMismatch}}">Erase, permanently</button><button type="button" class="btn btn-sm" onClick="{{cancelErase}}">Cancel</button></div></div></sc-if>
        <sc-if value="{{erased}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">Erased {{dsar}}: 212 events, 3 incidents, 2 notes, 1 approval request. The audit trail is unaffected.</div></sc-if>
      </sc-if>
    </section>
  </div>
</div>
""", pill("c.st"), pill("g.sev"), icon("x", 'width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"'), icon("download", I14)), gap=16)

COMP_STATE = """{ fw: 0, open: null, recorded: false, tick: 0,
  ret: { events: 180, evidence: 30, incidents: 365 }, retSaved: { events: 180, evidence: 30, incidents: 365 }, retNote: 'These are the shipped defaults.',
  whStart: '09:00', whEnd: '19:00', tz: 'Asia/Kolkata', whDays: [true, true, true, true, true, false, false], whSaved: true, whNote: 'Default: 09:00–19:00, Mon–Fri, India time.',
  priv: ['cfo@acme.in', 'payroll-admin@acme.in', 'svc-backup@acme.in'], privDraft: '',
  dsar: '', dsarDone: false, erasing: false, eraseConfirm: '', erased: false,
  frameworks: [
    { name: 'DPDP Act 2023', authority: 'Data Protection Board of India', controls: [
      { ref: 'S.8(4)', title: 'Reasonable security safeguards', requirement: 'Personal data protected against breach', status: 'satisfied', probes: [{ id: 'policy.enabled_count', summary: '9 policies enabled and distributed as v41', when: '2 min ago' }, { id: 'fleet.reporting_24h', summary: '131 of 142 devices reported in 24 h', when: '2 min ago' }] },
      { ref: 'S.8(6)', title: 'Breach notification', requirement: 'Notify the Board and each affected data principal', status: 'satisfied', probes: [{ id: 'incident.breach_template', summary: 'Breach draft available on every incident', when: '2 min ago' }] },
      { ref: 'S.8(7)', title: 'Erasure on withdrawal', requirement: 'Erase personal data when purpose is served', status: 'gap', probes: [{ id: 'retention.incident_days', summary: 'Incidents kept 365 d; policy says 180 d', when: '2 min ago' }] },
      { ref: 'S.9', title: 'Processing of children\\'s data', requirement: 'Verifiable parental consent', status: 'manual', probes: [], note: 'This product cannot evidence this control.' },
      { ref: 'S.10', title: 'Significant Data Fiduciary duties', requirement: 'Appoint a DPO, conduct audits', status: 'manual', probes: [], note: 'Needs evidence from outside this product.' },
      { ref: 'S.11', title: 'Right to access', requirement: 'Summary of personal data on request', status: 'satisfied', probes: [{ id: 'dsar.export_available', summary: 'Subject export answered in 1.4 s', when: '2 min ago' }] },
    ] },
    { name: 'ISO 27001:2022', authority: 'ISO/IEC', controls: [
      { ref: 'A.5.12', title: 'Classification of information', requirement: 'Information classified by protection need', status: 'satisfied', probes: [{ id: 'labels.applied', summary: '4 labels in use across 12,646 files at rest', when: '2 min ago' }] },
      { ref: 'A.5.14', title: 'Information transfer', requirement: 'Rules for transfer within and outside', status: 'satisfied', probes: [{ id: 'policy.channels_covered', summary: '8 of 13 channels have an enabled policy', when: '2 min ago' }] },
      { ref: 'A.8.7', title: 'Protection against malware', requirement: 'Detection and prevention controls', status: 'gap', probes: [{ id: 'cdr.enabled', summary: 'Attachment sanitising is enabled on 0 policies', when: '2 min ago' }] },
      { ref: 'A.8.10', title: 'Information deletion', requirement: 'Deleted when no longer required', status: 'satisfied', probes: [{ id: 'retention.sweep_ran', summary: 'Last sweep 3 h ago, 41,020 rows removed', when: '2 min ago' }] },
      { ref: 'A.8.15', title: 'Logging', requirement: 'Logs produced, stored, protected', status: 'satisfied', probes: [{ id: 'audit.chain_verified', summary: 'Hash chain intact over 18,442 entries', when: '2 min ago' }] },
      { ref: 'A.8.16', title: 'Monitoring activities', requirement: 'Anomalous behaviour evaluated', status: 'unknown', probes: [{ id: 'siem.forwarding_ok', summary: 'Probe timed out reaching soc-primary', when: '2 min ago' }] },
    ] },
    { name: 'RBI cyber security', authority: 'Reserve Bank of India', controls: [
      { ref: 'CSF 7', title: 'Removable media', requirement: 'Control and monitor removable media', status: 'satisfied', probes: [{ id: 'policy.usb_enabled', summary: '“Removable media, unencrypted” enabled, v4', when: '2 min ago' }] },
      { ref: 'CSF 9', title: 'Data leak prevention', requirement: 'Prevent unauthorised data transfer', status: 'gap', probes: [{ id: 'enforcement.mode', summary: '0 of 142 devices in enforce mode', when: '2 min ago' }] },
      { ref: 'CSF 15', title: 'Audit logs', requirement: 'Tamper-evident audit trail', status: 'satisfied', probes: [{ id: 'audit.chain_verified', summary: 'Hash chain intact', when: '2 min ago' }] },
      { ref: 'CSF 23', title: 'Vendor risk', requirement: 'Assess third-party providers', status: 'manual', probes: [], note: 'Needs evidence from outside this product.' },
    ] },
  ] }"""

COMP_VALS = """
const ST = (x) => x === 'satisfied' ? T('good', 'Evidenced') : x === 'gap' ? T('crit', 'Gap') : x === 'manual' ? T('neutral', 'Not verifiable here') : T('warn', 'Could not check');
const DOT = (x) => x === 'satisfied' ? 'var(--good)' : x === 'gap' ? 'var(--crit)' : x === 'unknown' ? 'var(--warn)' : 'var(--neutral)';
const allC = s.frameworks.flatMap(f => f.controls);
const count = (list, st) => list.filter(c => c.status === st).length;
const fw = s.frameworks[s.fw];
const gapsAll = s.frameworks.flatMap(f => f.controls.filter(c => c.status === 'gap').map(c => ({ f, c })));
const SEVG = { 'S.8(7)': 'warn', 'A.8.7': 'serious', 'CSF 9': 'crit' };
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const retDirty = JSON.stringify(s.ret) !== JSON.stringify(s.retSaved);
const shortened = s.ret.events < s.retSaved.events || s.ret.evidence < s.retSaved.evidence || s.ret.incidents < s.retSaved.incidents;
return {
  reevaluate: () => set({ tick: s.tick + 1 }), record: () => set({ recorded: true }), recordLabel: s.recorded ? 'Recorded today' : 'Record today', recorded: s.recorded,
  k: { sat: count(allC, 'satisfied'), total: allC.length, gaps: count(allC, 'gap'), gapAttn: count(allC, 'gap') ? 'crit' : '', gapNote: count(allC, 'gap') ? 'listed below, worst first' : 'nothing failing', manual: count(allC, 'manual'), unknown: count(allC, 'unknown'), unkAttn: count(allC, 'unknown') ? 'warn' : '', unkNote: count(allC, 'unknown') ? 'a probe failed to run' : 'every check ran' },
  frameworks: s.frameworks.map((f, i) => ({ name: f.name, score: count(f.controls, 'satisfied') + '/' + f.controls.length, on: i === s.fw, pick: () => set({ fw: i, open: null }) })),
  fw: { name: fw.name, authority: fw.authority, sat: count(fw.controls, 'satisfied'), total: fw.controls.length, manual: count(fw.controls, 'manual'), gaps: count(fw.controls, 'gap') },
  controls: fw.controls.map(c => ({ ref: c.ref, title: c.title, requirement: c.requirement, st: ST(c.status), hasProbes: c.probes.length > 0, noProbes: c.probes.length === 0, note: c.note || '', open: s.open === c.ref, probeLabel: s.open === c.ref ? 'Hide' : c.probes.length + (c.probes.length === 1 ? ' check' : ' checks'), toggle: () => set({ open: s.open === c.ref ? null : c.ref }), probes: c.probes.map(p => Object.assign({}, p, { dot: DOT(c.status) })) })),
  gaps: gapsAll.sort((a, b) => ['crit', 'serious', 'warn'].indexOf(SEVG[a.c.ref] || 'warn') - ['crit', 'serious', 'warn'].indexOf(SEVG[b.c.ref] || 'warn')).map(({ f, c }) => ({ sev: T(SEVG[c.ref] || 'warn', SEVG[c.ref] === 'crit' ? 'Critical' : SEVG[c.ref] === 'serious' ? 'High' : 'Medium'), summary: c.probes[0] ? c.probes[0].summary : c.title, probe: c.probes[0] ? c.probes[0].id : '—', unblocks: '1 control · ' + f.name + ' ' + c.ref + ' · ' + c.title })),
  retention: [['events', 'Raw events', 'what each agent reported', 30], ['evidence', 'Match evidence', 'masked matched values', 7], ['incidents', 'Incidents', 'grouped events, notes, resolutions', 90]].map(([k, cls, covers, min]) => ({ cls, covers, min, days: s.ret[k], set: (e) => set({ ret: Object.assign({}, s.ret, { [k]: Math.max(min, Number(e.target.value) || min) }) }) })),
  retClean: !retDirty, retShortened: retDirty && shortened, retNote: s.retNote, saveRetention: () => set({ retSaved: Object.assign({}, s.ret), retNote: 'Saved. The next sweep applies it. Configured just now by samiran@acme.in.' }),
  whStart: s.whStart, setWhStart: (e) => set({ whStart: e.target.value, whSaved: false }), whEnd: s.whEnd, setWhEnd: (e) => set({ whEnd: e.target.value, whSaved: false }), tz: s.tz, setTz: (e) => set({ tz: e.target.value, whSaved: false }),
  days: DAYS.map((name, i) => ({ name, on: s.whDays[i], toggle: () => set({ whDays: s.whDays.map((v, j) => j === i ? !v : v), whSaved: false }) })),
  whClean: s.whSaved, whNote: s.whNote, saveHours: () => set({ whSaved: true, whNote: 'Saved. Every event scored from now on uses this working week.' }),
  priv: s.priv.map(id => ({ id, remove: () => set({ priv: s.priv.filter(x => x !== id) }) })), privCount: s.priv.length, privDraft: s.privDraft, setPrivDraft: (e) => set({ privDraft: e.target.value }), privDraftEmpty: !s.privDraft.trim(),
  addPriv: () => { const v = s.privDraft.trim().toLowerCase(); if (v && !s.priv.some(x => x.toLowerCase() === v)) set({ priv: s.priv.concat([v]), privDraft: '' }); else set({ privDraft: '' }); },
  dsar: s.dsar, setDsar: (e) => set({ dsar: e.target.value, dsarDone: false, erased: false, erasing: false }), dsarEmpty: !s.dsar.includes('@'), searchDsar: () => set({ dsarDone: true, erased: false }), dsarDone: s.dsarDone,
  dsarAccount: s.dsar.endsWith('@acme.in') ? 'analyst · active' : 'none · not a console user', dsarN: { events: 212, incidents: 3, notes: 2, approvals: 1, audit: 14 },
  askErase: () => set({ erasing: true, eraseConfirm: '' }), erasing: s.erasing && !s.erased, eraseConfirm: s.eraseConfirm, setEraseConfirm: (e) => set({ eraseConfirm: e.target.value }), eraseMismatch: s.eraseConfirm !== s.dsar, cancelErase: () => set({ erasing: false }), erase: () => set({ erased: true, erasing: false }), erased: s.erased,
};
"""

# ============================================================== 18 Audit
AUD_BODY = content(page_head("Audit log", "Every administrative action, hash-chained in the order it happened. Append-only: the application role cannot update or delete a row.", '<button type="button" class="btn" onClick="{{refresh}}">%s Refresh</button>' % icon("refresh", I14)) + tpl("""
<div class="notice" data-tone="{{chainTone}}" style="align-items: center">%s<span style="flex-grow: 1">{{chainText}}</span><button type="button" class="btn btn-sm" onClick="{{verify}}">{{verifyLabel}}</button></div>
<div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
  <select class="input" aria-label="When" value="{{window}}" onChange="{{setWindow}}" style="width: 150px; height: 34px"><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="30d">Last 30 days</option><option value="90d">Last 90 days</option><option value="all">All time</option></select>
  <select class="input" aria-label="Action" value="{{action}}" onChange="{{setAction}}" style="width: 220px; height: 34px"><option value="">Any action</option><sc-for list="{{actions}}" as="a" hint-placeholder-count="8"><option value="{{a}}">{{a}}</option></sc-for></select>
  <label for="who" style="display: flex; align-items: center; gap: 10px; width: 260px; height: 34px; padding: 0 12px; border-radius: 9px; background: var(--surface); border: 1px solid var(--border-strong); color: var(--muted); font-size: 13px">%s<input id="who" class="mono" type="search" placeholder="who · exact email" value="{{actor}}" onChange="{{setActor}}" style="flex-grow: 1; border: 0; outline: 0; background: transparent; font-size: 12.5px; min-width: 0"></label>
  <sc-if value="{{anyFilter}}" hint-placeholder-val="{{ false }}"><button type="button" class="link" style="font-size: 12.5px" onClick="{{clear}}">clear</button></sc-if>
  <span class="muted" style="margin-left: auto; font-size: 12.5px">Showing {{shown}}{{more}}</span>
</div>
<div class="card card-flush" style="flex-grow: 1; overflow: auto">
  <table>
    <thead><tr><th class="num">#</th><th>When</th><th>Who</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead>
    <tbody>
      <sc-for list="{{rows}}" as="r" hint-placeholder-count="10">
        <tr><td class="num mono muted" style="font-size: 12px" title="{{r.hash}}">{{r.seq}}</td><td class="muted">{{r.when}}</td><td class="mono" style="font-size: 12.5px; color: {{r.whoColor}}">{{r.who}}</td><td>%s</td><td class="mono" style="font-size: 12px">{{r.target}}</td><td class="mono muted" style="font-size: 11.5px; white-space: normal">{{r.detail}}</td></tr>
      </sc-for>
    </tbody>
  </table>
  <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 48px; text-align: center; color: var(--text-3); font-size: 13.5px">Nothing matches these filters. Widen the window or clear a filter.</div></sc-if>
</div>
<div style="display: flex; justify-content: space-between; align-items: center"><span class="muted" style="font-size: 12px">Keyset paging by sequence number. Analysts cannot read this page; admins, owners and auditors can.</span><button type="button" class="btn btn-sm" onClick="{{loadOlder}}" disabled="{{exhausted}}">{{olderLabel}}</button></div>
""", icon("shield-check", I14), icon("search", 'width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"'), pill("r.act")), gap=14)

AUD_STATE = """{ window: '7d', action: '', actor: '', pages: 1, verified: 0, tick: 0, entries: [
  { seq: 18442, ago: 0.1, who: 'samiran@acme.in', action: 'incident.status', target: 'incident inc_4f2a91c7', detail: 'status=investigating assigned_to=samiran@acme.in' },
  { seq: 18441, ago: 0.6, who: 'samiran@acme.in', action: 'evidence.reveal', target: 'event ev_9c1…f2', detail: 'incident=inc_4f2a91c7 detectors=aadhaar,pan' },
  { seq: 18440, ago: 2, who: 'system', action: 'bundle.publish', target: 'bundle v41', detail: 'policies=9 scope=tenant size_kb=36 signer=tenant-ca-01' },
  { seq: 18439, ago: 2.1, who: 'samiran@acme.in', action: 'policy.publish', target: 'policy pol_web_upload_pii', detail: 'version=6 severity=high verdict=block' },
  { seq: 18438, ago: 5, who: 'arjun.m@acme.in', action: 'approval.decide', target: 'approval ap_71b0', detail: 'approve=false note="Use the redacted template"' },
  { seq: 18437, ago: 9, who: 'system', action: 'retention.sweep', target: 'tenant acme-india', detail: 'events_deleted=41020 evidence_deleted=3311 incidents_deleted=0' },
  { seq: 18436, ago: 20, who: 'samiran@acme.in', action: 'device.retire', target: 'device IN-LT-0002', detail: 'reason="returned to leasing" certificates_revoked=2' },
  { seq: 18435, ago: 26, who: 'arjun.m@acme.in', action: 'session.sign_in', target: 'user arjun.m@acme.in', detail: 'method=oidc provider=microsoft ip=103.21.x.x' },
  { seq: 18434, ago: 40, who: 'samiran@acme.in', action: 'siem.test', target: 'siem soc-primary', detail: 'result=ok latency_ms=212' },
  { seq: 18433, ago: 48, who: 'samiran@acme.in', action: 'rollout.promote', target: 'rollout ro_41', detail: 'from=canary to=early force=false' },
  { seq: 18432, ago: 70, who: 'system', action: 'compliance.snapshot', target: 'snapshot 2026-09-27', detail: 'satisfied=11 gaps=3 manual=4 unknown=1' },
  { seq: 18431, ago: 90, who: 'samiran@acme.in', action: 'enrollment.token.create', target: 'token tok_8c1f', detail: 'label="Finance laptops" max_uses=50 expires_in_days=7' },
  { seq: 18430, ago: 130, who: 'arjun.m@acme.in', action: 'incident.resolve', target: 'incident inc_2ab77c19', detail: 'resolution=accepted_risk' },
  { seq: 18429, ago: 200, who: 'samiran@acme.in', action: 'retention.update', target: 'tenant acme-india', detail: 'incident_days=365 (was 180)' },
  { seq: 18428, ago: 300, who: 'system', action: 'rollout.halt', target: 'rollout ro_38', detail: 'reason="agents restarting on IN-DT-*"' },
  { seq: 18427, ago: 600, who: 'samiran@acme.in', action: 'oidc.config', target: 'tenant acme-india', detail: 'provider=microsoft auto_create=true default_role=analyst' },
] }"""

AUD_VALS = """
const HOURS = { '24h': 24, '7d': 168, '30d': 720, '90d': 2160, all: Infinity };
const all = s.entries.filter(e => e.ago <= HOURS[s.window] && (!s.action || e.action === s.action) && (!s.actor || e.who === s.actor));
const size = 8, vis = all.slice(0, size * s.pages);
const active = (s.window !== 'all' ? 1 : 0) + (s.action ? 1 : 0) + (s.actor ? 1 : 0);
const ACT = (a) => T(/delete|retire|halt|reveal|erase|revoke/.test(a) ? 'crit' : /publish|promote|config|update|create|decide/.test(a) ? 'info' : /sweep|snapshot|test/.test(a) ? 'neutral' : 'good', a);
const WHEN = (h) => h < 1 ? Math.round(h * 60) + ' min ago' : h < 24 ? Math.round(h) + ' h ago' : Math.round(h / 24) + ' d ago';
return {
  refresh: () => set({ tick: s.tick + 1 }),
  chainTone: 'good', chainText: 'Hash chain verified ' + (s.verified ? 'just now' : '2 min ago') + ': 18,442 entries, each one covering the hash of the one before it.', verify: () => set({ verified: s.verified + 1 }), verifyLabel: 'Verify again',
  window: s.window, setWindow: (e) => set({ window: e.target.value, pages: 1 }), action: s.action, setAction: (e) => set({ action: e.target.value, pages: 1 }), actor: s.actor, setActor: (e) => set({ actor: e.target.value, pages: 1 }),
  actions: Array.from(new Set(s.entries.map(e => e.action))).sort(),
  anyFilter: active > 0, clear: () => set({ window: 'all', action: '', actor: '', pages: 1 }),
  shown: vis.length, more: vis.length < all.length ? '+' : '',
  rows: vis.map(e => ({ seq: e.seq, hash: 'row_hash sha256:' + (e.seq * 2654435761 >>> 0).toString(16), when: WHEN(e.ago), who: e.who, whoColor: e.who === 'system' ? 'var(--text-3)' : 'var(--text)', act: ACT(e.action), target: e.target, detail: e.detail })),
  empty: vis.length === 0, exhausted: vis.length >= all.length, olderLabel: vis.length >= all.length ? 'Nothing older' : 'Load older', loadOlder: () => set({ pages: s.pages + 1 }),
};
"""

# ============================================================== 19 SIEM
SIEM_BODY = content(page_head("SIEM forwarding", "Send events to the console your analysts already watch. Match evidence is never forwarded.") + tpl("""
<div style="display: grid; grid-template-columns: 420px minmax(0, 1fr); gap: 16px; align-items: start">
  <div style="display: flex; flex-direction: column; gap: 14px">
    <section class="card" style="gap: 12px">
      <h2 class="h2">{{formTitle}}</h2>
      <div class="field"><label for="sn">Name</label><input id="sn" class="input mono" type="text" placeholder="soc-primary" value="{{name}}" onChange="{{setName}}"></div>
      <div class="field"><span class="lbl">Kind</span><div class="seg" style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr))"><button type="button" aria-pressed="{{kTcp}}" onClick="{{setTcp}}">Syslog TCP</button><button type="button" aria-pressed="{{kTls}}" onClick="{{setTls}}">Syslog TLS</button><button type="button" aria-pressed="{{kHook}}" onClick="{{setHook}}">Webhook</button></div><span class="muted" style="font-size: 11.5px">{{kindHint}}</span></div>
      <div class="field"><label for="su">{{urlLabel}}</label><input id="su" class="input mono" type="text" placeholder="{{urlPlaceholder}}" value="{{url}}" onChange="{{setUrl}}"></div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px">
        <div class="field"><label for="sr">Minimum risk</label><input id="sr" class="input mono" type="number" min="0" max="100" value="{{minRisk}}" onChange="{{setMinRisk}}"></div>
        <sc-if value="{{kHook}}" hint-placeholder-val="{{ false }}"><div class="field"><label for="ss">Signing secret</label><input id="ss" class="input" type="password" placeholder="stored sealed, never shown" value="{{secret}}" onChange="{{setSecret}}"></div></sc-if>
      </div>
      <button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{save}}" disabled="{{cantSave}}">Save destination</button>
      <sc-if value="{{saved}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">{{savedText}}</div></sc-if>
    </section>
    <details class="card" style="gap: 8px; background: var(--wash)">
      <summary><span class="eyebrow" style="margin: 0">What is sent</span></summary>
      <p style="margin: 0; font-size: 12.5px; color: var(--text-2); line-height: 1.55">Every event at or above the destination's minimum risk, as CEF over RFC 5424 or a signed JSON webhook. Delivery is at-least-once and runs about <span class="mono">{{lag}} s</span> behind. The backlog is held while a collector is unreachable. Match evidence is never forwarded.</p>
    </details>
  </div>
  <section class="card card-flush" style="overflow: auto">
    <table>
      <thead><tr><th>Name</th><th>Destination</th><th class="num">Min risk</th><th>Health</th><th class="num">Sent</th><th></th></tr></thead>
      <tbody>
        <sc-for list="{{dests}}" as="d" hint-placeholder-count="3">
          <tr aria-selected="{{d.editing}}"><td><div style="display: flex; flex-direction: column"><span class="mono" style="font-weight: 600">{{d.name}}</span><span class="muted" style="font-size: 11.5px">{{d.kindLabel}}{{d.disabled}}</span></div></td><td class="mono" style="font-size: 12px">{{d.url}}</td><td class="num mono">{{d.minRisk}}</td><td><div style="display: flex; flex-direction: column; gap: 3px">%s<span class="muted" style="font-size: 11px; white-space: normal">{{d.healthNote}}</span></div></td><td class="num mono">{{d.sent}}</td><td class="num" style="position: relative"><div style="display: inline-flex; gap: 6px"><button type="button" class="btn btn-sm" onClick="{{d.test}}">{{d.testLabel}}</button><button type="button" class="btn btn-sm btn-icon" aria-label="Actions for {{d.name}}" aria-expanded="{{d.menuOpen}}" onClick="{{d.toggleMenu}}">%s</button></div><sc-if value="{{d.menuOpen}}" hint-placeholder-val="{{ false }}"><div class="menu" role="menu"><button type="button" role="menuitem" onClick="{{d.edit}}">Edit destination</button><button type="button" role="menuitem" onClick="{{d.toggle}}">{{d.toggleLabel}}</button><hr><button type="button" role="menuitem" data-danger="true" onClick="{{d.remove}}">Delete…</button></div></sc-if></td></tr>
          <sc-if value="{{d.tested}}" hint-placeholder-val="{{ false }}"><tr><td colspan="6" style="background: var(--wash)"><div class="notice" data-tone="{{d.testTone}}">{{d.testText}}</div></td></tr></sc-if>
        </sc-for>
      </tbody>
    </table>
    <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 40px; text-align: center; color: var(--text-3); font-size: 13.5px">No destinations configured. Events stay in this console until one is added.</div></sc-if>
  </section>
</div>
""", pill("d.health"), icon("dots", I14)), gap=16)

SIEM_STATE = """{ name: '', kind: 'syslog_tls', url: '', minRisk: 40, secret: '', saved: '', editing: null, tested: null, menu: null, dests: [
  { name: 'soc-primary', kind: 'syslog_tls', url: 'collector.acme-soc.example:6514', minRisk: 40, enabled: true, sent: '184,220', health: 'ok', note: 'last 12 s ago' },
  { name: 'splunk-hec', kind: 'webhook', url: 'https://splunk.acme.in:8088/services/collector', minRisk: 60, enabled: true, sent: '9,104', health: 'failing', note: 'TLS handshake failed · 4 min ago · a standing error outranks a past success' },
  { name: 'archive-syslog', kind: 'syslog_tcp', url: 'logs.acme.in:514', minRisk: 0, enabled: false, sent: '0', health: 'waiting', note: 'nothing sent yet' },
] }"""

SIEM_VALS = """
const KL = { syslog_tcp: 'Syslog (TCP)', syslog_tls: 'Syslog (TLS)', webhook: 'Webhook' };
const nameOk = /^[a-z0-9][a-z0-9_-]{1,62}$/.test(s.name);
const urlOk = s.kind === 'webhook' ? /^https:\\/\\//.test(s.url) : /^[^\\s:]+:\\d+$/.test(s.url);
return {
  formTitle: s.editing ? 'Edit ' + s.editing : 'Add a destination',
  name: s.name, setName: (e) => set({ name: e.target.value, saved: '' }),
  kTcp: s.kind === 'syslog_tcp', kTls: s.kind === 'syslog_tls', kHook: s.kind === 'webhook', setTcp: () => set({ kind: 'syslog_tcp' }), setTls: () => set({ kind: 'syslog_tls' }), setHook: () => set({ kind: 'webhook' }),
  kindHint: s.kind === 'webhook' ? 'Signed JSON, https:// only. The secret is stored sealed.' : s.kind === 'syslog_tls' ? 'CEF over RFC 5424, TLS with certificate verification.' : 'CEF over RFC 5424, plaintext. Use only on a trusted network.',
  urlLabel: s.kind === 'webhook' ? 'URL' : 'Address', urlPlaceholder: s.kind === 'webhook' ? 'https://siem.example.com/hooks/dlp' : 'collector.example.com:6514', url: s.url, setUrl: (e) => set({ url: e.target.value, saved: '' }),
  minRisk: s.minRisk, setMinRisk: (e) => set({ minRisk: Math.min(100, Math.max(0, Number(e.target.value) || 0)) }), secret: s.secret, setSecret: (e) => set({ secret: e.target.value }),
  cantSave: !nameOk || !urlOk, lag: 4,
  save: () => set({ dests: s.dests.filter(d => d.name !== s.name).concat([{ name: s.name, kind: s.kind, url: s.url, minRisk: s.minRisk, enabled: true, sent: '0', health: 'waiting', note: 'nothing sent yet' }]), saved: s.name + ' saved. Forwarding starts from now; events already in the console are not replayed.', name: '', url: '', secret: '', editing: null }),
  saved: !!s.saved, savedText: s.saved,
  dests: s.dests.map(d => ({ name: d.name, kindLabel: KL[d.kind], disabled: d.enabled ? '' : ' · disabled', url: d.url, minRisk: d.minRisk, sent: d.sent, editing: s.editing === d.name, menuOpen: s.menu === d.name, toggleMenu: () => set({ menu: s.menu === d.name ? null : d.name }),
    health: d.health === 'ok' ? T('good', 'Delivering') : d.health === 'failing' ? T('crit', 'Failing') : T('neutral', 'Waiting'), healthNote: d.note,
    test: () => set({ tested: d.name }), testLabel: 'Send test', tested: s.tested === d.name, testTone: d.health === 'failing' ? 'crit' : 'good', testText: d.health === 'failing' ? d.name + ' refused the test event: TLS handshake failed (certificate expired 3 d ago).' : 'A test event was delivered to ' + d.name + ' in 212 ms.',
    edit: () => set({ editing: d.name, name: d.name, kind: d.kind, url: d.url, minRisk: d.minRisk, saved: '', menu: null }),
    toggle: () => set({ dests: s.dests.map(x => x.name === d.name ? Object.assign({}, x, { enabled: !x.enabled }) : x), menu: null }), toggleLabel: d.enabled ? 'Disable' : 'Enable',
    remove: () => set({ dests: s.dests.filter(x => x.name !== d.name), tested: null, menu: null }) })),
  empty: s.dests.length === 0,
};
"""

# ============================================================== 20 Ticketing
TK_BODY = content(page_head("Ticketing", "File an incident as a ticket in whatever tracker your team already uses. A signed webhook, not a Jira or ServiceNow client.") + tpl("""
<div style="display: grid; grid-template-columns: 420px minmax(0, 1fr); gap: 16px; align-items: start">
  <div style="display: flex; flex-direction: column; gap: 14px">
    <section class="card" style="gap: 12px">
      <h2 class="h2">Destination</h2>
      <div class="field"><label for="tn">Name</label><input id="tn" class="input mono" type="text" placeholder="jira" value="{{name}}" onChange="{{setName}}"></div>
      <div class="field"><label for="tu">Webhook URL</label><input id="tu" class="input mono" type="text" placeholder="https://automation.example.com/hooks/dlp-tickets" value="{{url}}" onChange="{{setUrl}}"></div>
      <div class="field"><label for="ts">Signing secret</label><input id="ts" class="input" type="password" placeholder="stored sealed, never shown" value="{{secret}}" onChange="{{setSecret}}"></div>
      <label style="display: flex; align-items: center; gap: 12px; font-size: 13px; font-weight: 600">%s Auto-file a ticket here the moment any incident breaches its SLA</label>
      <button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{save}}" disabled="{{cantSave}}">Save destination</button>
      <sc-if value="{{saved}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">{{savedText}}</div></sc-if>
    </section>
    <section class="card" style="gap: 10px">
      <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Auto-file on risk score</h2>%s</div>
      <p style="margin: 0; font-size: 12.5px; color: var(--text-2); line-height: 1.5">Any incident whose score reaches the threshold is filed automatically, in addition to the SLA-breach trigger above.</p>
      <sc-if value="{{thrEditing}}" hint-placeholder-val="{{ false }}"><div style="display: flex; gap: 6px; align-items: center"><input class="input mono" type="number" min="0" max="100" placeholder="off" value="{{thrDraft}}" onChange="{{setThrDraft}}" aria-label="Threshold, 0 to 100" style="width: 120px; height: 34px"><button type="button" class="btn btn-sm" onClick="{{saveThr}}">Save</button><button type="button" class="btn btn-sm" onClick="{{cancelThr}}">Cancel</button><span class="muted" style="font-size: 11.5px">blank turns it off</span></div></sc-if>
      <sc-if value="{{thrIdle}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-sm" style="align-self: flex-start" onClick="{{editThr}}">{{thrButton}}</button></sc-if>
    </section>
    <details class="card" style="gap: 8px; background: var(--wash)"><summary><span class="eyebrow" style="margin: 0">What a ticket contains</span></summary><p style="margin: 0; font-size: 12.5px; color: var(--text-2); line-height: 1.55">Severity, status, risk score, channel, a one-line summary and the requester. Never match evidence. Tickets are filed from the incident's own panel.</p></details>
  </div>
  <section class="card card-flush" style="overflow: auto">
    <table>
      <thead><tr><th>Name</th><th>Webhook URL</th><th>Health</th><th class="num">Tickets created</th><th>Auto-file on SLA breach</th><th></th></tr></thead>
      <tbody>
        <sc-for list="{{dests}}" as="d" hint-placeholder-count="2">
          <tr><td class="mono" style="font-weight: 600">{{d.name}}</td><td class="mono" style="font-size: 12px">{{d.url}}</td><td><div style="display: flex; flex-direction: column; gap: 3px">%s<span class="muted" style="font-size: 11px">{{d.note}}</span></div></td><td class="num mono">{{d.tickets}}</td><td><div style="display: flex; align-items: center; gap: 8px">%s<span style="font-size: 12.5px">{{d.autoLabel}}</span></div></td><td class="num"><button type="button" class="btn btn-sm btn-danger" onClick="{{d.remove}}">Delete</button></td></tr>
        </sc-for>
      </tbody>
    </table>
    <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 40px; text-align: center; color: var(--text-3); font-size: 13.5px">No ticketing destination configured. An incident's “Create ticket” action has nowhere to send one until you add one.</div></sc-if>
  </section>
</div>
""", switch("autoFile", "toggleAutoFile", "Auto-file on SLA breach"), pill("thrPill"), pill("d.health"), switch("d.auto", "d.toggleAuto", "Auto-file on SLA breach for {{d.name}}")), gap=16)

TK_STATE = """{ name: '', url: '', secret: '', autoFile: true, saved: '', threshold: 80, thrEditing: false, thrDraft: '', dests: [
  { name: 'jira', url: 'https://automation.acme.in/hooks/dlp-tickets', health: 'ok', note: 'last 1 h ago', tickets: 41, auto: true },
  { name: 'servicenow-sec', url: 'https://acme.service-now.com/api/x_dlp/inbound', health: 'waiting', note: 'no ticket filed yet', tickets: 0, auto: false },
] }"""

TK_VALS = """
return {
  name: s.name, setName: (e) => set({ name: e.target.value, saved: '' }), url: s.url, setUrl: (e) => set({ url: e.target.value, saved: '' }), secret: s.secret, setSecret: (e) => set({ secret: e.target.value }),
  autoFile: s.autoFile, toggleAutoFile: () => set({ autoFile: !s.autoFile }), cantSave: !/^[a-z0-9][a-z0-9_-]{1,62}$/.test(s.name) || !/^https:\\/\\//.test(s.url),
  save: () => set({ dests: s.dests.filter(d => d.name !== s.name).concat([{ name: s.name, url: s.url, health: 'waiting', note: 'no ticket filed yet', tickets: 0, auto: s.autoFile }]), saved: s.name + ' saved.', name: '', url: '', secret: '' }), saved: !!s.saved, savedText: s.saved,
  thrPill: s.threshold === null ? T('neutral', 'Off') : T('info', 'Risk score ≥ ' + s.threshold), thrEditing: s.thrEditing, thrIdle: !s.thrEditing, thrButton: s.threshold === null ? 'Turn on' : 'Change', editThr: () => set({ thrEditing: true, thrDraft: s.threshold === null ? '' : String(s.threshold) }),
  thrDraft: s.thrDraft, setThrDraft: (e) => set({ thrDraft: e.target.value }), saveThr: () => set({ threshold: s.thrDraft.trim() === '' ? null : Math.min(100, Math.max(0, Number(s.thrDraft) || 0)), thrEditing: false }), cancelThr: () => set({ thrEditing: false }),
  dests: s.dests.map(d => ({ name: d.name, url: d.url, health: d.health === 'ok' ? T('good', 'Delivering') : d.health === 'failing' ? T('crit', 'Failing') : T('neutral', 'Waiting'), note: d.note, tickets: d.tickets, auto: d.auto, autoLabel: d.auto ? 'On' : 'Off', toggleAuto: () => set({ dests: s.dests.map(x => x.name === d.name ? Object.assign({}, x, { auto: !x.auto }) : x) }), remove: () => set({ dests: s.dests.filter(x => x.name !== d.name) }) })),
  empty: s.dests.length === 0,
};
"""

# ============================================================== 21 Sign-in settings
SET_BODY = content(page_head("Sign-in settings", "Single sign-on for this organisation: who it trusts and who it lets in. Plus the accounts, sessions and service accounts that already exist.") + tpl("""
<div style="display: grid; grid-template-columns: 460px minmax(0, 1fr); gap: 16px; align-items: start; flex-grow: 1; min-height: 0; overflow: auto">
  <section class="card" style="gap: 12px">
    <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Single sign-on</h2>%s</div>
    <div class="seg" style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr))"><sc-for list="{{providers}}" as="p" hint-placeholder-count="4"><button type="button" aria-pressed="{{p.on}}" onClick="{{p.pick}}" style="padding: 0 6px; font-size: 12px">{{p.name}}</button></sc-for></div>
    <div class="field"><label for="iss">Issuer URL</label><input id="iss" class="input mono" type="url" value="{{issuer}}" onChange="{{setIssuer}}" placeholder="https://login.microsoftonline.com/{tenant}/v2.0"><sc-if value="{{issuerBad}}" hint-placeholder-val="{{ false }}"><span style="font-size: 11.5px; color: var(--crit-text)">The issuer must start with https://</span></sc-if></div>
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px"><div class="field"><label for="cid">Client ID</label><input id="cid" class="input mono" type="text" value="{{clientId}}" onChange="{{setClientId}}"></div><div class="field"><label for="csec">Client secret</label><input id="csec" class="input" type="password" placeholder="already set · leave blank to keep" value="{{secret}}" onChange="{{setSecret}}"></div></div>
    <div class="field"><label for="dom">Allowed email domains</label><input id="dom" class="input mono" type="text" placeholder="acme.in, acme-india.com" value="{{domains}}" onChange="{{setDomains}}"></div>
    <label style="display: flex; align-items: center; gap: 12px; font-size: 13px; font-weight: 600">%s Create an account automatically the first time someone signs in</label>
    <sc-if value="{{autoCreate}}" hint-placeholder-val="{{ true }}"><div class="field"><span class="lbl">Role for new accounts</span><div class="seg" style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr))"><button type="button" aria-pressed="{{roleAnalyst}}" onClick="{{setAnalyst}}">Analyst</button><button type="button" aria-pressed="{{roleAuditor}}" onClick="{{setAuditor}}">Auditor</button><button type="button" aria-pressed="{{roleAdmin}}" onClick="{{setAdmin}}">Admin</button></div></div></sc-if>
    <button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{save}}" disabled="{{cantSave}}">Save</button>
    <sc-if value="{{saved}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">Saved. Sign-in now uses {{providerName}}.</div></sc-if>
  </section>
  <div style="display: flex; flex-direction: column; gap: 14px">
    <section class="card card-flush">
      <div style="padding: 14px 16px 10px; display: flex; align-items: baseline; justify-content: space-between"><h2 class="h2">Users · Acme India (SaaS)</h2><span class="muted" style="font-size: 12px">Invite, role changes and disabling arrive with the users endpoint</span></div>
      <table><thead><tr><th>Email</th><th>Role</th><th>Evidence access</th><th>Status</th></tr></thead><tbody>
        <sc-for list="{{users}}" as="u" hint-placeholder-count="4"><tr><td><div style="display: flex; flex-direction: column"><span style="font-weight: 600">{{u.name}}</span><span class="mono muted" style="font-size: 11.5px">{{u.email}}</span></div></td><td>%s</td><td class="muted">{{u.evidence}}</td><td>%s</td></tr></sc-for>
      </tbody></table>
    </section>
    <section class="card card-flush">
      <div style="padding: 14px 16px 10px"><h2 class="h2">Active sessions · yours</h2></div>
      <table><thead><tr><th>Device / browser</th><th>IP address</th><th>Last active</th><th>Signed in</th><th></th></tr></thead><tbody>
        <sc-for list="{{sessions}}" as="x" hint-placeholder-count="3"><tr><td><span style="font-weight: 600">{{x.ua}}</span><sc-if value="{{x.current}}" hint-placeholder-val="{{ false }}"><span class="pill" style="margin-left: 8px; background: var(--accent-soft); color: var(--accent-text)">this session</span></sc-if></td><td class="mono muted" style="font-size: 12px">{{x.ip}}</td><td class="muted">{{x.last}}</td><td class="muted">{{x.since}}</td><td class="num"><sc-if value="{{x.other}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-sm btn-danger" onClick="{{x.end}}">End session</button></sc-if></td></tr></sc-for>
      </tbody></table>
    </section>
    <section class="card card-flush">
      <div style="padding: 14px 16px 10px; display: flex; align-items: center; justify-content: space-between; gap: 8px"><h2 class="h2">Service accounts</h2><div style="display: flex; gap: 6px"><input class="input mono" type="text" placeholder="ci-integration@service.internal" value="{{saDraft}}" onChange="{{setSaDraft}}" aria-label="Identifier" style="width: 260px; height: 32px"><button type="button" class="btn btn-sm" onClick="{{createSa}}" disabled="{{saDraftEmpty}}">Create</button></div></div>
      <table><thead><tr><th>Identifier</th><th>Role</th><th>Status</th><th>Tokens</th><th></th></tr></thead><tbody>
        <sc-for list="{{sas}}" as="a" hint-placeholder-count="2">
          <tr><td class="mono" style="font-size: 12.5px">{{a.id}}</td><td>%s</td><td>%s</td><td><button type="button" class="link" style="font-size: 12.5px" onClick="{{a.toggleTokens}}" aria-expanded="{{a.open}}">{{a.tokLabel}}</button></td><td class="num"><sc-if value="{{a.active}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-sm btn-danger" onClick="{{a.disable}}">Disable</button></sc-if></td></tr>
          <sc-if value="{{a.open}}" hint-placeholder-val="{{ false }}"><tr><td colspan="5" style="background: var(--wash); white-space: normal"><div style="display: flex; flex-direction: column; gap: 8px">
            <div style="display: flex; gap: 6px; align-items: center"><input class="input" type="text" placeholder="Label · prod ci runner" value="{{a.label}}" onChange="{{a.setLabel}}" style="width: 220px; height: 32px"><input class="input mono" type="number" min="1" max="400" value="{{a.days}}" onChange="{{a.setDays}}" aria-label="Expires in days" style="width: 90px; height: 32px"><span class="muted" style="font-size: 12px">days</span><button type="button" class="btn btn-sm" onClick="{{a.mint}}">New token</button></div>
            <sc-if value="{{a.hasNew}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good" style="align-items: center"><span>Copy this now. It will not be shown again:</span><code class="mono" style="font-size: 12px">{{a.newTok}}</code></div></sc-if>
            <sc-for list="{{a.tokens}}" as="t" hint-placeholder-count="2"><div style="display: grid; grid-template-columns: 1.4fr 1fr 1fr 1fr auto; gap: 10px; align-items: center; font-size: 12.5px"><span>{{t.label}}</span><span>%s</span><span class="muted">last used {{t.lastUsed}}</span><span class="muted">expires {{t.expires}}</span><sc-if value="{{t.usable}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-sm btn-danger" onClick="{{t.revoke}}">Revoke</button></sc-if></div></sc-for>
          </div></td></tr></sc-if>
        </sc-for>
      </tbody></table>
    </section>
  </div>
</div>
""", pill("ssoPill"), switch("autoCreate", "toggleAutoCreate", "Create accounts automatically"), pill("u.role"), pill("u.st"), pill("a.role"), pill("a.st"), pill("t.st")), gap=16)

SET_STATE = """{ provider: 'microsoft', issuer: 'https://login.microsoftonline.com/3f2c…/v2.0', clientId: 'a1c4e0b2-9f4d-4d4a-8b6c-0e7f1d2a3b4c', secret: '', domains: 'acme.in', autoCreate: true, role: 'analyst', saved: false, configured: true,
  users: [{ name: 'Samiran R', email: 'samiran@acme.in', role: 'owner', evidence: true, disabled: false }, { name: 'Arjun M', email: 'arjun.m@acme.in', role: 'admin', evidence: true, disabled: false }, { name: 'Neha S', email: 'neha.s@acme.in', role: 'analyst', evidence: false, disabled: false }, { name: 'Audit Partner', email: 'audit@kp-partners.example', role: 'auditor', evidence: false, disabled: false }, { name: 'Former Analyst', email: 'old@acme.in', role: 'analyst', evidence: false, disabled: true }],
  sessions: [{ id: 1, ua: 'Chrome 130 · Windows', ip: '103.21.44.9', last: 'now', since: '2 h ago', current: true }, { id: 2, ua: 'Safari 18 · iPhone', ip: '49.36.12.88', last: '1 d ago', since: '4 d ago', current: false }, { id: 3, ua: 'Firefox 131 · Ubuntu', ip: '10.0.4.21', last: '3 d ago', since: '9 d ago', current: false }],
  saDraft: '', open: null, labels: {}, days: {}, newTok: {},
  sas: [{ id: 'ci-integration@service.internal', role: 'analyst', disabled: false, tokens: [{ id: 't1', label: 'prod ci runner', status: 'usable', lastUsed: '4 min ago', expires: 'in 62 d' }, { id: 't2', label: 'staging', status: 'revoked', lastUsed: '20 d ago', expires: 'in 10 d' }] }, { id: 'siem-reader@service.internal', role: 'auditor', disabled: false, tokens: [{ id: 't3', label: 'soc export', status: 'usable', lastUsed: '1 h ago', expires: 'in 300 d' }] }] }"""

SET_VALS = """
const PROV = [['google', 'Google', 'https://accounts.google.com'], ['microsoft', 'Microsoft Entra', 'https://login.microsoftonline.com/{tenant}/v2.0'], ['okta', 'Okta', 'https://{org}.okta.com'], ['other', 'Generic OIDC', '']];
const issuerOk = /^https:\\/\\//.test(s.issuer);
const ROLE = (r) => T(r === 'owner' ? 'crit' : r === 'admin' ? 'serious' : r === 'auditor' ? 'info' : 'neutral', cap(r));
const upSa = (id, patch) => set({ sas: s.sas.map(a => a.id === id ? Object.assign({}, a, patch) : a) });
return {
  ssoPill: s.configured ? T('good', 'Configured · ' + PROV.find(p => p[0] === s.provider)[1]) : T('neutral', 'Not configured'), providerName: PROV.find(p => p[0] === s.provider)[1],
  providers: PROV.map(([k, name, iss]) => ({ name, on: s.provider === k, pick: () => set({ provider: k, issuer: iss, saved: false }) })),
  issuer: s.issuer, setIssuer: (e) => set({ issuer: e.target.value, saved: false }), issuerBad: s.issuer.length > 0 && !issuerOk, clientId: s.clientId, setClientId: (e) => set({ clientId: e.target.value, saved: false }), secret: s.secret, setSecret: (e) => set({ secret: e.target.value }), domains: s.domains, setDomains: (e) => set({ domains: e.target.value, saved: false }),
  autoCreate: s.autoCreate, toggleAutoCreate: () => set({ autoCreate: !s.autoCreate, saved: false }), roleAnalyst: s.role === 'analyst', roleAuditor: s.role === 'auditor', roleAdmin: s.role === 'admin', setAnalyst: () => set({ role: 'analyst' }), setAuditor: () => set({ role: 'auditor' }), setAdmin: () => set({ role: 'admin' }),
  cantSave: !issuerOk || !s.clientId.trim(), save: () => set({ saved: true, configured: true, secret: '' }), saved: s.saved,
  users: s.users.map(u => ({ name: u.name, email: u.email, role: ROLE(u.role), evidence: u.evidence ? 'granted' : '—', st: u.disabled ? T('neutral', 'Disabled') : T('good', 'Active') })),
  sessions: s.sessions.map(x => Object.assign({}, x, { other: !x.current, end: () => set({ sessions: s.sessions.filter(y => y.id !== x.id) }) })),
  saDraft: s.saDraft, setSaDraft: (e) => set({ saDraft: e.target.value }), saDraftEmpty: !s.saDraft.includes('@'), createSa: () => set({ sas: s.sas.concat([{ id: s.saDraft.trim(), role: 'analyst', disabled: false, tokens: [] }]), saDraft: '' }),
  sas: s.sas.map(a => ({ id: a.id, role: ROLE(a.role), st: a.disabled ? T('neutral', 'Disabled') : T('good', 'Active'), active: !a.disabled, disable: () => upSa(a.id, { disabled: true }),
    open: s.open === a.id, toggleTokens: () => set({ open: s.open === a.id ? null : a.id }), tokLabel: s.open === a.id ? 'Hide tokens' : a.tokens.length + (a.tokens.length === 1 ? ' token' : ' tokens'),
    label: s.labels[a.id] || '', setLabel: (e) => set({ labels: Object.assign({}, s.labels, { [a.id]: e.target.value }) }), days: s.days[a.id] || 90, setDays: (e) => set({ days: Object.assign({}, s.days, { [a.id]: Math.min(400, Math.max(1, Number(e.target.value) || 90)) }) }),
    mint: () => { const tok = 'dsa_' + Math.random().toString(36).slice(2, 12) + Math.random().toString(36).slice(2, 12); set({ newTok: Object.assign({}, s.newTok, { [a.id]: tok }), sas: s.sas.map(x => x.id === a.id ? Object.assign({}, x, { tokens: [{ id: tok, label: (s.labels[a.id] || 'unlabelled'), status: 'usable', lastUsed: 'never', expires: 'in ' + (s.days[a.id] || 90) + ' d' }].concat(x.tokens) }) : x), labels: Object.assign({}, s.labels, { [a.id]: '' }) }); },
    hasNew: !!s.newTok[a.id], newTok: s.newTok[a.id] || '',
    tokens: a.tokens.map(t => ({ label: t.label, st: t.status === 'usable' ? T('good', 'Usable') : t.status === 'revoked' ? T('crit', 'Revoked') : T('neutral', 'Expired'), lastUsed: t.lastUsed, expires: t.expires, usable: t.status === 'usable', revoke: () => upSa(a.id, { tokens: a.tokens.map(x => x.id === t.id ? Object.assign({}, x, { status: 'revoked' }) : x) }) })) })),
};
"""

# ============================================================== 22 Design system sheet (no sidebar)
DSS_BODY = tpl("""
<div style="box-sizing: border-box; padding: 48px 56px; display: flex; flex-direction: column; gap: 24px; overflow: hidden">
  <div style="display: flex; align-items: flex-end; justify-content: space-between">
    <div style="display: flex; flex-direction: column; gap: 6px"><h1 class="display" style="margin: 0; font-size: 36px; font-weight: 600; line-height: 1.05">Console design system</h1><p class="sub">Semantic tones for badges, an ordinal ramp for distributions, one accent. Every control is a real control.</p></div>
    <div style="display: flex; gap: 8px; align-items: center"><span class="mono muted" style="font-size: 12px">v2 · {{theme}}</span><button type="button" class="btn btn-sm" onClick="{{toggleTheme}}">{{themeLabel}}</button></div>
  </div>
  <div style="display: grid; grid-template-columns: 2fr 1fr; gap: 20px">
    <section class="card">
      <h2 class="eyebrow">Surfaces and text</h2>
      <div style="display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px">
        <sc-for list="{{surfaces}}" as="c" hint-placeholder-count="6"><div style="display: flex; flex-direction: column; gap: 6px"><span style="display: block; height: 52px; border-radius: 10px; border: 1px solid var(--border-strong); background: {{c.v}}"></span><span style="font-size: 12px; font-weight: 600">{{c.name}}</span><span class="mono muted" style="font-size: 10.5px">{{c.token}}</span></div></sc-for>
      </div>
      <h2 class="eyebrow">Semantic tones · dot, text and soft fill share a hue</h2>
      <div style="display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px">
        <sc-for list="{{tones}}" as="t" hint-placeholder-count="6"><div style="display: flex; flex-direction: column; gap: 6px"><span style="display: flex; align-items: center; justify-content: center; gap: 6px; height: 52px; border-radius: 10px; background: {{t.soft}}; color: {{t.text}}; font-size: 12px; font-weight: 700"><span class="dot" style="background: {{t.dot}}"></span>{{t.name}}</span><span class="muted" style="font-size: 11px">{{t.use}}</span></div></sc-for>
      </div>
      <h2 class="eyebrow">Ordinal ramp · distributions only, never badges</h2>
      <div style="display: flex; height: 28px; border-radius: 8px; overflow: hidden; gap: 2px"><span style="flex: 41; background: var(--r1)"></span><span style="flex: 27; background: var(--r2)"></span><span style="flex: 9; background: var(--r3)"></span><span style="flex: 3; background: var(--r4)"></span></div>
      <span class="muted" style="font-size: 11.5px">One hue, monotone lightness: adjacent segments stay apart for every kind of colour vision. The four status colours side by side do not.</span>
    </section>
    <section class="card">
      <h2 class="eyebrow">Type</h2>
      <span class="display" style="font-size: 36px; font-weight: 600; line-height: 1.05">Bricolage 36</span>
      <span class="display" style="font-size: 30px; font-weight: 600; line-height: 1.1; color: var(--text-label)">Page title 30</span>
      <span class="display" style="font-size: 22px; font-weight: 600; color: var(--text-2)">Tile value 22–36</span>
      <span style="font-size: 14px; font-weight: 700">Manrope 14 · card heading</span>
      <span style="font-size: 13.5px; color: var(--text-2)">Manrope 13.5 · body and cells</span>
      <span style="font-size: 12px; color: var(--text-3)">Manrope 12 · notes (≥ 4.5:1 on surface)</span>
      <span class="mono" style="font-size: 12.5px">JetBrains Mono 12.5 · ids, hosts, versions</span>
    </section>
  </div>
  <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 20px">
    <section class="card">
      <h2 class="eyebrow">Buttons</h2>
      <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center"><button type="button" class="btn btn-primary" style="background: {{accent}}">Primary</button><button type="button" class="btn">Secondary</button><button type="button" class="btn" style="border-color: transparent; color: var(--text-2)">Ghost</button><button type="button" class="btn btn-danger">Danger</button><button type="button" class="btn btn-sm">Small</button><button type="button" class="btn" disabled>Disabled</button></div>
      <h2 class="eyebrow">Inputs</h2>
      <input class="input" type="text" placeholder="Placeholder" aria-label="Example input"><input class="input" type="text" value="Focused" aria-label="Focused example" style="border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-ring)">
      <div class="seg" style="align-self: flex-start"><button type="button" aria-pressed="true">24 h</button><button type="button" aria-pressed="false">7 d</button><button type="button" aria-pressed="false">30 d</button></div>
      <div style="display: flex; gap: 8px"><button type="button" class="chip" aria-pressed="false">Channel · any</button><button type="button" class="chip" aria-pressed="true">Risk ≥ High</button></div>
      <div style="display: flex; align-items: center; gap: 12px; font-size: 13px; font-weight: 600">%s Switch on %s Switch off</div>
    </section>
    <section class="card">
      <h2 class="eyebrow">Risk chips · ordinal ramp + band + score</h2>
      <div style="display: flex; flex-wrap: wrap; gap: 8px"><span class="pill mono" style="background: var(--r1); color: var(--r1-ink)">Low 17</span><span class="pill mono" style="background: var(--r2); color: var(--r2-ink)">Medium 38</span><span class="pill mono" style="background: var(--r3); color: var(--r3-ink)">High 67</span><span class="pill mono" style="background: var(--r4); color: var(--r4-ink)">Critical 84</span></div>
      <span class="muted" style="font-size: 11.5px">Risk is a tier, so it takes the same ramp as the distribution bar. The amber, green and red family is kept for status and health, so a medium-risk chip and an Investigating badge never share a colour.</span>
      <h2 class="eyebrow">Status</h2>
      <div style="display: flex; flex-wrap: wrap; gap: 8px">%s%s%s%s</div>
      <h2 class="eyebrow">Verdicts</h2>
      <div style="display: flex; flex-wrap: wrap; gap: 8px">%s%s%s%s%s%s</div>
      <h2 class="eyebrow">Mode and health</h2>
      <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center">%s%s<span style="display: inline-flex; align-items: center; gap: 7px; font-size: 13px; color: var(--good-text)"><span class="dot" style="background: var(--good)"></span>delivered</span><span style="display: inline-flex; align-items: center; gap: 7px; font-size: 13px; color: var(--warn-text)"><span class="dot" style="background: var(--warn)"></span>spool 71 %</span><span style="display: inline-flex; align-items: center; gap: 7px; font-size: 13px; color: var(--crit-text)"><span class="dot" style="background: var(--crit)"></span>2,140 lost</span></div>
    </section>
    <section class="card">
      <h2 class="eyebrow">Notices</h2>
      <div class="notice" data-tone="info">Informational. Something to know, nothing to do.</div>
      <div class="notice" data-tone="good">Success. The action completed and this is what changed.</div>
      <div class="notice" data-tone="warn">Warning. Attention needed, nothing broken yet.</div>
      <div class="notice" data-tone="crit">Critical. Failing now, or irreversible if you continue.</div>
      <h2 class="eyebrow">Stat tile · normal and attention</h2>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px"><div class="tile" style="background: var(--wash)"><span class="l">Open incidents</span><span class="v display" style="font-size: 26px">12</span><span class="n">3 under investigation</span></div><div class="tile" data-attn="crit" style="background: var(--wash)"><span class="l">Overdue</span><span class="v display" style="font-size: 26px">2</span><span class="n">past SLA, still open</span></div></div>
    </section>
  </div>
  <section class="card card-flush">
    <div style="display: flex; align-items: center; justify-content: space-between; padding: 12px 16px 8px"><h2 class="eyebrow">Table row · default, hover, selected</h2><span class="muted" style="font-size: 12px">44 px rows · 16 px cell padding · numerals tabular and right-aligned</span></div>
    <table><thead><tr><th>Risk</th><th>Status</th><th>User</th><th>Channel</th><th class="num">Events</th><th>Last seen</th></tr></thead><tbody>
      <tr><td><span class="pill mono" style="background: var(--r3); color: var(--r3-ink)">High 67</span></td><td>%s</td><td class="mono" style="font-size: 12.5px">arjun.m@acme.in</td><td class="muted">AI prompt · chat.openai.com</td><td class="num">6</td><td class="muted">19 min ago</td></tr>
      <tr style="background: var(--hover-row)"><td><span class="pill mono" style="background: var(--r2); color: var(--r2-ink)">Medium 38</span></td><td>%s</td><td class="mono" style="font-size: 12.5px">devika.r@acme.in</td><td class="muted">Paste · web.whatsapp.com</td><td class="num">2</td><td class="muted">2 h ago</td></tr>
      <tr aria-selected="true"><td><span class="pill mono" style="background: var(--r4); color: var(--r4-ink)">Critical 84</span></td><td>%s</td><td class="mono" style="font-size: 12.5px">priya.n@acme.in</td><td class="muted">Web upload · drive.google.com</td><td class="num">14</td><td class="muted">4 min ago</td></tr>
    </tbody></table>
  </section>
  <div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 20px">
    <section class="card" style="gap: 8px"><h2 class="eyebrow">Modals and popovers</h2><ul style="margin: 0; padding-left: 16px; font-size: 12.5px; color: var(--text-2); line-height: 1.55"><li>Dialog 560 to 680 wide, radius 16, surface + strong border + shadow; the scrim is the ground at 55 %.</li><li>Only for a decision that must interrupt: the command palette, or a destructive confirm with a typed reason.</li><li>Everything else is inline: a panel, an expanded row, or a notice where the action was.</li><li>Row menus: radius 12, 6 px padding, danger items last after a rule.</li></ul></section>
    <section class="card" style="gap: 8px"><h2 class="eyebrow">Motion</h2><ul style="margin: 0; padding-left: 16px; font-size: 12.5px; color: var(--text-2); line-height: 1.55"><li>150 ms ease-out for switches, chips and hover fills. Nothing slower than 200 ms.</li><li>Panels and menus appear in place, no slide. A list never animates when it refreshes.</li><li>Skeletons pulse at 1.4 s. Honour prefers-reduced-motion: no pulse, no transition.</li></ul></section>
    <section class="card" style="gap: 8px"><h2 class="eyebrow">Tables</h2><ul style="margin: 0; padding-left: 16px; font-size: 12.5px; color: var(--text-2); line-height: 1.55"><li>44 px rows, 16 px cells, header 11 px uppercase at 0.06 em tracking.</li><li>Numbers right-aligned and tabular; identifiers in mono; times relative, absolute in the title.</li><li>At most 8 visible columns. Beyond that, secondary columns hide behind an “All columns” chip.</li><li>A wide table scrolls inside its card, never the page. Row click selects; a real button is what the keyboard reaches.</li></ul></section>
    <section class="card" style="gap: 8px"><h2 class="eyebrow">Icons and type</h2><ul style="margin: 0; padding-left: 16px; font-size: 12.5px; color: var(--text-2); line-height: 1.55"><li>Lucide, stroke 1.75 at 16 px in navigation, 2.25 at 14 px in buttons. Never filled, never emoji.</li><li>Icon-only buttons are 30 × 30 with an aria-label; on phone anything under 44 px gets padding.</li><li>Display face for titles and headline numbers only. Body never below 12 px; captions at 12 px pass 4.5:1.</li></ul></section>
  </div>
</div>
""", '<button type="button" role="switch" class="switch" aria-checked="true" aria-label="Example on"><span></span></button>', '<button type="button" role="switch" class="switch" aria-checked="false" aria-label="Example off"><span></span></button>',
     '<span class="pill" style="background: var(--accent-soft); color: var(--accent-text)"><span class="dot" style="background: var(--accent)"></span>New</span>', pill_static("warn", "Investigating"), pill_static("good", "Resolved"), pill_static("neutral", "Dismissed"),
     pill_static("good", "Allow"), pill_static("neutral", "Log"), pill_static("warn", "Warn"), pill_static("warn", "Justify"), pill_static("crit", "Block · monitored"), '<span class="pill" style="background: var(--accent-soft); color: var(--accent-text)"><span class="dot" style="background: var(--accent)"></span>Approve</span>',
     pill_static("warn", "Monitor"), pill_static("good", "Enforce"),
     '<span class="pill" style="background: var(--accent-soft); color: var(--accent-text)"><span class="dot" style="background: var(--accent)"></span>New</span>',
     pill_static("warn", "Investigating"),
     '<span class="pill" style="background: var(--accent-soft); color: var(--accent-text)"><span class="dot" style="background: var(--accent)"></span>New</span>')

DSS_VALS = """
return {
  surfaces: [['Ground', '--bg'], ['Rail', '--rail'], ['Surface', '--surface'], ['Raised', '--raised'], ['Text 2', '--text-2'], ['Text 1', '--text']].map(([name, token]) => ({ name, token, v: 'var(' + token + ')' })),
  tones: [['Good', 'good', 'resolved, delivered, enforce'], ['Warning', 'warn', 'monitor, investigating, spool'], ['Serious', 'serious', 'high risk, exact-match hits'], ['Critical', 'crit', 'critical risk, failing, lost'], ['Info', 'info', 'new, approve, rolling'], ['Neutral', 'neutral', 'dismissed, log, waiting']].map(([name, k, use]) => Object.assign(T(k, name), { name, use })),
};
"""


def build():
    both("Compliance", "Compliance", "Compliance", 1100, COMP_BODY, COMP_STATE, COMP_VALS)
    both("Audit", "Audit log", "Audit log", 960, AUD_BODY, AUD_STATE, AUD_VALS)
    both("Siem", "SIEM forwarding", "SIEM", 860, SIEM_BODY, SIEM_STATE, SIEM_VALS)
    both("Ticketing", "Ticketing", "Ticketing", 860, TK_BODY, TK_STATE, TK_VALS)
    both("Settings", "Sign-in settings", "Sign-in settings", 1060, SET_BODY, SET_STATE, SET_VALS)
    board("DesignSystem.dc.html", "Design system sheet", None, 1340, DSS_BODY, "{}", DSS_VALS, "", "dark")
    board("DesignSystemLight.dc.html", "Design system sheet", None, 1340, DSS_BODY, "{}", DSS_VALS, "", "light")
