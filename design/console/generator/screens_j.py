from common import *

# ============================================================== 41 Walkthrough · the SaaS story in one page
WALK_CSS = """
.step{display:flex;flex-direction:column;gap:10px;padding:16px;border-radius:14px;background:var(--surface);border:1px solid var(--border);color:inherit;min-width:0}
.step:hover{border-color:var(--accent-border)}
.step .n{width:26px;height:26px;border-radius:50%;background:var(--accent-soft);color:var(--accent-text);display:inline-flex;align-items:center;justify-content:center;font-size:12px;font-weight:700}
.thumb{box-sizing:border-box;height:118px;border-radius:9px;border:1px solid var(--hairline);background:var(--rail);overflow:hidden;display:grid;grid-template-columns:34px 1fr;position:relative}
.thumb .sb{background:var(--surface);border-right:1px solid var(--hairline);display:flex;flex-direction:column;gap:3px;padding:6px 5px}
.thumb .sb i{display:block;height:4px;border-radius:2px;background:var(--border-strong)}
.thumb .sb i:first-child{background:var(--accent)}
.thumb .pg{padding:8px;display:flex;flex-direction:column;gap:5px}
.thumb .pg i{display:block;height:5px;border-radius:2px;background:var(--border-strong)}
.thumb .pg b{display:block;height:22px;border-radius:4px;background:var(--surface);border:1px solid var(--hairline)}
.thumb .pg .row{display:grid;grid-template-columns:1fr 1fr 1fr;gap:4px}
.thumb .tag{position:absolute;right:6px;top:6px;font-size:9px;font-weight:700;padding:1px 6px;border-radius:999px}
.arrow{display:flex;align-items:center;justify-content:center;color:var(--text-3)}
"""

def thumb(tag, tone, rows=3, tiles=True):
    tag_html = '<span class="tag" style="background: var(--%s-soft); color: var(--%s-text)">%s</span>' % (tone, tone, tag) if tag else ""
    body = ('<div class="row"><b></b><b></b><b></b></div>' if tiles else '') + ''.join('<i style="width: %d%%"></i>' % w for w in (92, 70, 84, 58)[:rows])
    return '<div class="thumb" aria-hidden="true"><div class="sb"><i></i><i></i><i></i><i></i><i></i><i></i></div><div class="pg"><i style="width: 40%%; height: 7px"></i>%s</div>%s</div>' % (body, tag_html)

def thumb_full(tag, tone):
    tag_html = '<span class="tag" style="background: var(--%s-soft); color: var(--%s-text)">%s</span>' % (tone, tone, tag) if tag else ""
    return '<div class="thumb" aria-hidden="true" style="grid-template-columns: 1fr 1fr"><div style="background: var(--surface); padding: 10px; display: flex; flex-direction: column; gap: 5px; border-right: 1px solid var(--hairline)"><i style="display: block; width: 70%%; height: 9px; border-radius: 2px; background: var(--border-strong)"></i><i style="display: block; width: 50%%; height: 5px; border-radius: 2px; background: var(--border-strong)"></i></div><div class="pg" style="justify-content: center"><b style="height: 14px"></b><b style="height: 14px"></b><b style="height: 16px; background: var(--accent); border: 0; opacity: .8"></b></div>%s</div>' % tag_html

STEPS = [
    ("Signup.dc.html", "Create a workspace", "Work email, workspace name, data region, plan. Trial on 25 devices starts; no card.", thumb_full("Trial", "info"), "2 min"),
    ("Onboarding.dc.html", "First-run setup", "Install the agent on your own laptop. It checks in, you publish a starter bundle in monitor mode.", thumb("Monitor", "warn", 2), "8 min"),
    ("Dashboard.dc.html", "First signals", "Overview shows what would have been blocked today. Nothing is stopped yet. Trust before enforcement.", thumb("Would block", "warn"), "day 1"),
    ("Incidents.dc.html", "First incident triaged", "Risk score with every point explained, a timeline, resolve with a reason. The queue flow moves you to the next one.", thumb("Risk 84", "crit", 4, False), "day 1"),
    ("Members.dc.html", "Invite an analyst", "Analysts triage and approve; they never see Organization. SCIM can take over once SSO is on.", thumb("Analyst", "info", 3, False), "day 2"),
    ("Rollout.dc.html", "Enforce, ring by ring", "Internal, canary, early, broad, general. A crash in a ring holds the promotion. The kill switch is one click, audited.", thumb("Enforce", "good", 2), "week 2"),
    ("Siem.dc.html", "Plug into what you have", "SIEM forwarding, ticketing webhooks, Slack routes. Counts and links travel; matched contents never do.", thumb("Healthy", "good", 3, False), "week 3"),
    ("Billing.dc.html", "Grow past the cap", "At 142 of 150 seats the switcher turns amber everywhere. Add seats or upgrade; enrollment keeps working for 7 days.", thumb("142/150", "warn", 2), "month 2"),
]

def step_card(i, s):
    href, title, body, th, when = s
    return '<a href="%s" class="step"><div style="display: flex; align-items: center; justify-content: space-between"><span class="n">%d</span><span class="mono muted" style="font-size: 11px">%s</span></div>%s<span style="font-size: 14px; font-weight: 700">%s</span><span class="muted" style="font-size: 12.5px; line-height: 1.5; white-space: normal">%s</span></a>' % (href, i, when, th, title, body)

def row_of(idxs):
    cells = []
    for k, i in enumerate(idxs):
        cells.append(step_card(i + 1, STEPS[i]))
        if k < len(idxs) - 1:
            cells.append('<div class="arrow">%s</div>' % icon("arrow", 'width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"'))
    return ''.join(cells)

WALK_BODY = tpl("""
<div style="box-sizing: border-box; padding: 40px 48px; display: flex; flex-direction: column; gap: 22px; overflow: hidden; height: 100%">
  <div style="display: flex; align-items: flex-end; justify-content: space-between; gap: 24px">
    <div style="display: flex; flex-direction: column; gap: 6px"><span class="eyebrow">Walkthrough</span><h1 class="h1 display" style="font-size: 34px">From sign-up to enforcement, in eight screens</h1><p class="sub">The product story a new reader should get in one glance. Each card links to its board. Time stamps are what a mid-size team should expect, not promises.</p></div>
    <div style="display: flex; gap: 8px; align-items: center"><span class="mono muted" style="font-size: 12px">{{theme}}</span><button type="button" class="btn btn-sm" onClick="{{toggleTheme}}">{{themeLabel}}</button></div>
  </div>
  <div style="display: grid; grid-template-columns: 1fr 28px 1fr 28px 1fr 28px 1fr; gap: 10px; align-items: stretch">%s</div>
  <div style="display: grid; grid-template-columns: 1fr 28px 1fr 28px 1fr 28px 1fr; gap: 10px; align-items: stretch">%s</div>
  <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px">
    <section class="card" style="gap: 6px; background: var(--wash); border-color: var(--hairline)"><span class="eyebrow">Principle 1</span><span style="font-size: 13px; color: var(--text-2); line-height: 1.55">Monitor before enforce. The product earns the right to block by first showing what it would have blocked.</span></section>
    <section class="card" style="gap: 6px; background: var(--wash); border-color: var(--hairline)"><span class="eyebrow">Principle 2</span><span style="font-size: 13px; color: var(--text-2); line-height: 1.55">Every score is explained and every destructive action needs a reason. The audit log is append-only and hash-chained.</span></section>
    <section class="card" style="gap: 6px; background: var(--wash); border-color: var(--hairline)"><span class="eyebrow">Principle 3</span><span style="font-size: 13px; color: var(--text-2); line-height: 1.55">Match contents never leave the endpoint. The cloud holds counts, hashes, scores and links, in the region the customer chose.</span></section>
  </div>
</div>
""", row_of([0, 1, 2, 3]), row_of([4, 5, 6, 7]))

# ============================================================== 42 SaaS states · trial, payment, suspension, SSO
SAAS_CSS = """
.mini{box-sizing:border-box;border-radius:14px;border:1px solid var(--border);background:var(--surface);display:flex;flex-direction:column;overflow:hidden;min-width:0}
.mini>header{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:10px 14px;border-bottom:1px solid var(--border)}
.mini>header h2{margin:0;font-size:13px;font-weight:700}
.mini>.b{padding:14px;display:flex;flex-direction:column;gap:10px;flex-grow:1}
.gate{display:flex;flex-direction:column;align-items:center;text-align:center;gap:10px;padding:18px 14px}
.gate h3{margin:0;font-size:17px;font-weight:700}
.gate p{margin:0;font-size:12.5px;color:var(--text-2);line-height:1.5;white-space:normal}
"""

SAAS_BODY = tpl("""
<div style="box-sizing: border-box; padding: 40px 48px; display: flex; flex-direction: column; gap: 20px; overflow: hidden; height: 100%">
  <div style="display: flex; align-items: flex-end; justify-content: space-between; gap: 24px">
    <div style="display: flex; flex-direction: column; gap: 6px"><span class="eyebrow">States</span><h1 class="h1 display" style="font-size: 34px">When the account, not the fleet, is the problem</h1><p class="sub">Trial over, card declined, workspace suspended, SSO broken. Each state says what still works, what stopped, and the one action that fixes it. Agents keep protecting throughout; only the console degrades.</p></div>
    <div style="display: flex; gap: 8px; align-items: center"><span class="mono muted" style="font-size: 12px">{{theme}}</span><button type="button" class="btn btn-sm" onClick="{{toggleTheme}}">{{themeLabel}}</button></div>
  </div>
  <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; flex-grow: 1; min-height: 0">

    <section class="mini"><header><h2>Trial ending, then ended</h2>%s</header><div class="b">
      <div class="notice" data-tone="{{trialTone}}" style="font-size: 12.5px; align-items: center"><span style="flex-grow: 1; white-space: normal">{{trialBanner}}</span><sc-if value="{{trialLive}}" hint-placeholder-val="{{ true }}"><a href="Billing.dc.html" class="btn btn-sm">Choose a plan</a></sc-if></div>
      <sc-if value="{{trialLive}}" hint-placeholder-val="{{ true }}"><span class="muted" style="font-size: 12px; white-space: normal">Banner on every page from day 10. Dismissable per day, never per trial. Owners are emailed at 7, 3 and 1 day.</span><button type="button" class="btn btn-sm" onClick="{{endTrial}}" style="align-self: flex-start">Simulate day 15 →</button></sc-if>
      <sc-if value="{{trialOver}}" hint-placeholder-val="{{ false }}">
        <div class="gate" style="border: 1px dashed var(--border-strong); border-radius: 12px"><span style="color: var(--warn-text); display: inline-flex">%s</span><h3>Your trial ended on 15 Oct</h3><p>Agents on your 23 devices keep running the last published bundle. The console is read-only until a plan is chosen. Nothing has been deleted; data is kept for 30 days.</p><a href="Billing.dc.html" class="btn btn-primary" style="background: {{accent}}; height: 40px; width: 100%">Choose a plan</a><button type="button" class="link" onClick="{{resetTrial}}" style="font-size: 12px">Export my data instead</button></div>
        <dl class="kv" style="flex-direction: column; gap: 6px; margin: 0; font-size: 12.5px"><div class="kv"><dt>Still works</dt><dd style="color: var(--good-text)">Agents, enforcement, audit log</dd></div><div class="kv"><dt>Read-only</dt><dd style="color: var(--warn-text)">Policies, rollout, members</dd></div><div class="kv"><dt>Stopped</dt><dd style="color: var(--crit-text)">Enrollment, integrations</dd></div></dl>
      </sc-if>
    </div></section>

    <section class="mini"><header><h2>Payment failed</h2>%s</header><div class="b">
      <div class="notice" data-tone="{{payTone}}" style="font-size: 12.5px; align-items: center"><span style="flex-grow: 1; white-space: normal">{{payBanner}}</span><sc-if value="{{payBad}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-sm" onClick="{{fixCard}}">Update card</button></sc-if></div>
      <div style="display: flex; flex-direction: column; gap: 6px">
        <sc-for list="{{dunning}}" as="d" hint-placeholder-count="4"><div style="display: grid; grid-template-columns: 22px 1fr auto; gap: 10px; align-items: center; font-size: 12.5px; opacity: {{d.opacity}}"><span aria-hidden="true" style="width: 18px; height: 18px; border-radius: 50%; display: inline-flex; align-items: center; justify-content: center; background: {{d.bg}}; color: {{d.fg}}; font-size: 10px; font-weight: 700">{{d.n}}</span><span style="white-space: normal">{{d.text}}</span><span class="mono muted" style="font-size: 11px">{{d.when}}</span></div></sc-for>
      </div>
      <span class="muted" style="font-size: 12px; white-space: normal">Owners and the billing contact are emailed at each step. Analysts see nothing until day 14; the people who can fix it see it first.</span>
      <div style="display: flex; gap: 8px"><button type="button" class="btn btn-sm" onClick="{{advanceDunning}}" disabled="{{dunningDone}}">Advance a step →</button><button type="button" class="btn btn-sm" onClick="{{resetDunning}}">Reset</button></div>
    </div></section>

    <section class="mini"><header><h2>Workspace suspended</h2>%s</header><div class="b">
      <div class="gate" style="border: 1px solid var(--crit-border); border-radius: 12px; background: var(--crit-soft)"><span style="color: var(--crit-text); display: inline-flex">%s</span><h3 style="color: var(--crit-text)">Acme India is suspended</h3><p>Suspended by Dataspace on 1 Oct for {{suspendReason}}. Agents keep enforcing the last bundle. Sign-in is limited to owners, who can read and export.</p><div style="display: flex; gap: 8px; width: 100%"><a href="https://example.invalid/support" class="btn" style="flex: 1; height: 38px">Contact support</a><button type="button" class="btn" style="flex: 1; height: 38px" onClick="{{exportAll}}">Export everything</button></div></div>
      <div class="seg" role="tablist" aria-label="Reason" style="align-self: flex-start"><button type="button" role="tab" aria-selected="{{rPay}}" onClick="{{goPay}}">Non-payment</button><button type="button" role="tab" aria-selected="{{rAbuse}}" onClick="{{goAbuse}}">Terms</button><button type="button" role="tab" aria-selected="{{rLegal}}" onClick="{{goLegal}}">Legal hold</button></div>
      <span class="muted" style="font-size: 12px; white-space: normal">{{suspendNote}}</span>
    </div></section>

    <section class="mini" style="grid-column: 1 / 3"><header><h2>SSO misconfigured, with a way back in</h2>%s</header><div class="b" style="display: grid; grid-template-columns: 1fr 1fr; gap: 14px">
      <div style="display: flex; flex-direction: column; gap: 10px">
        <div class="notice" data-tone="crit" style="font-size: 12.5px; white-space: normal"><strong>SAML sign-in is failing for everyone.</strong> Okta returned an assertion signed by an unknown certificate. 14 sign-ins failed in the last 10 minutes. {{ssoExtra}}</div>
        <dl class="kv" style="flex-direction: column; gap: 6px; margin: 0; font-size: 12.5px"><div class="kv"><dt>Started</dt><dd>09:41 IST, 12 min ago</dd></div><div class="kv"><dt>Likely cause</dt><dd>IdP certificate rotated</dd></div><div class="kv"><dt>Who can still sign in</dt><dd>Owners, via the break-glass path</dd></div></dl>
        <span class="muted" style="font-size: 12px; white-space: normal">Every owner gets this by email and SMS the moment SAML fails three times in a row. The break-glass code is minted at SSO setup and shown once.</span>
      </div>
      <div style="display: flex; flex-direction: column; gap: 10px; padding: 14px; border-radius: 12px; background: var(--wash); border: 1px solid var(--hairline)">
        <span class="eyebrow">Break-glass sign-in · owners only</span>
        <sc-if value="{{bgStep1}}" hint-placeholder-val="{{ true }}">
          <div class="field"><label for="bg-code">Recovery code</label><input id="bg-code" class="input mono" type="text" value="{{bgCode}}" onChange="{{setBgCode}}" placeholder="XXXX-XXXX-XXXX" aria-invalid="{{bgBad}}"><sc-if value="{{bgBad}}" hint-placeholder-val="{{ false }}"><span style="font-size: 12px; color: var(--crit-text)">Not a valid code. 2 attempts left before a 15-minute lock.</span></sc-if></div>
          <button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{bgNext}}" disabled="{{bgEmpty}}">Continue with email code</button>
        </sc-if>
        <sc-if value="{{bgStep2}}" hint-placeholder-val="{{ false }}">
          <div class="notice" data-tone="good" style="font-size: 12.5px; white-space: normal">Signed in as owner with SSO bypassed. This session lasts 60 minutes and is marked in the audit log.</div>
          <a href="Settings.dc.html" class="btn btn-primary" style="background: {{accent}}">Open Sign-in settings to fix the certificate</a>
          <button type="button" class="btn" onClick="{{disableSso}}">Fall back to email codes for everyone</button>
          <button type="button" class="link" style="align-self: flex-start; font-size: 12px" onClick="{{bgReset}}">Start over</button>
        </sc-if>
      </div>
    </div></section>

    <section class="mini"><header><h2>Region unavailable</h2>%s</header><div class="b">
      <div class="notice" data-tone="warn" style="font-size: 12.5px; white-space: normal"><strong>ap-south-1 is degraded.</strong> The console is serving from a read replica. Events from agents are queued at the edge and will post in order when writes recover.</div>
      <dl class="kv" style="flex-direction: column; gap: 6px; margin: 0; font-size: 12.5px"><div class="kv"><dt>Reads</dt><dd style="color: var(--good-text)">Working, up to 4 min stale</dd></div><div class="kv"><dt>Writes</dt><dd style="color: var(--warn-text)">Queued, 2,140 waiting</dd></div><div class="kv"><dt>Agents</dt><dd style="color: var(--good-text)">Enforcing from cached bundle</dd></div></dl>
      <span class="muted" style="font-size: 12px; white-space: normal">Data never fails over to another region. That is the promise of the region picker at sign-up, so degradation is the honest state here, not silent relocation.</span>
      <a href="Status.dc.html" style="font-size: 12.5px; font-weight: 600">status.dataspace.app →</a>
    </div></section>

  </div>
</div>
""", pill("trialPill"), icon("history", 'width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"'), pill("payPill"), pill_static("crit", "Suspended"), icon("shield-alert", 'width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"'), pill("ssoPill"), pill_static("warn", "Degraded"))

SAAS_STATE = "{ trial: 'live', dunning: 1, card: 'bad', suspend: 'pay', bg: 1, bgCode: '', bgBad: false, sso: 'broken' }"
SAAS_VALS = """
const DUN = [['Charge failed, retried in 3 days', 'day 0'], ['Retried, failed again. Banner for owners', 'day 3'], ['Final retry failed. Banner for everyone', 'day 7'], ['Read-only. Agents keep enforcing', 'day 14'], ['Suspended. Owners can export for 30 days', 'day 30']];
const SUS = { pay: ['non-payment', 'Lifts automatically within a minute of a successful charge. Nothing to re-enable.'], abuse: ['a terms-of-service review', 'A named person at Dataspace owns the review and is reachable from the support link. Target: a decision within 2 business days.'], legal: ['a legal hold', 'Data is frozen, not deleted. Deletion requests queue behind the hold. The hold reason is only shared with named owners.'] };
return {
  trialLive: s.trial === 'live', trialOver: s.trial === 'over', endTrial: () => set({ trial: 'over' }), resetTrial: () => set({ trial: 'live' }),
  trialTone: s.trial === 'live' ? 'warn' : 'crit', trialBanner: s.trial === 'live' ? 'Trial ends in 4 days · 23 of 25 devices enrolled' : 'Trial ended. Console is read-only.', trialPill: s.trial === 'live' ? T('warn', 'Day 10 of 14') : T('crit', 'Ended'),
  dunning: DUN.map(([text, when], i) => { const n = i + 1, done = s.dunning > n, cur = s.dunning === n; return { n, text, when, opacity: s.dunning >= n ? 1 : 0.5, bg: cur ? 'var(--crit-soft)' : done ? 'var(--neutral-soft)' : 'transparent', fg: cur ? 'var(--crit-text)' : 'var(--text-3)' }; }),
  advanceDunning: () => set({ dunning: Math.min(5, s.dunning + 1), card: 'bad' }), resetDunning: () => set({ dunning: 1, card: 'bad' }), dunningDone: s.dunning >= 5, fixCard: () => set({ card: 'ok' }),
  payBad: s.card === 'bad', payTone: s.card === 'ok' ? 'good' : s.dunning >= 3 ? 'crit' : 'warn', payBanner: s.card === 'ok' ? 'Card updated. The charge went through; all limits restored.' : s.dunning === 1 ? 'We could not charge your card ending 4242. We will retry on 4 Oct.' : s.dunning === 2 ? 'Second attempt failed. Update the card to avoid interruption on 8 Oct.' : s.dunning === 3 ? 'Payment overdue. Console goes read-only on 15 Oct.' : s.dunning === 4 ? 'Read-only: payment 14 days overdue. Agents keep enforcing.' : 'Suspended for non-payment. Owners can export for 30 days.',
  payPill: s.card === 'ok' ? T('good', 'Paid') : T(s.dunning >= 3 ? 'crit' : 'warn', 'Step ' + s.dunning + ' of 5'),
  rPay: s.suspend === 'pay', rAbuse: s.suspend === 'abuse', rLegal: s.suspend === 'legal', goPay: () => set({ suspend: 'pay' }), goAbuse: () => set({ suspend: 'abuse' }), goLegal: () => set({ suspend: 'legal' }), suspendReason: SUS[s.suspend][0], suspendNote: SUS[s.suspend][1], exportAll: () => set({}),
  bgStep1: s.bg === 1, bgStep2: s.bg === 2, bgCode: s.bgCode, setBgCode: (e) => set({ bgCode: e.target.value.toUpperCase(), bgBad: false }), bgEmpty: s.bgCode.replace(/-/g, '').length < 12, bgBad: s.bgBad,
  bgNext: () => /^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(s.bgCode) ? set({ bg: 2 }) : set({ bgBad: true }), bgReset: () => set({ bg: 1, bgCode: '', bgBad: false, sso: 'broken' }),
  disableSso: () => set({ sso: 'fallback' }), ssoPill: s.sso === 'broken' ? T('crit', 'SAML failing') : T('warn', 'Email codes'), ssoExtra: s.sso === 'fallback' ? 'Everyone can now sign in with an email code until SAML is fixed.' : '',
};
"""

# ============================================================== 43 Public status page + release notes panel
STATUS_CSS = """
.hist{display:flex;gap:2px;height:28px}
.hist i{flex:1;border-radius:2px;background:var(--good)}
.hist i[data-s="degraded"]{background:var(--warn)}
.hist i[data-s="outage"]{background:var(--crit)}
.hist i[data-s="none"]{background:var(--track)}
.rel{display:flex;gap:12px;padding:12px 0;border-top:1px solid var(--track)}
.rel .d{width:62px;flex-shrink:0;font-size:11px;color:var(--text-3)}
"""
STATUS_BODY = tpl("""
<div style="box-sizing: border-box; height: 100%; display: grid; grid-template-columns: minmax(0, 1fr) 420px; overflow: hidden">
  <div style="box-sizing: border-box; padding: 0; display: flex; flex-direction: column; overflow: hidden; border-right: 1px solid var(--hairline)">
    <div style="box-sizing: border-box; height: 56px; padding: 0 40px; display: flex; align-items: center; gap: 12px; border-bottom: 1px solid var(--hairline); background: var(--bg)">
      <span aria-hidden="true" style="width: 28px; height: 28px; border-radius: 8px; background: {{accent}}; display: inline-flex; align-items: center; justify-content: center; color: var(--on-accent)">%s</span>
      <span class="display" style="font-size: 15px; font-weight: 600">Dataspace DLP status</span><span class="mono muted" style="font-size: 11.5px">status.dataspace.app · public, no sign-in</span>
      <span style="flex-grow: 1"></span>
      <button type="button" class="btn btn-sm" onClick="{{subscribe}}">%s {{subLabel}}</button>
      <button type="button" class="btn btn-sm btn-icon" onClick="{{toggleTheme}}" aria-label="{{themeLabel}}" title="{{themeLabel}}"><sc-if value="{{isDark}}" hint-placeholder-val="{{ true }}">%s</sc-if><sc-if value="{{isLight}}" hint-placeholder-val="{{ false }}">%s</sc-if></button>
    </div>
    <div style="box-sizing: border-box; padding: 28px 40px; display: flex; flex-direction: column; gap: 18px; overflow: auto; min-height: 0">
      <div class="notice" data-tone="{{overallTone}}" style="font-size: 15px; font-weight: 600; padding: 16px 18px; align-items: center"><span class="dot" style="background: var(--{{overallDot}}); width: 10px; height: 10px"></span><span style="flex-grow: 1">{{overall}}</span><span class="mono muted" style="font-size: 12px; font-weight: 500">Updated {{updated}}</span></div>
      <div class="seg" role="tablist" aria-label="Region" style="align-self: flex-start"><sc-for list="{{regions}}" as="rg" hint-placeholder-count="3"><button type="button" role="tab" aria-selected="{{rg.on}}" onClick="{{rg.pick}}">{{rg.name}} <span class="dot" style="background: var(--{{rg.dot}}); margin-left: 4px"></span></button></sc-for></div>
      <section class="card card-flush">
        <sc-for list="{{components}}" as="c" hint-placeholder-count="6">
          <div style="padding: 14px 18px; border-bottom: 1px solid var(--track); display: grid; grid-template-columns: 220px 1fr auto; gap: 16px; align-items: center">
            <span style="display: flex; flex-direction: column; line-height: 1.3"><span style="font-weight: 600; font-size: 13.5px">{{c.name}}</span><span class="muted" style="font-size: 12px">{{c.note}}</span></span>
            <div class="hist" title="Last 90 days"><sc-for list="{{c.days}}" as="d" hint-placeholder-count="90"><i data-s="{{d}}"></i></sc-for></div>
            <span style="display: flex; flex-direction: column; align-items: flex-end; gap: 4px">%s<span class="mono muted" style="font-size: 11px">{{c.uptime}}% · 90 d</span></span>
          </div>
        </sc-for>
      </section>
      <section class="card" style="gap: 12px">
        <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Incidents</h2><span class="muted" style="font-size: 12px">Written by people, posted within 15 minutes of detection, kept for 2 years</span></div>
        <sc-for list="{{incidents}}" as="inc" hint-placeholder-count="3">
          <details style="border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px" open="{{inc.open}}">
            <summary style="display: flex; align-items: center; gap: 10px; font-size: 13.5px; font-weight: 600">%s<span style="flex-grow: 1">{{inc.title}}</span><span class="mono muted" style="font-size: 11.5px; font-weight: 500">{{inc.date}} · {{inc.region}}</span></summary>
            <div style="display: flex; flex-direction: column; gap: 8px; margin-top: 10px; padding-left: 4px; border-left: 2px solid var(--border)">
              <sc-for list="{{inc.updates}}" as="u" hint-placeholder-count="3"><div style="display: grid; grid-template-columns: 90px 1fr; gap: 10px; font-size: 12.5px; padding-left: 12px"><span class="mono muted" style="font-size: 11.5px">{{u.t}} · {{u.k}}</span><span style="color: var(--text-2); white-space: normal; line-height: 1.5">{{u.text}}</span></div></sc-for>
            </div>
          </details>
        </sc-for>
      </section>
      <span class="muted" style="font-size: 12px">Uptime counts the API and console only. Agents enforce from a cached bundle during any cloud outage, so protection on endpoints is not interrupted by anything listed here.</span>
    </div>
  </div>
  <aside style="box-sizing: border-box; display: flex; flex-direction: column; overflow: hidden; background: var(--rail)">
    <div style="box-sizing: border-box; height: 56px; padding: 0 20px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--hairline)"><span style="display: flex; flex-direction: column; line-height: 1.2"><span style="font-size: 14px; font-weight: 700">What changed</span><span class="muted" style="font-size: 11.5px">In-product panel · opens from the version in the sidebar footer</span></span><button type="button" class="btn btn-sm" onClick="{{markRead}}" disabled="{{allRead}}">{{readLabel}}</button></div>
    <div style="padding: 6px 20px 20px; overflow: auto; min-height: 0; display: flex; flex-direction: column">
      <div style="display: flex; gap: 6px; padding: 10px 0"><sc-for list="{{relFilters}}" as="f" hint-placeholder-count="4"><button type="button" class="chip" aria-pressed="{{f.on}}" onClick="{{f.pick}}" style="height: 26px; font-size: 11.5px">{{f.label}}</button></sc-for></div>
      <sc-for list="{{releases}}" as="r" hint-placeholder-count="6">
        <div class="rel"><span class="d">{{r.date}}<br><span class="mono">{{r.ver}}</span></span><div style="display: flex; flex-direction: column; gap: 5px; min-width: 0"><span style="display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 600"><sc-if value="{{r.unread}}" hint-placeholder-val="{{ false }}"><span class="dot" style="background: var(--accent)"></span></sc-if>{{r.title}}%s</span><span class="muted" style="font-size: 12.5px; line-height: 1.5; white-space: normal">{{r.body}}</span><sc-if value="{{r.hasLink}}" hint-placeholder-val="{{ false }}"><a href="{{r.href}}" style="font-size: 12px; font-weight: 600">{{r.linkLabel}} →</a></sc-if></div></div>
      </sc-for>
      <span class="muted" style="font-size: 11.5px; padding-top: 10px; white-space: normal">Agent releases are listed separately on Software, since they roll out per ring and your fleet may be on several versions.</span>
    </div>
  </aside>
</div>
""", icon("shield-check", I16), icon("bell", I14), icon("sun", I14), icon("moon", I14), pill("c.status"), pill("inc.pill"), pill("r.kind"))

STATUS_STATE = "{ region: 'in', sub: false, read: false, filter: 'all' }"
STATUS_VALS = """
const seed = (i, k) => Math.abs(Math.sin(i * 7.13 + k * 3.7)) % 1;
const hist = (k, bad) => Array.from({ length: 90 }, (_, i) => { const r = seed(i, k); return bad.includes(i) ? (r > 0.5 ? 'outage' : 'degraded') : r > 0.985 ? 'degraded' : 'ok'; });
const REG = { in: ['India · ap-south-1', 'warn'], eu: ['EU · eu-central-1', 'good'], us: ['US · us-west-2', 'good'] };
const degraded = s.region === 'in';
const comps = [
  ['Console', 'app.dataspace.app', degraded ? 'degraded' : 'ok', 99.97, [12]], ['Agent API', 'check-in, events, bundles', degraded ? 'degraded' : 'ok', 99.99, []], ['Event ingestion', 'write path', degraded ? 'outage' : 'ok', 99.95, [12, 40]],
  ['Bundle signing', 'policy publish', 'ok', 100, []], ['Webhooks & SIEM', 'outbound delivery', 'ok', 99.98, [40]], ['Sign-in (SSO, email codes)', 'identity', 'ok', 99.99, []],
];
const ST = { ok: T('good', 'Operational'), degraded: T('warn', 'Degraded'), outage: T('crit', 'Partial outage') };
const INC = [
  { title: 'Delayed event writes in ap-south-1', date: '1 Oct 2026', region: 'India', kind: 'investigating', open: true, updates: [['10:12', 'Identified', 'A storage node in the primary cluster is failing over. Writes are queued at the edge; reads serve from a replica up to 4 minutes stale. Agents are unaffected.'], ['09:58', 'Investigating', 'Elevated write latency on the event path. Console may show stale counts.']] },
  { title: 'Webhook deliveries retried for 40 min', date: '22 Aug 2026', region: 'All', kind: 'resolved', open: false, updates: [['15:30', 'Resolved', 'Backlog drained. Every delivery was retried in order; no event was dropped.'], ['14:50', 'Identified', 'A deploy of the delivery worker shipped with a bad TLS bundle. Rolled back.']] },
  { title: 'Console sign-in slow for SAML users', date: '3 Jul 2026', region: 'EU', kind: 'resolved', open: false, updates: [['11:05', 'Resolved', 'Certificate cache rebuilt. SAML sign-in back under 1 s.'], ['10:20', 'Investigating', 'SAML sign-ins taking up to 20 s in eu-central-1. Email codes unaffected.']] },
];
const REL = [
  ['1 Oct', '2026.10.1', 'feature', 'Grouped sidebar and workspace switcher', 'Fleet and Protection stay open; the rest fold. The switcher shows plan and seat use everywhere. Fold state is remembered per person.', '', ''],
  ['28 Sep', '2026.9.4', 'feature', 'Incident queue flow', 'Position in queue, previous and next, bulk resolve, and auto-advance after a resolution. Analysts asked for this most.', 'Incidents.dc.html', 'Try it on Incidents'],
  ['24 Sep', '2026.9.3', 'fix', 'Events stopped refetching every render', 'The since cursor is now anchored to the minute. Events uses a fraction of the requests it did.', '', ''],
  ['19 Sep', '2026.9.2', 'security', 'API keys expire by default', 'New keys default to 90 days. Never-expiring keys are owners-only and flagged amber on Developers.', 'Developers.dc.html', 'Review your keys'],
  ['12 Sep', '2026.9.1', 'feature', 'Usage & quotas page', 'Seats, retention, EDM fingerprints and API rate in one place, with a daily events chart.', 'Usage.dc.html', 'Open Usage'],
  ['2 Sep', '2026.8.6', 'deprecation', 'Legacy /v0 event pull retires 1 Dec', 'Migrate SIEM pulls to /api/v1/events with cursors. The old path returns a deprecation header until then.', '', ''],
];
const KIND = { feature: T('info', 'New'), fix: T('good', 'Fixed'), security: T('crit', 'Security'), deprecation: T('warn', 'Deprecation') };
const FILT = [['all', 'All'], ['feature', 'New'], ['security', 'Security'], ['deprecation', 'Deprecations']];
return {
  overall: degraded ? 'Degraded performance in India (ap-south-1)' : 'All systems operational', overallTone: degraded ? 'warn' : 'good', overallDot: degraded ? 'warn' : 'good', updated: '2 min ago',
  regions: Object.keys(REG).map(k => ({ name: REG[k][0], dot: REG[k][1], on: s.region === k, pick: () => set({ region: k }) })),
  components: comps.map(([name, note, st, up, bad], k) => ({ name, note, status: ST[st], uptime: up.toFixed(2), days: hist(k, degraded ? bad : bad.filter(x => x !== 12)) })),
  incidents: INC.filter(i => s.region !== 'in' ? i.kind === 'resolved' : true).map(i => ({ title: i.title, date: i.date, region: i.region, open: i.open, pill: i.kind === 'resolved' ? T('good', 'Resolved') : T('warn', 'Investigating'), updates: i.updates.map(([t, k, text]) => ({ t, k, text })) })),
  subscribe: () => set({ sub: !s.sub }), subLabel: s.sub ? 'Subscribed' : 'Subscribe',
  relFilters: FILT.map(([k, label]) => ({ label, on: s.filter === k, pick: () => set({ filter: k }) })),
  releases: REL.filter(r => s.filter === 'all' || r[2] === s.filter).map(([date, ver, kind, title, body, href, linkLabel], i) => ({ date, ver, title, body, href, linkLabel, hasLink: !!href, kind: KIND[kind], unread: !s.read && i < 2 })),
  markRead: () => set({ read: true }), allRead: s.read, readLabel: s.read ? 'All read' : 'Mark all read',
};
"""


def build():
    for theme in ("dark", "light"):
        sfx = "" if theme == "dark" else "Light"
        board("Walkthrough%s.dc.html" % sfx, "Walkthrough", None, 1000, WALK_BODY, "{}", "return {};", WALK_CSS, theme)
        board("SaasStates%s.dc.html" % sfx, "Account states", None, 1100, SAAS_BODY, SAAS_STATE, SAAS_VALS, SAAS_CSS, theme)
        board("Status%s.dc.html" % sfx, "Status and release notes", None, 1000, STATUS_BODY, STATUS_STATE, STATUS_VALS, STATUS_CSS, theme)
