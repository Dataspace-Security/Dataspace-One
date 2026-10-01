from common import *

# ============================================================== 34 Sign up · create a workspace (self-serve)
SIGNUP_BODY = tpl("""
<section style="position: relative; box-sizing: border-box; padding: 48px 56px; display: flex; flex-direction: column; justify-content: space-between; background: var(--rail); border-right: 1px solid var(--hairline); overflow: hidden">
  <div aria-hidden="true" style="position: absolute; inset: 0; background-image: linear-gradient(var(--grid) 1px, transparent 1px), linear-gradient(90deg, var(--grid) 1px, transparent 1px); background-size: 48px 48px; mask-image: radial-gradient(ellipse at 30% 40%, #000 30%, transparent 75%); -webkit-mask-image: radial-gradient(ellipse at 30% 40%, #000 30%, transparent 75%)"></div>
  <div aria-hidden="true" style="position: absolute; width: 560px; height: 560px; right: -200px; bottom: -200px; border-radius: 50%; background: {{accent}}; opacity: 0.12; filter: blur(120px)"></div>
  <div style="position: relative; display: flex; align-items: center; gap: 12px">
    <span aria-hidden="true" style="width: 36px; height: 36px; border-radius: 10px; background: {{accent}}; display: inline-flex; align-items: center; justify-content: center; color: var(--on-accent)">%s</span>
    <span class="display" style="font-size: 20px; font-weight: 600">Dataspace DLP</span>
    <button type="button" class="btn btn-sm btn-icon" style="margin-left: auto" onClick="{{toggleTheme}}" aria-label="{{themeLabel}}" title="{{themeLabel}}"><sc-if value="{{isDark}}" hint-placeholder-val="{{ true }}">%s</sc-if><sc-if value="{{isLight}}" hint-placeholder-val="{{ false }}">%s</sc-if></button>
  </div>
  <div style="position: relative; display: flex; flex-direction: column; gap: 24px; max-width: 520px">
    <h1 class="display" style="margin: 0; font-size: 52px; line-height: 1.04; font-weight: 600">A workspace in four steps. An agent on your first laptop in ten minutes.</h1>
    <ol style="margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column; gap: 10px">
      <sc-for list="{{steps}}" as="st" hint-placeholder-count="4">
        <li style="display: flex; align-items: center; gap: 12px; font-size: 14px; color: {{st.color}}"><span class="mono" style="width: 26px; height: 26px; border-radius: 50%; display: inline-flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 700; background: {{st.bg}}; color: {{st.fg}}; border: 1px solid {{st.border}}">{{st.n}}</span><span style="font-weight: {{st.weight}}">{{st.label}}</span><sc-if value="{{st.done}}" hint-placeholder-val="{{ false }}"><span style="color: var(--good-text); display: inline-flex">%s</span></sc-if></li>
      </sc-for>
    </ol>
    <div class="card" style="gap: 8px; background: var(--wash); border-color: var(--hairline)"><span class="eyebrow">Your data stays where you put it</span><span style="font-size: 13px; color: var(--text-2); line-height: 1.55">Events, evidence hashes and audit rows live in the region you choose in step 2 and never leave it. Match contents never leave the endpoint at all.</span></div>
  </div>
  <div style="position: relative; display: flex; align-items: center; justify-content: space-between; font-size: 12px; color: var(--muted)">
    <span>© Dataspace Security</span>
    <div style="display: flex; gap: 20px"><a href="https://example.invalid/security" style="color: var(--text-3)">Security</a><a href="https://example.invalid/privacy" style="color: var(--text-3)">Privacy</a><a href="https://example.invalid/docs" style="color: var(--text-3)">Docs</a></div>
  </div>
</section>
<section style="box-sizing: border-box; display: flex; align-items: center; justify-content: center; padding: 48px; overflow: auto">
  <div style="width: 440px; display: flex; flex-direction: column; gap: 22px">

    <sc-if value="{{s1}}" hint-placeholder-val="{{ true }}">
      <div style="display: flex; flex-direction: column; gap: 8px"><span class="eyebrow">Step 1 of 4</span><h2 class="display" style="margin: 0; font-size: 32px; font-weight: 600">Create your account</h2><p class="sub">Use your work email. Anyone else from that domain will be able to ask to join.</p></div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
        <button type="button" class="btn" style="height: 44px; gap: 10px" onClick="{{ssoGoogle}}">%s Continue with Google</button>
        <button type="button" class="btn" style="height: 44px; gap: 10px" onClick="{{ssoMs}}">%s Continue with Microsoft</button>
      </div>
      <div style="display: flex; align-items: center; gap: 12px; color: var(--text-3); font-size: 12px"><span style="flex-grow: 1; height: 1px; background: var(--border)"></span>or with email<span style="flex-grow: 1; height: 1px; background: var(--border)"></span></div>
      <div class="field"><label for="su-name">Your name</label><input id="su-name" class="input" type="text" value="{{name}}" onChange="{{setName}}" placeholder="Samiran Roy" style="height: 44px"></div>
      <div class="field"><label for="su-email">Work email</label><input id="su-email" class="input" type="email" value="{{email}}" onChange="{{setEmail}}" placeholder="you@company.com" style="height: 44px" aria-invalid="{{emailBad}}"><sc-if value="{{emailBad}}" hint-placeholder-val="{{ false }}"><span style="font-size: 12px; color: var(--crit-text)">Personal mailboxes can't own a workspace. Use a company domain.</span></sc-if></div>
      <div class="field"><label for="su-pass">Password</label><input id="su-pass" class="input" type="password" value="{{pass}}" onChange="{{setPass}}" placeholder="12 characters or more" style="height: 44px"><div style="display: flex; gap: 4px; margin-top: 4px"><span class="bar" style="flex: 1; height: 4px"><span style="width: 100%; background: {{p1}}"></span></span><span class="bar" style="flex: 1; height: 4px"><span style="width: 100%; background: {{p2}}"></span></span><span class="bar" style="flex: 1; height: 4px"><span style="width: 100%; background: {{p3}}"></span></span></div><span class="muted" style="font-size: 12px">{{passHint}}</span></div>
      <button type="button" class="btn btn-primary" style="height: 46px; background: {{accent}}" onClick="{{next}}" disabled="{{s1Blocked}}">Continue</button>
      <span class="muted" style="font-size: 12.5px; text-align: center">Already have a workspace? <a href="Main.dc.html">Sign in</a></span>
    </sc-if>

    <sc-if value="{{s2}}" hint-placeholder-val="{{ false }}">
      <div style="display: flex; flex-direction: column; gap: 8px"><span class="eyebrow">Step 2 of 4</span><h2 class="display" style="margin: 0; font-size: 32px; font-weight: 600">Name your workspace</h2><p class="sub">The region decides where every event, audit row and evidence hash is stored. It cannot be changed later without a migration.</p></div>
      <div class="field"><label for="su-org">Organization</label><input id="su-org" class="input" type="text" value="{{org}}" onChange="{{setOrg}}" placeholder="Acme India" style="height: 44px"></div>
      <div class="field"><label for="su-slug">Workspace URL</label><div style="display: flex; align-items: center; height: 44px; border-radius: 9px; background: var(--rail); border: 1px solid var(--border-strong); padding: 0 12px; gap: 2px"><input id="su-slug" type="text" value="{{slug}}" onChange="{{setSlug}}" style="flex-grow: 1; height: 100%; border: 0; outline: 0; background: transparent; font-size: 13.5px; min-width: 0" class="mono"><span class="mono muted" style="font-size: 12.5px">.dataspace.app</span></div><sc-if value="{{slugTaken}}" hint-placeholder-val="{{ false }}"><span style="font-size: 12px; color: var(--crit-text)">Taken. Try {{slugAlt}}.</span></sc-if></div>
      <fieldset style="border: 0; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 8px"><legend class="eyebrow" style="margin-bottom: 8px">Data region</legend>
        <sc-for list="{{regions}}" as="rg" hint-placeholder-count="3">
          <button type="button" role="radio" aria-checked="{{rg.on}}" onClick="{{rg.pick}}" style="display: grid; grid-template-columns: 18px 1fr auto; align-items: center; gap: 12px; padding: 12px 14px; border-radius: 11px; border: 1px solid {{rg.border}}; background: {{rg.bg}}; color: inherit; text-align: left; font: inherit; cursor: pointer"><span aria-hidden="true" style="width: 16px; height: 16px; border-radius: 50%; border: 2px solid {{rg.ring}}; display: inline-flex; align-items: center; justify-content: center"><span style="width: 8px; height: 8px; border-radius: 50%; background: {{rg.dot}}"></span></span><span style="display: flex; flex-direction: column; line-height: 1.25"><span style="font-size: 13.5px; font-weight: 600">{{rg.name}}</span><span class="muted" style="font-size: 12px">{{rg.note}}</span></span><span class="mono muted" style="font-size: 11.5px">{{rg.code}}</span></button>
        </sc-for>
      </fieldset>
      <div style="display: grid; grid-template-columns: auto 1fr; gap: 10px"><button type="button" class="btn" style="height: 46px" onClick="{{back}}">Back</button><button type="button" class="btn btn-primary" style="height: 46px; background: {{accent}}" onClick="{{next}}" disabled="{{s2Blocked}}">Create workspace</button></div>
    </sc-if>

    <sc-if value="{{s3}}" hint-placeholder-val="{{ false }}">
      <div style="display: flex; flex-direction: column; gap: 8px"><span class="eyebrow">Step 3 of 4</span><h2 class="display" style="margin: 0; font-size: 32px; font-weight: 600">Pick a plan</h2><p class="sub">Every plan starts with a 14-day trial on up to 25 devices. No card until you enrol the 26th.</p></div>
      <div class="seg" role="tablist" aria-label="Billing cycle" style="align-self: flex-start"><button type="button" role="tab" aria-selected="{{monthly}}" onClick="{{goMonthly}}">Monthly</button><button type="button" role="tab" aria-selected="{{yearly}}" onClick="{{goYearly}}">Yearly · 2 months free</button></div>
      <sc-for list="{{plans}}" as="pl" hint-placeholder-count="3">
        <button type="button" role="radio" aria-checked="{{pl.on}}" onClick="{{pl.pick}}" style="display: grid; grid-template-columns: 1fr auto; gap: 4px 14px; padding: 14px 16px; border-radius: 12px; border: 1px solid {{pl.border}}; background: {{pl.bg}}; color: inherit; text-align: left; font: inherit; cursor: pointer">
          <span style="display: flex; align-items: center; gap: 8px; font-size: 14.5px; font-weight: 700">{{pl.name}}<sc-if value="{{pl.popular}}" hint-placeholder-val="{{ false }}"><span class="pill" style="background: var(--accent-soft); color: var(--accent-text); height: 20px; font-size: 10.5px">Most teams</span></sc-if></span>
          <span class="display" style="font-size: 18px; font-weight: 600; text-align: right">{{pl.price}}<span class="muted" style="font-size: 11.5px; font-weight: 500">{{pl.unit}}</span></span>
          <span class="muted" style="font-size: 12.5px; grid-column: 1 / -1; white-space: normal; line-height: 1.5">{{pl.includes}}</span>
        </button>
      </sc-for>
      <div style="display: grid; grid-template-columns: auto 1fr; gap: 10px"><button type="button" class="btn" style="height: 46px" onClick="{{back}}">Back</button><button type="button" class="btn btn-primary" style="height: 46px; background: {{accent}}" onClick="{{next}}">Start {{planName}} trial</button></div>
    </sc-if>

    <sc-if value="{{s4}}" hint-placeholder-val="{{ false }}">
      <div style="display: flex; flex-direction: column; gap: 8px"><span class="eyebrow">Step 4 of 4</span><h2 class="display" style="margin: 0; font-size: 32px; font-weight: 600">Invite your team</h2><p class="sub">Analysts triage incidents. Admins change policy. Auditors read everything and change nothing. You can refine roles later under Organization › Members.</p></div>
      <div style="display: flex; flex-direction: column; gap: 8px">
        <sc-for list="{{invites}}" as="iv" hint-placeholder-count="3"><div style="display: grid; grid-template-columns: 1fr 130px 34px; gap: 8px; align-items: center"><input class="input" type="email" value="{{iv.email}}" onChange="{{iv.set}}" placeholder="colleague@{{domain}}" style="height: 40px"><select class="input" style="height: 40px" value="{{iv.role}}" onChange="{{iv.setRole}}"><option value="analyst">Analyst</option><option value="admin">Admin</option><option value="auditor">Auditor</option></select><button type="button" class="btn btn-sm btn-icon" aria-label="Remove row" onClick="{{iv.remove}}">%s</button></div></sc-for>
        <button type="button" class="link" style="align-self: flex-start" onClick="{{addInvite}}">+ Add another</button>
      </div>
      <div class="card" style="padding: 12px 14px; gap: 6px; background: var(--wash); border-color: var(--hairline)"><span style="font-size: 13px; font-weight: 600">Workspace ready</span><span class="muted" style="font-size: 12.5px">{{org}} · {{slug}}.dataspace.app · {{regionName}} · {{planName}} trial until {{trialEnd}}</span></div>
      <div style="display: grid; grid-template-columns: auto 1fr; gap: 10px"><button type="button" class="btn" style="height: 46px" onClick="{{back}}">Back</button><a href="Onboarding.dc.html" class="btn btn-primary" style="height: 46px; background: {{accent}}" onClick="{{send}}">{{sendLabel}}</a></div>
      <span class="muted" style="font-size: 12.5px; text-align: center">Next: install the agent on your own laptop first. The first-run guide walks you through it.</span>
    </sc-if>

  </div>
</section>
""", icon("shield-check", 'width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"'), icon("sun", I14), icon("moon", I14), icon("check", I14), icon("globe", I16), icon("grid", I16), icon("x", I14))

SIGNUP_STATE = "{ step: 1, name: '', email: '', pass: '', org: '', slug: '', region: 'in', cycle: 'yearly', plan: 'team', invites: [{ email: '', role: 'analyst' }, { email: '', role: 'admin' }], sent: false }"
SIGNUP_VALS = """
const PERSONAL = /@(gmail|yahoo|outlook|hotmail|icloud|proton)\\./i;
const emailOk = /.+@.+\\..+/.test(s.email) && !PERSONAL.test(s.email);
const emailBad = s.email.length > 5 && PERSONAL.test(s.email);
const strength = s.pass.length >= 16 ? 3 : s.pass.length >= 12 ? 2 : s.pass.length > 0 ? 1 : 0;
const pc = (i) => strength >= i ? (strength === 1 ? 'var(--crit)' : strength === 2 ? 'var(--warn)' : 'var(--good)') : 'transparent';
const domain = emailOk ? s.email.split('@')[1] : 'company.com';
const slugify = (t) => t.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '');
const slug = s.slug || slugify(s.org);
const slugTaken = slug === 'acme';
const REG = [['in', 'India', 'Mumbai · DPDP-ready', 'ap-south-1'], ['eu', 'European Union', 'Frankfurt · GDPR', 'eu-central-1'], ['us', 'United States', 'Oregon', 'us-west-2']];
const PLANS = [
  ['starter', 'Starter', 60, 50, 'Up to 50 devices. Uploads, USB, clipboard, print. Aadhaar, PAN and 14 more detectors. 30-day retention.', false],
  ['team', 'Team', 110, 92, 'Unlimited devices. Adds AI-prompt channel, EDM datasets, SIEM and ticketing, SSO, 1-year retention.', true],
  ['enterprise', 'Enterprise', 0, 0, 'Everything in Team plus dedicated region, SCIM, audit export, 7-year retention and a signed DPA. Talk to us.', false],
];
const fmt = (p) => p ? '₹' + p : 'Custom';
const planName = PLANS.find(p => p[0] === s.plan)[1];
const regionName = REG.find(r => r[0] === s.region)[1];
const stepsDone = (n) => s.step > n;
const STEP_LABELS = ['Create your account', 'Name your workspace and pick a region', 'Choose a plan, start the trial', 'Invite your team'];
const invCount = s.invites.filter(i => /.+@.+\\..+/.test(i.email)).length;
return {
  s1: s.step === 1, s2: s.step === 2, s3: s.step === 3, s4: s.step === 4,
  steps: STEP_LABELS.map((label, i) => { const n = i + 1, done = stepsDone(n), cur = s.step === n; return { n, label, done, weight: cur ? 700 : 500, color: cur ? 'var(--text)' : done ? 'var(--text-2)' : 'var(--text-3)', bg: done ? 'var(--good-soft)' : cur ? 'var(--accent-soft)' : 'transparent', fg: done ? 'var(--good-text)' : cur ? 'var(--accent-text)' : 'var(--text-3)', border: done ? 'var(--good-border)' : cur ? 'var(--accent-border)' : 'var(--border-strong)' }; }),
  name: s.name, setName: (e) => set({ name: e.target.value }), email: s.email, setEmail: (e) => set({ email: e.target.value }), emailBad, pass: s.pass, setPass: (e) => set({ pass: e.target.value }),
  p1: pc(1), p2: pc(2), p3: pc(3), passHint: strength === 0 ? 'Length matters more than symbols.' : strength === 1 ? 'Too short.' : strength === 2 ? 'Fine.' : 'Strong.',
  s1Blocked: !(s.name.trim() && emailOk && strength >= 2), ssoGoogle: () => set({ step: 2, name: s.name || 'Samiran Roy', email: s.email || 'samiran@acme.in' }), ssoMs: () => set({ step: 2, name: s.name || 'Samiran Roy', email: s.email || 'samiran@acme.in' }),
  org: s.org || 'Acme India', setOrg: (e) => set({ org: e.target.value, slug: '' }), slug, setSlug: (e) => set({ slug: slugify(e.target.value) }), slugTaken, slugAlt: slug + '-india',
  regions: REG.map(([k, name, note, code]) => ({ name, note, code, on: s.region === k, pick: () => set({ region: k }), border: s.region === k ? 'var(--accent-border)' : 'var(--border)', bg: s.region === k ? 'var(--accent-soft)' : 'var(--surface)', ring: s.region === k ? 'var(--accent)' : 'var(--border-strong)', dot: s.region === k ? 'var(--accent)' : 'transparent' })),
  s2Blocked: !(s.org.trim() || true) || slugTaken || !slug,
  monthly: s.cycle === 'monthly', yearly: s.cycle === 'yearly', goMonthly: () => set({ cycle: 'monthly' }), goYearly: () => set({ cycle: 'yearly' }),
  plans: PLANS.map(([k, name, pm, py, includes, popular]) => ({ name, includes, popular, on: s.plan === k, pick: () => set({ plan: k }), price: fmt(s.cycle === 'yearly' ? py : pm), unit: pm ? ' / device / month' : '', border: s.plan === k ? 'var(--accent-border)' : 'var(--border)', bg: s.plan === k ? 'var(--accent-soft)' : 'var(--surface)' })),
  planName, regionName, trialEnd: '15 Oct 2026', domain,
  invites: s.invites.map((iv, i) => ({ email: iv.email, role: iv.role, set: (e) => set({ invites: s.invites.map((x, j) => j === i ? Object.assign({}, x, { email: e.target.value }) : x) }), setRole: (e) => set({ invites: s.invites.map((x, j) => j === i ? Object.assign({}, x, { role: e.target.value }) : x) }), remove: () => set({ invites: s.invites.filter((_, j) => j !== i) }) })),
  addInvite: () => set({ invites: s.invites.concat([{ email: '', role: 'analyst' }]) }),
  sendLabel: invCount ? 'Send ' + invCount + ' invite' + (invCount === 1 ? '' : 's') + ' and continue' : 'Skip for now and continue', send: () => set({ sent: true }),
  next: () => set({ step: Math.min(4, s.step + 1) }), back: () => set({ step: Math.max(1, s.step - 1) }),
};
"""

# ============================================================== 35 Members and roles
MEM_BODY = content(page_head("Members", "Who can open this workspace and what each of them may change. Roles are coarse on purpose: four of them, no custom permissions.", '<button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{openInvite}}" aria-expanded="{{inviting}}">%s Invite people</button>' % icon("user-plus", I14)) + tpl("""
<sc-if value="{{msg}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="{{msgTone}}">{{msgText}}</div></sc-if>
<sc-if value="{{inviting}}" hint-placeholder-val="{{ false }}">
  <div class="card" style="border-color: var(--accent-border); gap: 12px">
    <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Invite people</h2><span class="muted" style="font-size: 12px">Invites expire after 7 days · {{seatsLeft}} seats left on the Team plan</span></div>
    <div style="display: grid; grid-template-columns: 1fr 180px auto auto; gap: 10px; align-items: end">
      <div class="field"><label for="inv-emails">Email addresses</label><input id="inv-emails" class="input" type="text" value="{{invEmails}}" onChange="{{setInvEmails}}" placeholder="name@acme.in, name@acme.in"></div>
      <div class="field"><label for="inv-role">Role</label><select id="inv-role" class="input" value="{{invRole}}" onChange="{{setInvRole}}"><option value="analyst">Analyst</option><option value="admin">Admin</option><option value="auditor">Auditor</option><option value="owner">Owner</option></select></div>
      <button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{sendInvites}}" disabled="{{invBlocked}}">Send {{invCount}}</button>
      <button type="button" class="btn" onClick="{{closeInvite}}">Cancel</button>
    </div>
    <sc-if value="{{invForeign}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="warn">One address is outside acme.in. Outside members can only be Auditors unless an owner approves.</div></sc-if>
  </div>
</sc-if>
<div style="display: grid; grid-template-columns: minmax(0, 1fr) 360px; gap: 16px; align-items: start; flex-grow: 1; min-height: 0">
  <section class="card card-flush" style="min-height: 0; display: flex; flex-direction: column">
    <div style="padding: 14px 16px; display: flex; align-items: center; gap: 10px; border-bottom: 1px solid var(--border)">
      <div role="tablist" aria-label="Members" class="seg"><sc-for list="{{tabs}}" as="t" hint-placeholder-count="4"><button type="button" role="tab" aria-selected="{{t.on}}" onClick="{{t.pick}}">{{t.label}} <span class="mono muted" style="font-size: 11px">{{t.n}}</span></button></sc-for></div>
      <span style="flex-grow: 1"></span>
      <label style="display: flex; align-items: center; gap: 8px; height: 32px; padding: 0 10px; border-radius: 8px; background: var(--rail); border: 1px solid var(--border-strong); width: 240px">%s<input type="search" placeholder="Name or email" value="{{q}}" onChange="{{setQ}}" style="flex-grow: 1; border: 0; outline: 0; background: transparent; font-size: 13px; min-width: 0"></label>
    </div>
    <div style="overflow: auto; min-height: 0">
      <table>
        <thead><tr><th>Member</th><th>Role</th><th>Sign-in</th><th>MFA</th><th>Last active</th><th>Status</th><th></th></tr></thead>
        <tbody>
          <sc-for list="{{rows}}" as="m" hint-placeholder-count="8">
            <tr>
              <td><div style="display: flex; align-items: center; gap: 10px"><span aria-hidden="true" style="width: 30px; height: 30px; border-radius: 50%; background: var(--avatar); color: var(--text-label); display: inline-flex; align-items: center; justify-content: center; font-size: 11px; font-weight: 700">{{m.initials}}</span><span style="display: flex; flex-direction: column; line-height: 1.25"><span style="font-weight: 600">{{m.name}}</span><span class="mono muted" style="font-size: 12px">{{m.email}}</span></span></div></td>
              <td><select class="input" style="height: 32px; width: 120px; font-size: 12.5px" value="{{m.role}}" onChange="{{m.setRole}}" disabled="{{m.isYou}}" aria-label="Role"><option value="owner">Owner</option><option value="admin">Admin</option><option value="analyst">Analyst</option><option value="auditor">Auditor</option></select></td>
              <td class="muted">{{m.auth}}</td>
              <td>%s</td>
              <td class="muted">{{m.last}}</td>
              <td>%s</td>
              <td style="text-align: right; position: relative"><button type="button" class="btn btn-sm btn-icon" aria-label="Actions" aria-expanded="{{m.menuOpen}}" onClick="{{m.toggleMenu}}">%s</button><sc-if value="{{m.menuOpen}}" hint-placeholder-val="{{ false }}"><div class="menu" style="text-align: left"><button type="button" onClick="{{m.resend}}" disabled="{{m.notInvited}}">Resend invite</button><button type="button" onClick="{{m.resetMfa}}">Reset MFA</button><button type="button" onClick="{{m.endSessions}}">End all sessions</button><hr><button type="button" data-danger="true" onClick="{{m.suspend}}" disabled="{{m.isYou}}">{{m.suspendLabel}}</button><button type="button" data-danger="true" onClick="{{m.remove}}" disabled="{{m.isYou}}">Remove from workspace…</button></div></sc-if></td>
            </tr>
          </sc-for>
        </tbody>
      </table>
      <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 36px; text-align: center; color: var(--text-3); font-size: 13px">No members match.</div></sc-if>
    </div>
    <sc-if value="{{confirmRemove}}" hint-placeholder-val="{{ false }}"><div class="confirm-inline" style="margin: 0; border-top: 1px solid var(--crit-border); padding: 14px 16px; display: flex; gap: 10px; align-items: center; background: var(--crit-soft)"><span style="font-size: 13px; color: var(--crit-text); flex-grow: 1">Remove <strong>{{removeName}}</strong>? Their sessions end now. Their audit rows stay.</span><input class="input" type="text" placeholder="Reason (required, audited)" value="{{removeReason}}" onChange="{{setRemoveReason}}" style="width: 260px; height: 34px"><button type="button" class="btn btn-sm btn-danger" onClick="{{doRemove}}" disabled="{{removeBlocked}}">Remove</button><button type="button" class="btn btn-sm" onClick="{{cancelRemove}}">Keep</button></div></sc-if>
  </section>
  <div style="display: flex; flex-direction: column; gap: 16px; min-height: 0; overflow: auto">
    <section class="card" style="gap: 10px">
      <h2 class="h2">What each role can do</h2>
      <table style="font-size: 12.5px"><thead><tr><th style="padding: 6px 8px">Action</th><th style="padding: 6px 8px">Own</th><th style="padding: 6px 8px">Adm</th><th style="padding: 6px 8px">Ana</th><th style="padding: 6px 8px">Aud</th></tr></thead><tbody>
        <sc-for list="{{matrix}}" as="r" hint-placeholder-count="7"><tr><td style="padding: 7px 8px; white-space: normal">{{r.action}}</td><td style="padding: 7px 8px">{{r.o}}</td><td style="padding: 7px 8px">{{r.ad}}</td><td style="padding: 7px 8px">{{r.an}}</td><td style="padding: 7px 8px">{{r.au}}</td></tr></sc-for>
      </tbody></table>
      <span class="muted" style="font-size: 12px">Auditors see everything, including Billing, and can change nothing. Owners are the only role that can change plan or delete the workspace.</span>
    </section>
    <section class="card" style="gap: 10px">
      <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Directory sync</h2>%s</div>
      <dl class="kv" style="flex-direction: column; gap: 8px; margin: 0"><div class="kv"><dt>SAML</dt><dd>Okta · acme.okta.com</dd></div><div class="kv"><dt>SCIM provisioning</dt><dd>{{scimLabel}}</dd></div><div class="kv"><dt>Last sync</dt><dd>{{scimLast}}</dd></div></dl>
      <div style="display: flex; align-items: center; gap: 10px">%s<span style="font-size: 13px">Create and remove members from Okta groups</span></div>
      <span class="muted" style="font-size: 12px">With SCIM on, the Invite button only works for addresses outside the directory. Removals in Okta end sessions here within 60 s.</span>
      <a href="Settings.dc.html" style="font-size: 12.5px; font-weight: 600">Sign-in settings →</a>
    </section>
  </div>
</div>
""", icon("search", 'width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"'), pill("m.mfa"), pill("m.status"), icon("dots", I14), pill_static("good", "SAML on"), switch("scim", "toggleScim", "SCIM provisioning")), gap=14)

MEM_STATE = """{ tab: 'all', q: '', inviting: false, invEmails: '', invRole: 'analyst', menu: null, removing: null, removeReason: '', scim: true, msg: '', msgTone: 'good', members: [
  { id: 1, name: 'Samiran Roy', email: 'samiran@acme.in', role: 'owner', auth: 'SAML', mfa: true, last: 'now', status: 'active', you: true },
  { id: 2, name: 'Priya Nair', email: 'priya.n@acme.in', role: 'admin', auth: 'SAML', mfa: true, last: '12 min ago', status: 'active' },
  { id: 3, name: 'Arjun Mehta', email: 'arjun.m@acme.in', role: 'analyst', auth: 'SAML', mfa: true, last: '1 h ago', status: 'active' },
  { id: 4, name: 'Devika Rao', email: 'devika.r@acme.in', role: 'analyst', auth: 'SAML', mfa: false, last: '3 d ago', status: 'active' },
  { id: 5, name: 'Kiran Bose', email: 'kiran.b@acme.in', role: 'auditor', auth: 'Email code', mfa: true, last: '2 w ago', status: 'active' },
  { id: 6, name: 'Rahul Kapoor', email: 'rahul.k@acme.in', role: 'analyst', auth: 'SAML', mfa: true, last: 'never', status: 'invited' },
  { id: 7, name: 'Ernst & Young', email: 'dlp-audit@ey.example', role: 'auditor', auth: 'Email code', mfa: true, last: 'never', status: 'invited' },
  { id: 8, name: 'Neha Shah', email: 'neha.s@acme.in', role: 'admin', auth: 'SAML', mfa: true, last: '41 d ago', status: 'suspended' },
] }"""
MEM_VALS = """
const TABS = [['all', 'All'], ['admins', 'Admins'], ['invited', 'Invited'], ['suspended', 'Suspended']];
const inTab = (m) => s.tab === 'all' ? m.status !== 'suspended' : s.tab === 'admins' ? (m.role === 'owner' || m.role === 'admin') : m.status === s.tab;
const q = s.q.toLowerCase();
const rows = s.members.filter(m => inTab(m) && (!q || (m.name + m.email).toLowerCase().includes(q)));
const upd = (id, patch) => s.members.map(m => m.id === id ? Object.assign({}, m, patch) : m);
const ini = (n) => n.split(/\\s+/).map(w => w[0]).join('').slice(0, 2).toUpperCase();
const invList = s.invEmails.split(/[,\\s]+/).filter(x => /.+@.+\\..+/.test(x));
const removing = s.members.find(m => m.id === s.removing);
const Y = '●', N = '—';
return {
  msg: !!s.msg, msgTone: s.msgTone, msgText: s.msg,
  inviting: s.inviting, openInvite: () => set({ inviting: !s.inviting, msg: '' }), closeInvite: () => set({ inviting: false, invEmails: '' }),
  invEmails: s.invEmails, setInvEmails: (e) => set({ invEmails: e.target.value }), invRole: s.invRole, setInvRole: (e) => set({ invRole: e.target.value }),
  invCount: invList.length ? invList.length + ' invite' + (invList.length === 1 ? '' : 's') : 'invites', invBlocked: invList.length === 0, invForeign: invList.some(x => !/@acme\\.in$/.test(x)),
  seatsLeft: 150 - 142,
  sendInvites: () => set({ inviting: false, invEmails: '', msg: 'Sent ' + invList.length + ' invite' + (invList.length === 1 ? '' : 's') + ' as ' + s.invRole + '. They expire in 7 days.', msgTone: 'good', members: s.members.concat(invList.map((em, i) => ({ id: Date.now() + i, name: em.split('@')[0].replace(/[._]/g, ' ').replace(/\\b\\w/g, c => c.toUpperCase()), email: em, role: s.invRole, auth: /@acme\\.in$/.test(em) ? 'SAML' : 'Email code', mfa: false, last: 'never', status: 'invited' }))) }),
  tabs: TABS.map(([k, label]) => ({ label, on: s.tab === k, n: s.members.filter(m => (k === 'all' ? m.status !== 'suspended' : k === 'admins' ? (m.role === 'owner' || m.role === 'admin') : m.status === k)).length, pick: () => set({ tab: k, menu: null }) })),
  q: s.q, setQ: (e) => set({ q: e.target.value }), empty: rows.length === 0,
  rows: rows.map(m => ({ name: m.name, email: m.email, initials: ini(m.name), role: m.role, auth: m.auth, last: m.last, isYou: !!m.you,
    setRole: (e) => set({ members: upd(m.id, { role: e.target.value }), msg: m.name + ' is now ' + e.target.value + '. Takes effect at their next request.', msgTone: 'good' }),
    mfa: m.mfa ? T('good', 'On') : T('warn', 'Not set'), status: m.status === 'active' ? T('good', 'Active') : m.status === 'invited' ? T('info', 'Invited') : T('neutral', 'Suspended'),
    menuOpen: s.menu === m.id, toggleMenu: () => set({ menu: s.menu === m.id ? null : m.id }), notInvited: m.status !== 'invited',
    resend: () => set({ menu: null, msg: 'Invite re-sent to ' + m.email + '.', msgTone: 'good' }),
    resetMfa: () => set({ menu: null, members: upd(m.id, { mfa: false }), msg: m.name + ' will set up MFA again at next sign-in.', msgTone: 'warn' }),
    endSessions: () => set({ menu: null, msg: 'Ended every session for ' + m.name + '. Written to the audit log.', msgTone: 'good' }),
    suspendLabel: m.status === 'suspended' ? 'Reinstate' : 'Suspend',
    suspend: () => set({ menu: null, members: upd(m.id, { status: m.status === 'suspended' ? 'active' : 'suspended' }), msg: (m.status === 'suspended' ? 'Reinstated ' : 'Suspended ') + m.name + '.', msgTone: m.status === 'suspended' ? 'good' : 'warn' }),
    remove: () => set({ menu: null, removing: m.id, removeReason: '' }) })),
  confirmRemove: !!removing, removeName: removing ? removing.name : '', removeReason: s.removeReason, setRemoveReason: (e) => set({ removeReason: e.target.value }), removeBlocked: !s.removeReason.trim(),
  doRemove: () => set({ removing: null, members: s.members.filter(m => m.id !== s.removing), msg: 'Removed ' + removing.name + ' (' + s.removeReason.trim() + '). Audit rows kept.', msgTone: 'warn' }), cancelRemove: () => set({ removing: null }),
  matrix: [
    { action: 'Read incidents, events, devices', o: Y, ad: Y, an: Y, au: Y }, { action: 'Resolve incidents, note, assign', o: Y, ad: Y, an: Y, au: N },
    { action: 'Approve or deny requests', o: Y, ad: Y, an: Y, au: N }, { action: 'Edit policies, bundles, datasets', o: Y, ad: Y, an: N, au: N },
    { action: 'Promote, halt, kill enforcement', o: Y, ad: Y, an: N, au: N }, { action: 'Members, SSO, integrations, API keys', o: Y, ad: Y, an: N, au: N },
    { action: 'Plan, billing, delete workspace', o: Y, ad: N, an: N, au: N },
  ],
  scim: s.scim, toggleScim: () => set({ scim: !s.scim, msg: s.scim ? 'SCIM paused. Members stay; nothing new syncs from Okta.' : 'SCIM resumed. Next sync in under a minute.', msgTone: s.scim ? 'warn' : 'good' }), scimLabel: s.scim ? 'On · 6 groups mapped' : 'Paused', scimLast: s.scim ? '38 s ago · 0 changes' : 'paused',
};
"""

# ============================================================== 36 Billing and plan
BILL_BODY = content(page_head("Billing & plan", "What this workspace pays for, how much of it is in use, and every invoice so far. Owners only; auditors can read.", '<span class="muted" style="font-size: 12px">Billed in INR · GST 18% added at invoice</span>') + tpl("""
<sc-if value="{{msg}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="{{msgTone}}">{{msgText}}</div></sc-if>
<sc-if value="{{nearCap}}" hint-placeholder-val="{{ true }}"><div class="notice" data-tone="warn"><span style="flex-grow: 1"><strong>{{seatsLeft}} device seats left.</strong> Enrollment keeps working past the cap for 7 days; after that new devices wait in Enrollment until you add seats.</span><button type="button" class="btn btn-sm" onClick="{{addSeats}}">Add 50 seats</button></div></sc-if>
<div style="display: grid; grid-template-columns: minmax(0, 1fr) 420px; gap: 16px; align-items: start; flex-grow: 1; min-height: 0">
  <div style="display: flex; flex-direction: column; gap: 16px; min-height: 0; overflow: auto">
    <section class="card" style="gap: 14px">
      <div style="display: flex; align-items: flex-start; justify-content: space-between; gap: 16px">
        <div style="display: flex; flex-direction: column; gap: 4px"><span class="eyebrow">Current plan</span><span class="display" style="font-size: 28px; font-weight: 600">{{planName}} <span class="muted" style="font-size: 14px; font-weight: 500">· {{cycleLabel}}</span></span><span class="muted" style="font-size: 12.5px">{{renewal}}</span></div>
        <div style="display: flex; flex-direction: column; align-items: flex-end; gap: 4px"><span class="display" style="font-size: 28px; font-weight: 600">{{monthlyTotal}}</span><span class="muted" style="font-size: 12.5px">{{seats}} seats × {{perSeat}} / month</span></div>
      </div>
      <div style="display: flex; flex-direction: column; gap: 6px"><div style="display: flex; justify-content: space-between; font-size: 12.5px"><span><strong>{{used}}</strong> of {{seats}} device seats in use</span><span class="muted">{{usedPct}}%</span></div><div class="bar" style="height: 10px"><span style="width: {{usedPct}}%; background: {{usedColor}}"></span></div></div>
      <div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px">
        <div class="tile" style="padding: 12px 14px; background: var(--wash)"><span class="l">Events this month</span><span class="v display" style="font-size: 22px">38.2k</span><span class="n">unlimited on Team</span></div>
        <div class="tile" style="padding: 12px 14px; background: var(--wash)"><span class="l">Retention</span><span class="v display" style="font-size: 22px">1 yr</span><span class="n">oldest row 11 Oct 2025</span></div>
        <div class="tile" style="padding: 12px 14px; background: var(--wash)"><span class="l">EDM datasets</span><span class="v display" style="font-size: 22px">3<span style="font-size: 12px; color: var(--text-3)">/10</span></span><span class="n">2.1M fingerprints</span></div>
        <div class="tile" style="padding: 12px 14px; background: var(--wash)"><span class="l">Region</span><span class="v display" style="font-size: 22px">India</span><span class="n">ap-south-1 · fixed</span></div>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap"><button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{openChange}}" aria-expanded="{{changing}}">Change plan</button><button type="button" class="btn" onClick="{{addSeats}}">Add seats</button><button type="button" class="btn" onClick="{{toggleCycle}}">{{cycleBtn}}</button><span style="flex-grow: 1"></span><button type="button" class="btn btn-danger" onClick="{{askCancel}}" aria-expanded="{{cancelling}}">Cancel subscription…</button></div>
      <sc-if value="{{cancelling}}" hint-placeholder-val="{{ false }}"><div class="confirm-inline" style="display: flex; gap: 10px; align-items: center; padding: 12px 14px; border-radius: 10px; background: var(--crit-soft); border: 1px solid var(--crit-border)"><span style="font-size: 13px; color: var(--crit-text); flex-grow: 1">Agents stop reporting at the end of the paid period ({{periodEnd}}). Data is exportable for 30 days after, then deleted. Owners are emailed.</span><input class="input" type="text" placeholder="Why? (required)" value="{{cancelReason}}" onChange="{{setCancelReason}}" style="width: 240px; height: 34px"><button type="button" class="btn btn-sm btn-danger" onClick="{{doCancel}}" disabled="{{cancelBlocked}}">Cancel at period end</button><button type="button" class="btn btn-sm" onClick="{{keep}}">Keep</button></div></sc-if>
    </section>
    <sc-if value="{{changing}}" hint-placeholder-val="{{ false }}">
      <section class="card" style="gap: 12px; border-color: var(--accent-border)">
        <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Change plan</h2><div class="seg" role="tablist" aria-label="Billing cycle"><button type="button" role="tab" aria-selected="{{monthly}}" onClick="{{goMonthly}}">Monthly</button><button type="button" role="tab" aria-selected="{{yearly}}" onClick="{{goYearly}}">Yearly · 2 months free</button></div></div>
        <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px">
          <sc-for list="{{plans}}" as="pl" hint-placeholder-count="3">
            <div style="display: flex; flex-direction: column; gap: 10px; padding: 16px; border-radius: 12px; border: 1px solid {{pl.border}}; background: {{pl.bg}}">
              <div style="display: flex; align-items: center; justify-content: space-between"><span style="font-size: 15px; font-weight: 700">{{pl.name}}</span><sc-if value="{{pl.current}}" hint-placeholder-val="{{ false }}"><span class="pill" style="background: var(--accent-soft); color: var(--accent-text); height: 20px; font-size: 10.5px">Current</span></sc-if></div>
              <span class="display" style="font-size: 24px; font-weight: 600">{{pl.price}}<span class="muted" style="font-size: 12px; font-weight: 500">{{pl.unit}}</span></span>
              <ul style="margin: 0; padding-left: 16px; font-size: 12.5px; color: var(--text-2); line-height: 1.6; flex-grow: 1"><sc-for list="{{pl.features}}" as="f" hint-placeholder-count="4"><li>{{f}}</li></sc-for></ul>
              <button type="button" class="btn" onClick="{{pl.pick}}" disabled="{{pl.current}}">{{pl.cta}}</button>
            </div>
          </sc-for>
        </div>
        <span class="muted" style="font-size: 12px">Upgrades apply now and are prorated on the next invoice. Downgrades apply at the end of the current period; features above the new plan's limits go read-only, nothing is deleted.</span>
      </section>
    </sc-if>
    <section class="card card-flush">
      <div style="padding: 14px 16px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--border)"><h2 class="h2">Invoices</h2><button type="button" class="btn btn-sm" onClick="{{exportCsv}}">%s Export CSV</button></div>
      <table><thead><tr><th>Invoice</th><th>Period</th><th>Seats</th><th>Amount</th><th>Status</th><th></th></tr></thead><tbody>
        <sc-for list="{{invoices}}" as="iv" hint-placeholder-count="6"><tr><td class="mono">{{iv.id}}</td><td class="muted">{{iv.period}}</td><td>{{iv.seats}}</td><td class="mono">{{iv.amount}}</td><td>%s</td><td style="text-align: right"><a href="https://example.invalid/invoice" class="btn btn-sm">%s PDF</a></td></tr></sc-for>
      </tbody></table>
    </section>
  </div>
  <div style="display: flex; flex-direction: column; gap: 16px">
    <section class="card" style="gap: 12px">
      <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Payment method</h2>%s</div>
      <div style="display: flex; align-items: center; gap: 12px; padding: 12px 14px; border-radius: 10px; background: var(--wash); border: 1px solid var(--hairline)"><span aria-hidden="true" style="width: 40px; height: 26px; border-radius: 5px; background: var(--r4); color: var(--r4-ink); display: inline-flex; align-items: center; justify-content: center; font-size: 10px; font-weight: 700">VISA</span><span style="display: flex; flex-direction: column; line-height: 1.25"><span class="mono" style="font-size: 13px">•••• 4242</span><span class="muted" style="font-size: 12px">Expires 08/28 · HDFC Bank</span></span></div>
      <div style="display: flex; gap: 8px"><button type="button" class="btn btn-sm" onClick="{{updateCard}}">Update card</button><button type="button" class="btn btn-sm" onClick="{{switchInvoice}}">Switch to invoice billing</button></div>
      <span class="muted" style="font-size: 12px">Invoice billing (NEFT, net 30) is available on yearly Team and on Enterprise.</span>
    </section>
    <section class="card" style="gap: 10px">
      <h2 class="h2">Billing details</h2>
      <div class="field"><label for="b-name">Legal name</label><input id="b-name" class="input" type="text" value="Acme India Private Limited" onChange="{{noop}}"></div>
      <div class="field"><label for="b-gst">GSTIN</label><input id="b-gst" class="input mono" type="text" value="27AAACA1234F1Z5" onChange="{{noop}}"></div>
      <div class="field"><label for="b-email">Invoices go to</label><input id="b-email" class="input" type="email" value="accounts@acme.in" onChange="{{noop}}"></div>
      <div class="field"><label for="b-po">PO number (optional)</label><input id="b-po" class="input mono" type="text" value="" placeholder="Printed on every invoice" onChange="{{noop}}"></div>
      <button type="button" class="btn" onClick="{{saveDetails}}">Save details</button>
    </section>
    <section class="card" style="gap: 8px; background: var(--wash); border-color: var(--hairline)"><span class="eyebrow">Compliance paperwork</span><div style="display: flex; flex-direction: column; gap: 6px; font-size: 13px"><a href="https://example.invalid/dpa">Data processing agreement (signed 2 Jun 2026) →</a><a href="https://example.invalid/soc2">SOC 2 Type II report →</a><a href="https://example.invalid/subprocessors">Sub-processor list →</a></div></section>
  </div>
</div>
""", icon("download", I14), pill("iv.status"), icon("download", I14), pill_static("good", "Card on file")), gap=14)

BILL_STATE = "{ plan: 'team', cycle: 'yearly', seats: 150, used: 142, changing: false, cancelling: false, cancelReason: '', msg: '', msgTone: 'good', pendingPlan: null }"
BILL_VALS = """
const PLANS = [
  ['starter', 'Starter', 60, 50, ['Up to 50 devices', 'Uploads, USB, clipboard, print', 'Aadhaar, PAN and 14 more detectors', '30-day retention']],
  ['team', 'Team', 110, 92, ['Unlimited devices', 'AI-prompt channel, EDM datasets', 'SIEM, ticketing, SSO', '1-year retention']],
  ['enterprise', 'Enterprise', 0, 0, ['Dedicated region, SCIM', 'Audit export, 7-year retention', 'Signed DPA and SLA', 'Named support engineer']],
];
const cur = PLANS.find(p => p[0] === s.plan);
const per = s.cycle === 'yearly' ? cur[3] : cur[2];
const inr = (n) => '₹' + n.toLocaleString('en-IN');
const usedPct = Math.round(100 * s.used / s.seats);
const nearCap = s.seats - s.used <= 10 && !s.pendingPlan;
return {
  msg: !!s.msg, msgTone: s.msgTone, msgText: s.msg,
  nearCap, seatsLeft: s.seats - s.used,
  planName: cur[1], cycleLabel: s.cycle === 'yearly' ? 'billed yearly' : 'billed monthly', renewal: s.pendingPlan === 'cancel' ? 'Cancels 30 Sep 2027. Agents stop reporting then.' : s.pendingPlan ? 'Moves to ' + PLANS.find(p => p[0] === s.pendingPlan)[1] + ' on 30 Sep 2027.' : (s.cycle === 'yearly' ? 'Renews 30 Sep 2027' : 'Renews 1 Nov 2026'),
  monthlyTotal: per ? inr(per * s.seats) + ' / mo' : 'Custom', seats: s.seats, perSeat: per ? inr(per) : '—', used: s.used, usedPct, usedColor: usedPct >= 95 ? 'var(--warn)' : 'var(--accent)',
  periodEnd: s.cycle === 'yearly' ? '30 Sep 2027' : '31 Oct 2026',
  changing: s.changing, openChange: () => set({ changing: !s.changing, cancelling: false }),
  monthly: s.cycle === 'monthly', yearly: s.cycle === 'yearly', goMonthly: () => set({ cycle: 'monthly' }), goYearly: () => set({ cycle: 'yearly' }),
  toggleCycle: () => set({ cycle: s.cycle === 'yearly' ? 'monthly' : 'yearly', msg: s.cycle === 'yearly' ? 'Switched to monthly from the next period.' : 'Switched to yearly. Two months free, prorated now.', msgTone: 'good' }), cycleBtn: s.cycle === 'yearly' ? 'Switch to monthly' : 'Switch to yearly',
  addSeats: () => set({ seats: s.seats + 50, msg: 'Added 50 seats. ' + inr((per || 0) * 50) + ' / month, prorated on the next invoice.', msgTone: 'good' }),
  plans: PLANS.map(([k, name, pm, py, features]) => { const idx = PLANS.findIndex(p => p[0] === k), ci = PLANS.findIndex(p => p[0] === s.plan); return { name, features, current: k === s.plan, price: pm ? inr(s.cycle === 'yearly' ? py : pm) : 'Custom', unit: pm ? ' / device / mo' : '', border: k === s.plan ? 'var(--accent-border)' : 'var(--border)', bg: k === s.plan ? 'var(--accent-soft)' : 'var(--surface)', cta: k === s.plan ? 'Current plan' : idx > ci ? (pm ? 'Upgrade now' : 'Talk to sales') : 'Downgrade at period end',
    pick: () => idx > ci ? set({ plan: pm ? k : s.plan, changing: false, msg: pm ? 'Upgraded to ' + name + '. Prorated charge on the next invoice; new features are live.' : 'We will email you within one business day.', msgTone: 'good' }) : set({ pendingPlan: k, changing: false, msg: 'Scheduled downgrade to ' + name + ' at period end. Nothing is deleted.', msgTone: 'warn' }) }; }),
  cancelling: s.cancelling, askCancel: () => set({ cancelling: !s.cancelling, changing: false }), cancelReason: s.cancelReason, setCancelReason: (e) => set({ cancelReason: e.target.value }), cancelBlocked: !s.cancelReason.trim(),
  doCancel: () => set({ cancelling: false, pendingPlan: 'cancel', msg: 'Subscription ends at period end. Owners emailed. You can undo until then.', msgTone: 'crit' }), keep: () => set({ cancelling: false }),
  invoices: [
    { id: 'INV-2026-0912', period: 'Oct 2026 · yearly', seats: 150, amount: inr(92 * 150 * 12), status: T('good', 'Paid') },
    { id: 'INV-2026-0817', period: 'Sep 2026 · seats', seats: 50, amount: inr(92 * 50 * 2), status: T('good', 'Paid') },
    { id: 'INV-2025-0911', period: 'Oct 2025 · yearly', seats: 100, amount: inr(92 * 100 * 12), status: T('good', 'Paid') },
    { id: 'INV-2025-0618', period: 'Jul 2025 · monthly', seats: 60, amount: inr(110 * 60), status: T('good', 'Paid') },
    { id: 'INV-2025-0519', period: 'Jun 2025 · monthly', seats: 25, amount: inr(110 * 25), status: T('warn', 'Refunded') },
    { id: 'INV-2025-0420', period: 'May 2025 · trial', seats: 25, amount: inr(0), status: T('neutral', 'Trial') },
  ],
  exportCsv: () => set({ msg: 'invoices.csv is downloading.', msgTone: 'good' }), updateCard: () => set({ msg: 'Card update opens in the payment provider. We never see the number.', msgTone: 'good' }), switchInvoice: () => set({ msg: 'Invoice billing requested. Finance will confirm NEFT details by email.', msgTone: 'good' }), saveDetails: () => set({ msg: 'Billing details saved. They print on the next invoice.', msgTone: 'good' }), noop: () => set({}),
};
"""

# ============================================================== 37 Developers · API keys and webhooks
DEV_BODY = content(page_head("Developers", "Programmatic access to this workspace: scoped API keys for scripts and SIEM pulls, signed webhooks for everything that happens.", '<a href="https://example.invalid/docs/api" class="btn">%s API reference</a>' % icon("code", I14)) + tpl("""
<sc-if value="{{msg}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="{{msgTone}}">{{msgText}}</div></sc-if>
<div style="display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 16px; align-items: start; flex-grow: 1; min-height: 0">
  <div style="display: flex; flex-direction: column; gap: 16px; min-height: 0; overflow: auto">
    <section class="card card-flush">
      <div style="padding: 14px 16px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--border)"><h2 class="h2">API keys</h2><button type="button" class="btn btn-sm btn-primary" style="background: {{accent}}" onClick="{{openCreate}}" aria-expanded="{{creating}}">%s New key</button></div>
      <sc-if value="{{creating}}" hint-placeholder-val="{{ false }}">
        <div style="padding: 14px 16px; display: flex; flex-direction: column; gap: 12px; border-bottom: 1px solid var(--border); background: var(--wash)">
          <div style="display: grid; grid-template-columns: 1fr 160px; gap: 10px"><div class="field"><label for="k-name">Name</label><input id="k-name" class="input" type="text" value="{{kName}}" onChange="{{setKName}}" placeholder="splunk-pull"></div><div class="field"><label for="k-exp">Expires</label><select id="k-exp" class="input" value="{{kExp}}" onChange="{{setKExp}}"><option value="90">90 days</option><option value="365">1 year</option><option value="0">Never (owners only)</option></select></div></div>
          <fieldset style="border: 0; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 6px"><legend class="eyebrow" style="margin-bottom: 6px">Scopes</legend><div style="display: grid; grid-template-columns: 1fr 1fr; gap: 6px 14px"><sc-for list="{{scopes}}" as="sc" hint-placeholder-count="6"><label style="display: flex; align-items: center; gap: 8px; font-size: 13px"><input type="checkbox" checked="{{sc.on}}" onChange="{{sc.toggle}}"><span class="mono" style="font-size: 12.5px">{{sc.name}}</span><span class="muted" style="font-size: 12px">{{sc.note}}</span></label></sc-for></div></fieldset>
          <div style="display: flex; gap: 8px"><button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{create}}" disabled="{{createBlocked}}">Create key</button><button type="button" class="btn" onClick="{{closeCreate}}">Cancel</button></div>
        </div>
      </sc-if>
      <sc-if value="{{showSecret}}" hint-placeholder-val="{{ false }}">
        <div style="padding: 14px 16px; display: flex; flex-direction: column; gap: 8px; border-bottom: 1px solid var(--good-border); background: var(--good-soft)">
          <span style="font-size: 13px; font-weight: 600; color: var(--good-text)">Copy it now. This is the only time the full key is shown.</span>
          <div style="display: flex; gap: 8px; align-items: center"><code class="mono" style="flex-grow: 1; padding: 8px 10px; border-radius: 8px; background: var(--surface); border: 1px solid var(--border); font-size: 12.5px; overflow: hidden; text-overflow: ellipsis">{{secret}}</code><button type="button" class="btn btn-sm" onClick="{{copy}}">%s {{copyLabel}}</button><button type="button" class="btn btn-sm" onClick="{{dismissSecret}}">Done</button></div>
        </div>
      </sc-if>
      <table><thead><tr><th>Name</th><th>Key</th><th>Scopes</th><th>Last used</th><th>Expires</th><th></th></tr></thead><tbody>
        <sc-for list="{{keys}}" as="k" hint-placeholder-count="4"><tr><td style="font-weight: 600">{{k.name}}<sc-if value="{{k.revoked}}" hint-placeholder-val="{{ false }}"><span class="muted" style="font-weight: 400"> · revoked</span></sc-if></td><td class="mono muted">{{k.prefix}}…</td><td><span class="mono" style="font-size: 11.5px; color: var(--text-2)">{{k.scopes}}</span></td><td class="muted">{{k.last}}</td><td>%s</td><td style="text-align: right"><sc-if value="{{k.confirm}}" hint-placeholder-val="{{ false }}"><span style="display: inline-flex; gap: 6px; align-items: center"><span style="font-size: 12px; color: var(--crit-text)">Scripts using it fail at once.</span><button type="button" class="btn btn-sm btn-danger" onClick="{{k.doRevoke}}">Revoke</button><button type="button" class="btn btn-sm" onClick="{{k.cancel}}">Keep</button></span></sc-if><sc-if value="{{k.canRevoke}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-sm" onClick="{{k.askRevoke}}">Revoke…</button></sc-if></td></tr></sc-for>
      </tbody></table>
    </section>
    <section class="card" style="gap: 10px">
      <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Limits</h2><span class="muted" style="font-size: 12px">per workspace, rolling minute</span></div>
      <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px">
        <div class="tile" style="padding: 12px 14px; background: var(--wash)"><span class="l">Requests</span><span class="v display" style="font-size: 22px">184<span style="font-size: 12px; color: var(--text-3)">/600</span></span><span class="n">peak this hour</span></div>
        <div class="tile" style="padding: 12px 14px; background: var(--wash)"><span class="l">Event pulls</span><span class="v display" style="font-size: 22px">3<span style="font-size: 12px; color: var(--text-3)">/10</span></span><span class="n">concurrent cursors</span></div>
        <div class="tile" style="padding: 12px 14px; background: var(--wash)"><span class="l">429s today</span><span class="v display" style="font-size: 22px">0</span><span class="n">none throttled</span></div>
      </div>
    </section>
  </div>
  <div style="display: flex; flex-direction: column; gap: 16px; min-height: 0; overflow: auto">
    <section class="card card-flush">
      <div style="padding: 14px 16px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--border)"><h2 class="h2">Webhook endpoints</h2><button type="button" class="btn btn-sm" onClick="{{openHook}}" aria-expanded="{{addingHook}}">%s Add endpoint</button></div>
      <sc-if value="{{addingHook}}" hint-placeholder-val="{{ false }}">
        <div style="padding: 14px 16px; display: flex; flex-direction: column; gap: 10px; border-bottom: 1px solid var(--border); background: var(--wash)">
          <div class="field"><label for="h-url">URL</label><input id="h-url" class="input mono" type="url" value="{{hUrl}}" onChange="{{setHUrl}}" placeholder="https://hooks.example.com/dlp" aria-invalid="{{hUrlBad}}"><sc-if value="{{hUrlBad}}" hint-placeholder-val="{{ false }}"><span style="font-size: 12px; color: var(--crit-text)">HTTPS only. Private IP ranges are refused.</span></sc-if></div>
          <div style="display: flex; gap: 6px; flex-wrap: wrap"><sc-for list="{{hookEvents}}" as="he" hint-placeholder-count="6"><button type="button" class="chip" aria-pressed="{{he.on}}" onClick="{{he.toggle}}">{{he.name}}</button></sc-for></div>
          <div style="display: flex; gap: 8px"><button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{addHook}}" disabled="{{hookBlocked}}">Add and send test</button><button type="button" class="btn" onClick="{{closeHook}}">Cancel</button></div>
        </div>
      </sc-if>
      <sc-for list="{{hooks}}" as="h" hint-placeholder-count="3">
        <div style="padding: 12px 16px; border-bottom: 1px solid var(--track); display: grid; grid-template-columns: 1fr auto; gap: 4px 12px; align-items: center">
          <span class="mono" style="font-size: 12.5px; overflow: hidden; text-overflow: ellipsis">{{h.url}}</span>%s
          <span class="muted" style="font-size: 12px; grid-column: 1 / -1">{{h.events}} · last delivery {{h.last}}</span>
          <div style="display: flex; gap: 6px; grid-column: 1 / -1"><button type="button" class="btn btn-sm" onClick="{{h.test}}">Send test</button><button type="button" class="btn btn-sm" onClick="{{h.rotate}}">Rotate secret</button><button type="button" class="btn btn-sm" onClick="{{h.toggle}}">{{h.toggleLabel}}</button><span style="flex-grow: 1"></span><button type="button" class="btn btn-sm btn-danger" onClick="{{h.remove}}">Remove</button></div>
        </div>
      </sc-for>
    </section>
    <section class="card card-flush" style="flex-grow: 1">
      <div style="padding: 14px 16px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--border)"><h2 class="h2">Recent deliveries</h2><span class="muted" style="font-size: 12px">Retried 5× over 4 h, then parked</span></div>
      <table><thead><tr><th>Event</th><th>Endpoint</th><th>Response</th><th>When</th><th></th></tr></thead><tbody>
        <sc-for list="{{deliveries}}" as="d" hint-placeholder-count="6"><tr><td class="mono" style="font-size: 12.5px">{{d.event}}</td><td class="mono muted" style="font-size: 12px">{{d.host}}</td><td>%s</td><td class="muted">{{d.when}}</td><td style="text-align: right"><sc-if value="{{d.failed}}" hint-placeholder-val="{{ false }}"><button type="button" class="btn btn-sm" onClick="{{d.retry}}">Retry now</button></sc-if></td></tr></sc-for>
      </tbody></table>
    </section>
  </div>
</div>
""", icon("plus", I14), icon("copy", I14), pill("k.exp"), icon("plus", I14), pill("h.status"), pill("d.status")), gap=14)

DEV_STATE = """{ creating: false, kName: '', kExp: '90', kScopes: ['events:read', 'incidents:read'], secret: '', copied: false, confirm: null, addingHook: false, hUrl: '', hEvents: ['incident.created', 'incident.resolved'], msg: '', msgTone: 'good',
  keys: [
    { id: 1, name: 'splunk-pull', prefix: 'dsk_live_7f3a', scopes: 'events:read', last: '38 s ago', exp: '2027-01-12', revoked: false },
    { id: 2, name: 'ci-policy-lint', prefix: 'dsk_live_c21e', scopes: 'policies:read policies:write', last: '2 h ago', exp: '2026-11-30', revoked: false },
    { id: 3, name: 'board-report', prefix: 'dsk_live_90bb', scopes: 'incidents:read devices:read', last: '6 d ago', exp: 'never', revoked: false },
    { id: 4, name: 'old-laptop-script', prefix: 'dsk_live_1a0d', scopes: 'events:read', last: '71 d ago', exp: '2026-10-04', revoked: true },
  ],
  hooks: [
    { id: 1, url: 'https://hooks.slack.com/services/T0…/B0…/x', events: 'incident.created, incident.resolved', last: '4 min ago · 200', on: true, failing: false },
    { id: 2, url: 'https://acme.atlassian.net/rest/webhooks/dlp', events: 'incident.created, approval.requested', last: '2 h ago · 503', on: true, failing: true },
    { id: 3, url: 'https://soar.acme.in/ingest/dataspace', events: 'all events', last: 'paused', on: false, failing: false },
  ] }"""
DEV_VALS = """
const SCOPES = [['events:read', 'pull events, no contents'], ['incidents:read', ''], ['incidents:write', 'resolve, assign, note'], ['devices:read', ''], ['policies:read', ''], ['policies:write', 'admins only']];
const HOOK_EVENTS = ['incident.created', 'incident.resolved', 'approval.requested', 'approval.decided', 'device.offline', 'rollout.halted', 'enforcement.disabled'];
const kUpd = (id, patch) => s.keys.map(k => k.id === id ? Object.assign({}, k, patch) : k);
const hUpd = (id, patch) => s.hooks.map(h => h.id === id ? Object.assign({}, h, patch) : h);
const hUrlBad = s.hUrl.length > 8 && !/^https:\\/\\//.test(s.hUrl);
const host = (u) => u.replace(/^https?:\\/\\//, '').split('/')[0];
return {
  msg: !!s.msg, msgTone: s.msgTone, msgText: s.msg,
  creating: s.creating, openCreate: () => set({ creating: !s.creating, secret: '' }), closeCreate: () => set({ creating: false }),
  kName: s.kName, setKName: (e) => set({ kName: e.target.value }), kExp: s.kExp, setKExp: (e) => set({ kExp: e.target.value }),
  scopes: SCOPES.map(([name, note]) => ({ name, note, on: s.kScopes.includes(name), toggle: () => set({ kScopes: s.kScopes.includes(name) ? s.kScopes.filter(x => x !== name) : s.kScopes.concat([name]) }) })),
  createBlocked: !s.kName.trim() || s.kScopes.length === 0,
  create: () => set({ creating: false, secret: 'dsk_live_' + Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 10), copied: false, keys: [{ id: Date.now(), name: s.kName.trim(), prefix: 'dsk_live_new', scopes: s.kScopes.join(' '), last: 'never', exp: s.kExp === '0' ? 'never' : s.kExp === '90' ? '2026-12-30' : '2027-10-01', revoked: false }].concat(s.keys), kName: '' }),
  showSecret: !!s.secret, secret: s.secret, copy: () => set({ copied: true }), copyLabel: s.copied ? 'Copied' : 'Copy', dismissSecret: () => set({ secret: '' }),
  keys: s.keys.map(k => ({ name: k.name, prefix: k.prefix, scopes: k.scopes, last: k.last, revoked: k.revoked, exp: k.revoked ? T('neutral', 'Revoked') : k.exp === 'never' ? T('warn', 'Never') : (k.exp < '2026-11-01' ? T('warn', k.exp) : T('good', k.exp)),
    confirm: s.confirm === k.id, canRevoke: !k.revoked && s.confirm !== k.id, askRevoke: () => set({ confirm: k.id }), cancel: () => set({ confirm: null }),
    doRevoke: () => set({ confirm: null, keys: kUpd(k.id, { revoked: true }), msg: 'Revoked ' + k.name + '. Written to the audit log.', msgTone: 'warn' }) })),
  addingHook: s.addingHook, openHook: () => set({ addingHook: !s.addingHook }), closeHook: () => set({ addingHook: false }), hUrl: s.hUrl, setHUrl: (e) => set({ hUrl: e.target.value }), hUrlBad,
  hookEvents: HOOK_EVENTS.map(name => ({ name, on: s.hEvents.includes(name), toggle: () => set({ hEvents: s.hEvents.includes(name) ? s.hEvents.filter(x => x !== name) : s.hEvents.concat([name]) }) })),
  hookBlocked: !/^https:\\/\\/.+\\..+/.test(s.hUrl) || s.hEvents.length === 0,
  addHook: () => set({ addingHook: false, hUrl: '', hooks: s.hooks.concat([{ id: Date.now(), url: s.hUrl, events: s.hEvents.join(', '), last: 'test · 200', on: true, failing: false }]), msg: 'Endpoint added. Test delivery returned 200. Signing secret shown once in the audit log entry.', msgTone: 'good' }),
  hooks: s.hooks.map(h => ({ url: h.url, events: h.events, last: h.last, status: !h.on ? T('neutral', 'Paused') : h.failing ? T('crit', 'Failing') : T('good', 'Healthy'),
    test: () => set({ hooks: hUpd(h.id, { last: 'just now · 200', failing: false }), msg: 'Test delivery to ' + host(h.url) + ' returned 200.', msgTone: 'good' }),
    rotate: () => set({ msg: 'Secret rotated for ' + host(h.url) + '. Old secret valid for 24 h.', msgTone: 'warn' }),
    toggleLabel: h.on ? 'Pause' : 'Resume', toggle: () => set({ hooks: hUpd(h.id, { on: !h.on, last: h.on ? 'paused' : 'resumed' }) }),
    remove: () => set({ hooks: s.hooks.filter(x => x.id !== h.id), msg: 'Removed ' + host(h.url) + '.', msgTone: 'warn' }) })),
  deliveries: [
    { event: 'incident.created', host: 'hooks.slack.com', status: T('good', '200 · 180 ms'), when: '4 min ago', failed: false },
    { event: 'incident.created', host: 'acme.atlassian.net', status: T('crit', '503 · retry 3 of 5'), when: '4 min ago', failed: true },
    { event: 'approval.requested', host: 'acme.atlassian.net', status: T('crit', '503 · retry 4 of 5'), when: '2 h ago', failed: true },
    { event: 'incident.resolved', host: 'hooks.slack.com', status: T('good', '200 · 210 ms'), when: '3 h ago', failed: false },
    { event: 'device.offline', host: 'soar.acme.in', status: T('neutral', 'skipped · paused'), when: '5 h ago', failed: false },
    { event: 'rollout.halted', host: 'hooks.slack.com', status: T('good', '200 · 160 ms'), when: 'yesterday', failed: false },
  ].map(d => Object.assign(d, { retry: () => set({ msg: 'Retrying ' + d.event + ' to ' + d.host + ' now.', msgTone: 'good' }) })),
};
"""


def build():
    board("Signup.dc.html", "Create a workspace", None, 960, SIGNUP_BODY, SIGNUP_STATE, SIGNUP_VALS, "", "dark", cols="grid-template-columns: 720px minmax(0, 1fr);")
    board("SignupLight.dc.html", "Create a workspace", None, 960, SIGNUP_BODY, SIGNUP_STATE, SIGNUP_VALS, "", "light", cols="grid-template-columns: 720px minmax(0, 1fr);")
    both("Members", "Members and roles", "Members", 1000, MEM_BODY, MEM_STATE, MEM_VALS)
    both("Billing", "Billing and plan", "Billing & plan", 1060, BILL_BODY, BILL_STATE, BILL_VALS)
    both("Developers", "Developers", "Developers", 1000, DEV_BODY, DEV_STATE, DEV_VALS)
