from common import *

# ============================================================== 01 Sign in
LOGIN_BODY = tpl("""
<section style="position: relative; box-sizing: border-box; padding: 48px 56px; display: flex; flex-direction: column; justify-content: space-between; background: var(--rail); border-right: 1px solid var(--hairline); overflow: hidden">
  <div aria-hidden="true" style="position: absolute; inset: 0; background-image: linear-gradient(var(--grid) 1px, transparent 1px), linear-gradient(90deg, var(--grid) 1px, transparent 1px); background-size: 48px 48px; mask-image: radial-gradient(ellipse at 30% 40%, #000 30%, transparent 75%); -webkit-mask-image: radial-gradient(ellipse at 30% 40%, #000 30%, transparent 75%)"></div>
  <div aria-hidden="true" style="position: absolute; width: 640px; height: 640px; right: -240px; top: -200px; border-radius: 50%; background: {{accent}}; opacity: 0.12; filter: blur(120px)"></div>
  <div style="position: relative; display: flex; align-items: center; gap: 12px">
    <span aria-hidden="true" style="width: 36px; height: 36px; border-radius: 10px; background: {{accent}}; display: inline-flex; align-items: center; justify-content: center; color: var(--on-accent)">%s</span>
    <span class="display" style="font-size: 20px; font-weight: 600">Dataspace DLP</span>
    <span class="mono" style="margin-left: 8px; font-size: 11px; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--border-strong); color: var(--text-2)">cloud · ap-south-1</span>
    <button type="button" class="btn btn-sm btn-icon" style="margin-left: auto" onClick="{{toggleTheme}}" aria-label="{{themeLabel}}" title="{{themeLabel}}"><sc-if value="{{isDark}}" hint-placeholder-val="{{ true }}">%s</sc-if><sc-if value="{{isLight}}" hint-placeholder-val="{{ false }}">%s</sc-if></button>
  </div>
  <div style="position: relative; display: flex; flex-direction: column; gap: 28px; max-width: 560px">
    <h1 class="display" style="margin: 0; font-size: 64px; line-height: 1.02; font-weight: 600">Every byte that leaves an endpoint, seen and scored.</h1>
    <p style="margin: 0; font-size: 17px; line-height: 1.6; color: var(--text-2)">One signed policy, one agent, one console. Enrol a device, publish a bundle and watch incidents arrive with an explanation of every point in their risk score.</p>
    <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-top: 8px">
      <div class="card" style="gap: 6px; background: var(--wash)"><span class="eyebrow">Channels</span><span class="display" style="font-size: 26px; font-weight: 600">USB · Web · AI</span><span style="font-size: 12px; color: var(--text-3)">uploads, paste, prompts, print</span></div>
      <div class="card" style="gap: 6px; background: var(--wash)"><span class="eyebrow">Detectors</span><span class="display" style="font-size: 26px; font-weight: 600">Aadhaar · PAN · EDM</span><span style="font-size: 12px; color: var(--text-3)">Indian identifier set + exact match</span></div>
      <div class="card" style="gap: 6px; background: var(--wash)"><span class="eyebrow">Fail mode</span><span class="display" style="font-size: 26px; font-weight: 600">Open by design</span><span style="font-size: 12px; color: var(--text-3)">the agent never strands a user</span></div>
    </div>
  </div>
  <div style="position: relative; display: flex; align-items: center; justify-content: space-between; font-size: 12px; color: var(--muted)">
    <span>© Dataspace Security</span>
    <div style="display: flex; gap: 20px"><a href="https://example.invalid/security" style="color: var(--text-3)">Security</a><a href="https://example.invalid/status" style="color: var(--text-3)">Status</a><a href="https://example.invalid/docs" style="color: var(--text-3)">Docs</a></div>
  </div>
</section>
<section style="box-sizing: border-box; display: flex; align-items: center; justify-content: center; padding: 48px">
  <div style="width: 420px; display: flex; flex-direction: column; gap: 22px">
    <div style="display: flex; flex-direction: column; gap: 8px"><h2 class="display" style="margin: 0; font-size: 32px; font-weight: 600">Sign in</h2><p class="sub">Sessions are cookie-bound and can be ended from any device on the Sign-in settings page. New here? <a href="Signup.dc.html">Create a workspace</a>.</p></div>
    <div role="tablist" aria-label="Sign-in method" class="seg" style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 4px">
      <button type="button" role="tab" aria-selected="{{tabSso}}" onClick="{{goSso}}" style="height: 36px">Single sign-on</button>
      <button type="button" role="tab" aria-selected="{{tabOtp}}" onClick="{{goOtp}}" style="height: 36px">Email code</button>
      <button type="button" role="tab" aria-selected="{{tabToken}}" onClick="{{goToken}}" style="height: 36px">Access token</button>
    </div>

    <sc-if value="{{tabSso}}" hint-placeholder-val="{{ true }}">
      <div class="field"><label for="org">Organisation</label>
        <div style="display: flex; align-items: center; height: 46px; border-radius: 11px; background: var(--surface); border: 1px solid var(--border-strong); padding: 0 14px; gap: 10px">
          <input id="org" type="text" placeholder="your-organisation" value="{{org}}" onChange="{{setOrg}}" style="flex-grow: 1; height: 100%; border: 0; outline: 0; background: transparent; font-size: 15px; min-width: 0">
          <span class="mono" style="font-size: 12px; color: var(--muted)">.dataspace.app</span>
        </div>
        <span style="font-size: 12px; color: var(--muted)">The slug your administrator registered with the OpenID Connect provider.</span>
      </div>
      <sc-if value="{{orgMissing}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="crit">Enter your organisation identifier.</div></sc-if>
      <sc-if value="{{orgOk}}" hint-placeholder-val="{{ true }}"><a href="Dashboard.dc.html" class="btn btn-primary" style="height: 46px; border-radius: 11px; background: {{accent}}; font-size: 15px">Continue with {{provider}} %s</a></sc-if>
      <sc-if value="{{orgMissing}}" hint-placeholder-val="{{ false }}"><button type="button" class="btn btn-primary" style="height: 46px; border-radius: 11px; background: {{accent}}; font-size: 15px" onClick="{{tryContinue}}">Continue with single sign-on %s</button></sc-if>
    </sc-if>

    <sc-if value="{{tabOtp}}" hint-placeholder-val="{{ false }}">
      <sc-if value="{{otpStep1}}" hint-placeholder-val="{{ true }}">
        <div class="field"><label for="email">Email</label><input id="email" class="input" type="email" placeholder="you@your-organisation.example" value="{{email}}" onChange="{{setEmail}}" style="height: 46px; border-radius: 11px"></div>
        <button type="button" class="btn btn-primary" style="height: 46px; border-radius: 11px; background: {{accent}}; font-size: 15px" onClick="{{sendCode}}">Email me a code</button>
      </sc-if>
      <sc-if value="{{otpStep2}}" hint-placeholder-val="{{ false }}">
        <div class="notice" data-tone="good">If {{email}} has an account, a sign-in code was sent. It expires in 10 minutes.</div>
        <div class="field"><label for="code">6-digit code</label><input id="code" class="input mono" type="text" inputmode="numeric" maxlength="6" placeholder="000000" value="{{code}}" onChange="{{setCode}}" style="height: 46px; border-radius: 11px; font-size: 20px; letter-spacing: 0.3em"></div>
        <sc-if value="{{codeReady}}" hint-placeholder-val="{{ false }}"><a href="Dashboard.dc.html" class="btn btn-primary" style="height: 46px; border-radius: 11px; background: {{accent}}; font-size: 15px">Verify and sign in</a></sc-if>
        <sc-if value="{{codeNotReady}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-primary" disabled style="height: 46px; border-radius: 11px; background: {{accent}}; font-size: 15px">Verify and sign in</button></sc-if>
        <button type="button" class="link" onClick="{{resetOtp}}" style="align-self: flex-start">Use a different address</button>
      </sc-if>
    </sc-if>

    <sc-if value="{{tabToken}}" hint-placeholder-val="{{ false }}">
      <div class="field"><label for="tok">Access token</label><input id="tok" class="input" type="password" placeholder="Paste your access token" style="height: 46px; border-radius: 11px"></div>
      <a href="Dashboard.dc.html" class="btn btn-primary" style="height: 46px; border-radius: 11px; background: {{accent}}; font-size: 15px">Sign in with a token</a>
      <div class="notice" data-tone="warn">Development fallback. This tab disappears once the server starts without <span class="mono">-dev-principal</span>.</div>
    </sc-if>

    <div class="card" style="gap: 10px; background: var(--wash)">
      <div style="display: flex; align-items: flex-start; gap: 10px; font-size: 13px; color: var(--text-2)"><span class="dot" style="background: var(--good); margin-top: 6px"></span>Your role comes from the provider's group claim: owner, admin, analyst or auditor.</div>
      <div style="display: flex; align-items: flex-start; gap: 10px; font-size: 13px; color: var(--text-2)"><span class="dot" style="background: var(--good); margin-top: 6px"></span>Every action you take is appended to the hash-chained audit log.</div>
    </div>
  </div>
</section>
""", icon("shield-check", 'width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"'), icon("sun", I14), icon("moon", I14), icon("arrow", I14), icon("arrow", I14))

LOGIN_STATE = "{ tab: 'sso', org: 'acme-india', email: '', code: '', otpStep: 1, touched: false }"
LOGIN_VALS = """
const org = s.org.trim();
return {
  tabSso: s.tab === 'sso', tabOtp: s.tab === 'otp', tabToken: s.tab === 'token',
  goSso: () => set({ tab: 'sso' }), goOtp: () => set({ tab: 'otp' }), goToken: () => set({ tab: 'token' }),
  org: s.org, setOrg: (e) => set({ org: e.target.value, touched: false }),
  orgOk: org.length > 0, orgMissing: org.length === 0,
  tryContinue: () => set({ touched: true }),
  provider: org === 'acme-india' ? 'Microsoft Entra' : 'single sign-on',
  email: s.email, setEmail: (e) => set({ email: e.target.value }),
  otpStep1: s.otpStep === 1, otpStep2: s.otpStep === 2,
  sendCode: () => set({ otpStep: s.email.includes('@') ? 2 : 1 }),
  code: s.code, setCode: (e) => set({ code: e.target.value.replace(/\\D/g, '').slice(0, 6) }),
  codeReady: s.code.length === 6, codeNotReady: s.code.length !== 6,
  resetOtp: () => set({ otpStep: 1, code: '' }),
};
"""

# ============================================================== 02 Overview
DASH_BODY = content(page_head("Overview", "{{subtitle}}", tpl("""
<div role="tablist" aria-label="Time range" class="seg">
  <button type="button" role="tab" aria-selected="{{r24}}" onClick="{{pick24}}">24 h</button>
  <button type="button" role="tab" aria-selected="{{r7}}" onClick="{{pick7}}">7 d</button>
  <button type="button" role="tab" aria-selected="{{r30}}" onClick="{{pick30}}">30 d</button>
</div>
<span class="muted" style="font-size: 12px">Updated {{updatedAgo}} · polls every 30 s</span><button type="button" class="btn" onClick="{{refresh}}">%s Refresh</button>
""", icon("refresh", I14))) + tpl("""
<div class="card" style="padding: 12px 16px; gap: 8px; border-color: var(--warn-border)">
  <div style="display: flex; align-items: center; justify-content: space-between"><h2 class="h2">Needs you</h2><span class="muted" style="font-size: 12px">{{needCount}} items · worst first</span></div>
  <sc-for list="{{needs}}" as="n" hint-placeholder-count="4">
    <a href="{{n.href}}" style="display: grid; grid-template-columns: 150px minmax(0, 1fr) auto; gap: 12px; align-items: center; padding: 8px 10px; border-radius: 9px; background: var(--wash); color: inherit">%s<span style="font-size: 13px"><strong>{{n.title}}</strong> <span class="muted">{{n.sub}}</span></span><span style="font-size: 12.5px; font-weight: 600; color: var(--accent-text); white-space: nowrap">{{n.action}} →</span></a>
  </sc-for>
</div>
<div style="display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 14px">
  <div class="tile"><span class="l">Open incidents</span><span class="v display">{{k.open}}</span><span class="n">{{k.openNote}}</span></div>
  <div class="tile"><span class="l">Would block</span><span class="v display">{{k.block}}</span><span class="n">of {{k.events}} events · monitor mode</span></div>
  <div class="tile" data-attn="{{k.overdueAttn}}"><span class="l">Overdue</span><span class="v display">{{k.overdue}}</span><span class="n">{{k.overdueNote}}</span></div>
  <div class="tile" data-attn="warn"><span class="l">Devices reporting</span><span class="v display">131<span style="font-size: 16px; color: var(--text-3)">/142</span></span><span class="n">11 have not checked in</span></div>
  <div class="tile"><span class="l">Quarantined</span><span class="v display">1</span><span class="n">no contact for 60 days</span></div>
</div>
<div style="display: grid; grid-template-columns: 1.3fr 1fr 0.9fr; gap: 14px">
  <div class="card">
    <div style="display: flex; align-items: baseline; justify-content: space-between"><h2 class="h2">Events, {{rangeLabel}}</h2><span class="muted" style="font-size: 12px">{{k.peak}}</span></div>
    <div style="display: grid; grid-template-columns: 36px minmax(0, 1fr); gap: 6px">
      <div class="mono muted" style="font-size: 10.5px; display: flex; flex-direction: column; justify-content: space-between; text-align: right"><span>{{k.max}}</span><span>{{k.half}}</span><span>0</span></div>
      <svg role="img" aria-label="{{k.chartAlt}}" width="100%" height="96" viewBox="0 0 400 96" preserveAspectRatio="none">
        <line x1="0" y1="48" x2="400" y2="48" stroke="var(--border)" stroke-width="1" vector-effect="non-scaling-stroke"/>
        <line x1="0" y1="95" x2="400" y2="95" stroke="var(--border-strong)" stroke-width="1" vector-effect="non-scaling-stroke"/>
        <path d="{{k.area}}" fill="{{accent}}" opacity="0.14"/>
        <path d="{{k.line}}" fill="none" stroke="{{accent}}" stroke-width="2" vector-effect="non-scaling-stroke"/>
      </svg>
    </div>
    <div class="mono" style="display: flex; justify-content: space-between; font-size: 10.5px; color: var(--muted); padding-left: 42px"><span>{{k.t0}}</span><span>{{k.t1}}</span><span>{{k.t2}}</span><span>{{k.t3}}</span><span>now</span></div>
  </div>
  <div class="card">
    <div style="display: flex; align-items: baseline; justify-content: space-between"><h2 class="h2">Open incidents by risk band</h2><span class="muted" style="font-size: 12px">80 total</span></div>
    <div role="img" aria-label="Risk distribution: 41 low, 27 medium, 9 high, 3 critical" style="display: flex; height: 14px; border-radius: 7px; overflow: hidden; gap: 2px">
      <span style="flex-grow: 41; background: var(--r1)"></span><span style="flex-grow: 27; background: var(--r2)"></span><span style="flex-grow: 9; background: var(--r3)"></span><span style="flex-grow: 3; background: var(--r4)"></span>
    </div>
    <div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px">
      <div style="display: flex; flex-direction: column; gap: 2px"><span style="display: flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-3)"><span aria-hidden="true" style="width: 8px; height: 8px; border-radius: 2px; background: var(--r1)"></span>Low</span><span class="display" style="font-size: 22px; font-weight: 600">41</span></div>
      <div style="display: flex; flex-direction: column; gap: 2px"><span style="display: flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-3)"><span aria-hidden="true" style="width: 8px; height: 8px; border-radius: 2px; background: var(--r2)"></span>Medium</span><span class="display" style="font-size: 22px; font-weight: 600">27</span></div>
      <div style="display: flex; flex-direction: column; gap: 2px"><span style="display: flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-3)"><span aria-hidden="true" style="width: 8px; height: 8px; border-radius: 2px; background: var(--r3)"></span>High</span><span class="display" style="font-size: 22px; font-weight: 600">9</span></div>
      <div style="display: flex; flex-direction: column; gap: 2px"><span style="display: flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-3)"><span aria-hidden="true" style="width: 8px; height: 8px; border-radius: 2px; background: var(--r4)"></span>Critical</span><span class="display" style="font-size: 22px; font-weight: 600">3</span></div>
    </div>
    <span class="muted" style="font-size: 11.5px">Ordinal single-hue ramp: adjacent segments stay distinguishable for every kind of colour vision.</span>
  </div>
  <div class="card" style="gap: 10px">
    <h2 class="h2">Protection</h2>
    <dl style="margin: 0; display: grid; gap: 9px">
      <div class="kv"><dt>Enabled policies</dt><dd>9 of 11</dd></div>
      <div class="kv"><dt>Distributed bundle</dt><dd class="mono">v41 · 139/142</dd></div>
      <div class="kv"><dt>Resolved this week</dt><dd>18</dd></div>
      <div class="kv"><dt>Kill switch</dt><dd style="color: var(--good-text)">not engaged</dd></div>
    </dl>
    <a href="PolicyEditor.dc.html" style="margin-top: auto; font-size: 12.5px; font-weight: 600">Review policies →</a>
  </div>
</div>
<div class="card card-flush" style="flex-grow: 1">
  <div style="display: flex; align-items: center; justify-content: space-between; padding: 14px 16px 10px"><h2 class="h2">Newest open incidents</h2><a href="Incidents.dc.html" style="font-size: 12.5px; font-weight: 600">All incidents →</a></div>
  <table>
    <thead><tr><th style="width: 130px">Risk</th><th>User</th><th>Device</th><th>Channel</th><th>Policy</th><th class="num">Events</th><th>Last seen</th></tr></thead>
    <tbody>
      <sc-for list="{{rows}}" as="r" hint-placeholder-count="5">
        <tr><td>%s</td><td class="mono" style="font-size: 12.5px">{{r.user}}</td><td class="mono muted" style="font-size: 12.5px">{{r.device}}</td><td class="muted">{{r.channel}}</td><td>{{r.policy}}</td><td class="num">{{r.events}}</td><td class="muted">{{r.seen}}</td></tr>
      </sc-for>
    </tbody>
  </table>
</div>
""", pill("n.tone"), pill("r.risk")), gap=16)

DASH_STATE = "{ range: '24h', tick: 0 }"
DASH_VALS = """
const R = {
  '24h': { max: 212, open: 12, openNote: '3 under investigation', block: 47, events: '1,284', overdue: 2, peak: 'peak 09:00 · 212 events', t: ['00:00','06:00','12:00','18:00'], pts: [80,76,78,74,70,66,60,54,40,22,14,30,36,44,38,46,52,58,62,68,70,74,76,78], alt: 'Hourly events over 24 hours peaking at 09:00', label: 'last 24 hours' },
  '7d':  { max: 1640, open: 12, openNote: '3 under investigation', block: 311, events: '8,902', overdue: 2, peak: 'peak Tue · 1,640 events', t: ['Wed','Fri','Sun','Tue'], pts: [60,58,62,40,44,48,70,72,68,30,34,38,50,55,52,46,42,44,58,62,60,64,66,70], alt: 'Daily events over 7 days peaking on Tuesday', label: 'last 7 days' },
  '30d': { max: 2110, open: 12, openNote: '3 under investigation', block: 1204, events: '36,410', overdue: 2, peak: 'peak 12 Sep · 2,110 events', t: ['2 Sep','9 Sep','16 Sep','23 Sep'], pts: [70,66,64,60,58,56,50,44,40,36,20,26,34,40,46,50,54,52,48,50,56,60,62,66], alt: 'Daily events over 30 days peaking on 12 September', label: 'last 30 days' },
};
const d = R[s.range];
const step = 400 / (d.pts.length - 1);
const line = d.pts.map((y, i) => (i ? 'L' : 'M') + (i * step).toFixed(1) + ' ' + y).join(' ');
const rows = [
  { risk: RISK(84), user: 'priya.n@acme.in', device: 'IN-LT-0417', channel: 'Web upload · drive.google.com', policy: 'PII exfil via web upload', events: 14, seen: '4 min ago' },
  { risk: RISK(67), user: 'arjun.m@acme.in', device: 'IN-LT-0092', channel: 'AI prompt · chat.openai.com', policy: 'Customer records in AI prompts', events: 6, seen: '19 min ago' },
  { risk: RISK(61), user: 'finance-share', device: 'IN-DT-0210', channel: 'USB · SanDisk Ultra', policy: 'Removable media, unencrypted', events: 3, seen: '1 h ago' },
  { risk: RISK(38), user: 'devika.r@acme.in', device: 'IN-LT-0331', channel: 'Paste · web.whatsapp.com', policy: 'PAN numbers outside finance', events: 2, seen: '2 h ago' },
  { risk: RISK(17), user: 'rahul.k@acme.in', device: 'IN-LT-0128', channel: 'Print · HP LaserJet 4th floor', policy: 'Print of labelled documents', events: 1, seen: '3 h ago' },
];
return {
  subtitle: '142 devices enrolled · policy bundle v41 · refreshed ' + (s.tick ? 'just now' : '30 s ago') + ', repeats every 30 s while visible',
  r24: s.range === '24h', r7: s.range === '7d', r30: s.range === '30d',
  pick24: () => set({ range: '24h' }), pick7: () => set({ range: '7d' }), pick30: () => set({ range: '30d' }),
  refresh: () => set({ tick: s.tick + 1 }),
  rangeLabel: d.label,
  updatedAgo: s.tick ? 'just now' : '12 s ago',
  needCount: 5,
  needs: [
    { tone: T('crit', 'Overdue'), title: '2 incidents past SLA', sub: 'finance-share (4 h), ops-kiosk-03 (1 h)', href: 'Incidents.dc.html', action: 'Triage' },
    { tone: T('warn', 'Held back'), title: 'Rollout v41 at the early ring', sub: '2 agents crashed since the bundle arrived', href: 'Rollout.dc.html', action: 'Decide' },
    { tone: T('info', '3 waiting'), title: 'Approvals', sub: 'oldest 34 min · a user’s browser is holding', href: 'Approvals.dc.html', action: 'Decide' },
    { tone: T('crit', 'Failing'), title: 'SIEM destination splunk-hec', sub: 'TLS handshake failed 4 min ago · backlog held', href: 'Siem.dc.html', action: 'Fix' },
    { tone: T('serious', 'Refused'), title: 'ops-kiosk-03 refused detection content', sub: 'running built-in detectors', href: 'Devices.dc.html', action: 'Inspect' },
  ],
  k: { max: d.max.toLocaleString(), half: Math.round(d.max / 2).toLocaleString(), open: d.open, openNote: d.openNote, block: d.block, events: d.events, overdue: d.overdue, overdueAttn: d.overdue > 0 ? 'crit' : '', overdueNote: d.overdue > 0 ? 'past SLA, still open' : 'none', peak: d.peak, chartAlt: d.alt, line, area: line + ' L400 96 L0 96 Z', t0: d.t[0], t1: d.t[1], t2: d.t[2], t3: d.t[3] },
  rows,
};
"""

# ============================================================== 03 Incidents
INC_BODY = tpl("""
<div style="box-sizing: border-box; display: grid; grid-template-columns: minmax(0, 1fr) {{panelW}}; flex-grow: 1; overflow: hidden; min-height: 0">
  <div style="box-sizing: border-box; padding: 28px 24px 24px 32px; display: flex; flex-direction: column; gap: 16px; overflow: hidden; min-width: 0">
    %s
    <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
      <div role="tablist" aria-label="Status" class="seg">
        <button type="button" role="tab" aria-selected="{{tabNew}}" onClick="{{goNew}}">Open <span class="mono muted">{{n.new}}</span></button>
        <button type="button" role="tab" aria-selected="{{tabInv}}" onClick="{{goInv}}">Investigating <span class="mono muted">{{n.investigating}}</span></button>
        <button type="button" role="tab" aria-selected="{{tabRes}}" onClick="{{goRes}}">Resolved <span class="mono muted">{{n.resolved}}</span></button>
        <button type="button" role="tab" aria-selected="{{tabAll}}" onClick="{{goAll}}">All <span class="mono muted">{{n.all}}</span></button>
      </div>
      <span aria-hidden="true" style="width: 1px; height: 22px; background: var(--border-strong); margin: 0 4px"></span>
      <button type="button" class="chip" aria-pressed="{{fWeb}}" onClick="{{toggleWeb}}">Channel · web</button>
      <button type="button" class="chip" aria-pressed="{{fAi}}" onClick="{{toggleAi}}">Channel · AI prompt</button>
      <button type="button" class="chip" aria-pressed="{{fHigh}}" onClick="{{toggleHigh}}">Risk ≥ High</button>
      <button type="button" class="chip" aria-pressed="{{fOverdue}}" onClick="{{toggleOverdue}}">Overdue</button>
      <sc-if value="{{anyFilter}}" hint-placeholder-val="{{ false }}"><button type="button" class="link" onClick="{{clearFilters}}" style="font-size: 12.5px">clear</button></sc-if>
      <span class="muted" style="margin-left: auto; font-size: 12.5px">Showing {{shown}}</span>
    </div>
    <sc-if value="{{hasChecked}}" hint-placeholder-val="{{ false }}">
    <div class="notice" data-tone="info" style="align-items: center; padding: 8px 12px"><span style="font-weight: 600">{{checkedCount}} selected</span><span style="flex-grow: 1"></span><button type="button" class="btn btn-sm" onClick="{{bulkFP}}">Resolve as false positive</button><button type="button" class="btn btn-sm" onClick="{{bulkAR}}">Accepted risk</button><button type="button" class="btn btn-sm" onClick="{{bulkInv}}">Investigate</button><button type="button" class="link" onClick="{{clearChecked}}" style="color: inherit; font-size: 12.5px">clear</button></div>
    </sc-if>
    <div class="card card-flush" style="flex-grow: 1; overflow: auto">
      <table>
        <thead><tr><th style="width: 36px"><input type="checkbox" checked="{{allChecked}}" onChange="{{toggleAll}}" aria-label="Select all shown" style="width: 15px; height: 15px; margin: 0; accent-color: var(--accent)"></th><th style="width: 120px">Risk</th><th>Status</th><th>User</th><th>Channel</th><th>Policy</th><th class="num">Events</th><th>Last seen</th><th></th></tr></thead>
        <tbody>
          <sc-for list="{{rows}}" as="r" hint-placeholder-count="8">
            <tr class="clickable" aria-selected="{{r.sel}}" onClick="{{r.pick}}">
              <td onClick="{{stop}}"><input type="checkbox" checked="{{r.checked}}" onChange="{{r.check}}" aria-label="Select {{r.user}}" style="width: 15px; height: 15px; margin: 0; accent-color: var(--accent)"></td>
              <td>%s</td>
              <td><div style="display: flex; flex-direction: column; gap: 3px">%s<sc-if value="{{r.overdue}}" hint-placeholder-val="{{ false }}"><span style="font-size: 11px; color: var(--crit-text)">overdue · SLA {{r.sla}}</span></sc-if><sc-if value="{{r.hasRes}}" hint-placeholder-val="{{ false }}"><span class="muted" style="font-size: 11px">{{r.resolution}}</span></sc-if></div></td>
              <td class="mono" style="font-size: 12.5px">{{r.user}}</td>
              <td class="muted">{{r.channel}}</td>
              <td>{{r.policy}}</td>
              <td class="num">{{r.events}}</td>
              <td class="muted">{{r.seen}}</td>
              <td class="num"><button type="button" class="btn btn-sm" onClick="{{r.pick}}">{{r.openLabel}}</button></td>
            </tr>
          </sc-for>
        </tbody>
      </table>
      <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 48px; text-align: center; color: var(--text-3); font-size: 13.5px">No incidents match. Widen the status tab or clear a filter.</div></sc-if>
    </div>
  </div>

  <sc-if value="{{hasSel}}" hint-placeholder-val="{{ true }}">
  <aside aria-label="Selected incident" style="box-sizing: border-box; border-left: 1px solid var(--hairline); background: var(--rail); display: flex; flex-direction: column; overflow: hidden; min-width: 0">
    <div style="box-sizing: border-box; padding: 20px 24px 14px; border-bottom: 1px solid var(--hairline); display: flex; flex-direction: column; gap: 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px"><span class="mono" style="font-size: 11.5px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis">{{sel.id}} · opened {{sel.first}}</span><span style="display: inline-flex; align-items: center; gap: 4px"><span class="muted" style="font-size: 12px; margin-right: 4px">{{pos}} of {{shownCount}}</span><button type="button" class="btn btn-sm btn-icon" aria-label="Previous incident" onClick="{{prev}}" disabled="{{noPrev}}">‹</button><button type="button" class="btn btn-sm btn-icon" aria-label="Next incident" onClick="{{next}}" disabled="{{noNext}}">›</button><button type="button" class="btn btn-sm btn-icon" aria-label="Close panel" onClick="{{closePanel}}">%s</button></span></div>
      <div style="display: flex; align-items: center; gap: 14px">
        <span class="display" style="font-size: 44px; font-weight: 600; line-height: 1; color: {{sel.risk.text}}">{{sel.score}}</span>
        <div style="display: flex; flex-direction: column; gap: 4px">%s<span class="muted" style="font-size: 12.5px">{{sel.policy}}</span></div>
        <span style="margin-left: auto">%s</span>
      </div>
      <dl style="margin: 0; display: grid; grid-template-columns: 1fr 1fr; gap: 8px 16px; font-size: 12.5px">
        <div><dt class="eyebrow">User</dt><dd class="mono" style="margin: 2px 0 0">{{sel.user}}</dd></div>
        <div><dt class="eyebrow">Device</dt><dd class="mono" style="margin: 2px 0 0">{{sel.device}}</dd></div>
        <div><dt class="eyebrow">Channel</dt><dd style="margin: 2px 0 0">{{sel.channelKind}}</dd></div>
        <div><dt class="eyebrow">Destination</dt><dd class="mono" style="margin: 2px 0 0">{{sel.dest}}</dd></div>
      </dl>
      <div style="display: flex; align-items: center; gap: 8px; font-size: 12.5px">
        <span class="muted">{{sel.assignedText}}</span>
        <sc-if value="{{sel.mine}}" hint-placeholder-val="{{ false }}"><button type="button" class="link" onClick="{{release}}">Release</button></sc-if>
        <sc-if value="{{sel.notMine}}" hint-placeholder-val="{{ true }}"><button type="button" class="link" onClick="{{assignMe}}">{{sel.assignLabel}}</button></sc-if>
      </div>
    </div>
    <div style="box-sizing: border-box; padding: 16px 24px; display: flex; flex-direction: column; gap: 16px; flex-grow: 1; overflow: auto; min-height: 0">
      <section style="display: flex; flex-direction: column; gap: 8px">
        <h2 class="eyebrow">Why {{sel.score}}</h2>
        <sc-for list="{{sel.factors}}" as="f" hint-placeholder-count="4"><div style="display: flex; justify-content: space-between; gap: 12px; font-size: 12.5px"><span>{{f.reason}}</span><span class="mono muted">+{{f.points}}</span></div></sc-for>
      </section>
      <section style="display: flex; flex-direction: column; gap: 8px">
        <h2 class="eyebrow">Evidence · {{sel.events}} events</h2>
        <sc-for list="{{sel.timeline}}" as="e" hint-placeholder-count="3">
          <div style="display: grid; grid-template-columns: 44px 14px minmax(0, 1fr); gap: 10px; padding: 5px 0">
            <span class="mono" style="font-size: 11.5px; color: var(--muted)">{{e.t}}</span>
            <span class="dot" style="margin-top: 5px; background: {{e.dot}}"></span>
            <span style="font-size: 12.5px; white-space: normal"><strong>{{e.what}}</strong> {{e.detail}} · <span style="color: {{e.verdict.text}}">{{e.verdict.label}}</span></span>
          </div>
        </sc-for>
        <sc-if value="{{evidenceHidden}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-sm" style="align-self: flex-start" onClick="{{showEvidence}}">Show matched values (audited)</button></sc-if>
        <sc-if value="{{evidenceShown}}" hint-placeholder-val="{{ false }}"><div style="display: flex; gap: 6px; flex-wrap: wrap"><span class="pill mono" style="background: var(--neutral-soft); color: var(--neutral-text)">aadhaar 4xxx xxxx 9182 ×12</span><span class="pill mono" style="background: var(--neutral-soft); color: var(--neutral-text)">pan ABxxx1234x ×4</span></div><span class="muted" style="font-size: 11.5px">This reveal was written to the audit log.</span></sc-if>
      </section>
      <section style="display: flex; flex-direction: column; gap: 8px">
        <h2 class="eyebrow">Notes · {{sel.noteCount}}</h2>
        <sc-for list="{{sel.notes}}" as="n" hint-placeholder-count="1"><div style="display: flex; flex-direction: column; gap: 2px; padding: 8px 10px; border-radius: 8px; background: var(--wash); font-size: 12.5px; white-space: normal"><span class="muted" style="font-size: 11px">{{n.by}} · {{n.when}}</span><span>{{n.body}}</span></div></sc-for>
        <sc-if value="{{sel.noNotes}}" hint-placeholder-val="{{ false }}"><span class="muted" style="font-size: 12.5px">No notes yet.</span></sc-if>
        <textarea class="input" rows="2" placeholder="What did you find? Notes are appended to the audit chain." value="{{draft}}" onChange="{{setDraft}}" aria-label="Add a note"></textarea>
        <button type="button" class="btn btn-sm" style="align-self: flex-end" onClick="{{addNote}}" disabled="{{draftEmpty}}">Add note</button>
      </section>
    </div>
    <div style="box-sizing: border-box; padding: 14px 24px 18px; border-top: 1px solid var(--hairline); display: flex; flex-direction: column; gap: 10px">
      <sc-if value="{{resolveOpen}}" hint-placeholder-val="{{ false }}">
        <span class="eyebrow">Resolve as</span>
        <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px">
          <button type="button" class="btn btn-sm" onClick="{{resTP}}">True positive</button>
          <button type="button" class="btn btn-sm" onClick="{{resFP}}">False positive</button>
          <button type="button" class="btn btn-sm" onClick="{{resAR}}">Accepted risk</button>
        </div>
      </sc-if>
      <sc-if value="{{resolveClosed}}" hint-placeholder-val="{{ true }}">
        <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px">
          <sc-if value="{{sel.canInvestigate}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{investigate}}">Investigate</button></sc-if>
          <sc-if value="{{sel.isResolved}}" hint-placeholder-val="{{ false }}"><button type="button" class="btn" onClick="{{reopen}}">Reopen</button></sc-if>
          <sc-if value="{{sel.isInvestigating}}" hint-placeholder-val="{{ false }}"><button type="button" class="btn" disabled>Investigating</button></sc-if>
          <button type="button" class="btn" onClick="{{openResolve}}" disabled="{{sel.isResolved}}">Resolve…</button>
          <button type="button" class="btn" onClick="{{dismiss}}" disabled="{{sel.isResolved}}">Dismiss</button>
        </div>
      </sc-if>
      <div style="display: flex; gap: 8px; align-items: center">
        <a href="https://example.invalid/breach-notification" class="btn btn-sm" title="A starting point for the regulator-facing report. Review with counsel before sending anything.">Breach notification draft</a>
        <button type="button" class="btn btn-sm" onClick="{{sendTicket}}" disabled="{{ticketSent}}">{{ticketLabel}}</button>
      </div>
      <sc-if value="{{ticketSent}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">Ticket sent to <span class="mono">jira</span>.</div></sc-if>
    </div>
  </aside>
  </sc-if>
</div>
""", page_head("Incidents", "Grouped by user, channel and policy within an hour. One burst is one incident.", '<span class="muted" style="font-size: 12px">Updated {{updatedAgo}}</span><button type="button" class="btn" onClick="{{refresh}}">%s Refresh</button>' % icon("refresh", I14)),
       pill("r.risk"), pill("r.st"), icon("x", I14), pill("sel.band"), pill("sel.st"))

INC_STATE = """{
  tab: 'new', fWeb: false, fAi: false, fHigh: false, fOverdue: false, selId: 'inc_4f2a91c7', draft: '', resolveOpen: false, evidence: false, ticket: false, tick: 0, checked: [],
  incidents: [
    { id: 'inc_4f2a91c7', score: 84, status: 'new', user: 'priya.n@acme.in', device: 'IN-LT-0417 · Win 11', channel: 'Web upload · drive.google.com', channelKind: 'Web upload', dest: 'drive.google.com', policy: 'PII exfil via web upload', events: 14, seen: '4 min ago', first: '09:14 IST', overdue: false, sla: '', assigned: null, resolution: '', notes: [],
      factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: 'Aadhaar ×12, PAN ×4 (verified checksums)', points: 24 }, { reason: 'Destination outside approved SaaS', points: 12 }, { reason: 'Repeated within 17 minutes', points: 8 }],
      timeline: [{ t: '09:14', dot: 'var(--crit)', what: 'Uploaded 3 files', detail: 'to drive.google.com · kyc_batch_q3.xlsx', v: 'block' }, { t: '09:16', dot: 'var(--serious)', what: 'Pasted 2 Aadhaar numbers', detail: 'into chat.openai.com', v: 'block' }, { t: '09:31', dot: 'var(--warn)', what: 'Retried upload after rename', detail: '11 more events collapsed', v: 'warn' }] },
    { id: 'inc_b81e02aa', score: 67, status: 'new', user: 'arjun.m@acme.in', device: 'IN-LT-0092 · Win 11', channel: 'AI prompt · chat.openai.com', channelKind: 'AI prompt', dest: 'chat.openai.com', policy: 'Customer records in AI prompts', events: 6, seen: '19 min ago', first: '08:52 IST', overdue: false, sla: '', assigned: null, resolution: '', notes: [],
      factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: 'EDM: 6 customer_master records', points: 20 }, { reason: 'AI assistant destination', points: 7 }],
      timeline: [{ t: '08:52', dot: 'var(--serious)', what: 'Prompt with 6 customer rows', detail: 'chat.openai.com', v: 'block' }, { t: '09:03', dot: 'var(--warn)', what: 'Prompt rephrased', detail: 'same records, 2 fields', v: 'warn' }] },
    { id: 'inc_c2d904f1', score: 61, status: 'investigating', user: 'finance-share', device: 'IN-DT-0210 · Win 10', channel: 'USB · SanDisk Ultra', channelKind: 'Removable media', dest: 'SanDisk Ultra 64GB', policy: 'Removable media, unencrypted', events: 3, seen: '1 h ago', first: 'Yesterday 17:40', overdue: true, sla: 'due 4 h ago', assigned: 'arjun.m@acme.in', resolution: '', notes: [{ by: 'arjun.m@acme.in', when: '52 min ago', body: 'Shared finance workstation. Asking the team lead who was logged in.' }],
      factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: 'PAN ×9, IFSC ×3', points: 15 }, { reason: 'Outside working hours', points: 6 }],
      timeline: [{ t: '17:40', dot: 'var(--serious)', what: 'Copied 3 files to USB', detail: 'payroll_sep.xlsx and two more', v: 'block' }] },
    { id: 'inc_7710aa3c', score: 58, status: 'new', user: 'neha.s@acme.in', device: 'IN-LT-0509 · Win 11', channel: 'Web upload · wetransfer.com', channelKind: 'Web upload', dest: 'wetransfer.com', policy: 'PII exfil via web upload', events: 9, seen: '1 h ago', first: '08:10 IST', overdue: false, sla: '', assigned: null, resolution: '', notes: [],
      factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: 'Aadhaar ×5', points: 12 }, { reason: 'Personal file-transfer destination', points: 6 }],
      timeline: [{ t: '08:10', dot: 'var(--warn)', what: 'Uploaded 1 archive', detail: 'to wetransfer.com', v: 'block' }] },
    { id: 'inc_1c9e55d8', score: 38, status: 'new', user: 'devika.r@acme.in', device: 'IN-LT-0331 · macOS', channel: 'Paste · web.whatsapp.com', channelKind: 'Paste', dest: 'web.whatsapp.com', policy: 'PAN numbers outside finance', events: 2, seen: '2 h ago', first: '07:31 IST', overdue: false, sla: '', assigned: null, resolution: '', notes: [],
      factors: [{ reason: 'Policy severity: medium', points: 25 }, { reason: 'PAN ×2', points: 8 }, { reason: 'Personal messaging destination', points: 5 }],
      timeline: [{ t: '07:31', dot: 'var(--warn)', what: 'Pasted 2 PAN numbers', detail: 'into web.whatsapp.com', v: 'warn' }] },
    { id: 'inc_e04d7b21', score: 34, status: 'investigating', user: 'ops-kiosk-03', device: 'ops-kiosk-03 · Win 10 LTSC', channel: 'Cloud sync · OneDrive personal', channelKind: 'Cloud sync', dest: 'OneDrive (personal)', policy: 'Personal cloud sync', events: 5, seen: '2 h ago', first: 'Yesterday 22:05', overdue: true, sla: 'due 1 h ago', assigned: 'samiran@acme.in', resolution: '', notes: [],
      factors: [{ reason: 'Policy severity: medium', points: 25 }, { reason: 'Personal cloud destination', points: 6 }, { reason: 'Outside working hours', points: 3 }],
      timeline: [{ t: '22:05', dot: 'var(--warn)', what: 'Synced 5 files', detail: 'OneDrive personal folder', v: 'warn' }] },
    { id: 'inc_9a3c1f00', score: 29, status: 'new', user: 'kiran.b@acme.in', device: 'IN-LT-0044 · Win 11', channel: 'Email · gmail.com', channelKind: 'Email', dest: 'gmail.com', policy: 'Attachments to personal mail', events: 1, seen: '3 h ago', first: '06:48 IST', overdue: false, sla: '', assigned: null, resolution: '', notes: [],
      factors: [{ reason: 'Policy severity: low', points: 15 }, { reason: 'Email ×1 attachment', points: 8 }, { reason: 'Personal mail destination', points: 6 }],
      timeline: [{ t: '06:48', dot: 'var(--good)', what: 'Attached 1 file', detail: 'to a gmail.com draft', v: 'log' }] },
    { id: 'inc_5f0be9d2', score: 17, status: 'resolved', user: 'rahul.k@acme.in', device: 'IN-LT-0128 · Win 11', channel: 'Print · HP LaserJet 4th floor', channelKind: 'Print', dest: 'HP LaserJet 4th floor', policy: 'Print of labelled documents', events: 1, seen: '3 h ago', first: 'Yesterday 15:12', overdue: false, sla: '', assigned: 'samiran@acme.in', resolution: 'false positive · samiran@acme.in', notes: [{ by: 'samiran@acme.in', when: '2 h ago', body: 'Approved print run for the audit binder.' }],
      factors: [{ reason: 'Policy severity: low', points: 15 }, { reason: 'Label: CONFIDENTIAL', points: 2 }],
      timeline: [{ t: '15:12', dot: 'var(--good)', what: 'Printed 1 document', detail: '14 pages', v: 'log' }] },
    { id: 'inc_2ab77c19', score: 12, status: 'resolved', user: 'maya.t@acme.in', device: 'IN-LT-0271 · Ubuntu', channel: 'Clipboard · local', channelKind: 'Clipboard', dest: 'local', policy: 'Large clipboard of identifiers', events: 1, seen: '5 h ago', first: 'Yesterday 11:00', overdue: false, sla: '', assigned: 'arjun.m@acme.in', resolution: 'accepted risk · arjun.m@acme.in', notes: [],
      factors: [{ reason: 'Policy severity: low', points: 12 }],
      timeline: [{ t: '11:00', dot: 'var(--good)', what: 'Copied 40 rows', detail: 'within the CRM', v: 'log' }] },
  ]
}"""

INC_VALS = """
const me = 'samiran@acme.in';
const inc = s.incidents;
const n = { new: inc.filter(i => i.status === 'new').length, investigating: inc.filter(i => i.status === 'investigating').length, resolved: inc.filter(i => i.status === 'resolved').length, all: inc.length };
const isWeb = (i) => /Web upload|Paste/.test(i.channel);
const isAi = (i) => /AI prompt/.test(i.channel);
let list = inc.filter(i => s.tab === 'all' ? true : s.tab === 'new' ? i.status === 'new' : i.status === s.tab);
if (s.fWeb || s.fAi) list = list.filter(i => (s.fWeb && isWeb(i)) || (s.fAi && isAi(i)));
if (s.fHigh) list = list.filter(i => i.score >= 60);
if (s.fOverdue) list = list.filter(i => i.overdue);
const selObj = inc.find(i => i.id === s.selId);
const idx = list.findIndex(i => i.id === s.selId);
const nextId = (from) => { const rest = list.slice(from + 1).concat(list.slice(0, Math.max(0, from))); const n = rest.find(i => i.status !== 'resolved' && i.id !== s.selId); return n ? n.id : null; };
// After a closing action the panel moves on to the next open incident in the list, so a queue is worked without a click back to the table.
const updSel = (patch) => set({ incidents: inc.map(i => i.id === s.selId ? Object.assign({}, i, patch) : i), resolveOpen: false, selId: patch.status === 'resolved' ? (nextId(idx) || s.selId) : s.selId, evidence: false, ticket: false, draft: '' });
const bulk = (patch) => set({ incidents: inc.map(i => s.checked.includes(i.id) ? Object.assign({}, i, patch) : i), checked: [] });
const rows = list.map(i => ({
  id: i.id, risk: RISK(i.score), st: STATUS(i.status), user: i.user, channel: i.channel, policy: i.policy, events: i.events, seen: i.seen,
  overdue: i.overdue && i.status !== 'resolved', sla: i.sla, hasRes: !!i.resolution, resolution: i.resolution,
  sel: i.id === s.selId, openLabel: i.id === s.selId ? 'Open' : 'View', pick: () => set({ selId: i.id, resolveOpen: false, evidence: false, ticket: false, draft: '' }),
  checked: s.checked.includes(i.id), check: () => set({ checked: s.checked.includes(i.id) ? s.checked.filter(x => x !== i.id) : s.checked.concat([i.id]) }),
}));
const sel = selObj ? {
  id: selObj.id, score: selObj.score, risk: RISK(selObj.score), band: RISKBAND(selObj.score), st: STATUS(selObj.status),
  user: selObj.user, device: selObj.device, channelKind: selObj.channelKind, dest: selObj.dest, policy: selObj.policy, events: selObj.events, first: selObj.first,
  factors: selObj.factors, timeline: selObj.timeline.map(e => Object.assign({}, e, { verdict: VERDICT(e.v, false) })),
  notes: selObj.notes, noteCount: selObj.notes.length, noNotes: selObj.notes.length === 0,
  assignedText: selObj.assigned ? 'Assigned to ' + selObj.assigned : 'Unassigned', mine: selObj.assigned === me, notMine: selObj.assigned !== me, assignLabel: selObj.assigned ? 'Take over' : 'Assign to me',
  canInvestigate: selObj.status === 'new', isInvestigating: selObj.status === 'investigating', isResolved: selObj.status === 'resolved',
} : null;
return {
  n, rows, shown: rows.length + ' of ' + inc.length, empty: rows.length === 0,
  tabNew: s.tab === 'new', tabInv: s.tab === 'investigating', tabRes: s.tab === 'resolved', tabAll: s.tab === 'all',
  goNew: () => set({ tab: 'new' }), goInv: () => set({ tab: 'investigating' }), goRes: () => set({ tab: 'resolved' }), goAll: () => set({ tab: 'all' }),
  fWeb: s.fWeb, fAi: s.fAi, fHigh: s.fHigh, fOverdue: s.fOverdue,
  toggleWeb: () => set({ fWeb: !s.fWeb }), toggleAi: () => set({ fAi: !s.fAi }), toggleHigh: () => set({ fHigh: !s.fHigh }), toggleOverdue: () => set({ fOverdue: !s.fOverdue }),
  anyFilter: s.fWeb || s.fAi || s.fHigh || s.fOverdue, clearFilters: () => set({ fWeb: false, fAi: false, fHigh: false, fOverdue: false }),
  refresh: () => set({ tick: s.tick + 1 }),
  hasSel: !!sel, sel: sel || {}, panelW: sel ? '440px' : '0px', closePanel: () => set({ selId: null }),
  pos: idx >= 0 ? idx + 1 : '–', shownCount: list.length, noPrev: idx <= 0, noNext: idx < 0 || idx >= list.length - 1,
  prev: () => { if (idx > 0) set({ selId: list[idx - 1].id, resolveOpen: false, evidence: false, ticket: false, draft: '' }); }, next: () => { if (idx >= 0 && idx < list.length - 1) set({ selId: list[idx + 1].id, resolveOpen: false, evidence: false, ticket: false, draft: '' }); },
  stop: (e) => e.stopPropagation(), hasChecked: s.checked.length > 0, checkedCount: s.checked.length, allChecked: list.length > 0 && list.every(i => s.checked.includes(i.id)),
  toggleAll: () => set({ checked: list.every(i => s.checked.includes(i.id)) ? [] : list.map(i => i.id) }), clearChecked: () => set({ checked: [] }),
  bulkFP: () => bulk({ status: 'resolved', resolution: 'false positive · ' + me }), bulkAR: () => bulk({ status: 'resolved', resolution: 'accepted risk · ' + me }), bulkInv: () => bulk({ status: 'investigating', assigned: me }),
  updatedAgo: s.tick ? 'just now' : '2 min ago',
  assignMe: () => updSel({ assigned: me }), release: () => updSel({ assigned: null }),
  investigate: () => updSel({ status: 'investigating', assigned: selObj.assigned || me }), reopen: () => updSel({ status: 'investigating', resolution: '' }),
  dismiss: () => updSel({ status: 'resolved', resolution: 'dismissed · ' + me }),
  openResolve: () => set({ resolveOpen: true }), resolveOpen: s.resolveOpen, resolveClosed: !s.resolveOpen,
  resTP: () => updSel({ status: 'resolved', resolution: 'true positive · ' + me }), resFP: () => updSel({ status: 'resolved', resolution: 'false positive · ' + me }), resAR: () => updSel({ status: 'resolved', resolution: 'accepted risk · ' + me }),
  draft: s.draft, setDraft: (e) => set({ draft: e.target.value }), draftEmpty: s.draft.trim().length === 0,
  addNote: () => { if (!s.draft.trim() || !selObj) return; updSel({ notes: selObj.notes.concat([{ by: me, when: 'just now', body: s.draft.trim() }]) }); set({ draft: '' }); },
  evidenceHidden: !s.evidence, evidenceShown: s.evidence, showEvidence: () => set({ evidence: true }),
  ticketSent: s.ticket, ticketLabel: s.ticket ? 'Ticket created' : 'Create ticket', sendTicket: () => set({ ticket: true }),
};
"""

# ============================================================== 04 Fleet
DEV_BODY = content(page_head("Devices", "{{subtitle}}", tpl('<span class="muted" style="font-size: 12px">Updated 30 s ago · polls every 30 s</span><button type="button" class="btn" onClick="{{exportCsv}}">%s {{exportLabel}}</button><a href="Enrollment.dc.html" class="btn btn-primary" style="background: {{accent}}">%s Enrol device</a>', icon("download", I14), icon("plus", I14))) + tpl("""
<sc-if value="{{showBanner}}" hint-placeholder-val="{{ true }}"><div class="notice" data-tone="warn" style="align-items: center"><span class="dot" style="background: var(--warn)"></span><span style="flex-grow: 1">1 device has not checked in for 60 days. It keeps enforcing the policy it last received. Quarantine is an alert, not an enforcement action.</span><button type="button" class="link" onClick="{{hideBanner}}" style="color: inherit">Dismiss</button></div></sc-if>
<div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px">
  <div class="tile" style="flex-direction: row; align-items: center; gap: 16px">
    <svg role="img" aria-label="131 of 142 devices reporting today" width="56" height="56" viewBox="0 0 56 56"><circle cx="28" cy="28" r="23" fill="none" stroke="var(--track)" stroke-width="6"/><circle cx="28" cy="28" r="23" fill="none" stroke="{{accent}}" stroke-width="6" stroke-linecap="round" stroke-dasharray="133 144" transform="rotate(-90 28 28)"/></svg>
    <div style="display: flex; flex-direction: column; gap: 2px"><span class="v display" style="font-size: 26px">131<span style="font-size: 14px; color: var(--text-3)">/142</span></span><span class="n">reported today</span></div>
  </div>
  <div class="tile" style="justify-content: center"><span class="l">Mode</span><div style="display: flex; gap: 6px">%s%s</div><span class="n">enforcement lands with the kernel filter</span></div>
  <div class="tile" data-attn="warn" style="justify-content: center"><span class="l">Delivery pressure</span><span class="v display" style="font-size: 26px">3 devices</span><span class="n">spool above 60 % · 1 discarding telemetry</span></div>
  <div class="tile" style="justify-content: center"><span class="l">Agent versions</span><div class="mono" style="display: flex; gap: 10px; font-size: 12.5px"><span>0.9.3 <span class="muted">· 128</span></span><span>0.9.2 <span class="muted">· 11</span></span><span>0.9.1 <span class="muted">· 3</span></span></div><span class="n">reproducible builds, provenance attached</span></div>
</div>
<div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
  <label for="dq" style="display: flex; align-items: center; gap: 10px; width: 300px; height: 34px; padding: 0 12px; border-radius: 9px; background: var(--surface); border: 1px solid var(--border-strong); color: var(--muted); font-size: 13px">%s<input id="dq" type="search" placeholder="Filter by hostname or OS" value="{{q}}" onChange="{{setQ}}" style="flex-grow: 1; border: 0; outline: 0; background: transparent; font-size: 13px; min-width: 0"></label>
  <button type="button" class="chip" aria-pressed="{{osOn}}" onClick="{{cycleOs}}">OS · {{osLabel}}</button>
  <button type="button" class="chip" aria-pressed="{{ringOn}}" onClick="{{cycleRing}}">Ring · {{ringLabel}}</button>
  <button type="button" class="chip" aria-pressed="{{activeOnly}}" onClick="{{toggleActive}}">Active only</button>
  <button type="button" class="chip" aria-pressed="{{unhealthyOnly}}" onClick="{{toggleUnhealthy}}">Needs attention</button>
  <button type="button" class="chip" aria-pressed="{{allCols}}" onClick="{{toggleCols}}" title="Agent version and bundle">All columns</button>
  <sc-if value="{{hasSelection}}" hint-placeholder-val="{{ false }}"><span aria-hidden="true" style="width: 1px; height: 22px; background: var(--border-strong)"></span><span style="font-size: 12.5px; font-weight: 600">{{selCount}} selected</span><button type="button" class="btn btn-sm" onClick="{{pinSelected}}">Make pilot machines</button><button type="button" class="btn btn-sm" onClick="{{clearSel}}">Clear</button></sc-if>
  <span class="muted" style="margin-left: auto; font-size: 12.5px">Showing {{shown}} of 142</span>
</div>
<div class="card card-flush" style="flex-grow: 1; overflow: auto">
  <table data-compact="{{compact}}">
    <thead><tr><th>Hostname</th><th>OS</th><th class="col-opt">Agent</th><th>Mode</th><th>Web channel</th><th>Delivery</th><th class="num col-opt">Bundle</th><th>Ring</th><th>Last seen</th><th></th></tr></thead>
    <tbody>
      <sc-for list="{{rows}}" as="d" hint-placeholder-count="8">
        <tr aria-selected="{{d.sel}}">
          <td><label style="display: inline-flex; align-items: center; gap: 12px"><input type="checkbox" checked="{{d.sel}}" onChange="{{d.toggle}}" aria-label="Select {{d.host}}" style="width: 15px; height: 15px; margin: 0; accent-color: var(--accent)"><span style="display: flex; flex-direction: column"><span class="mono" style="font-size: 12.5px">{{d.host}}</span><sc-if value="{{d.flagged}}" hint-placeholder-val="{{ false }}"><span style="font-size: 11px; color: {{d.flagColor}}">{{d.flag}}</span></sc-if></span></label></td>
          <td class="muted">{{d.os}}</td>
          <td class="mono muted col-opt" style="font-size: 12.5px">{{d.agent}}</td>
          <td>%s</td>
          <td><span style="display: inline-flex; align-items: center; gap: 7px; color: {{d.web.text}}"><span class="dot" style="background: {{d.web.dot}}"></span>{{d.web.label}}</span></td>
          <td><span style="display: inline-flex; align-items: center; gap: 7px; color: {{d.deliv.text}}"><span class="dot" style="background: {{d.deliv.dot}}"></span>{{d.deliv.label}}</span></td>
          <td class="mono num col-opt" style="font-size: 12.5px">{{d.bundle}}</td>
          <td class="muted">{{d.ring}}</td>
          <td class="muted">{{d.seen}}</td>
          <td class="num"><button type="button" class="btn btn-sm btn-icon" aria-label="Actions for {{d.host}}" aria-expanded="{{d.menuOpen}}" onClick="{{d.openMenu}}">%s</button></td>
        </tr>
        <sc-if value="{{d.menuOpen}}" hint-placeholder-val="{{ false }}">
        <tr><td colspan="10" style="background: var(--wash); white-space: normal">
          <div style="display: flex; flex-direction: column; gap: 10px">
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
              <span class="eyebrow" style="margin-right: 4px">{{d.host}}</span>
              <button type="button" class="btn btn-sm" onClick="{{d.pin}}">{{d.pinLabel}}</button>
              <button type="button" class="btn btn-sm" onClick="{{d.query}}">Query device info</button>
              <button type="button" class="btn btn-sm" onClick="{{d.askRevoke}}">Revoke certificates…</button>
              <button type="button" class="btn btn-sm btn-danger" onClick="{{d.askRetire}}">Retire…</button>
              <button type="button" class="btn btn-sm btn-icon" style="margin-left: auto" aria-label="Close" onClick="{{d.closeMenu}}">%s</button>
            </div>
            <sc-if value="{{d.confirming}}" hint-placeholder-val="{{ false }}">
              <div class="notice" data-tone="crit" style="flex-direction: column; gap: 8px">
                <span><strong>{{d.confirmTitle}}</strong> {{d.confirmText}}</span>
                <div style="display: flex; gap: 8px; align-items: center"><input class="input" type="text" placeholder="Why? (required, written to the audit log)" value="{{reason}}" onChange="{{setReason}}" style="max-width: 420px; height: 34px"><button type="button" class="btn btn-sm btn-danger" onClick="{{d.confirm}}" disabled="{{reasonEmpty}}">{{d.confirmLabel}}</button><button type="button" class="btn btn-sm" onClick="{{d.cancel}}">Cancel</button></div>
              </div>
            </sc-if>
            <sc-if value="{{d.queried}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good" style="flex-direction: column; gap: 4px"><span><strong>device_info</strong> answered in 1.2 s</span><span class="mono" style="font-size: 11.5px">{ "hostname": "{{d.host}}", "uptime_h": 41, "logged_in": "{{d.user}}", "disk_free_gb": 118, "shim": "not loaded" }</span></div></sc-if>
            <sc-if value="{{d.done}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good">{{d.doneText}}</div></sc-if>
          </div>
        </td></tr>
        </sc-if>
      </sc-for>
    </tbody>
  </table>
  <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 48px; text-align: center; color: var(--text-3); font-size: 13.5px">No devices match. Clear a filter.</div></sc-if>
</div>
<div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px">
  <div class="card" style="gap: 10px"><div style="display: flex; align-items: baseline; justify-content: space-between"><span style="font-size: 13px; font-weight: 700">Canary ring · 1 %</span><span class="mono muted" style="font-size: 12px">{{pinnedCount}} devices</span></div><div class="bar" role="img" aria-label="Canary ring complete"><span style="width: 100%; background: var(--r4)"></span></div><span class="n muted" style="font-size: 12px">v41 complete · no regressions in 48 h · filled by hand from this page</span></div>
  <div class="card" style="gap: 10px"><div style="display: flex; align-items: baseline; justify-content: space-between"><span style="font-size: 13px; font-weight: 700">Early ring · 10 %</span><span class="mono muted" style="font-size: 12px">35 devices</span></div><div class="bar" role="img" aria-label="Early ring complete"><span style="width: 100%; background: var(--r3)"></span></div><span class="n muted" style="font-size: 12px">v41 complete · promoted 6 h after canary</span></div>
  <div class="card" style="gap: 10px"><div style="display: flex; align-items: baseline; justify-content: space-between"><span style="font-size: 13px; font-weight: 700">Broad ring · 50 %</span><span class="mono muted" style="font-size: 12px">100 devices</span></div><div class="bar" role="img" aria-label="Broad ring 97 percent"><span style="width: 97%; background: var(--r2)"></span></div><span class="n muted" style="font-size: 12px">97 of 100 on v41 · 3 offline, pick up on next poll</span></div>
</div>
""", pill_static("warn", "Monitor · 142"), pill_static("good", "Enforce · 0"), icon("search", 'width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"'), pill("d.mode"), icon("dots", I14), icon("x", I14)), gap=16)

DEV_STATE = """{
  q: '', os: 0, ring: 0, activeOnly: true, unhealthy: false, banner: true, allCols: false, sel: [], menu: null, confirm: null, reason: '', queried: null, done: null, exported: false,
  devices: [
    { id: 'd1', host: 'IN-LT-0417', user: 'priya.n', os: 'Windows 11 23H2', osKey: 'win', agent: '0.9.3', mode: 'monitor', ext: 'attached', spool: 0, lost: 0, bundle: 'v41', ring: 'Broad', pinned: false, seen: '2 min ago', active: true, quarantined: false },
    { id: 'd2', host: 'IN-LT-0092', user: 'arjun.m', os: 'Windows 11 23H2', osKey: 'win', agent: '0.9.3', mode: 'monitor', ext: 'attached', spool: 0, lost: 0, bundle: 'v41', ring: 'Broad', pinned: false, seen: '5 min ago', active: true, quarantined: false },
    { id: 'd3', host: 'IN-DT-0210', user: 'finance-share', os: 'Windows 10 22H2', osKey: 'win', agent: '0.9.2', mode: 'monitor', ext: 'none', spool: 71, lost: 0, bundle: 'v40', ring: 'Early', pinned: false, seen: '41 min ago', active: true, quarantined: false },
    { id: 'd4', host: 'IN-LT-0331', user: 'devika.r', os: 'macOS 15.1', osKey: 'mac', agent: '0.9.3', mode: 'monitor', ext: 'attached', spool: 0, lost: 0, bundle: 'v41', ring: 'Broad', pinned: false, seen: '1 h ago', active: true, quarantined: false },
    { id: 'd5', host: 'IN-LT-0128', user: 'rahul.k', os: 'Windows 11 24H2', osKey: 'win', agent: '0.9.3', mode: 'monitor', ext: 'attached', spool: 0, lost: 0, bundle: 'v41', ring: 'Canary', pinned: true, seen: '1 h ago', active: true, quarantined: false },
    { id: 'd6', host: 'ops-kiosk-03', user: 'kiosk', os: 'Windows 10 LTSC', osKey: 'win', agent: '0.9.1', mode: 'monitor', ext: 'none', spool: 100, lost: 2140, bundle: 'v38', ring: 'Broad', pinned: false, seen: '3 d ago', active: true, quarantined: false },
    { id: 'd7', host: 'IN-LT-0509', user: 'neha.s', os: 'Windows 11 23H2', osKey: 'win', agent: '0.9.3', mode: 'monitor', ext: 'attached', spool: 0, lost: 0, bundle: 'v41', ring: 'Broad', pinned: false, seen: '2 h ago', active: true, quarantined: false },
    { id: 'd8', host: 'IN-LT-0044', user: 'kiran.b', os: 'Windows 11 23H2', osKey: 'win', agent: '0.9.3', mode: 'monitor', ext: 'stale', spool: 0, lost: 0, bundle: 'v41', ring: 'Broad', pinned: false, seen: '6 h ago', active: true, quarantined: false },
    { id: 'd9', host: 'IN-LT-0271', user: 'maya.t', os: 'Ubuntu 24.04', osKey: 'linux', agent: '0.9.3', mode: 'monitor', ext: 'attached', spool: 0, lost: 0, bundle: 'v41', ring: 'Early', pinned: false, seen: '9 h ago', active: true, quarantined: false },
    { id: 'd10', host: 'IN-LT-0007', user: 'old-intern', os: 'Windows 10 22H2', osKey: 'win', agent: '0.8.9', mode: 'monitor', ext: 'none', spool: 0, lost: 0, bundle: 'v29', ring: 'Broad', pinned: false, seen: '61 d ago', active: true, quarantined: true },
    { id: 'd11', host: 'IN-LT-0002', user: '—', os: 'Windows 10 21H2', osKey: 'win', agent: '0.8.4', mode: 'monitor', ext: 'none', spool: 0, lost: 0, bundle: '—', ring: 'Broad', pinned: false, seen: '120 d ago', active: false, quarantined: false, retired: 'retired 90 d ago · returned to leasing · samiran@acme.in' },
  ]
}"""

DEV_VALS = """
const OS = [['all', () => true], ['Windows', d => d.osKey === 'win'], ['macOS', d => d.osKey === 'mac'], ['Linux', d => d.osKey === 'linux']];
const RINGS = [['all', () => true], ['Canary', d => d.ring === 'Canary'], ['Early', d => d.ring === 'Early'], ['Broad', d => d.ring === 'Broad']];
const q = s.q.trim().toLowerCase();
const unhealthy = (d) => d.ext !== 'attached' || d.spool > 60 || d.lost > 0 || d.quarantined;
let list = s.devices.filter(d => (!q || d.host.toLowerCase().includes(q) || d.os.toLowerCase().includes(q)) && OS[s.os][1](d) && RINGS[s.ring][1](d) && (!s.activeOnly || d.active) && (!s.unhealthy || unhealthy(d)));
const upd = (id, patch) => set({ devices: s.devices.map(d => d.id === id ? Object.assign({}, d, patch) : d) });
const rows = list.map(d => {
  const web = d.ext === 'attached' ? HEALTH('good', 'Chrome · attached') : d.ext === 'stale' ? HEALTH('warn', 'Chrome · stale') : HEALTH('neutral', 'no browser host');
  const deliv = d.lost > 0 ? HEALTH('crit', d.lost.toLocaleString() + ' lost · spool overflowed') : d.spool > 60 ? HEALTH('warn', 'spool ' + d.spool + ' %') : HEALTH('good', 'delivered');
  const menuOpen = s.menu === d.id;
  const confirming = menuOpen && !!s.confirm;
  const retireC = s.confirm === 'retire';
  return {
    id: d.id, host: d.host, user: d.user, os: d.os, agent: d.agent, mode: MODE(d.mode, false), web, deliv, bundle: d.bundle, ring: d.ring + (d.pinned ? ' · pinned' : ''), seen: d.seen,
    flagged: d.quarantined || !!d.retired, flag: d.retired ? d.retired : 'quarantined · no contact for 60 days', flagColor: d.retired ? 'var(--text-3)' : 'var(--warn-text)',
    sel: s.sel.includes(d.id), toggle: () => set({ sel: s.sel.includes(d.id) ? s.sel.filter(x => x !== d.id) : s.sel.concat([d.id]) }),
    menuOpen, openMenu: () => set({ menu: menuOpen ? null : d.id, confirm: null, reason: '', queried: null, done: null }), closeMenu: () => set({ menu: null, confirm: null, queried: null, done: null }),
    pin: () => { upd(d.id, { pinned: !d.pinned, ring: d.pinned ? 'Broad' : 'Canary' }); set({ done: d.id + ':pin' }); }, pinLabel: d.pinned ? 'Remove from pilot' : 'Make a pilot machine',
    query: () => set({ queried: d.id, done: null }), queried: s.queried === d.id,
    askRevoke: () => set({ confirm: 'revoke', reason: '', done: null, queried: null }), askRetire: () => set({ confirm: 'retire', reason: '', done: null, queried: null }),
    confirming, confirmTitle: retireC ? 'Retire ' + d.host + '?' : 'Revoke certificates for ' + d.host + '?',
    confirmText: retireC ? 'It holds 2 live certificates; both are revoked and its seat is freed. The device stops reporting until re-enrolled.' : 'The agent re-enrols with the same machine id and keeps its history. It cannot report until then.',
    confirmLabel: retireC ? 'Retire' : 'Revoke', confirm: () => { if (!s.reason.trim()) return; if (retireC) upd(d.id, { active: false, retired: 'retired just now · ' + s.reason.trim() + ' · samiran@acme.in' }); set({ confirm: null, done: d.id + ':' + s.confirm, reason: '' }); }, cancel: () => set({ confirm: null, reason: '' }),
    done: s.done !== null && s.done.startsWith(d.id + ':'), doneText: s.done === d.id + ':retire' ? d.host + ' retired. 2 certificates revoked.' : s.done === d.id + ':revoke' ? d.host + ': 2 certificates revoked. It re-enrols on its next attempt.' : d.host + (d.pinned ? ' pinned to the canary ring. Pinning survives a reinstall.' : ' returned to its derived ring.'),
  };
});
const active = s.devices.filter(d => d.active).length;
return {
  subtitle: active + ' enrolled · ' + s.devices.filter(d => d.quarantined).length + ' quarantined · ' + s.devices.filter(d => !d.active).length + ' retired · every device holds a per-tenant certificate',
  showBanner: s.banner, hideBanner: () => set({ banner: false }),
  q: s.q, setQ: (e) => set({ q: e.target.value }),
  osOn: s.os !== 0, osLabel: OS[s.os][0], cycleOs: () => set({ os: (s.os + 1) % OS.length }),
  ringOn: s.ring !== 0, ringLabel: RINGS[s.ring][0], cycleRing: () => set({ ring: (s.ring + 1) % RINGS.length }),
  activeOnly: s.activeOnly, toggleActive: () => set({ activeOnly: !s.activeOnly }), unhealthyOnly: s.unhealthy, toggleUnhealthy: () => set({ unhealthy: !s.unhealthy }),
  allCols: s.allCols, compact: !s.allCols, toggleCols: () => set({ allCols: !s.allCols }),
  hasSelection: s.sel.length > 0, selCount: s.sel.length, clearSel: () => set({ sel: [] }), pinSelected: () => set({ devices: s.devices.map(d => s.sel.includes(d.id) ? Object.assign({}, d, { pinned: true, ring: 'Canary' }) : d), sel: [] }),
  rows, shown: rows.length, empty: rows.length === 0,
  reason: s.reason, setReason: (e) => set({ reason: e.target.value }), reasonEmpty: s.reason.trim().length === 0,
  pinnedCount: s.devices.filter(d => d.pinned).length + 6,
  exportCsv: () => set({ exported: true }), exportLabel: s.exported ? 'Exported devices.csv' : 'Export CSV',
};
"""


def build():
    board("Main.dc.html", "Sign in to Dataspace DLP", None, 900, LOGIN_BODY, LOGIN_STATE, LOGIN_VALS, "", "dark", cols="grid-template-columns: 760px minmax(0, 1fr);")
    board("MainLight.dc.html", "Sign in to Dataspace DLP", None, 900, LOGIN_BODY, LOGIN_STATE, LOGIN_VALS, "", "light", cols="grid-template-columns: 760px minmax(0, 1fr);")
    both("Dashboard", "Overview dashboard", "Overview", 1120, DASH_BODY, DASH_STATE, DASH_VALS)
    both("Incidents", "Incidents and triage", "Incidents", 960, INC_BODY, INC_STATE, INC_VALS)
    both("Devices", "Fleet devices", "Devices", 1040, DEV_BODY, DEV_STATE, DEV_VALS)
