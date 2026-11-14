from common import *

SKELETON_CSS = """
@keyframes shimmer{0%{opacity:.55}50%{opacity:1}100%{opacity:.55}}
.sk{display:block;border-radius:6px;background:var(--raised);animation:shimmer 1.4s ease-in-out infinite}
.sk-row{display:grid;grid-template-columns:120px 1fr 1fr 80px;gap:16px;padding:12px 16px;border-bottom:1px solid var(--track)}
.phone-tabs a{display:flex;flex-direction:column;align-items:center;gap:4px;flex:1;padding:10px 0 8px;font-size:10.5px;font-weight:600;color:var(--text-3)}
.phone-tabs a[aria-current="page"]{color:var(--accent-text)}
.phone-tabs a[aria-current="page"] svg{color:var(--accent)}
.rail-nav a{display:flex;align-items:center;justify-content:center;width:44px;height:44px;border-radius:10px;color:var(--text-3)}
.rail-nav a:hover{background:var(--hover);color:var(--text)}
.rail-nav a[aria-current="page"]{background:var(--accent-soft);color:var(--accent-text)}
.step{display:grid;grid-template-columns:28px minmax(0,1fr);gap:12px;align-items:start;padding:10px 12px;border-radius:10px;text-align:left;border:0;background:transparent;color:var(--text);font:inherit;cursor:pointer}
.step[aria-current="step"]{background:var(--accent-soft)}
.step:disabled{cursor:default;opacity:.7}
.step-n{width:28px;height:28px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;background:var(--raised);color:var(--text-2)}
.step-n[data-done="true"]{background:var(--good);color:#fff}
.step[aria-current="step"] .step-n{background:var(--accent);color:var(--on-accent)}
"""

# ============================================================== 22 States and edge cases
STATES_BODY = tpl("""
<div style="box-sizing: border-box; padding: 40px 48px; display: flex; flex-direction: column; gap: 22px; overflow: hidden">
  <div style="display: flex; align-items: flex-end; justify-content: space-between; gap: 24px">
    <div style="display: flex; flex-direction: column; gap: 6px"><h1 class="h1 display" style="font-size: 34px">States and edge cases</h1><p class="sub">What every screen looks like when data is missing, slow, wrong, or not yours to see. Copy is the console's own.</p></div>
    <div style="display: flex; gap: 8px; align-items: center"><span class="mono muted" style="font-size: 12px">{{theme}}</span><button type="button" class="btn btn-sm" onClick="{{toggleTheme}}">{{themeLabel}}</button></div>
  </div>
  <div role="tablist" aria-label="State" class="seg" style="align-self: flex-start">
    <sc-for list="{{tabs}}" as="t" hint-placeholder-count="6"><button type="button" role="tab" aria-selected="{{t.on}}" onClick="{{t.pick}}">{{t.label}}</button></sc-for>
  </div>

  <sc-if value="{{isLoading}}" hint-placeholder-val="{{ true }}">
  <div style="display: grid; grid-template-columns: 1.4fr 1fr; gap: 20px">
    <section class="card card-flush">
      <div style="padding: 14px 16px 10px; display: flex; justify-content: space-between; align-items: baseline"><h2 class="h2">Table, first load</h2><span class="muted" style="font-size: 12px">skeleton rows in the real column widths, never a spinner alone</span></div>
      <div class="sk-row"><span class="sk" style="height: 20px; width: 90px; border-radius: 999px"></span><span class="sk" style="height: 14px; width: 70%"></span><span class="sk" style="height: 14px; width: 55%"></span><span class="sk" style="height: 14px; width: 48px; justify-self: end"></span></div>
      <div class="sk-row"><span class="sk" style="height: 20px; width: 110px; border-radius: 999px"></span><span class="sk" style="height: 14px; width: 60%"></span><span class="sk" style="height: 14px; width: 70%"></span><span class="sk" style="height: 14px; width: 48px; justify-self: end"></span></div>
      <div class="sk-row"><span class="sk" style="height: 20px; width: 80px; border-radius: 999px"></span><span class="sk" style="height: 14px; width: 80%"></span><span class="sk" style="height: 14px; width: 40%"></span><span class="sk" style="height: 14px; width: 48px; justify-self: end"></span></div>
      <div class="sk-row" style="border-bottom: 0"><span class="sk" style="height: 20px; width: 100px; border-radius: 999px"></span><span class="sk" style="height: 14px; width: 50%"></span><span class="sk" style="height: 14px; width: 65%"></span><span class="sk" style="height: 14px; width: 48px; justify-self: end"></span></div>
    </section>
    <div style="display: flex; flex-direction: column; gap: 14px">
      <section class="card" style="gap: 10px"><h2 class="h2">Tiles, first load</h2><div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px"><div class="tile" style="background: var(--wash)"><span class="sk" style="height: 12px; width: 90px"></span><span class="sk" style="height: 30px; width: 60px; margin-top: 4px"></span><span class="sk" style="height: 11px; width: 120px"></span></div><div class="tile" style="background: var(--wash)"><span class="sk" style="height: 12px; width: 70px"></span><span class="sk" style="height: 30px; width: 80px; margin-top: 4px"></span><span class="sk" style="height: 11px; width: 100px"></span></div></div></section>
      <section class="card" style="gap: 10px"><h2 class="h2">Busy controls</h2><div style="display: flex; gap: 8px; flex-wrap: wrap"><button type="button" class="btn btn-primary" style="background: {{accent}}" disabled>Saving…</button><button type="button" class="btn" disabled>Simulating…</button><button type="button" class="btn btn-danger" disabled>Retiring…</button></div><span class="muted" style="font-size: 12px">The label changes to the verb in progress; the button stays where it was and cannot be pressed twice.</span></section>
      <section class="card" style="gap: 10px"><h2 class="h2">Refreshing in place</h2><div style="display: flex; align-items: center; gap: 10px; font-size: 13px"><span class="dot" style="background: var(--accent)"></span>Refreshing… <span class="muted">the table keeps its rows until the new ones arrive</span></div><span class="muted" style="font-size: 12px">Dashboard, Devices, Approvals and Rollout poll while the tab is visible. A poll never blanks the page.</span></section>
    </div>
  </div>
  </sc-if>

  <sc-if value="{{isEmpty}}" hint-placeholder-val="{{ false }}">
  <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px">
    <section class="card card-flush"><div style="padding: 12px 16px 6px"><h2 class="eyebrow">Incidents · quiet fleet</h2></div><div style="padding: 36px 24px; text-align: center; color: var(--text-3); font-size: 13.5px; white-space: normal">Nothing open. Either the fleet is quiet or nothing is being detected. Check that a bundle is published.</div></section>
    <section class="card card-flush"><div style="padding: 12px 16px 6px"><h2 class="eyebrow">Devices · before the first enrolment</h2></div><div style="padding: 36px 24px; text-align: center; color: var(--text-3); font-size: 13.5px; white-space: normal">No devices yet. Create an enrollment token to add one.<div style="margin-top: 12px"><a href="Enrollment.dc.html" class="btn btn-sm btn-primary" style="background: {{accent}}">Create a token</a></div></div></section>
    <section class="card card-flush"><div style="padding: 12px 16px 6px"><h2 class="eyebrow">Events · filtered vs truly empty</h2></div><div style="padding: 18px 24px 10px; text-align: center; color: var(--text-3); font-size: 13px; white-space: normal">No events match these filters. Widen the time window or <button type="button" class="link">clear a filter</button>.</div><div style="margin: 0 16px; border-top: 1px dashed var(--border-strong)"></div><div style="padding: 10px 24px 18px; text-align: center; color: var(--text-3); font-size: 13px; white-space: normal">No events yet. Enrol an agent and it will start reporting.</div></section>
    <section class="card card-flush"><div style="padding: 12px 16px 6px"><h2 class="eyebrow">Approvals</h2></div><div style="padding: 36px 24px; text-align: center; color: var(--text-3); font-size: 13.5px">Nothing is waiting on a decision.</div></section>
    <section class="card card-flush"><div style="padding: 12px 16px 6px"><h2 class="eyebrow">Software · reported daily</h2></div><div style="padding: 36px 24px; text-align: center; color: var(--text-3); font-size: 13.5px; white-space: normal">Nothing reported yet. Agents report once a day in the background. The first inventory appears within 24 hours of enrollment.</div></section>
    <section class="card card-flush"><div style="padding: 12px 16px 6px"><h2 class="eyebrow">Datasets</h2></div><div style="padding: 36px 24px; text-align: center; color: var(--text-3); font-size: 13.5px; white-space: normal">No datasets indexed. Policies can still match on detectors; exact matching adds “and it is one of ours”.</div></section>
  </div>
  <span class="muted" style="font-size: 12px">Rule: an empty state says which of two things is true, “nothing happened” or “nothing matches”, and offers the one action that changes it.</span>
  </sc-if>

  <sc-if value="{{isError}}" hint-placeholder-val="{{ false }}">
  <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px">
    <section class="card" style="gap: 12px"><h2 class="h2">Request failed, page keeps its data</h2><div class="notice" data-tone="crit" style="align-items: center"><span style="flex-grow: 1">Could not resolve. The server answered 503; nothing was changed.</span><button type="button" class="btn btn-sm" style="border-color: currentColor; color: inherit" onClick="{{retry}}">{{retryLabel}}</button></div><span class="muted" style="font-size: 12px">The error sits where the action was. The table and panel behind it are untouched.</span></section>
    <section class="card" style="gap: 12px"><h2 class="h2">Field validation</h2><div class="field"><label for="st-org">Organisation</label><input id="st-org" class="input" value="" placeholder="your-organisation" aria-invalid="true" style="border-color: var(--crit)"><span style="font-size: 12px; color: var(--crit-text)">Enter your organisation identifier.</span></div><div class="field"><label for="st-name">Dataset name</label><input id="st-name" class="input mono" value="Customers 2026" aria-invalid="true" style="border-color: var(--crit)"><span style="font-size: 12px; color: var(--crit-text)">Lower-case letters, digits, _ or -, 2 to 63 characters.</span></div></section>
    <section class="card" style="gap: 12px"><h2 class="h2">Session ended elsewhere</h2><div class="notice" data-tone="warn" style="flex-direction: column; gap: 6px; align-items: stretch"><strong>You were signed out.</strong><span>This session was ended from another device, or expired. Nothing you typed was sent.</span><a href="Main.dc.html" class="btn btn-sm" style="align-self: flex-start; border-color: currentColor; color: inherit">Sign in again</a></div><span class="muted" style="font-size: 12px">Any 401 anywhere routes here. The cookie is httpOnly, so the server is the only source of truth about who you are.</span></section>
    <section class="card" style="gap: 12px"><h2 class="h2">Whole page failed</h2><div style="padding: 28px; text-align: center; border-radius: 10px; background: var(--wash); display: flex; flex-direction: column; gap: 8px; align-items: center"><span style="font-size: 14px; font-weight: 600">Could not load devices</span><span class="muted" style="font-size: 12.5px">The control plane did not answer in 10 seconds.</span><button type="button" class="btn btn-sm" onClick="{{retry}}">Try again</button></div><span class="muted" style="font-size: 12px">Only when there is nothing cached to show. The sidebar stays, so the rest of the console is a click away.</span></section>
  </div>
  </sc-if>

  <sc-if value="{{isPerm}}" hint-placeholder-val="{{ false }}">
  <div style="display: flex; align-items: center; gap: 12px"><span class="lbl">Viewing as</span><div role="group" aria-label="Role" class="seg"><sc-for list="{{roles}}" as="r" hint-placeholder-count="4"><button type="button" aria-pressed="{{r.on}}" onClick="{{r.pick}}">{{r.label}}</button></sc-for></div><label style="display: flex; align-items: center; gap: 10px; font-size: 13px; margin-left: 8px">%s Evidence grant</label></div>
  <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px">
    <section class="card" style="gap: 12px">
      <h2 class="h2">Incident actions</h2>
      <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
        <sc-if value="{{canTriage}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-primary" style="background: {{accent}}">Investigate</button><button type="button" class="btn">Resolve…</button><button type="button" class="btn">Dismiss</button><button type="button" class="btn btn-sm">Create ticket</button></sc-if>
        <sc-if value="{{canBreach}}" hint-placeholder-val="{{ true }}"><a href="https://example.invalid/breach" class="btn btn-sm">Breach notification draft</a></sc-if>
        <sc-if value="{{readOnly}}" hint-placeholder-val="{{ false }}"><span class="pill" style="background: var(--neutral-soft); color: var(--neutral-text)">Read only</span><span class="muted" style="font-size: 12.5px">An auditor reads everything and changes nothing.</span></sc-if>
      </div>
      <div style="display: flex; flex-direction: column; gap: 6px"><span class="eyebrow">Evidence on an event</span>
        <sc-if value="{{hasEvidence}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-sm" style="align-self: flex-start">Show evidence</button><span class="muted" style="font-size: 12px">Masked values. The reveal is written to the audit log.</span></sc-if>
        <sc-if value="{{noEvidence}}" hint-placeholder-val="{{ false }}"><span class="muted" style="font-size: 12.5px">Evidence requires a separate grant.</span></sc-if>
      </div>
    </section>
    <section class="card" style="gap: 12px">
      <h2 class="h2">Admin pages</h2>
      <sc-if value="{{isAdminRole}}" hint-placeholder-val="{{ true }}"><div style="display: flex; gap: 8px"><button type="button" class="btn btn-primary" style="background: {{accent}}">New policy</button><button type="button" class="btn">Publish bundle</button><button type="button" class="btn btn-danger">Disable enforcement</button></div><span class="muted" style="font-size: 12px">Owner and admin see every control. Owner outranks admin everywhere.</span></sc-if>
      <sc-if value="{{notAdminRole}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="warn">Editing policies requires an admin role. What is enabled here decides what every endpoint enforces.</div><div class="notice" data-tone="warn">Publishing requires an admin role. It changes what every endpoint in the group enforces.</div></sc-if>
      <div style="display: flex; flex-direction: column; gap: 6px"><span class="eyebrow">Audit log</span>
        <sc-if value="{{canAudit}}" hint-placeholder-val="{{ true }}"><span style="font-size: 12.5px; display: flex; align-items: center; gap: 8px"><span class="dot" style="background: var(--good)"></span>Hash chain verified: 18,442 entries.</span></sc-if>
        <sc-if value="{{noAudit}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="warn">Reading the audit log requires an admin or auditor role.</div></sc-if>
      </div>
      <div style="display: flex; flex-direction: column; gap: 4px"><span class="eyebrow">Sidebar</span><span class="muted" style="font-size: 12.5px">{{sidebarNote}}</span></div>
    </section>
  </div>
  </sc-if>

  <sc-if value="{{isLicence}}" hint-placeholder-val="{{ false }}">
  <div style="display: flex; flex-direction: column; gap: 10px">
    <span class="muted" style="font-size: 12px">One strip above the page, private edition only. Only the worst condition shows. Each one says what stops working and what keeps running.</span>
    <div class="notice" data-tone="crit"><strong>This server's clock is wrong.</strong>&nbsp;It is set earlier than a time already seen. Licence checks are suspended until it is corrected; nothing already deployed is affected.</div>
    <div class="notice" data-tone="crit"><strong>The licence has expired.</strong>&nbsp;New devices can no longer enrol. Everything already deployed keeps running and keeps enforcing the policy it holds.</div>
    <div class="notice" data-tone="crit"><strong>The licence expired on 14 Sep 2026.</strong>&nbsp;New devices stop enrolling on 14 Oct 2026. Nothing already deployed is affected.</div>
    <div class="notice" data-tone="crit"><strong>153 devices on a 150-seat plan.</strong>&nbsp;New machines cannot enrol. Retiring a device you no longer own frees its seat immediately.</div>
    <div class="notice" data-tone="warn"><strong>8 seats left.</strong>&nbsp;142 of 150 in use. Retire devices you no longer own, or ask for more seats before onboarding continues.</div>
    <div class="notice" data-tone="warn"><strong>The licence expires in 21 days.</strong>&nbsp;21 Oct 2026. Renewing before then avoids any interruption to enrolling new devices.</div>
    <div class="notice" data-tone="warn"><strong>This licence has not started yet.</strong>&nbsp;It takes effect on 1 Nov 2026; until then new devices cannot enrol.</div>
  </div>
  </sc-if>

  <sc-if value="{{isFleet}}" hint-placeholder-val="{{ false }}">
  <div style="display: flex; flex-direction: column; gap: 10px">
    <span class="muted" style="font-size: 12px">Fleet banners on the Devices page. Each names the count, the consequence, the hostnames, and the one action that clears it.</span>
    <div class="notice" data-tone="warn" style="flex-direction: column; gap: 4px; align-items: stretch"><strong>3 devices have not checked in for 60 days.</strong><span>They keep enforcing the policy they last received. Quarantine is an alert, not an enforcement action.</span><span class="mono" style="font-size: 11.5px; opacity: .85">IN-LT-0007 · IN-LT-0019 · ops-kiosk-03</span></div>
    <div class="notice" data-tone="crit" style="flex-direction: column; gap: 4px; align-items: stretch"><strong>2 of 12 devices set to enforce cannot block.</strong><span>They report no kernel shim attached, so the agent fails open: the operation proceeds and the event is recorded. Check the driver installed on these machines.</span><span class="mono" style="font-size: 11.5px; opacity: .85">IN-DT-0210 · IN-LT-0044</span></div>
    <div class="notice" data-tone="crit" style="flex-direction: column; gap: 4px; align-items: stretch"><strong>1 device is not verifying this control plane's certificate.</strong><span>Its event metadata goes to whatever answers, and whatever answers can disable enforcement on it while this page shows it enforcing. Policy is unaffected: bundles are checked against the key it pinned at enrollment. Re-enrol without <span class="mono">-insecure</span> once the server has a certificate it trusts.</span><span class="mono" style="font-size: 11.5px; opacity: .85">IN-LT-0271</span></div>
    <div class="notice" data-tone="crit" style="flex-direction: column; gap: 4px; align-items: stretch"><strong>1 device refused the detection content it was sent.</strong><span>It is running the detectors built into its agent, so it is still protected. A pack that fails to verify is a corrupt file on one machine and a tampered distribution path across several. Check the pack on the server before assuming a bad copy.</span><span class="mono" style="font-size: 11.5px; opacity: .85">ops-kiosk-03</span></div>
    <div class="notice" data-tone="good" style="align-items: center"><span class="dot" style="background: var(--good)"></span>Every device reported today. Nothing needs attention.</div>
  </div>
  </sc-if>
</div>
""", switch("evidence", "toggleEvidence", "Evidence grant"))

STATES_STATE = "{ tab: 'loading', role: 'analyst', evidence: true, retried: false }"
STATES_VALS = """
const TABS = [['loading','Loading'],['empty','Empty'],['error','Errors'],['perm','Permissions'],['licence','Licence'],['fleet','Fleet warnings']];
const ROLES = [['owner','Owner'],['admin','Admin'],['analyst','Analyst'],['auditor','Auditor']];
const isAdmin = s.role === 'owner' || s.role === 'admin';
return {
  tabs: TABS.map(([k, label]) => ({ label, on: s.tab === k, pick: () => set({ tab: k }) })),
  isLoading: s.tab === 'loading', isEmpty: s.tab === 'empty', isError: s.tab === 'error', isPerm: s.tab === 'perm', isLicence: s.tab === 'licence', isFleet: s.tab === 'fleet',
  retry: () => set({ retried: true }), retryLabel: s.retried ? 'Retried · still failing' : 'Retry',
  roles: ROLES.map(([k, label]) => ({ label, on: s.role === k, pick: () => set({ role: k }) })),
  evidence: s.evidence, toggleEvidence: () => set({ evidence: !s.evidence }),
  canTriage: s.role !== 'auditor', readOnly: s.role === 'auditor', canBreach: s.role !== 'analyst',
  hasEvidence: s.evidence, noEvidence: !s.evidence,
  isAdminRole: isAdmin, notAdminRole: !isAdmin, canAudit: s.role !== 'analyst', noAudit: s.role === 'analyst',
  sidebarNote: isAdmin ? 'Shows the Administration group with Sign-in settings.' : 'The Administration group is not shown. Every other page is reachable; its controls decide what can be done.',
};
"""

# ============================================================== 23 First run
ONB_BODY = tpl("""
<div style="box-sizing: border-box; padding: 40px 48px; display: grid; grid-template-columns: 360px minmax(0, 1fr); gap: 32px; overflow: hidden">
  <aside style="display: flex; flex-direction: column; gap: 18px">
    <div style="display: flex; align-items: center; gap: 12px"><span aria-hidden="true" style="width: 36px; height: 36px; border-radius: 10px; background: {{accent}}; display: inline-flex; align-items: center; justify-content: center; color: var(--on-accent)">%s</span><div style="display: flex; flex-direction: column; line-height: 1.15"><span class="display" style="font-size: 18px; font-weight: 600">Set up Dataspace DLP</span><span class="muted" style="font-size: 12px">acme-india · about 10 minutes</span></div></div>
    <div class="bar" role="img" aria-label="{{doneCount}} of 4 steps complete"><span style="width: {{pct}}%; background: {{accent}}"></span></div>
    <ol style="margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column; gap: 4px">
      <sc-for list="{{steps}}" as="st" hint-placeholder-count="4">
        <li><button type="button" class="step" aria-current="{{st.current}}" onClick="{{st.go}}" disabled="{{st.locked}}"><span class="step-n" data-done="{{st.done}}"><sc-if value="{{st.done}}" hint-placeholder-val="{{ false }}">%s</sc-if><sc-if value="{{st.notDone}}" hint-placeholder-val="{{ true }}">{{st.n}}</sc-if></span><span style="display: flex; flex-direction: column; gap: 2px"><span style="font-size: 13.5px; font-weight: 600">{{st.title}}</span><span class="muted" style="font-size: 12px; white-space: normal">{{st.sub}}</span></span></button></li>
      </sc-for>
    </ol>
    <div class="card" style="gap: 8px; background: var(--wash); margin-top: auto"><span class="eyebrow">While you set up</span><span style="font-size: 12.5px; color: var(--text-2); line-height: 1.5">Everything runs in monitor mode. Nothing is blocked until you turn enforcement on, and every verdict is recorded so you can see what a policy would have stopped.</span></div>
  </aside>

  <main style="display: flex; flex-direction: column; gap: 18px; min-width: 0">
    <sc-if value="{{s1}}" hint-placeholder-val="{{ true }}">
      <div style="display: flex; flex-direction: column; gap: 6px"><h1 class="h1 display">Enrol your first device</h1><p class="sub">A token is a bearer credential: it ends up in imaging scripts, so give it a label, a cap and a short life.</p></div>
      <section class="card" style="gap: 12px">
        <div style="display: grid; grid-template-columns: 1.4fr 1fr 1fr; gap: 12px"><div class="field"><label for="ob-l">Label</label><input id="ob-l" class="input" value="{{label}}" onChange="{{setLabel}}" placeholder="Pilot laptops"></div><div class="field"><label for="ob-m">Max uses</label><input id="ob-m" class="input mono" type="number" min="1" value="{{maxUses}}" onChange="{{setMaxUses}}"></div><div class="field"><label for="ob-d">Expires in (days)</label><input id="ob-d" class="input mono" type="number" min="1" max="90" value="{{days}}" onChange="{{setDays}}"></div></div>
        <sc-if value="{{noToken}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-primary" style="background: {{accent}}; align-self: flex-start" onClick="{{mint}}" disabled="{{labelEmpty}}">Create token</button></sc-if>
        <sc-if value="{{hasToken}}" hint-placeholder-val="{{ false }}">
          <div class="notice" data-tone="good" style="flex-direction: column; gap: 8px; align-items: stretch"><strong>Copy this now. It will not be shown again.</strong><div style="display: flex; gap: 8px; align-items: center"><code class="mono" style="flex-grow: 1; padding: 8px 10px; border-radius: 8px; background: var(--surface); color: var(--text); font-size: 12px; overflow: hidden; text-overflow: ellipsis">{{token}}</code><button type="button" class="btn btn-sm" onClick="{{copy}}">{{copyLabel}}</button></div></div>
          <div style="display: flex; flex-direction: column; gap: 6px"><span class="eyebrow">Run on the endpoint</span><pre class="mono" style="margin: 0; padding: 12px; border-radius: 10px; background: var(--rail); border: 1px solid var(--border); font-size: 11.5px; line-height: 1.6; white-space: pre-wrap; color: var(--text-label)">Windows  dssone-agent.exe enroll --token {{tokenShort}} --server https://cp.acme-india.dataspace.app
macOS    sudo dssone-agent enroll --token {{tokenShort}} --server https://cp.acme-india.dataspace.app
Linux    sudo dssone-agent enroll --token {{tokenShort}} --server https://cp.acme-india.dataspace.app</pre></div>
          <sc-if value="{{waiting}}" hint-placeholder-val="{{ true }}"><div style="display: flex; align-items: center; gap: 10px; font-size: 13px"><span class="sk" style="width: 10px; height: 10px; border-radius: 50%; background: var(--accent)"></span>Waiting for the first heartbeat… <button type="button" class="link" onClick="{{simulate}}">simulate a device checking in</button></div></sc-if>
          <sc-if value="{{checkedIn}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good" style="align-items: center"><span class="dot" style="background: var(--good)"></span><span style="flex-grow: 1"><strong>IN-LT-0001</strong> checked in · Windows 11 · agent 0.9.3 · monitor mode · browser extension attached</span><button type="button" class="btn btn-sm btn-primary" style="background: {{accent}}" onClick="{{next}}">Next: choose policies</button></div></sc-if>
        </sc-if>
      </section>
    </sc-if>

    <sc-if value="{{s2}}" hint-placeholder-val="{{ false }}">
      <div style="display: flex; flex-direction: column; gap: 6px"><h1 class="h1 display">Choose starter policies</h1><p class="sub">Three sensible starts for an Indian deployment. All of them warn or log; nothing blocks until you say so.</p></div>
      <div style="display: flex; flex-direction: column; gap: 10px">
        <sc-for list="{{starters}}" as="p" hint-placeholder-count="3">
          <label class="card" style="flex-direction: row; align-items: center; gap: 16px; cursor: pointer; border-color: {{p.border}}">%s<span style="display: flex; flex-direction: column; gap: 3px; flex-grow: 1"><span style="font-size: 14px; font-weight: 700">{{p.name}}</span><span class="muted" style="font-size: 12.5px; white-space: normal">{{p.desc}}</span></span><span style="display: flex; gap: 6px">%s%s</span></label>
        </sc-for>
      </div>
      <div style="display: flex; gap: 8px; align-items: center"><button type="button" class="btn btn-primary" style="background: {{accent}}" onClick="{{next}}" disabled="{{noneChosen}}">Next: publish</button><span class="muted" style="font-size: 12.5px">{{chosenCount}} selected · you can edit every rule afterwards on the Policies page</span></div>
    </sc-if>

    <sc-if value="{{s3}}" hint-placeholder-val="{{ false }}">
      <div style="display: flex; flex-direction: column; gap: 6px"><h1 class="h1 display">Publish the first bundle</h1><p class="sub">A bundle is the compiled, signed set of enabled policies. Agents long-poll for it and refuse anything older than what they hold.</p></div>
      <section class="card" style="gap: 12px">
        <dl style="margin: 0; display: grid; gap: 8px"><div class="kv"><dt>Policies included</dt><dd>{{chosenCount}}</dd></div><div class="kv"><dt>Scope</dt><dd>tenant-wide</dd></div><div class="kv"><dt>Signed by</dt><dd class="mono">tenant-ca-01</dd></div><div class="kv"><dt>Devices waiting</dt><dd>1</dd></div></dl>
        <sc-if value="{{notPublished}}" hint-placeholder-val="{{ true }}"><button type="button" class="btn btn-primary" style="background: {{accent}}; align-self: flex-start" onClick="{{publish}}">%s Publish bundle v1</button></sc-if>
        <sc-if value="{{published}}" hint-placeholder-val="{{ false }}"><div class="notice" data-tone="good" style="align-items: center"><span class="dot" style="background: var(--good)"></span><span style="flex-grow: 1">Published v1 with {{chosenCount}} policies to the whole tenant. IN-LT-0001 received it 2 s later.</span><button type="button" class="btn btn-sm btn-primary" style="background: {{accent}}" onClick="{{next}}">Finish</button></div></sc-if>
      </section>
    </sc-if>

    <sc-if value="{{s4}}" hint-placeholder-val="{{ false }}">
      <div style="display: flex; flex-direction: column; gap: 6px"><h1 class="h1 display">You're watching.</h1><p class="sub">One device, {{chosenCount}} policies, bundle v1. Here is what to expect next and where to go.</p></div>
      <div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px">
        <a href="Incidents.dc.html" class="card" style="gap: 8px; color: inherit"><span class="eyebrow">First</span><span style="font-size: 15px; font-weight: 700">Incidents arrive here</span><span class="muted" style="font-size: 12.5px; white-space: normal">Grouped by user, channel and policy within an hour. Each one explains every point of its score.</span></a>
        <a href="Enrollment.dc.html" class="card" style="gap: 8px; color: inherit"><span class="eyebrow">Then</span><span style="font-size: 15px; font-weight: 700">Enrol the rest of the fleet</span><span class="muted" style="font-size: 12.5px; white-space: normal">Put your pilot machines in the canary ring so every future bundle lands on them first.</span></a>
        <a href="Rollout.dc.html" class="card" style="gap: 8px; color: inherit"><span class="eyebrow">When ready</span><span style="font-size: 15px; font-weight: 700">Turn on enforcement</span><span class="muted" style="font-size: 12.5px; white-space: normal">Per device, ring by ring, with a tenant-wide kill switch that stops blocking within one heartbeat.</span></a>
      </div>
      <div class="notice" data-tone="info"><span>Monitor mode stays on until you change it. The Overview tile reads “Would block today” until then, so the number is never mistaken for data that was stopped.</span></div>
      <div style="display: flex; gap: 8px"><a href="Dashboard.dc.html" class="btn btn-primary" style="background: {{accent}}">Go to Overview</a><button type="button" class="btn" onClick="{{restart}}">Start over</button></div>
    </sc-if>
  </main>
</div>
""", icon("shield-check", 'width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"'), icon("check", 'width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"'),
   '<input type="checkbox" checked="{{p.on}}" onChange="{{p.toggle}}" aria-label="{{p.name}}" style="width: 18px; height: 18px; margin: 0; accent-color: var(--accent)">', pill("p.sev"), pill("p.verdict"), icon("shield-check", I14))

ONB_STATE = "{ step: 1, label: 'Pilot laptops', maxUses: 5, days: 7, token: '', copied: false, checkedIn: false, chosen: ['pii-web', 'usb'], published: false }"
ONB_VALS = """
const STARTERS = [
  { id: 'pii-web', name: 'Aadhaar or PAN uploaded to the web', desc: 'Browser uploads and pastes carrying verified Indian identifiers to anything outside your approved SaaS list.', sev: 'serious', sevLabel: 'High', verdict: 'warn' },
  { id: 'usb', name: 'Labelled files to removable media', desc: 'RESTRICTED or CONFIDENTIAL files copied to USB storage. Logs who, what and which stick.', sev: 'warn', sevLabel: 'Medium', verdict: 'warn' },
  { id: 'ai', name: 'Customer records in AI prompts', desc: 'Exact-match hits from your own customer dataset pasted into an AI assistant.', sev: 'serious', sevLabel: 'High', verdict: 'log' },
];
const done = [s.checkedIn, s.chosen.length > 0 && s.step > 2, s.published, s.step === 4];
const titles = [['Enrol a device', 'Mint a token, run the installer, see the first heartbeat.'], ['Choose policies', 'Three starters, all monitor-only.'], ['Publish a bundle', 'Signed, then long-polled by every agent.'], ['Done', 'Where incidents arrive and what to do next.']];
return {
  doneCount: done.filter(Boolean).length, pct: Math.round(done.filter(Boolean).length / 4 * 100),
  steps: titles.map(([title, sub], i) => ({ n: i + 1, title, sub, done: done[i], notDone: !done[i], current: s.step === i + 1 ? 'step' : 'false', locked: i + 1 > s.step && !done[i - 1], go: () => set({ step: i + 1 }) })),
  s1: s.step === 1, s2: s.step === 2, s3: s.step === 3, s4: s.step === 4,
  label: s.label, setLabel: (e) => set({ label: e.target.value }), labelEmpty: !s.label.trim(), maxUses: s.maxUses, setMaxUses: (e) => set({ maxUses: Math.max(1, Number(e.target.value) || 1) }), days: s.days, setDays: (e) => set({ days: Math.min(90, Math.max(1, Number(e.target.value) || 1)) }),
  noToken: !s.token, hasToken: !!s.token, mint: () => set({ token: 'dsp_' + Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 10) }),
  token: s.token, tokenShort: s.token.slice(0, 12) + '…', copy: () => set({ copied: true }), copyLabel: s.copied ? 'Copied' : 'Copy',
  waiting: !s.checkedIn, checkedIn: s.checkedIn, simulate: () => set({ checkedIn: true }),
  starters: STARTERS.map(p => ({ name: p.name, desc: p.desc, on: s.chosen.includes(p.id), border: s.chosen.includes(p.id) ? 'var(--accent-border)' : 'var(--border)', sev: T(p.sev, p.sevLabel), verdict: VERDICT(p.verdict, false), toggle: () => set({ chosen: s.chosen.includes(p.id) ? s.chosen.filter(x => x !== p.id) : s.chosen.concat([p.id]) }) })),
  chosenCount: s.chosen.length, noneChosen: s.chosen.length === 0,
  notPublished: !s.published, published: s.published, publish: () => set({ published: true }),
  next: () => set({ step: Math.min(4, s.step + 1) }), restart: () => set({ step: 1, token: '', copied: false, checkedIn: false, published: false }),
};
"""

# ============================================================== Phone shell
PHONE_TABS = [("Overview", "PhoneOverview.dc.html", "grid"), ("Incidents", "PhoneIncidents.dc.html", "shield-alert"), ("Approvals", "PhoneApprovals.dc.html", "clip-check"), ("Fleet", "PhoneDevices.dc.html", "laptop")]


def phone(title, body, active, subtitle=""):
    tabs = "".join('<a href="%s"%s>%s%s</a>' % (href, ' aria-current="page"' if label == active else '', icon(ic, 'width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"'), label) for label, href, ic in PHONE_TABS)
    return """
<div style="box-sizing: border-box; width: 390px; height: 844px; display: flex; flex-direction: column; overflow: hidden">
  <header style="box-sizing: border-box; padding: 18px 16px 10px; display: flex; align-items: center; gap: 10px; border-bottom: 1px solid var(--hairline); background: var(--rail)">
    <span aria-hidden="true" style="width: 28px; height: 28px; border-radius: 8px; background: {{accent}}; display: inline-flex; align-items: center; justify-content: center; color: var(--on-accent)">%s</span>
    <div style="display: flex; flex-direction: column; line-height: 1.15; min-width: 0; flex-grow: 1"><span class="display" style="font-size: 17px; font-weight: 600">%s</span>%s</div>
    <button type="button" class="btn btn-sm btn-icon" onClick="{{toggleTheme}}" aria-label="{{themeLabel}}"><sc-if value="{{isDark}}" hint-placeholder-val="{{ true }}">%s</sc-if><sc-if value="{{isLight}}" hint-placeholder-val="{{ false }}">%s</sc-if></button>
  </header>
  <div style="flex-grow: 1; overflow: auto; min-height: 0">%s</div>
  <nav class="phone-tabs" aria-label="Sections" style="display: flex; border-top: 1px solid var(--hairline); background: var(--rail); padding-bottom: 14px">%s</nav>
</div>
""" % (icon("shield-check", I14), title, ('<span class="muted" style="font-size: 11.5px">%s</span>' % subtitle) if subtitle else "", icon("sun", I14), icon("moon", I14), body, tabs)


PH_OVER_BODY = phone("Overview", tpl("""
<div style="padding: 14px 16px; display: flex; flex-direction: column; gap: 12px">
  <span class="pill" style="background: var(--warn-soft); color: var(--warn-text); border: 1px solid var(--warn-border); align-self: flex-start"><span class="dot" style="background: var(--warn)"></span>Monitor only · bundle v41</span>
  <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
    <a href="PhoneIncidents.dc.html" class="tile" style="color: inherit"><span class="l">Open incidents</span><span class="v display" style="font-size: 28px">12</span><span class="n">3 under investigation</span></a>
    <div class="tile" data-attn="crit"><span class="l">Overdue</span><span class="v display" style="font-size: 28px">2</span><span class="n">past SLA, still open</span></div>
    <div class="tile"><span class="l">Would block</span><span class="v display" style="font-size: 28px">47</span><span class="n">of 1,284 today</span></div>
    <div class="tile" data-attn="warn"><span class="l">Reporting</span><span class="v display" style="font-size: 28px">131<span style="font-size: 13px; color: var(--text-3)">/142</span></span><span class="n">11 not checked in</span></div>
  </div>
  <div class="card" style="gap: 10px; padding: 14px 16px">
    <div style="display: flex; justify-content: space-between; align-items: baseline"><h2 class="h2">Open by risk band</h2><span class="muted" style="font-size: 11.5px">80</span></div>
    <div style="display: flex; height: 12px; border-radius: 6px; overflow: hidden; gap: 2px"><span style="flex: 41; background: var(--r1)"></span><span style="flex: 27; background: var(--r2)"></span><span style="flex: 9; background: var(--r3)"></span><span style="flex: 3; background: var(--r4)"></span></div>
    <div style="display: flex; justify-content: space-between; font-size: 11.5px; color: var(--text-3)"><span>Low 41</span><span>Medium 27</span><span>High 9</span><span>Critical 3</span></div>
  </div>
  <div class="card card-flush">
    <div style="padding: 12px 16px 8px; display: flex; justify-content: space-between; align-items: baseline"><h2 class="h2">Newest open</h2><a href="PhoneIncidents.dc.html" style="font-size: 12px; font-weight: 600">All →</a></div>
    <sc-for list="{{rows}}" as="r" hint-placeholder-count="4">
      <a href="PhoneIncidents.dc.html" style="display: grid; grid-template-columns: 1fr auto; gap: 4px 10px; padding: 10px 16px; border-top: 1px solid var(--track); color: inherit"><span class="mono" style="font-size: 12.5px">{{r.user}}</span>%s<span class="muted" style="font-size: 11.5px; grid-column: 1 / -1">{{r.channel}} · {{r.seen}}</span></a>
    </sc-for>
  </div>
</div>
""", pill("r.risk")), "Overview", "acme-india · 142 devices")
PH_OVER_VALS = """
return { rows: [
  { user: 'priya.n@acme.in', risk: RISK(84), channel: 'Web upload · drive.google.com', seen: '4 min ago' },
  { user: 'arjun.m@acme.in', risk: RISK(67), channel: 'AI prompt · chat.openai.com', seen: '19 min ago' },
  { user: 'finance-share', risk: RISK(61), channel: 'USB · SanDisk Ultra', seen: '1 h ago' },
  { user: 'devika.r@acme.in', risk: RISK(38), channel: 'Paste · web.whatsapp.com', seen: '2 h ago' },
] };
"""

PH_INC_BODY = phone("Incidents", tpl("""
<sc-if value="{{listMode}}" hint-placeholder-val="{{ true }}">
<div style="padding: 12px 16px; display: flex; flex-direction: column; gap: 10px">
  <div role="tablist" aria-label="Status" class="seg" style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr))"><button type="button" role="tab" aria-selected="{{tNew}}" onClick="{{goNew}}" style="padding: 0 6px">Open {{n.new}}</button><button type="button" role="tab" aria-selected="{{tInv}}" onClick="{{goInv}}" style="padding: 0 6px">Investigating {{n.inv}}</button><button type="button" role="tab" aria-selected="{{tRes}}" onClick="{{goRes}}" style="padding: 0 6px">Resolved {{n.res}}</button></div>
  <div style="display: flex; gap: 6px"><button type="button" class="chip" aria-pressed="{{fHigh}}" onClick="{{toggleHigh}}">Risk ≥ High</button><button type="button" class="chip" aria-pressed="{{fOverdue}}" onClick="{{toggleOverdue}}">Overdue</button></div>
  <div class="card card-flush">
    <sc-for list="{{rows}}" as="r" hint-placeholder-count="6">
      <button type="button" onClick="{{r.open}}" style="display: grid; grid-template-columns: 1fr auto; gap: 4px 10px; padding: 12px 16px; border: 0; border-top: 1px solid var(--track); background: transparent; color: inherit; text-align: left; font: inherit; width: 100%; cursor: pointer">
        <span class="mono" style="font-size: 12.5px; font-weight: 600">{{r.user}}</span>%s
        <span class="muted" style="font-size: 11.5px; grid-column: 1 / -1; white-space: normal">{{r.policy}} · {{r.events}} events · {{r.seen}}</span>
        <sc-if value="{{r.overdue}}" hint-placeholder-val="{{ false }}"><span style="font-size: 11px; color: var(--crit-text); grid-column: 1 / -1">overdue</span></sc-if>
      </button>
    </sc-for>
    <sc-if value="{{empty}}" hint-placeholder-val="{{ false }}"><div style="padding: 32px 16px; text-align: center; color: var(--text-3); font-size: 13px">No incidents match.</div></sc-if>
  </div>
</div>
</sc-if>
<sc-if value="{{detailMode}}" hint-placeholder-val="{{ false }}">
<div style="display: flex; flex-direction: column; min-height: 100%">
  <div style="padding: 10px 16px 14px; display: flex; flex-direction: column; gap: 12px; border-bottom: 1px solid var(--hairline)">
    <button type="button" class="link" onClick="{{back}}" style="align-self: flex-start; display: inline-flex; align-items: center; gap: 4px; font-size: 13px">%s Back to list</button>
    <div style="display: flex; align-items: center; gap: 12px"><span class="display" style="font-size: 40px; font-weight: 600; line-height: 1; color: {{sel.risk.text}}">{{sel.score}}</span><div style="display: flex; flex-direction: column; gap: 4px">%s<span class="muted" style="font-size: 12px">{{sel.policy}}</span></div><span style="margin-left: auto">%s</span></div>
    <dl style="margin: 0; display: grid; grid-template-columns: 1fr 1fr; gap: 8px 12px; font-size: 12.5px"><div><dt class="eyebrow" style="margin: 0 0 2px">User</dt><dd class="mono" style="margin: 0; font-size: 12px">{{sel.user}}</dd></div><div><dt class="eyebrow" style="margin: 0 0 2px">Device</dt><dd class="mono" style="margin: 0; font-size: 12px">{{sel.device}}</dd></div><div><dt class="eyebrow" style="margin: 0 0 2px">Channel</dt><dd style="margin: 0">{{sel.channel}}</dd></div><div><dt class="eyebrow" style="margin: 0 0 2px">Assigned</dt><dd style="margin: 0">{{sel.assigned}}</dd></div></dl>
  </div>
  <div style="padding: 14px 16px; display: flex; flex-direction: column; gap: 14px; flex-grow: 1">
    <section style="display: flex; flex-direction: column; gap: 6px"><h2 class="eyebrow">Why {{sel.score}}</h2><sc-for list="{{sel.factors}}" as="f" hint-placeholder-count="3"><div style="display: flex; justify-content: space-between; font-size: 12.5px; gap: 10px"><span style="white-space: normal">{{f.reason}}</span><span class="mono muted">+{{f.points}}</span></div></sc-for></section>
    <section style="display: flex; flex-direction: column; gap: 6px"><h2 class="eyebrow">Events · {{sel.events}}</h2><sc-for list="{{sel.timeline}}" as="e" hint-placeholder-count="2"><div style="display: grid; grid-template-columns: 40px 12px 1fr; gap: 8px; padding: 4px 0"><span class="mono muted" style="font-size: 11px">{{e.t}}</span><span class="dot" style="margin-top: 5px; background: {{e.dot}}"></span><span style="font-size: 12.5px; white-space: normal"><strong>{{e.what}}</strong> {{e.detail}}</span></div></sc-for></section>
    <textarea class="input" rows="2" placeholder="Add a note" aria-label="Add a note"></textarea>
  </div>
  <div style="padding: 12px 16px 16px; border-top: 1px solid var(--hairline); display: flex; flex-direction: column; gap: 8px; background: var(--rail)">
    <sc-if value="{{resolveOpen}}" hint-placeholder-val="{{ false }}"><div style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 6px"><button type="button" class="btn btn-sm" onClick="{{resTP}}" style="padding: 0 6px">True positive</button><button type="button" class="btn btn-sm" onClick="{{resFP}}" style="padding: 0 6px">False positive</button><button type="button" class="btn btn-sm" onClick="{{resAR}}" style="padding: 0 6px">Accepted risk</button></div></sc-if>
    <sc-if value="{{resolveClosed}}" hint-placeholder-val="{{ true }}"><div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px"><button type="button" class="btn btn-primary" style="background: {{accent}}; height: 44px" onClick="{{investigate}}" disabled="{{sel.notNew}}">{{sel.primaryLabel}}</button><button type="button" class="btn" style="height: 44px" onClick="{{openResolve}}" disabled="{{sel.isResolved}}">Resolve…</button></div></sc-if>
  </div>
</div>
</sc-if>
""", pill("r.risk"), icon("arrow", 'width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round" style="transform: rotate(180deg)"'), pill("sel.band"), pill("sel.st")), "Incidents")

PH_INC_STATE = """{ tab: 'new', fHigh: false, fOverdue: false, selId: null, resolveOpen: false, incidents: [
  { id: 'a', score: 84, status: 'new', user: 'priya.n@acme.in', device: 'IN-LT-0417', channel: 'Web upload', policy: 'PII exfil via web upload', events: 14, seen: '4 min ago', overdue: false, assigned: '', factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: 'Aadhaar ×12, PAN ×4', points: 24 }, { reason: 'Destination outside approved SaaS', points: 12 }, { reason: 'Repeated within 17 min', points: 8 }], timeline: [{ t: '09:14', dot: 'var(--crit)', what: 'Uploaded 3 files', detail: 'to drive.google.com' }, { t: '09:16', dot: 'var(--serious)', what: 'Pasted 2 Aadhaar numbers', detail: 'into chat.openai.com' }] },
  { id: 'b', score: 67, status: 'new', user: 'arjun.m@acme.in', device: 'IN-LT-0092', channel: 'AI prompt', policy: 'Customer records in AI prompts', events: 6, seen: '19 min ago', overdue: false, assigned: '', factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: 'EDM: 6 customer records', points: 20 }, { reason: 'AI assistant destination', points: 7 }], timeline: [{ t: '08:52', dot: 'var(--serious)', what: 'Prompt with 6 customer rows', detail: 'chat.openai.com' }] },
  { id: 'c', score: 61, status: 'investigating', user: 'finance-share', device: 'IN-DT-0210', channel: 'USB', policy: 'Removable media, unencrypted', events: 3, seen: '1 h ago', overdue: true, assigned: 'arjun.m@acme.in', factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: 'PAN ×9, IFSC ×3', points: 15 }, { reason: 'Outside working hours', points: 6 }], timeline: [{ t: '17:40', dot: 'var(--serious)', what: 'Copied 3 files to USB', detail: 'payroll_sep.xlsx and two more' }] },
  { id: 'd', score: 58, status: 'new', user: 'neha.s@acme.in', device: 'IN-LT-0509', channel: 'Web upload', policy: 'PII exfil via web upload', events: 9, seen: '1 h ago', overdue: false, assigned: '', factors: [{ reason: 'Policy severity: high', points: 40 }, { reason: 'Aadhaar ×5', points: 12 }, { reason: 'Personal file-transfer destination', points: 6 }], timeline: [{ t: '08:10', dot: 'var(--warn)', what: 'Uploaded 1 archive', detail: 'to wetransfer.com' }] },
  { id: 'e', score: 38, status: 'new', user: 'devika.r@acme.in', device: 'IN-LT-0331', channel: 'Paste', policy: 'PAN numbers outside finance', events: 2, seen: '2 h ago', overdue: false, assigned: '', factors: [{ reason: 'Policy severity: medium', points: 25 }, { reason: 'PAN ×2', points: 8 }, { reason: 'Personal messaging destination', points: 5 }], timeline: [{ t: '07:31', dot: 'var(--warn)', what: 'Pasted 2 PAN numbers', detail: 'into web.whatsapp.com' }] },
  { id: 'f', score: 34, status: 'investigating', user: 'ops-kiosk-03', device: 'ops-kiosk-03', channel: 'Cloud sync', policy: 'Personal cloud sync', events: 5, seen: '2 h ago', overdue: true, assigned: 'samiran@acme.in', factors: [{ reason: 'Policy severity: medium', points: 25 }, { reason: 'Personal cloud destination', points: 6 }, { reason: 'Outside working hours', points: 3 }], timeline: [{ t: '22:05', dot: 'var(--warn)', what: 'Synced 5 files', detail: 'OneDrive personal' }] },
  { id: 'g', score: 17, status: 'resolved', user: 'rahul.k@acme.in', device: 'IN-LT-0128', channel: 'Print', policy: 'Print of labelled documents', events: 1, seen: '3 h ago', overdue: false, assigned: 'samiran@acme.in', factors: [{ reason: 'Policy severity: low', points: 15 }, { reason: 'Label: CONFIDENTIAL', points: 2 }], timeline: [{ t: '15:12', dot: 'var(--good)', what: 'Printed 1 document', detail: '14 pages' }] },
] }"""
PH_INC_VALS = """
const inc = s.incidents;
const n = { new: inc.filter(i => i.status === 'new').length, inv: inc.filter(i => i.status === 'investigating').length, res: inc.filter(i => i.status === 'resolved').length };
const rows = inc.filter(i => i.status === s.tab && (!s.fHigh || i.score >= 60) && (!s.fOverdue || i.overdue));
const selObj = inc.find(i => i.id === s.selId);
const upd = (patch) => set({ incidents: inc.map(i => i.id === s.selId ? Object.assign({}, i, patch) : i), resolveOpen: false });
return {
  listMode: !selObj, detailMode: !!selObj, back: () => set({ selId: null, resolveOpen: false }),
  tNew: s.tab === 'new', tInv: s.tab === 'investigating', tRes: s.tab === 'resolved', goNew: () => set({ tab: 'new' }), goInv: () => set({ tab: 'investigating' }), goRes: () => set({ tab: 'resolved' }), n,
  fHigh: s.fHigh, fOverdue: s.fOverdue, toggleHigh: () => set({ fHigh: !s.fHigh }), toggleOverdue: () => set({ fOverdue: !s.fOverdue }),
  rows: rows.map(i => ({ user: i.user, risk: RISK(i.score), policy: i.policy, events: i.events, seen: i.seen, overdue: i.overdue && i.status !== 'resolved', open: () => set({ selId: i.id }) })), empty: rows.length === 0,
  sel: selObj ? { score: selObj.score, risk: RISK(selObj.score), band: RISKBAND(selObj.score), st: STATUS(selObj.status), policy: selObj.policy, user: selObj.user, device: selObj.device, channel: selObj.channel, assigned: selObj.assigned || 'Unassigned', factors: selObj.factors, timeline: selObj.timeline, events: selObj.events, notNew: selObj.status !== 'new', isResolved: selObj.status === 'resolved', primaryLabel: selObj.status === 'new' ? 'Investigate' : selObj.status === 'investigating' ? 'Investigating' : 'Resolved' } : {},
  investigate: () => upd({ status: 'investigating', assigned: 'samiran@acme.in' }),
  resolveOpen: s.resolveOpen, resolveClosed: !s.resolveOpen, openResolve: () => set({ resolveOpen: true }),
  resTP: () => upd({ status: 'resolved' }), resFP: () => upd({ status: 'resolved' }), resAR: () => upd({ status: 'resolved' }),
};
"""

PH_APPR_BODY = phone("Approvals", tpl("""
<div style="padding: 12px 16px; display: flex; flex-direction: column; gap: 10px">
  <span class="muted" style="font-size: 12px">{{pendingCount}} waiting · refreshes every 10 s. Decide here; the user's browser is holding.</span>
  <sc-for list="{{pending}}" as="a" hint-placeholder-count="3">
    <div class="card" style="gap: 10px; padding: 14px 16px">
      <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px">%s<span class="muted" style="font-size: 11.5px">{{a.requested}}</span></div>
      <div style="display: flex; flex-direction: column; gap: 2px"><span class="mono" style="font-size: 12.5px; font-weight: 600">{{a.user}}</span><span class="mono muted" style="font-size: 11px">{{a.device}}</span></div>
      <p style="margin: 0; font-size: 13px; line-height: 1.5; white-space: normal">{{a.message}}</p>
      <input class="input" type="text" placeholder="Note (optional)" value="{{a.note}}" onChange="{{a.setNote}}" style="height: 40px">
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px"><button type="button" class="btn" style="height: 44px; border-color: var(--good-border); color: var(--good-text)" onClick="{{a.approve}}">Approve</button><button type="button" class="btn btn-danger" style="height: 44px" onClick="{{a.deny}}">Deny</button></div>
    </div>
  </sc-for>
  <sc-if value="{{noPending}}" hint-placeholder-val="{{ false }}"><div class="card" style="padding: 32px 16px; text-align: center; color: var(--text-3); font-size: 13px">Nothing is waiting on a decision.</div></sc-if>
  <div class="card card-flush">
    <div style="padding: 12px 16px 6px"><h2 class="eyebrow">Recently decided</h2></div>
    <sc-for list="{{decided}}" as="d" hint-placeholder-count="3"><div style="display: grid; grid-template-columns: auto 1fr; gap: 2px 10px; padding: 10px 16px; border-top: 1px solid var(--track); align-items: center">%s<span class="mono" style="font-size: 12px">{{d.user}}</span><span class="muted" style="font-size: 11.5px; grid-column: 1 / -1; white-space: normal">{{d.message}} · {{d.by}} · {{d.when}}</span></div></sc-for>
  </div>
</div>
""", pill("a.ch"), pill("d.outcome")), "Approvals")
PH_APPR_STATE = """{ notes: {}, pending: [
  { id: 'ap1', requested: '2 min ago', channel: 'ai_prompt', user: 'arjun.m@acme.in', device: 'IN-LT-0092', message: 'Send a prompt to chat.openai.com containing 4 customer records (name, PAN, phone) to draft a renewal email.' },
  { id: 'ap2', requested: '11 min ago', channel: 'browser_upload', user: 'neha.s@acme.in', device: 'IN-LT-0509', message: 'Upload onboarding_batch_12.xlsx (Aadhaar ×5, verified) to sharepoint.partner-bank.example.' },
], decided: [
  { when: '1 h ago', outcome: 'approved', user: 'priya.n@acme.in', message: 'Upload kyc_summary_q3.pdf to drive.google.com', by: 'samiran' },
  { when: '3 h ago', outcome: 'denied', user: 'devika.r@acme.in', message: 'Prompt with 2 PAN numbers to gemini.google.com', by: 'arjun' },
] }"""
PH_APPR_VALS = """
const CH = (c) => c === 'ai_prompt' ? T('info', 'AI prompt') : T('neutral', 'Browser upload');
const decide = (a, ok) => set({ pending: s.pending.filter(p => p.id !== a.id), decided: [{ when: 'just now', outcome: ok ? 'approved' : 'denied', user: a.user, message: a.message, by: 'samiran' }].concat(s.decided) });
return {
  pendingCount: s.pending.length, noPending: s.pending.length === 0,
  pending: s.pending.map(a => ({ requested: a.requested, ch: CH(a.channel), user: a.user, device: a.device, message: a.message, note: s.notes[a.id] || '', setNote: (e) => set({ notes: Object.assign({}, s.notes, { [a.id]: e.target.value }) }), approve: () => decide(a, true), deny: () => decide(a, false) })),
  decided: s.decided.map(d => ({ when: d.when, outcome: d.outcome === 'approved' ? T('good', 'Approved') : T('crit', 'Denied'), user: d.user, message: d.message, by: d.by })),
};
"""

# ============================================================== Tablet overview (1024x768), icon rail
RAIL_ITEMS = [("Overview", "Dashboard.dc.html", "grid"), ("Incidents", "Incidents.dc.html", "shield-alert"), ("Approvals", "Approvals.dc.html", "clip-check"), ("Events", "Events.dc.html", "activity"), ("Devices", "Devices.dc.html", "laptop"), ("Policies", "PolicyEditor.dc.html", "file-cog"), ("Rollout", "Rollout.dc.html", "rocket"), ("Compliance", "Compliance.dc.html", "clip-list"), ("Settings", "Settings.dc.html", "settings")]
TAB_BODY = tpl("""
<nav class="rail-nav" aria-label="Sections" style="box-sizing: border-box; width: 72px; height: 768px; padding: 14px; display: flex; flex-direction: column; align-items: center; gap: 6px; background: var(--rail); border-right: 1px solid var(--hairline)">
  <span aria-hidden="true" style="width: 32px; height: 32px; border-radius: 9px; background: {{accent}}; display: inline-flex; align-items: center; justify-content: center; color: var(--on-accent); margin-bottom: 8px">%s</span>
  %s
  <span style="margin-top: auto; width: 32px; height: 32px; border-radius: 50%%; background: var(--avatar); color: var(--text-label); display: inline-flex; align-items: center; justify-content: center; font-size: 11px; font-weight: 700">SR</span>
</nav>
<main style="box-sizing: border-box; padding: 22px 24px; display: flex; flex-direction: column; gap: 14px; overflow: hidden; min-width: 0">
  <div style="display: flex; align-items: flex-end; justify-content: space-between; gap: 12px">
    <div style="display: flex; flex-direction: column; gap: 4px"><h1 class="h1 display" style="font-size: 26px">Overview</h1><p class="sub" style="font-size: 12.5px">142 devices enrolled · bundle v41 · monitor only</p></div>
    <div style="display: flex; gap: 6px; align-items: center"><div role="tablist" aria-label="Time range" class="seg"><button type="button" role="tab" aria-selected="{{r24}}" onClick="{{pick24}}">24 h</button><button type="button" role="tab" aria-selected="{{r7}}" onClick="{{pick7}}">7 d</button></div><button type="button" class="btn btn-sm btn-icon" onClick="{{toggleTheme}}" aria-label="{{themeLabel}}"><sc-if value="{{isDark}}" hint-placeholder-val="{{ true }}">%s</sc-if><sc-if value="{{isLight}}" hint-placeholder-val="{{ false }}">%s</sc-if></button></div>
  </div>
  <div style="display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px">
    <div class="tile" style="padding: 12px 14px"><span class="l">Open incidents</span><span class="v display" style="font-size: 26px">12</span><span class="n">3 investigating</span></div>
    <div class="tile" style="padding: 12px 14px"><span class="l">Would block</span><span class="v display" style="font-size: 26px">{{block}}</span><span class="n">of {{events}} · monitor</span></div>
    <div class="tile" data-attn="crit" style="padding: 12px 14px"><span class="l">Overdue</span><span class="v display" style="font-size: 26px">2</span><span class="n">past SLA</span></div>
    <div class="tile" data-attn="warn" style="padding: 12px 14px"><span class="l">Reporting</span><span class="v display" style="font-size: 26px">131<span style="font-size: 12px; color: var(--text-3)">/142</span></span><span class="n">11 not checked in</span></div>
  </div>
  <div style="display: grid; grid-template-columns: 1.3fr 1fr; gap: 10px">
    <div class="card" style="padding: 14px 16px; gap: 10px"><div style="display: flex; justify-content: space-between; align-items: baseline"><h2 class="h2" style="font-size: 13px">Events, {{rangeLabel}}</h2><span class="muted" style="font-size: 11.5px">{{peak}}</span></div><svg role="img" aria-label="Event counts over the selected range" width="100%%" height="70" viewBox="0 0 400 70" preserveAspectRatio="none"><path d="{{area}}" fill="{{accent}}" opacity="0.14"/><path d="{{line}}" fill="none" stroke="{{accent}}" stroke-width="2" vector-effect="non-scaling-stroke"/></svg></div>
    <div class="card" style="padding: 14px 16px; gap: 10px"><div style="display: flex; justify-content: space-between; align-items: baseline"><h2 class="h2" style="font-size: 13px">Open by risk band</h2><span class="muted" style="font-size: 11.5px">80</span></div><div style="display: flex; height: 12px; border-radius: 6px; overflow: hidden; gap: 2px"><span style="flex: 41; background: var(--r1)"></span><span style="flex: 27; background: var(--r2)"></span><span style="flex: 9; background: var(--r3)"></span><span style="flex: 3; background: var(--r4)"></span></div><div style="display: flex; justify-content: space-between; font-size: 11.5px; color: var(--text-3)"><span>Low 41</span><span>Medium 27</span><span>High 9</span><span>Critical 3</span></div></div>
  </div>
  <div class="card card-flush" style="flex-grow: 1; overflow: hidden">
    <div style="padding: 12px 16px 8px; display: flex; justify-content: space-between; align-items: baseline"><h2 class="h2" style="font-size: 13px">Newest open incidents</h2><a href="Incidents.dc.html" style="font-size: 12px; font-weight: 600">All →</a></div>
    <table><thead><tr><th>Risk</th><th>User</th><th>Channel</th><th class="num">Events</th><th>Last seen</th></tr></thead><tbody>
      <sc-for list="{{rows}}" as="r" hint-placeholder-count="4"><tr><td>%s</td><td class="mono" style="font-size: 12px">{{r.user}}</td><td class="muted" style="font-size: 12.5px">{{r.channel}}</td><td class="num">{{r.events}}</td><td class="muted" style="font-size: 12.5px">{{r.seen}}</td></tr></sc-for>
    </tbody></table>
  </div>
</main>
""", icon("shield-check", 'width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"'),
   "".join('<a href="%s"%s title="%s" aria-label="%s">%s</a>' % (href, ' aria-current="page"' if label == "Overview" else '', label, label, icon(ic, 'width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"')) for label, href, ic in RAIL_ITEMS),
   icon("sun", I14), icon("moon", I14), pill("r.risk"))
TAB_STATE = "{ range: '24h' }"
TAB_VALS = """
const R = { '24h': { block: 47, events: '1,284', peak: 'peak 09:00 · 212', pts: [60,56,58,54,50,46,40,34,20,10,6,18,26,32,28,36,40,44,48,52,54,56,58,60], label: 'last 24 hours' }, '7d': { block: 311, events: '8,902', peak: 'peak Tue · 1,640', pts: [40,38,42,20,24,28,50,52,48,10,14,18,30,35,32,26,22,24,38,42,40,44,46,50], label: 'last 7 days' } };
const d = R[s.range]; const step = 400 / (d.pts.length - 1);
const line = d.pts.map((y, i) => (i ? 'L' : 'M') + (i * step).toFixed(1) + ' ' + y).join(' ');
return { r24: s.range === '24h', r7: s.range === '7d', pick24: () => set({ range: '24h' }), pick7: () => set({ range: '7d' }), block: d.block, events: d.events, peak: d.peak, rangeLabel: d.label, line, area: line + ' L400 70 L0 70 Z',
  rows: [{ risk: RISK(84), user: 'priya.n@acme.in', channel: 'Web upload · drive.google.com', events: 14, seen: '4 min ago' }, { risk: RISK(67), user: 'arjun.m@acme.in', channel: 'AI prompt · chat.openai.com', events: 6, seen: '19 min ago' }, { risk: RISK(61), user: 'finance-share', channel: 'USB · SanDisk Ultra', events: 3, seen: '1 h ago' }, { risk: RISK(38), user: 'devika.r@acme.in', channel: 'Paste · web.whatsapp.com', events: 2, seen: '2 h ago' }] };
"""


def build():
    for theme in ("dark", "light"):
        sfx = "" if theme == "dark" else "Light"
        board("States%s.dc.html" % sfx, "States and edge cases", None, 1100, STATES_BODY, STATES_STATE, STATES_VALS, SKELETON_CSS, theme)
        board("Onboarding%s.dc.html" % sfx, "First-run setup", None, 960, ONB_BODY, ONB_STATE, ONB_VALS, SKELETON_CSS, theme)
        board("PhoneOverview%s.dc.html" % sfx, "Overview, phone", None, 844, PH_OVER_BODY, "{}", PH_OVER_VALS, SKELETON_CSS, theme, w=390)
        board("PhoneIncidents%s.dc.html" % sfx, "Incidents, phone", None, 844, PH_INC_BODY, PH_INC_STATE, PH_INC_VALS, SKELETON_CSS, theme, w=390)
        board("PhoneApprovals%s.dc.html" % sfx, "Approvals, phone", None, 844, PH_APPR_BODY, PH_APPR_STATE, PH_APPR_VALS, SKELETON_CSS, theme, w=390)
        board("TabletOverview%s.dc.html" % sfx, "Overview, tablet", None, 768, TAB_BODY, TAB_STATE, TAB_VALS, SKELETON_CSS, theme, w=1024, cols="grid-template-columns: 72px minmax(0, 1fr);")
