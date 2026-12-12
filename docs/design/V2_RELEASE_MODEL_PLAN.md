# v2 release model: build plan

Mockup: [mockups/simple-policy-rollout.html](mockups/simple-policy-rollout.html)
(open it in a browser; sample data, no server). In the mockup, **NEW** marks
something added and **CHANGED** marks something the v2 model changes.
Everything else matches the live console and must not be lost.

## Status (12 December 2026)

Built and live on main (one.dataspacesecurity.com), behind the v2 flag, which
is now on by default (`?v2=0` turns it off).

| Item | Status |
|---|---|
| 1–4 Goal and State, Policies columns, "Move to X", "Where it stands" | Done |
| 5 Editor | Done, with one difference: the release note is on the Review & publish sheet (`PolicyPublish.tsx`), since publishing is what creates the release |
| 6–11 Release record, pending changes with "carry on from the ring", presets, auto-pause, two-person rule, API | Done |
| 12 Releases page | Done: one table with a per-ring bar (in place of ring lanes), "View as Security / IT / Everything", type and status filters, detail with chart, false-positive reports per ring, checks and history; "Published versions" moved into history |
| 13 Sidebar badge, release cards on Policies and Patches | Done |
| 14–16 One Requests inbox, "Open to decide", old-URL redirects | Done |
| 17–19 Overview additions | Done |
| 20–21 Incident and Events State | Done |
| 22 Parity tests | Done |
| 23 End-to-end tests | Done in `e2e/smoke.mjs`: Releases list and detail, release pause → resume → promote with the backend checked, the old `/rollout` link and Settings › Rollout, the old request links, and ask for approval → its step → withdraw. A second person is not available in the one-user e2e run, so "decide" is covered as the requester being refused; deciding as a second person stays in the unit tests. "Edit a policy, then release" is not covered yet |
| 24 Feature flag | The flag exists, but it went on by default without the one-workspace trial |

Built beyond this plan:

- A read-only policy page (`/policies/<id>`: Overview, Matches, Settings,
  History); the editor moved to `/policies/<id>/edit`.
- "Release a patch": the new-deployment form as what, a preset and a
  deadline, with the other fields under Overrides and a "What will happen"
  ring panel.
- All activity is the first Investigate tab, with a People & risk view that
  replaces the separate Insider risk page (`/insider-risk` redirects there).
  `?device=<id>` narrows it to one agent ("Show all agents" clears it). The
  mockup now shows this too. **Gap:** the live sidebar's Investigate group
  listed All activity only as a section tab; it is now the first row of the
  sidebar's Investigate group, as in the mockup.
- The Incidents "decisions waiting on you" banner also lists paused or held
  releases.

## What already exists

Most of the engine is already built. The work is mostly putting these
together under one model and changing the screens, not a new engine.

| Piece | Where |
|---|---|
| Policy stages: simulate, notify, enforce | `internal/policy/stage.go` |
| Rings, soak, health and impact holds, pause | `internal/server/rollout` |
| Agent updates on the five fleet rings | `internal/server/agentupdate` |
| Patch deployments on the same rings | `internal/server/patch/fleetrings.go` |
| "What would this policy have done?" replay | `internal/server/simulate` |
| Approval engine and unified inbox (`/api/v1/approval-inbox`) | `internal/server/approvalflow` |
| Two-person rule for high-risk changes | `internal/server/changeapproval` |

## Phase 1: Policy Goal and State (mainly screens and wording)

1. Show today's stage as **State**: simulate → Monitoring, notify → Warning,
   enforce → Enforcing. Add **Off**, which maps to disabled.
2. Show the policy's verdict as its **Goal** (Log, Warn, Justify, Block).
   Hide the State steps a Goal doesn't need: Log has no Warning or Enforcing.
3. Policies list:
   - State column with the step track
   - "Latest change" column
   - "Move to X" in each row's menu
4. Policy page: a "Where it stands" track, plus "Move to X" with a preview of
   what last week would have looked like (uses `simulate`).
5. Editor: new policies start in Monitoring, and the review step gets a
   release note. All existing fields stay.

## Phase 2: One Releases model (server work)

6. A **Release** record that wraps a policy bundle version, a patch deployment
   or an agent update. It holds the scope, the ring reached, the checks and
   who approved it. Each release type keeps its current engine underneath.
7. **Pending changes**: policy edits wait in a queue and ship together as the
   next release. When a release is replaced, the user chooses whether the new
   one carries on from the old one's ring or starts again.
8. **Presets**: one set of rollout speeds shared by all release types, mapped
   to the existing speed and soak settings.
9. **Auto-pause**: the same pause and hold rules for patches and agent updates
   that policies already have.
10. **Two-person approval** for releases, using `changeapproval`.
11. API: list, get, promote, pause, resume and roll back a release, plus its
    history.

## Phase 3: Releases screens

12. A Releases page with ring lanes, type and role filters, and a detail view
    (checks, chart, history). "Published versions" moves into this history.
13. A Releases item with a badge in the sidebar. The Policies and Patches
    pages get a release card that links to it.

## Phase 4: One Requests inbox

14. Combine Requests, Approvals, My requests and Self-service into one page on
    top of the existing `/approval-inbox` API:
    - filters by status, by type and by whose request it is
    - a column showing which step each request is at
15. Policy and release changes keep "Open to decide", so their own page still
    runs the permission and two-person checks.
16. Redirect the old URLs to the matching filtered view of the new page, so
    saved links keep working.

## Phase 5: Overview additions (only adding, nothing removed)

17. A "Releases moving now" card.
18. Two "Needs your attention" rows: "Release paused" and "Update available".
19. Paused releases mentioned in the greeting text at the top.

## Phase 6: Small changes elsewhere

20. Incident page: show the policy's State on that device, and add a "Move
    policy toward Enforcing" next step.
21. Events: show the policy's State in the expanded row.

## Phase 7: Fold Publish & rollout into Releases (25–28 built, 29 open)

Releases already shows the policy bundle's rings, promote, pause and roll
back, its history and its published versions, so `/rollout` duplicates most
of it. Three things live only on `/rollout` and must move first:

25. Releases header: the promotion window and freeze (today's
    `PromotionWindow` / `WindowForm`) and Emergency stop (`HaltDialog`), as in
    the mockup: "Window open · no freeze" is a button that opens the windows
    and freezes, next to Emergency stop.
26. Releases: a "New agent update" action that opens today's agent version
    card (start, Paused / Resume), so an update can be started from here.
    Mockup: version, what the fleet runs now, preset, "Release to pilot";
    the new release appears at the top of the table.
27. Release detail, for a policy release: the full per-ring health checklist,
    gate cards (soak, health and impact holds) and impact table, in place of
    today's short Checks list. Mockup: "Health checks at <ring>", four gate
    cards (Pilot → Canary … Broad → General: Passed / Checking / Held / Not
    reached) and an Impact table, for every type, not only policies.
28. Then, under v2 only: remove the Publish & rollout tab and redirect
    `/rollout` to `/releases` (`/rollout?…` deep links to the matching
    release). With v2 off, `/rollout` stays as it is.
29. Tests: `Releases.parity.test.tsx` carries the Rollout page's abilities over
    (promote with a reason, Resume first when paused, read-only readers,
    Promote anyway only after a failed gate, Stop with a reason, no actions
    without rollout.manage). Done. The e2e covers the redirect and Settings ›
    Rollout; the window editor and agent-update dialog are not driven in e2e.

Status: 25 (window and freeze dialog, Emergency stop, in the Releases
header), 26 ("New agent update" opens the agent version card in a dialog),
27 (a "Health checks at <ring>" panel with the soak, crash, reporting and
window checks and the impact table, for policy releases) and 28 are built.
27 covers policy releases in full; agent and patch releases show Installed /
failed / not back for their ring from the data their engines already keep. 28: under v2 the Publish & rollout tab
is gone and `/rollout` redirects to `/releases`; ring gates, the promotion
window and freezes, and the release channel moved to Settings › Rollout
(`/settings/rollout`, owners and admins). With v2 off, `/rollout` stays as it
was. 29 is open.

This is mostly moving existing components; no server change is expected.

### Suggestions

1. Keep Releases and Settings › Rollout as the only two places: Releases for
   what is moving, Settings › Rollout for how things move. Add nothing that
   brings back a third.
2. Show agent and patch health checks too (27 is policy-only). Until the
   engines report per-ring health, show "Installed / failed / not back" from
   the data they already have, so all three types look the same.
3. Done (`617168f2`): the Servers preset on "Release a patch" now undoes
   its settings when you switch away and says a maintenance window is needed.
4. Do 29 (tests) and the missing end-to-end flows in item 23 before turning
   `FULL_CHECKS` back on, so the slow suite covers the new screens.
5. Keep the mockup as the reference: change the mock first, then the code.

The mockup (`mockups/simple-policy-rollout.html`, Releases) shows 25–28: the
header says it replaces the Publish & rollout tab, and no Rollout screen is
left apart from Settings › Rollout (rings, presets, windows, approvals).

## Phase 8: Simple for the user, nothing lost (30–38 built)

Phase 7 removed the Publish & rollout page under v2, but some of what it
could do has no home yet. Simple must mean fewer places and fewer choices,
not fewer abilities. First close the gaps, then simplify.

### What the old page did, and where it is now

| Old Publish & rollout ability | Under v2 today | Gap? |
|---|---|---|
| Promote, pause, resume, roll back | Releases row and release detail | No |
| Promote through every ring at once (`promote_all`) | Not offered | **Yes** |
| Promote past a held gate with a reason (force) | Not offered | **Yes** |
| Stop one rollout (halt a scope) | Only the fleet-wide Emergency stop | **Yes** |
| Which devices in a ring have not reported or applied yet | Counts only, no list | **Yes** |
| Soak time left before the next ring | "Done" / "Still soaking", no time | Small |
| Whether enforcement is active or stopped on the fleet | Emergency stop notices only | Check |
| Health checklist and impact against earlier versions | Release detail (policy only) | Agent and patch |
| Ring gates, window and freezes, release channel | Settings › Rollout | No |
| Window and freezes | Also editable from the Releases header dialog | Two places |
| Start an agent update | "New agent update" on Releases | No |
| Rollout history and published versions | Release detail History | No |

### Close the gaps (no new pages)

30. Release detail, under "Next": add **Promote to all rings** and, when a
    gate holds the release, **Promote anyway** (asks for a reason, same
    rules as today).
31. Release detail: **Stop this release** next to Pause, for one release
    only. Emergency stop stays for the whole fleet.
32. Ring cards on release detail: click a ring to see **which devices are
    not on this release yet** (offline, failed, waiting), reusing today's
    ring device list.
33. Health checks: show **soak time left** ("12 min left") and the same
    checks for agent and patch releases from data they already have
    (installed, failed, not back after update).

### Then simplify

34. **One place to change how things move.** The window button on Releases
    shows the state ("Window open · no freeze") and links to Settings ›
    Rollout; it no longer opens its own editor.
35. **One way to start a release.** Replace "New agent update" with a
    **New release** menu: Policy change (opens Policies), Patch (opens
    Release a patch), Agent update. Same three flows, one entry point.
36. **Fewer filters.** Keep Show (Needs you / Moving / Done) and Type. Drop
    "View as": it repeats Type (Security = Policy, IT = Patch and Agent).
    Default Type from the person's role instead, and remember their choice.
37. **One clear next step per row.** Each Releases row shows a single
    button for the next step (Promote, Resume, Review); the rest (Pause,
    Roll back, Stop, Promote to all rings) sit in a "More" menu.
38. **Release detail top to bottom:** what is happening and what to do
    first, then rings, then health and impact, then what changed and
    history. Nothing removed, only ordered by how often people need it.

Each of 30–33 restores something the old page could do, so it ships first.
34–38 only move or merge controls; none removes an ability.



22. Update the parity tests (`Policies.parity`, `Incidents.parity`,
    `Events.parity`, `Rollout.*`, `ApprovalInbox`) so nothing that exists
    today is lost.
23. Add end-to-end tests for these flows:
    - edit a policy, then release, pause, resume and promote it
    - request an approval and decide it
    - redirect an old link to the new inbox
24. Put the new screens behind a feature flag, try them in one workspace
    first, then make them the default.

## Phase 9: Creating a policy, made simple (proposed)

### What it is like today

`/policies/new` is five steps (What data, Where it goes, What happens, Who it
applies to, Review) with about 40 controls, and almost all are open at once.
Only three sections fold away. A first-time author sees detector match mode,
operation presets, whose account, destination mode, hostnames, USB vendor and
product ids, device serials, device ids, device OS, applications, excluded
people, business hours, network, sites, countries, compliance, file owner,
evidence capture, severity, bundle and schedule before saving anything. The
mockup already folds most of these behind "More…"; the live editor does not.
"New policy" and "Templates" are two separate buttons on Policies.

Most policies need four answers: what data, where it goes, what should
happen, and who it applies to. Everything else is a refinement.

### The simple path (nothing removed)

39. **One "New policy" button** opens a chooser: *Start from a template*
    (recommended first, with the packs) or *Start blank*. Templates stop
    being a separate button.
40. **One page, one sentence.** "When **[data]** goes to **[where]**,
    **[Log / Warn / Ask for a reason / Block]** for **[Everyone ▾]**." Each
    blank is a chip picker. The name fills itself ("Aadhaar to AI tools")
    and can be changed. Save sits on the page; no Review step.
41. **Live preview beside it:** "Last 7 days this would have matched 37
    times on 11 people", plus any overlap warning with another policy.
42. **Sensible defaults, shown in the summary, changeable:**
    - match mode All; every operation; any destination; any account
    - severity from the goal (Block → High, Ask for a reason → Medium,
      Warn and Log → Low)
    - evaluation order set automatically
    - the employee message written from the data and channel, in the
      workspace language; Ask for a reason gets the usual reasons
    - evidence capture off; no schedule
    - it starts in Monitoring and ships in the next release (as today)
43. **"More options", folded, under each part of the sentence**, holding
    every control that exists today, grouped by the same four questions:
    - Data: minimum matches and confidence, labels, exact match,
      fingerprints, download source, real file type
    - Where: operations, whose account, destination lists, hostnames,
      USB ids, serials
    - What happens: all verdicts, employee message and languages, link,
      notify, incident, redact, evidence
    - Who: users, device ids, OS, applications, exclusions, business
      hours, network, sites, countries, compliance, file owner, schedule
    A folded group shows a count when something in it is set ("2 set").
44. **Editing an existing policy** opens the same page with every group
    that holds a non-default value already open, so nothing is hidden from
    someone changing it.
45. **Drop "Bundle" from the editor.** Under v2 the release decides what
    ships; the editor only says "Saving adds a pending change".
46. **Advanced view** stays one click away ("Show the rule"), for people
    who want the generated rule or the step-by-step editor.

### Starting blank, from the user's side

Walking the blank path as a first-time admin showed eight problems: an
action was already chosen for them; data was a flat list of detector names
with no search and no "any data"; destinations used system words ("AI
prompt", "Browser upload", "Code push"); nothing showed what the employee
would see; Save worked with nothing picked; after saving they were dropped
on Policies with no next step; the impact number showed before anything was
chosen; and "Everyone except…" was missing. The mockup now answers each:

47. **Say it in your own words.** A box at the top ("Stop Aadhaar going to
    ChatGPT") fills the blanks, with four examples to click. The blanks are
    always shown, so the author checks what was understood.
48. **The sentence is the form.** "When **which data?** goes to **where?**,
    **what should happen?** for **everyone**." Each blank links to its
    question below. Nothing is preselected on a blank policy.
49. **Data grouped as people think of it:** ID numbers, Money, Secrets and
    code, Company files, plus search, plus **Any data** for controlling a
    destination outright (for example every USB copy).
50. **Destinations in everyday words:** AI tools (ChatGPT, Gemini, Copilot,
    Claude), Personal email, USB drives, Websites and uploads, Cloud
    storage, Messaging apps, Code sites, Printers, Copy and paste,
    Bluetooth and shares. Each maps to the rule's channels; the raw channel
    list stays under More options.
51. **Actions in plain words with a preview:** Just record it, Warn them,
    Ask for a reason, Block it, each with one line on what the person
    experiences, and a preview of the actual pop-up the person will see.
52. **Who:** Everyone, Everyone except…, Only some groups.
53. **Save only when it makes sense.** Save is off until data, destination
    and action are chosen, and the page says what is missing. The impact
    card waits for data and destination, then reads "37 times in the last
    7 days, by 12 people. Nobody would have been stopped."
54. **A clear next step after saving:** "Saved, pending, in Monitoring.
    Nobody is blocked or warned yet." with **Release it now**, **Create
    another** and **Back to policies**.

### How we know it is simpler

- From a template: 3 clicks to a saved policy (New policy → template →
  Save).
- Blank: 4 choices plus Save for a working policy.
- Every control in today's editor is still reachable, and the editor
  parity tests still pass.
- Test with two people who have not used the console: they create "Block
  Aadhaar to AI tools" without help.

## Suggested order

Items 1 and 4 first (low risk, a quick visible win). Then Phase 4. Then
2 → 3 → 5, which carry the most risk because they're mainly server work.

## Not changed by this proposal

Device control, Data types, Remote sessions, Compliance and Audit log.

Status (12 December 2026): 30–33 are on release detail (Promote anyway,
Promote to all rings and Stop this release for policy releases, each with a
reason; a ring card lists its devices not on the release; soak time left;
Installed / failed / not back for agent and patch). 34–38 are on Releases:
the window button links to Settings › Rollout; a New release menu (Policy
change, Patch, Agent update); "View as" is gone and Type starts from the
role and is remembered; each row has one next step with the rest under
More; release detail runs what is happening, rings, health, what changed,
history. Promote to all rings and Stop are policy-only for now: the agent
and patch engines have their own pages for them.
