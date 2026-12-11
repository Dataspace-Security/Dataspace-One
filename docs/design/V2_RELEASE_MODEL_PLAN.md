# v2 release model: build plan

Mockup: [mockups/simple-policy-rollout.html](mockups/simple-policy-rollout.html)
(open it in a browser; sample data, no server). In the mockup, **NEW** marks
something added and **CHANGED** marks something the v2 model changes.
Everything else matches the live console and must not be lost.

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

## Testing and rollout

22. Update the parity tests (`Policies.parity`, `Incidents.parity`,
    `Events.parity`, `Rollout.*`, `ApprovalInbox`) so nothing that exists
    today is lost.
23. Add end-to-end tests for these flows:
    - edit a policy, then release, pause, resume and promote it
    - request an approval and decide it
    - redirect an old link to the new inbox
24. Put the new screens behind a feature flag, try them in one workspace
    first, then make them the default.

## Suggested order

Items 1 and 4 first (low risk, a quick visible win). Then Phase 4. Then
2 → 3 → 5, which carry the most risk because they're mainly server work.

## Not changed by this proposal

Device control, Data types, Remote sessions, Compliance and Audit log.
