# v2 Policies and Releases: UI, UX and user-experience review

Reviewed 12 December 2026 on the console as built (Policies, policy page,
policy editor, Releases, release detail, Settings › Rollout, Release a patch).
Three lenses: a visual (UI) reviewer, an interaction (UX) reviewer, and a
first-week admin. The goal: an admin does each job the easiest way, in one
obvious place.

## What works

- One vocabulary: State (Monitoring, Warning, Enforcing) and Goal (Log, Warn,
  Justify, Block) read the same on the list, the policy page and Incidents.
- Releases is one table for every type, with a ring bar that shows where each
  release is at a glance.
- Every risky action asks for a reason and is audited; readers see no buttons.
- Two places for rollout: Releases (what is moving) and Settings › Rollout
  (how things move).

## Findings

### Visual (UI)

| # | Finding | Status |
|---|---|---|
| U1 | The "Where it stands" bars were all the same teal, so the current step did not stand out. | Fixed: the current step is solid and pulses, earlier steps are lighter, later ones grey. |
| U2 | Ring cards and release rows appeared all at once and felt static. | Fixed: they rise in one after another, bars fill, the ring a release is in pulses. Respects reduced motion. |
| U3 | Empty rings read "Passed" next to `0 / 0`, which looks like a bug. | Fixed: "Skipped · no devices". |
| U4 | Policies showed the release twice: the rollout card and a one-line "POLICY Policy bundle v1" strip below it. | Fixed: the strip is gone; the card links to the release. |
| U5 | In the Policies rollout card the ring names "Passed through" are cut off in the Pilot and Canary boxes. | Fixed: the chip reads "Skipped", the tooltip says why. |
| U6 | The Releases header holds a description, a window link, New release and Emergency stop; the description wraps to two lines. | Open: drop "This page replaces Publish & rollout" after the first release of v2. |

### Interaction (UX)

| # | Finding | Status |
|---|---|---|
| X1 | The Policies table looked as if it had three controls for one idea. | Checked: they are different. State is how far the policy has rolled; Status is whether devices run the saved version (Live, Changed since v9, Unknown), and Order is evaluation order. Status stays; nothing to merge. |
| X2 | "Latest change" and "Last changed" show the same person and time side by side. | Fixed: "Last changed" is hidden by default (View brings it back); the version link moved next to the policy name so history stays one click away. |
| X3 | Policy names are truncated ("Aadhaar to removable…") while other columns have spare room. | Open: give Policy a wider minimum. |
| X4 | The policy page has no way back from Enforcing (only forward). | Open: "Move back to Warning" in the same menu, with the same preview. |
| X5 | Release detail has two lists called "Health checks at …" and "Checks". | Fixed: the list is now "Check results". |
| X6 | The editor shows "Where it stands" above the five steps, pushing the first step down. | Fixed: the editor shows it as one slim row (compact), the policy page keeps the full card. |
| X7 | The Releases filter row has two segmented controls plus the status tabs; on a narrow window they overlap the New release menu. | Checked: both already sit in one wrapping row; no change. |
| X8 | "Promote to all rings" and "Stop this release" existed only for policy releases. | Fixed for agent updates (the release API now has promote-all and halt for policy and agent). A patch has neither by design: its engine only advances. |

### First-week admin

| # | Finding | Status |
|---|---|---|
| A1 | "Every device is in Monitor mode, so nothing is blocked yet" is the most important sentence on Policies but looks like any other banner. | Open: make it the page's primary call to action ("Move devices to Enforce"), linking to Devices. |
| A2 | Nothing says what Promote will do before you click it. | Open: the confirm should name the ring, the devices reached and the soak, as the old page did (`rolloutPromote.ts` already writes the text). |
| A3 | A new admin cannot tell if a release is healthy without opening it. | Open: show one sentence on the row ("1 device reporting, needs 2") taken from the health check. |
| A4 | After Emergency stop there is no obvious way back on the Releases page. | Open: show "Release emergency stop" in the header while it is engaged. |

## Order of work

1. X1, X2, X3: one State control and a wider name on Policies.
2. A1, A2, A4: the three moments where an admin is most likely to hesitate.
3. X4, X5, X6, X7, U5, U6.
4. X8 and A3 once the engines expose what they need.
