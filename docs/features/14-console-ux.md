# Console experience

The console (`web/console`, Vite + React) is one application with one set of
pages. How it is laid out is a function of the viewport, decided in two places
that are written from the same numbers: `src/lib/responsive.ts` holds the
breakpoints and the small-screen navigation rules as plain functions with
tests, and `src/styles.css` carries the matching media queries. This file is
where the shell's own behaviour is written down; a page's behaviour stays in
the pillar that owns the page.

## Status

| Status | Items |
| --- | --- |
| Shipped | 2 |

## Shipped

### The pages say what the product does

The shell is still six sections. These pages were telling a wider story than
the code, and the copy now matches the behaviour.

- **New policy** opens the template gallery (`PolicyTemplates` inside
  `Policies.tsx`). Blank policy starts the editor. `/policy-templates`
  redirects to `/policies/new`. Cancel still returns to the policy list.
- **AI response.** When the rule can reach `ai_response` and the verdict is
  block, quarantine or justify, the editor says that verdict does not stop a
  reply already shown (`PolicyEditor.tsx`).
- **Software** says the Windows uninstall list. macOS and Linux report nothing
  (`Software.tsx`).
- **Patches** has one tab strip. The fifth tab is Trend. The route stays
  `/patches/reports` (`Patches.tsx`, `nav.ts`).
- **Agent updates.** Automatic and Hold at pilot are on Publish & rollout
  (`AgentVersionCard.tsx`). Security controls keeps a status line.
- **Settings** groups Members, Sign-in and Directory under People & sign-in.
  Break-glass is its own heading. Risk scoring is a tile under Security
  controls. Notification preferences stay a settings tile; the bell stays the
  inbox (`nav.ts`, `SettingsHome.tsx`).
- **Home.** “People with the most risk” links to the Adaptive watchlist
  (`Dashboard.tsx`).

Queue item 1 in [ENTERPRISE_PLATFORM.md](../ENTERPRISE_PLATFORM.md).

### Small screens
`src/lib/responsive.ts`, `src/lib/useMediaQuery.ts`, `src/components/Sidebar.tsx`,
`src/components/Topbar.tsx`, the phone section at the end of `src/styles.css`, and
small changes to the six pages a person is likely to open from a phone. Boards:
`design/console/boards/Phone*.dc.html` and `TabletOverview.dc.html`.

- **Three layouts, two numbers.** Below 900px is a phone, 900px to 1180px is a
  tablet, wider is the desktop the rest of the console was designed for. The
  numbers live once in `responsive.ts`; `useMediaQuery` (built on
  `useSyncExternalStore`, so the first render is already right and a server or
  a test without a window gets the desktop answer) asks the browser the exact
  queries written from them, and the stylesheet's `@media` blocks repeat them.
  Where the DOM has to differ -- which navigation renders, whether sign-out is in
  the top bar -- the components read the hook; where only the styling differs,
  CSS does it alone.
- **Phone shell.** The sidebar becomes a fixed bottom tab bar (`.phone-tabs`):
  Overview, Incidents, Approvals, Fleet, and More. The Fleet tab lights for every
  page in the Fleet group, so Events opened from the sheet still shows where you
  are (`activeTab`). More opens a sheet listing the remaining navigation for the
  role, grouped as the sidebar groups it (`moreSheetGroups`, which drops
  Organization for analysts and auditors exactly as `groupsFor` does), with the
  person and **Sign out** at the foot. The sheet closes on navigation, on Escape
  and on a tap outside. The top bar keeps the workspace chip (mark and name, the
  seat count hidden) and an icon-only theme toggle. Only one navigation is in the
  document at a time, so a screen reader finds one, not three.
- **Tablet shell.** The sidebar collapses to a 72px icon rail (`.rail-nav`): 44px
  icons, the page name as both tooltip and accessible name, a separator carrying
  the group's name where a group header would be, nothing to fold. Pages keep
  their desktop layouts; the two-column ones already stack under 1100px.
- **Pages at phone width.** Done in CSS first. Grids go to one column, stat tiles
  two across, buttons and inputs to 44px, chips to 36px, and a status tablist
  becomes a row of chips that scrolls sideways. Tables marked `.table-cards` turn
  into card lists: each row is a two-column grid of cells captioned by their
  `data-label`, with `data-wide` cells (hostname, message, the action column, an
  inline confirmation) spanning the card. Per page: the Dashboard is 2×2 tiles,
  the risk-band bar and the newest-open list; Incidents is a card list whose
  selected incident opens as a full-screen sheet with the timeline, notes and
  Resolve; Approvals cards carry a full-width note field and Approve / Deny
  side by side; Devices cards keep Retire, Revoke certs and Query, with the
  existing `ConfirmReason` opening inline beneath the card; Events swaps the
  filter rail for two chip rows (time window; Would block, Risk ≥ 60, one chip
  per channel) over the same filter state, folds each card's risk derivation
  behind a "Why N" disclosure, and pages five at a time ("Load 5 more"); Rollout
  stacks the gate card (Promote, Promote anyway, Halt with its reason) over the
  rings list and the enforcement card, every control a full-width row.
- **Verifying it.** `scripts/mock-api.mjs` serves the built console with fixture
  rows shaped like the boards (Acme India, monitor mode) and answers the GET
  endpoints these six pages read, so the layouts can be screenshotted or
  eyeballed without a control plane. It is not in CI and nothing imports it.
- **Not built, and why.** The boards' phone Devices sheet shows a per-device
  "Query device" answer inline; the console still reports a query's answer in the
  page notice, as the desktop does, because the agent answers only `device_info`
  and the notice already carries it. The phone Incidents board's "Back to list" is
  the panel's existing close button.

## Related pillars

- [05 Incident response & risk](05-incident-response-risk.md) -- the Incidents and
  Approvals pages.
- [06 Fleet visibility](06-fleet-visibility.md) -- the Devices and Events pages,
  and the theme toggle.
- [04 Policy enforcement](04-policy-enforcement.md) -- the Rollout page.
