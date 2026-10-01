# 14. Console search and the command palette

Design board: `design/console/boards/Palette.dc.html`.

## Search endpoint

`GET /api/v1/search?q=<text>&limit=<n>` (`internal/server/api/search.go`, store side in
`internal/server/store/search.go`). One request, one tenant, a handful of hits per kind of
thing:

```json
{
  "query": "priya", "exact": false,
  "devices":   [{ "id": "…", "hostname": "IN-LT-0417", "user": "priya.n@acme.in", "status": "monitor" }],
  "users":     [{ "id": "…", "email": "priya.n@acme.in", "display_name": "Priya N", "role": "analyst" }],
  "incidents": [{ "id": "…", "summary": "High · usb", "risk_score": 72, "status": "new", "user": "priya.n@acme.in" }],
  "policies":  [{ "id": "…", "name": "PII exfil via web upload", "severity": "high", "enabled": true }],
  "datasets":  [{ "id": "…", "name": "customers-in", "records": 1200 }]
}
```

Matching is case-insensitive substring over identifying columns only -- hostnames and
machine ids, emails and display names, policy and dataset names, an incident's actor,
channel, severity and the start of its id -- with prefix matches sorted first. `%`, `_` and
`\` in the text are escaped before they reach `LIKE`, so a query of `%` finds nothing rather
than everything (store test). Every group is always present, empty or not, and each is
capped at 5: `limit` may lower that, never raise it. An empty or whitespace-only `q` is a
400, as is anything over 200 characters. No audit row: this is a read.

Two short-circuits. Text that is a UUID naming one of the tenant's incidents, or that equals
a device's hostname outright, returns that one thing alone with `exact: true` -- pasting an
id from a ticket lands on the incident, not on five things sharing a prefix.

Open to every authenticated role, because every role has somewhere to go: an auditor types a
hostname to reach the device like anyone else. Scoped by role in one place: console accounts
(`users`) are searched only for owners and admins, since the Settings page a user result
opens is theirs alone and the palette promises that what it lists can be opened. Tenant
scoping is RLS as everywhere else; tenant B pasting tenant A's incident id gets an empty
answer, not a 404 that confirms the id exists.

Nothing an event holds is searched. Matches and evidence sit behind the `may_view_evidence`
grant (see feature 05), and a search box that found them would be that grant's bypass; a
test seeds an incident whose event path and evidence both carry words the search is then
asked for, and asserts every group comes back empty. Tested in
`internal/server/api/search_test.go`: every kind of result, event contents never read, role
scoping, tenant isolation, empty-query 400, the per-group cap, both short-circuits, 401
without credentials.

No migration. Per-tenant tables of this size answer an `ilike` under RLS in well under the
palette's debounce; trigram indexes can follow in their own numbered migration if a tenant's
fleet ever proves otherwise.

## Command palette

`web/console/src/components/CommandPalette.tsx`, mounted in the shell (`App.tsx`) and opened
three ways: ⌘K / Ctrl+K anywhere (the chord toggles), the search box in the top bar
(`components/Topbar.tsx` -- clicking it or typing into it opens the palette carrying the
text; the box itself never holds any), or the "Go to…" action inside the palette.

A `role="dialog"` with `aria-modal`, the query box a combobox over a listbox of rows. Focus
is held inside: Tab steps the scope chips (All, Pages, Devices, Users, Incidents, Policies,
Actions) rather than leaving, Shift+Tab steps back, Esc closes, ↑/↓ move with wrap-around,
Enter opens, the mouse moves the cursor without taking focus from the box. Pages and Actions
are matched locally and show at once; the server is asked 150 ms after typing pauses and its
groups slot in beneath, with answers to superseded queries dropped. An exact server hit
shows alone. Rows are real links, so a modified click still opens a new tab.

Where a row goes: a page to its route; a device to `/devices?q=<hostname>` (the Devices page
pre-fills its filter from `?q=`); an incident to `/incidents?id=<id>` (the Incidents page
selects it from `?id=`); a user to Settings; a policy to Policies; a dataset to Datasets. The
Actions group holds Go to… (switches to the Pages scope), Toggle theme (cycles like the top
bar button and stays open so the change is seen) and Sign out.

The rules live in `web/console/src/lib/palette.ts` with DOM-less tests in
`palette.test.ts`: query normalisation, label ranking (exact > prefix or word start >
anywhere), which pages a role may see, how server rows become rows with somewhere to go,
exact-hit handling, scope narrowing, index wrap-around, scope cycling, the shortcut chord
and the platform hint.

Not built from the board: the "Publish bundle…" and "Disable enforcement…" commands, which
need confirmations and reasons the palette has no room for and which their own pages already
provide; and the per-row counts in page subtitles ("3 waiting on a decision"), which would
cost a request per page on every keystroke.
