# End-to-end smoke test

The real server against a real PostgreSQL, serving the real console build to a
real Chromium. One command, a few minutes, and a screenshot of every page in
both colour schemes.

```
make e2e
```

This is the tool for the final review of a branch: the Go and vitest suites
prove each layer against its own fixtures, and this is the one check that the
layers agree with each other — that the console's `api.ts` asks for what the
server's `routes()` serves, that the session cookie survives a full page load,
that a button on a page writes a row the next page can read back.

## What a run does

`e2e/run.sh`, from the repository root:

1. **Database.** Uses `dlp_e2e` on the local PostgreSQL (`postgres:postgres@127.0.0.1`),
   creating it with `sudo -u postgres createdb` if it is missing (falling back
   to the superuser over TCP when there is no passwordless sudo). Set
   `DLP_E2E_DATABASE_URL` to a superuser connection string to use a database you
   manage instead; it is never created or dropped for you.
2. **Seed.** `go run ./e2e/cmd/seed` bootstraps the roles and applies every
   migration exactly the way `internal/server/storetest` does for the test
   suites, then writes one tenant through the store package: Acme India
   (`acme-india`) with an owner `samiran@acme.in`, an admin, an analyst and an
   auditor; twelve Windows devices (two quarantined); four policies (one disabled)
   and a published bundle every device reports running; forty events across USB,
   browser upload, AI prompt, email, cloud sync, print, clipboard, screenshot and
   FIM, with would-block verdicts the agent recorded in monitor mode; six
   incidents — two new, two investigating, two resolved — with notes; two
   approval requests, one pending and one denied; and a handful of audit entries.
   Re-running empties every table first, so the fixture is identical on every
   run. The seed prints a JSON summary to `e2e/out/seed.json` that the browser
   script reads (which device to retire, who the owner is).
3. **Builds.** `npm run build` in `web/console` (skip with
   `DLP_E2E_SKIP_CONSOLE_BUILD=1` when `dist/` is already current) and
   `go build ./cmd/dssone-server` into `e2e/out/`.
4. **Server.** Starts `dssone-server` on a free port with `-console-dir
   web/console/dist` and `-dev-principal acme-india:samiran@acme.in`, the
   development sign-in path that makes the console's *Access token* tab appear.
   No `DLP_CA_KEK`, no SMTP, no licence: the configuration a first local run
   lands in. Waits for `/readyz`.
5. **Smoke.** `node e2e/smoke.mjs` signs in through the Access token tab, visits
   every route in `web/console/src/lib/nav.ts` plus `/my-activity` in light and
   dark, then runs the three flows below. The server is stopped when it exits,
   and the script's exit code is the run's.

Everything the run produced is under `e2e/out/` (gitignored):

| file | what |
|---|---|
| `light/*.png`, `dark/*.png` | one full-page screenshot per route per scheme, plus `login.png` and the `flow-*.png` end states |
| `result.json` | passed steps, grouped warnings, failures with their messages |
| `seed.json` | the fixture summary the seed printed |
| `server.log` | the server's structured log for the run |
| `console-build.log` | the console build output, when it was built |

## What counts as a failure

A step fails, naming itself, when:

- the page never shows its `<h1>` (the message includes whatever notice or
  empty state the page showed instead);
- the browser raised an uncaught exception (`pageerror`);
- an API request answered 4xx or 5xx other than 404, or never answered at all;
- a flow's end state is not what the backend reports — every flow re-reads the
  record through the API after acting on the page.

A **404 from the API is a warning**, not a failure: it is what a page merged
ahead of its endpoint looks like, and the integrator reads the warning list to
see which pairs are still apart. Console errors are also warnings, grouped by
message so a stylesheet refused on every page is one line, not fifty.

The run paces itself under the server's per-user API rate limit (600 calls a
minute, `internal/server/api/ratelimit.go`): before each page it checks how
many calls the last minute used and pauses, saying so, when fewer than 150
remain. That is the limit working, not a fault.

A page that calls the same endpoint more than 40 times in one load is in a
**re-fetch loop**. The script refuses the calls past 40 in the browser (so one
page cannot spend the whole minute's budget and fail every page after it) and
fails the step as a `request storm`, naming the endpoint and the count.
`result.json` carries every step's API calls by method and path under
`traffic`, which is where to look when a page is slow or expensive.

For debugging one page: `E2E_ROUTES="/audit,/siem"` narrows the sweep to those
routes and `E2E_SKIP_FLOWS=1` leaves the flows out. Both are read by
`smoke.mjs`, so they work through `make e2e` as well.

## The flows

Each one drives the page the way a person would and then checks the backend.

1. **Resolve an incident with a note** (`/incidents`): opens the top open
   incident, adds a note through the panel, resolves it as a true positive,
   then confirms through `GET /api/v1/incidents` and `.../notes`.
2. **Retire a device with a reason** (`/devices` then `/audit`): retires the
   device the seed set aside (`retire_device` in `seed.json`), typing the reason
   into the inline confirmation, confirms `RetiredAt` and the reason through the
   API, then finds the `device.retire` row carrying that reason and the actor's
   email on the Audit log page.
3. **Create then disable a service account** (`/settings`): creates an analyst
   service account with a unique identifier, sees it listed active, disables
   it, sees it listed disabled, and confirms both states through the API.

## Adding a flow

In `e2e/smoke.mjs`, after the existing flows:

```js
await step("flow: what the person is doing", async () => {
  await budget.reserve("short name");   // stay under the API rate limit
  watcher.reset();                       // attribute errors to this step
  await page.goto("/the-page", { waitUntil: "networkidle" });
  // drive it with Playwright locators: getByRole, getByLabel, locator("tbody tr", { hasText })
  // ...
  const rows = await apiGet("/api/v1/things", "things"); // second arg unwraps {things: [...]}
  if (!rows.some(...)) throw new Error("say what the backend shows instead");
  await page.screenshot({ path: path.join(OUT, "light", "flow-thing.png"), fullPage: true });
  assertClean("flow: thing", watcher.state);
});
```

Throw with a message that says what was expected and what was seen; the step
name is added for you. If the flow needs fixture data, add it to
`e2e/cmd/seed/main.go` through the store package and put anything the script
must know (an id, a hostname) into the `Summary` it prints — the script should
never guess which row it is looking at.

Prefer selectors a person would recognise: roles and labels over CSS classes.
The one CSS hook used today, `form.confirm-inline`, is the `ConfirmReason`
component every destructive action in the console shares.

## Prerequisites

- PostgreSQL 16 reachable as a superuser at `postgres:postgres@127.0.0.1:5432`
  (or `DLP_E2E_DATABASE_URL`), with `psql` on PATH — the seed runs
  `deploy/bootstrap.sql` through it, as the test suites do.
- Go, Node 22 and the console's `node_modules` (`npm ci` in `web/console`, or a
  symlink to an existing one).
- `playwright-core` — resolved from `web/console/node_modules`, then from the
  global `playwright` package (`npm i -g playwright`); or set
  `E2E_PLAYWRIGHT_CORE` to its directory.
- A Chromium binary — `/opt/pw-browsers/chromium-1194/chrome-linux/chrome`, any
  `chromium-*` under `/opt/pw-browsers`, or `E2E_CHROMIUM`.

## Why this is not in CI yet

The Go suites bring their own PostgreSQL through testcontainers; this harness
does not. It needs a cluster it may create a database on and run
`bootstrap.sql` against as a superuser, a Chromium binary, and the console's
toolchain, and a run takes several minutes largely spent waiting on the rate
limiter. None of that is hard to provide in CI — a Postgres service container
and `npx playwright install chromium` cover it — but it has not been done, and
until it has, `make e2e` is a step the integrator runs by hand before a merge
and after one. When it goes into CI it should be its own job, not part of
`make test-ci`: a Chromium that fails to start must not read as a tenant
isolation failure.
