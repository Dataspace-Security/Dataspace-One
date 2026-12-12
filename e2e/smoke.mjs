// End-to-end smoke test for the console, driven through a real Chromium
// against the real server. e2e/run.sh starts the server and hands this script
// its address; see e2e/README.md for the whole picture and for adding a flow.
//
// What it asserts, in order:
//
//   1. Sign-in through the Access token tab works.
//   2. Every route the sidebar knows (read from src/lib/nav.ts) plus
//      /my-activity renders its page head with no uncaught page error and no
//      failed API request, in both colour schemes, with a screenshot of each.
//      A 404 from the API is a warning, not a failure: it is how a page built
//      ahead of its endpoint looks before the two are merged.
//   3. Three flows that write through the real backend: resolve an incident
//      with a note, retire a device with a reason and find it in the audit
//      log, create and then disable a service account.
//
// A failure names its step and says what was seen. The exit code is 1 if any
// step failed and 0 otherwise; warnings never change it.

import { execSync } from "node:child_process";
import { createRequire } from "node:module";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

const BASE = (process.env.E2E_BASE_URL ?? "http://127.0.0.1:8443").replace(/\/$/, "");
const TOKEN = process.env.E2E_TOKEN ?? "e2e-dev-token-0123456789";
const OUT = process.env.E2E_OUT ?? path.join(here, "out");
const NAV = process.env.E2E_NAV ?? path.join(root, "web/console/src/lib/nav.ts");
const SEED = process.env.E2E_SEED ?? path.join(OUT, "seed.json");
const STEP_TIMEOUT = 20_000;
// The server allows one signed-in user 600 API calls per fixed minute
// (internal/server/api/ratelimit.go). Fifty page loads at five to twelve
// calls each gets there in under two minutes, so the run paces itself: it
// never starts a page with fewer than this many calls of headroom left in
// the trailing minute. The trailing count is always at least the fixed
// window's, so staying under it here stays under the limit there.
const API_LIMIT_PER_MINUTE = 600;
const API_BUDGET_PER_PAGE = 150;
// A page that asks the same endpoint this many times in one step is in a
// re-fetch loop. Further calls to that path are refused in the browser so
// the loop cannot burn the whole rate limit and fail every page after it;
// the step fails naming the endpoint and the count.
const STORM_LIMIT = 40;

// --- Locating the browser and its driver ------------------------------------

/**
 * playwright-core is resolved rather than imported: it is not a dependency of
 * the console (nothing in production needs it), so it is taken from wherever
 * this machine keeps it -- the console's node_modules if someone installed
 * it there, else the global `playwright` package that ships it.
 */
function loadPlaywright() {
  const candidates = [process.env.E2E_PLAYWRIGHT_CORE].filter(Boolean);
  candidates.push(path.join(root, "web/console/node_modules/playwright-core"));
  try {
    const globalRoot = execSync("npm root -g", { encoding: "utf8" }).trim();
    candidates.push(path.join(globalRoot, "playwright/node_modules/playwright-core"));
    candidates.push(path.join(globalRoot, "playwright-core"));
    candidates.push(path.join(globalRoot, "playwright"));
  } catch {
    // npm not on PATH; the local candidates still apply.
  }
  const require = createRequire(import.meta.url);
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "package.json"))) {
      return { pw: require(dir), from: dir };
    }
  }
  throw new Error(
    "playwright-core not found. Tried:\n  " +
      candidates.join("\n  ") +
      "\nInstall it (npm i -g playwright) or set E2E_PLAYWRIGHT_CORE to its directory.",
  );
}

function findChromium() {
  const explicit = process.env.E2E_CHROMIUM;
  if (explicit) return explicit;
  const preferred = "/opt/pw-browsers/chromium-1194/chrome-linux/chrome";
  if (fs.existsSync(preferred)) return preferred;
  const base = "/opt/pw-browsers";
  if (fs.existsSync(base)) {
    for (const entry of fs.readdirSync(base).sort().reverse()) {
      if (!entry.startsWith("chromium-")) continue;
      const candidate = path.join(base, entry, "chrome-linux/chrome");
      if (fs.existsSync(candidate)) return candidate;
    }
  }
  throw new Error(
    `Chromium not found at ${preferred} or under ${base}. Set E2E_CHROMIUM to a Chrome/Chromium binary.`,
  );
}

// --- Routes -----------------------------------------------------------------

/**
 * nav.ts is TypeScript, and this script is plain Node. Rather than compile it,
 * read the `to:` paths out of it: the file is data by design (see its own
 * header), and every entry is a string literal.
 */
function routesFromNav(file) {
  const src = fs.readFileSync(file, "utf8");
  const routes = [];
  // Routes that exist only behind the v2 flag (lib/v2flag.ts) are not mounted
  // in a default console, so a default-flag sweep must not visit them.
  // "/rollout" is the old Publish & rollout page, now a redirect to
  // /releases (a flow below checks it), so it is not swept as a page.
  const v2Only = new Set(["/releases", "/rollout"]);
  for (const m of src.matchAll(/\bto:\s*"([^"]+)"/g)) {
    if (v2Only.has(m[1])) continue;
    if (!routes.includes(m[1])) routes.push(m[1]);
  }
  if (!routes.includes("/my-activity")) routes.push("/my-activity");
  if (routes.length < 5) {
    throw new Error(`only ${routes.length} routes found in ${file}; the regex no longer matches it`);
  }
  return routes;
}

function slugOf(route) {
  return route === "/" ? "dashboard" : route.replace(/^\//, "").replace(/\//g, "-");
}

// --- Harness ----------------------------------------------------------------

const failures = [];
const warnings = [];
const passed = [];
// API calls per step, by method and path: how much of the rate limit each
// page costs, and the first thing to look at when a page is slow.
const traffic = {};
// The page watcher once it exists, so step() can report each step's traffic.
let activeWatch;

async function step(name, fn) {
  const state = activeWatch?.state;
  const started = Date.now();
  try {
    await fn();
    passed.push(name);
    console.log(`  ok   ${name} (${Date.now() - started}ms${state ? `, ${state.apiCalls.length} API calls` : ""})`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    failures.push({ step: name, message });
    console.log(`  FAIL ${name}\n       ${message.split("\n").join("\n       ")}`);
  }
  if (state) {
    const counts = {};
    for (const c of state.apiCalls) counts[c] = (counts[c] ?? 0) + 1;
    traffic[name] = counts;
  }
}

function warn(step, message) {
  warnings.push({ step, message });
  console.log(`  warn ${step}: ${message}`);
}

/**
 * Warnings collapsed by message, so a console error every page repeats --
 * a stylesheet the CSP refuses, say -- is one line naming the pages rather
 * than fifty lines hiding the one warning that is different.
 */
function groupedWarnings() {
  const groups = new Map();
  for (const w of warnings) {
    const key = w.message.slice(0, 160);
    const g = groups.get(key) ?? { message: key, steps: [] };
    if (!g.steps.includes(w.step)) g.steps.push(w.step);
    groups.set(key, g);
  }
  return [...groups.values()];
}

/** Keeps the run under the server's per-user API rate limit. */
function apiBudget(page) {
  const stamps = [];
  page.on("request", (req) => {
    if (req.url().includes("/api/")) stamps.push(Date.now());
  });
  const recent = () => {
    const cutoff = Date.now() - 60_000;
    while (stamps.length && stamps[0] < cutoff) stamps.shift();
    return stamps.length;
  };
  return {
    recent,
    async reserve(step) {
      const used = recent();
      const headroom = API_LIMIT_PER_MINUTE - used;
      if (headroom >= API_BUDGET_PER_PAGE) return;
      const wait = stamps[0] + 60_000 - Date.now() + 500;
      console.log(`  ...  ${step}: ${used} API calls in the last minute; pausing ${Math.ceil(wait / 1000)}s to stay under the rate limit`);
      await new Promise((r) => setTimeout(r, wait));
      return this.reserve(step);
    },
  };
}

/**
 * What a page shows instead of its head: the notice or empty-state text,
 * preceded by any request storm the watcher saw -- a refused storm surfaces
 * on the page as "Failed to fetch", and the storm is the cause worth naming.
 */
async function describeMain(page, state) {
  const parts = [];
  for (const [key, n] of Object.entries(state?.storms ?? {})) {
    parts.push(`request storm: ${key} called ${n}+ times (re-fetch loop; calls past ${STORM_LIMIT} refused)`);
  }
  const notice = await page.locator("main .notice, main .empty").allTextContents().catch(() => []);
  const text = notice.map((t) => t.trim()).filter(Boolean).join(" | ");
  parts.push(text ? `page shows: ${text.slice(0, 300)}` : "no notice or empty state visible either");
  return parts.join("; ");
}

/**
 * Everything the browser reports while a step runs: uncaught exceptions,
 * console errors, API responses that were not 2xx/3xx, and requests that
 * never got a response. Reset per step so a failure is attributed to the
 * page that caused it.
 */
function watch(page) {
  const state = {
    pageErrors: [], consoleErrors: [], apiFailures: [], notFound: [], netFailures: [], apiCalls: [], storms: {},
  };
  page.on("pageerror", (err) => state.pageErrors.push(err.message));
  // Every API call passes through here. Counted per method and path, and
  // refused once a path crosses STORM_LIMIT in the current step.
  const perPath = new Map();
  page.route("**/api/**", (route) => {
    const req = route.request();
    const key = `${req.method()} ${new URL(req.url()).pathname}`;
    state.apiCalls.push(key);
    const n = (perPath.get(key) ?? 0) + 1;
    perPath.set(key, n);
    if (n > STORM_LIMIT) {
      state.storms[key] = n;
      return route.abort("blockedbyclient");
    }
    return route.continue();
  });
  page.on("console", (msg) => {
    if (msg.type() === "error") state.consoleErrors.push(msg.text());
  });
  page.on("response", (res) => {
    const url = res.url();
    if (!url.includes("/api/")) return;
    const status = res.status();
    if (status < 400) return;
    const entry = `${res.request().method()} ${url.replace(BASE, "")} -> ${status}`;
    if (status === 404) state.notFound.push(entry);
    else state.apiFailures.push(entry);
  });
  page.on("requestfailed", (req) => {
    const text = req.failure()?.errorText ?? "failed";
    // A navigation cancels in-flight fetches; that is the test moving on,
    // not the product failing. A request this script refused as part of a
    // storm is reported by assertClean as the storm, not one by one.
    if (text.includes("ERR_ABORTED") || text.includes("ERR_BLOCKED_BY_CLIENT")) return;
    state.netFailures.push(`${req.method()} ${req.url().replace(BASE, "")} -> ${text}`);
  });
  const reset = () => {
    for (const k of Object.keys(state)) {
      if (Array.isArray(state[k])) state[k].length = 0;
      else state[k] = {};
    }
    perPath.clear();
  };
  return { state, reset };
}

/** Turn the watcher's findings into a failure (throw) or warnings. */
function assertClean(name, state, { allow401 = false } = {}) {
  const problems = [];
  for (const [key, n] of Object.entries(state.storms)) {
    problems.push(
      `request storm: ${key} was called ${n}+ times in one page load (a re-fetch loop; ` +
        `calls past ${STORM_LIMIT} were refused in the browser to protect the rate limit)`,
    );
  }
  if (state.pageErrors.length) problems.push(`uncaught page error: ${state.pageErrors.join(" | ")}`);
  const api = allow401 ? state.apiFailures.filter((e) => !e.endsWith("-> 401")) : state.apiFailures;
  if (api.length) problems.push(`failed API request: ${api.join(" | ")}`);
  if (state.netFailures.length) problems.push(`request never answered: ${state.netFailures.join(" | ")}`);
  for (const nf of state.notFound) warn(name, `404 (feature not merged yet?): ${nf}`);
  // Console errors are reported but not failed on: the browser logs a line
  // for every non-2xx fetch, which the 404 rule above already covers.
  const consoleOnly = state.consoleErrors.filter((c) => !/Failed to load resource/.test(c));
  for (const c of consoleOnly) warn(name, `console.error: ${c.slice(0, 200)}`);
  if (problems.length) throw new Error(problems.join("\n"));
}

// --- The run ----------------------------------------------------------------

async function main() {
  const { pw, from } = loadPlaywright();
  const executablePath = findChromium();
  // E2E_ROUTES="/audit,/siem" narrows the sweep to those routes and
  // E2E_SKIP_FLOWS=1 leaves the flows out, for debugging one page quickly.
  let routes = routesFromNav(NAV);
  if (process.env.E2E_ROUTES) {
    const only = process.env.E2E_ROUTES.split(",").map((r) => r.trim()).filter(Boolean);
    routes = routes.filter((r) => only.includes(r));
    for (const r of only) if (!routes.includes(r)) routes.push(r);
  }
  const skipFlows = process.env.E2E_SKIP_FLOWS === "1";
  const seed = fs.existsSync(SEED) ? JSON.parse(fs.readFileSync(SEED, "utf8")) : {};
  const retireHost = seed.retire_device ?? "ACME-DEL-012";

  console.log(`e2e smoke against ${BASE}`);
  console.log(`  playwright-core from ${from}`);
  console.log(`  chromium ${executablePath}`);
  console.log(`  routes: ${routes.join(" ")}`);

  fs.mkdirSync(path.join(OUT, "light"), { recursive: true });
  fs.mkdirSync(path.join(OUT, "dark"), { recursive: true });

  const browser = await pw.chromium.launch({
    executablePath,
    headless: true,
    // Containers and CI runners run as root, where Chromium's sandbox refuses
    // to start. Nothing untrusted is loaded.
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  const context = await browser.newContext({
    baseURL: BASE,
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1,
  });
  context.setDefaultTimeout(STEP_TIMEOUT);
  const page = await context.newPage();
  const watcher = watch(page);
  activeWatch = watcher;
  const budget = apiBudget(page);

  // The browser's own fetch, with the session cookie: how a flow confirms
  // the backend agrees with what the page shows. `key` unwraps the list
  // envelope the API uses ({devices: [...]}, {incidents: [...]}).
  const apiGet = async (p, key) => {
    const res = await context.request.get(BASE + p);
    if (!res.ok()) throw new Error(`${p} -> ${res.status()}`);
    const body = await res.json();
    return key ? (body[key] ?? []) : body;
  };

  // ---- 0. The sign-in page itself ---------------------------------------
  // Two things only a browser can say about the page nobody is signed in to.
  await step("the sign-in page fits a phone's width", async () => {
    watcher.reset();
    await page.setViewportSize({ width: 375, height: 812 });
    try {
      await page.goto("/", { waitUntil: "networkidle" });
      await page.locator(".login-card").waitFor();
      // With the developer token on there are three tabs, and a strip that
      // could not wrap once pushed the whole card past the right edge.
      const fit = await page.evaluate(() => {
        const card = document.querySelector(".login-card").getBoundingClientRect();
        return {
          viewport: window.innerWidth,
          page: document.documentElement.scrollWidth,
          cardRight: Math.round(card.right),
        };
      });
      if (fit.page > fit.viewport || fit.cardRight > fit.viewport) {
        throw new Error(
          `the sign-in page is wider than a ${fit.viewport}px screen (page ${fit.page}px, card ends at ${fit.cardRight}px)`,
        );
      }
    } finally {
      await page.setViewportSize({ width: 1440, height: 900 });
    }
  });

  await step("owner recovery opens from the single sign-on tab", async () => {
    watcher.reset();
    await page.goto("/", { waitUntil: "networkidle" });
    const sso = page.getByRole("tab", { name: "Single sign-on" });
    if (await sso.count()) await sso.click();
    const link = page.getByRole("button", { name: /Owner recovery/ });
    if (!(await link.count())) return; // no single sign-on panel on this deployment
    await link.click();
    // The panel is not a tab; a page that treats it as an unoffered tab
    // snaps straight back and this field never appears.
    await page.locator("#recovery-code").waitFor();
    await page.getByRole("button", { name: "Back to sign-in" }).click();
    await page.locator("#recovery-code").waitFor({ state: "detached" });
  });

  // ---- 1. Sign in -------------------------------------------------------
  await step("sign in with the access token", async () => {
    watcher.reset();
    await page.goto("/", { waitUntil: "networkidle" });
    for (const scheme of ["light", "dark"]) {
      await page.emulateMedia({ colorScheme: scheme });
      await page.screenshot({ path: path.join(OUT, scheme, "login.png"), fullPage: true });
    }
    await page.emulateMedia({ colorScheme: "light" });
    // The tab strip only renders when more than one method is offered.
    const tab = page.getByRole("tab", { name: "Access token" });
    if (await tab.count()) await tab.click();
    const field = page.locator("#token");
    if (!(await field.count())) {
      throw new Error(
        "no Access token field on the sign-in page: is the server running with -dev-principal?",
      );
    }
    await field.fill(TOKEN);
    await page.getByRole("button", { name: "Sign in with a token" }).click();
    await page.locator("nav.sidebar").waitFor();
    // An owner whose workspace has not finished the first-run checklist (the
    // seeded tenant has not) is sent from "/" to /welcome once per browser
    // session (App.tsx, lib/onboarding.ts's shouldOfferWelcome). Wait for
    // that offer here, so it is asserted and so the route sweep's "/" lands
    // on the dashboard rather than racing the redirect.
    try {
      await page.waitForURL((u) => u.pathname === "/welcome");
    } catch {
      throw new Error(`signing in landed on ${new URL(page.url()).pathname}, not the first-run /welcome offer`);
    }
    await page.locator("main h1").first().waitFor({ state: "visible" });
    const me = await apiGet("/api/v1/session");
    if (me.role !== "owner") throw new Error(`signed in as ${me.email} (${me.role}), expected the owner`);
    // The unauthenticated /api/v1/session probe on first load is the one 401
    // the login page is supposed to produce.
    assertClean("sign in", watcher.state, { allow401: true });
  });
  if (failures.length) return finish(browser);

  // ---- 2. Every route, both schemes --------------------------------------
  for (const scheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: scheme });
    for (const route of routes) {
      await step(`${route} renders (${scheme})`, async () => {
        await budget.reserve(route);
        watcher.reset();
        await page.goto(route, { waitUntil: "networkidle" });
        const landed = new URL(page.url()).pathname;
        // The once-a-session welcome offer was made at sign-in; "/" sending
        // the owner there again is the bounce the session marker prevents.
        if (route === "/" && landed === "/welcome") {
          throw new Error("/ sent the owner to /welcome again: the once-per-session welcome offer repeated");
        }
        // A redirect to "/" means the route is not registered in App.tsx.
        if (landed !== route && !(route === "/" && landed === "/")) {
          throw new Error(`navigated to ${route} but landed on ${landed}: no <Route> for it?`);
        }
        const head = page.locator("main h1").first();
        try {
          await head.waitFor({ state: "visible" });
        } catch {
          // Several pages render a notice instead of their head when their
          // first request fails; say what the notice says.
          throw new Error(`no page head within ${STEP_TIMEOUT / 1000}s; ${await describeMain(page, watcher.state)}`);
        }
        const title = (await head.textContent())?.trim();
        if (!title) throw new Error("page head rendered empty");
        // Let the data requests the page fires on mount settle before the
        // picture is taken, so the screenshot shows content, not spinners.
        await page.waitForLoadState("networkidle");
        await page.screenshot({
          path: path.join(OUT, scheme, `${slugOf(route)}.png`),
          fullPage: true,
        });
        assertClean(`${route} (${scheme})`, watcher.state);
      });
    }
  }
  await page.emulateMedia({ colorScheme: "light" });

  if (skipFlows) return finish(browser);

  // Open a page for a flow: navigate, and insist on the page head so a flow
  // that fails on a missing row says "the page showed a notice" instead.
  const open = async (route) => {
    await page.goto(route, { waitUntil: "networkidle" });
    try {
      await page.locator("main h1").first().waitFor({ state: "visible" });
    } catch {
      throw new Error(`${route} showed no page head; ${await describeMain(page, watcher.state)}`);
    }
  };

  // ---- 3a. Resolve an incident with a note --------------------------------
  // ---- Layout: the Events table --------------------------------------
  // Eight columns in a card. They once needed ~1200px in a card 860px wide,
  // so Risk sat behind a sideways scroll, and the score's derivation wrapped
  // to eight lines in the last column, making every row ~170px tall.
  await step("layout: the events table fits its card on a laptop", async () => {
    await budget.reserve("events layout");
    watcher.reset();
    await page.goto("/events", { waitUntil: "networkidle" });
    await page.locator(".events-table tbody tr").first().waitFor();
    const fit = await page.evaluate(() => {
      // The card is the table's own container (the Events redesign dropped
      // the shared .table-wrap for a rounded card that clips), and the
      // unfolded detail row is .event-detail.
      const wrap = document.querySelector(".events-table")?.parentElement;
      if (!wrap) return { missing: true };
      const heads = [...wrap.querySelectorAll("thead th")];
      const rows = [...wrap.querySelectorAll("tbody tr:not(.event-detail)")];
      return {
        card: wrap.clientWidth,
        table: wrap.scrollWidth,
        lastColumn: heads[heads.length - 1].textContent,
        lastColumnRight: Math.round(heads[heads.length - 1].getBoundingClientRect().right),
        cardRight: Math.round(wrap.getBoundingClientRect().right),
        tallestRow: Math.max(...rows.map((r) => Math.round(r.getBoundingClientRect().height))),
      };
    });
    if (fit.missing) throw new Error("no .events-table on /events: the layout check has nothing to measure");
    if (fit.table > fit.card + 1 || fit.lastColumnRight > fit.cardRight + 1) {
      throw new Error(
        `the events table (${fit.table}px) does not fit its card (${fit.card}px): ${fit.lastColumn} ends at ${fit.lastColumnRight}px, the card at ${fit.cardRight}px`,
      );
    }
    if (fit.tallestRow > 120) {
      throw new Error(`an events row is ${fit.tallestRow}px tall: something is wrapping in a column too narrow for it`);
    }
    assertClean("events layout", watcher.state);
  });

  await step("flow: resolve an incident with a note", async () => {
    await budget.reserve("incident flow");
    watcher.reset();
    const queue = await apiGet("/api/v1/incidents?status=new", "incidents");
    if (!queue.length) throw new Error("no open incidents to resolve; did the seed run?");
    const target = queue[0];

    // An incident opens on its own page (/incidents/:id) since the queue
    // redesign: the row's title is the link, the note box sits under the
    // timeline, and Resolve… asks for the resolution in a dialog.
    await open("/incidents");
    const row = page.locator(`tbody tr[data-incident-row="${target.id}"]`);
    await row.waitFor();
    await row.locator('a[href^="/incidents/"]').first().click();
    const detailPath = `/incidents/${target.id}`;
    try {
      await page.waitForURL((u) => u.pathname === detailPath);
    } catch {
      throw new Error(`opening incident ${target.id} from the queue landed on ${new URL(page.url()).pathname}, not ${detailPath}`);
    }
    await page.locator("main h1").first().waitFor({ state: "visible" });

    const note = `E2E: reviewed with the branch manager at ${new Date().toISOString()}`;
    const box = page.locator(`[id="note-${target.id}"]`);
    await box.fill(note);
    await box.locator("xpath=ancestor::form[1]").getByRole("button", { name: "Add note" }).click();
    // The timeline is reloaded after the write and shows the note's body.
    await page.locator("main").getByText(note).first().waitFor();

    await page.locator("main").getByRole("button", { name: "Resolve…" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("radio", { name: "True positive" }).check();
    await dialog.getByRole("button", { name: "Resolve incident" }).click();
    await dialog.waitFor({ state: "detached" });
    await page.locator("main").getByText("Resolved · true positive").first().waitFor();

    const after = (await apiGet("/api/v1/incidents", "incidents")).find((i) => i.id === target.id);
    if (!after || after.status !== "resolved" || after.resolution !== "true_positive") {
      throw new Error(`backend shows ${JSON.stringify(after && { status: after.status, resolution: after.resolution })}`);
    }
    const notes = await apiGet(`/api/v1/incidents/${target.id}/notes`, "notes");
    if (!notes.some((n) => n.body === note)) throw new Error("the note was not stored");
    await page.screenshot({ path: path.join(OUT, "light", "flow-incident-resolved.png"), fullPage: true });
    assertClean("flow: resolve incident", watcher.state);
  });

  // ---- 3b. Retire a device, find it in the audit log ----------------------
  const reason = `E2E: laptop returned to the vendor ${Date.now()}`;
  await step("flow: retire a device with a reason", async () => {
    await budget.reserve("device flow");
    watcher.reset();
    await open("/devices");
    const row = page.locator("tbody tr", { hasText: retireHost }).first();
    await row.waitFor();
    // The row's actions live in one menu since the Fleet redesign: open it,
    // then pick Retire…, which reveals the inline reason row.
    await row.getByRole("button", { name: `Actions for ${retireHost}` }).click();
    await page.getByRole("menuitem", { name: "Retire…" }).click();
    // The reason row (ui.tsx's ConfirmReason) is a form titled for the
    // device; it lost its .confirm-inline class in the shadcn rebuild.
    const confirm = page.locator("main form", { hasText: `Retire ${retireHost}?` });
    await confirm.waitFor();
    await confirm.getByLabel("Reason").fill(reason);
    await confirm.getByRole("button", { name: "Retire", exact: true }).click();
    await page.locator("main").getByText(`${retireHost} retired.`).waitFor();
    // A retired machine keeps its row but drops to the end of the fleet's
    // order, past the first page: find it the way a person would, by name.
    await page.goto(`/devices?q=${encodeURIComponent(retireHost)}`, { waitUntil: "networkidle" });
    await page.locator("tbody tr", { hasText: retireHost }).first().getByText(`retired`, { exact: false }).first().waitFor();

    const devices = await apiGet("/api/v1/devices", "devices");
    const device = devices.find((d) => d.Hostname === retireHost);
    if (!device?.RetiredAt) throw new Error(`backend shows ${retireHost} not retired`);
    if (device.RetirementReason !== reason) {
      throw new Error(`backend stored reason ${JSON.stringify(device.RetirementReason)}`);
    }
    await page.screenshot({ path: path.join(OUT, "light", "flow-device-retired.png"), fullPage: true });
    assertClean("flow: retire device", watcher.state);
  });

  await step("flow: the retirement is in the audit log", async () => {
    await budget.reserve("audit flow");
    watcher.reset();
    // The record first, then the page that shows it, so a page that cannot
    // render is told apart from a retirement that was never audited.
    const entries = await apiGet("/api/v1/audit?action=device.retire", "entries");
    const audited = entries.find((e) => e.detail?.reason === reason);
    if (!audited) throw new Error(`no device.retire audit entry carries the reason; ${entries.length} device.retire entries exist`);
    await open("/audit");
    // The log names actions in words ("Retired a device") since the
    // friendly-labels pass, with the reason quoted beside it.
    const entry = page.locator("tbody tr", { hasText: "Retired a device" }).filter({ hasText: reason });
    await entry.first().waitFor();
    const text = (await entry.first().textContent()) ?? "";
    if (!text.includes("samiran@acme.in")) throw new Error(`audit row does not name the actor: ${text.trim()}`);
    await page.screenshot({ path: path.join(OUT, "light", "flow-audit-retire.png"), fullPage: true });
    assertClean("flow: audit log", watcher.state);
  });

  // ---- 3c. Create then disable a service account --------------------------
  await step("flow: create then disable a service account", async () => {
    await budget.reserve("service account flow");
    watcher.reset();
    const email = `e2e-ci-${Date.now()}@service.internal`;
    // Service accounts live on Developers, beside the API keys.
    await open("/developers");
    await page.locator("#sa-email").fill(email);
    await page.locator("#sa-name").fill("E2E pipeline");
    // The role is a shadcn Select (a combobox button with a listbox), not a
    // native <select>.
    await page.locator("#sa-role").click();
    await page.getByRole("option", { name: "Analyst", exact: true }).click();
    await page.locator("#sa-email").locator("xpath=ancestor::form").getByRole("button", { name: "Create" }).click();
    const row = page.locator("tbody tr", { hasText: email }).first();
    await row.waitFor();
    await row.getByText("active").waitFor();

    let accounts = await apiGet("/api/v1/service-accounts", "service_accounts");
    let account = accounts.find((a) => a.email === email);
    if (!account || account.disabled) throw new Error("backend did not list the new account as active");

    // Disabling is a two-step button: the first click arms it, the second does it.
    await row.getByRole("button", { name: "Disable" }).click();
    await row.getByRole("button", { name: "Confirm disable" }).click();
    await page.locator("tbody tr", { hasText: email }).first().getByText("disabled").waitFor();
    accounts = await apiGet("/api/v1/service-accounts", "service_accounts");
    account = accounts.find((a) => a.email === email);
    if (!account?.disabled) throw new Error("backend still lists the account as active");
    await page.screenshot({ path: path.join(OUT, "light", "flow-service-account.png"), fullPage: true });
    assertClean("flow: service account", watcher.state);
  });

  // ---- 3d. v2 release model: Releases list, detail, inbox redirect, Policies columns ----
  await step("flow: v2 releases list and detail", async () => {
    await budget.reserve("v2 releases flow");
    watcher.reset();
    await open("/releases");
    await page.getByRole("heading", { name: "Releases" }).waitFor();
    const firstLink = page.locator('a[href^="/releases/"]').first();
    if ((await firstLink.count()) > 0) {
      await firstLink.click();
      await page.getByRole("heading", { name: "Check results", exact: true }).waitFor();
      await page.getByRole("heading", { name: "History", exact: true }).waitFor();
    }
    assertClean("flow: v2 releases", watcher.state);
  });

  await step("flow: v2 old request links redirect to unified inbox", async () => {
    await budget.reserve("v2 inbox redirect flow");
    watcher.reset();
    await open("/approvals");
    await page.waitForURL(/\/approval-inbox/);
    await open("/my-requests");
    await page.waitForURL(/\/approval-inbox/);
    assertClean("flow: v2 inbox redirect", watcher.state);
  });

  await step("flow: v2 policies table shows State and Latest change", async () => {
    await budget.reserve("v2 policies flow");
    watcher.reset();
    await open("/policies");
    await page.getByRole("columnheader", { name: "State" }).waitFor();
    await page.getByRole("columnheader", { name: "Latest change" }).waitFor();
    assertClean("flow: v2 policies", watcher.state);
  });

  // ---- 3e. v2: pause, resume and promote a release; old rollout link; requests ----
  await step("flow: v2 pause, resume and promote a release", async () => {
    await budget.reserve("v2 release actions flow");
    watcher.reset();
    const releases = await apiGet("/api/v1/fleet-releases", "releases");
    const target = releases.find((r) => r.type === "policy" && r.status === "rolling");
    if (!target) throw new Error("the seed has no rolling policy release");
    const key = `${target.type}:${target.id}`;
    const status = async () =>
      (await apiGet("/api/v1/fleet-releases", "releases")).find((r) => `${r.type}:${r.id}` === key);
    await open(`/releases/${encodeURIComponent(key)}`);
    const panel = page.getByRole("region", { name: "Release" });
    // Each action asks for a reason, then the release's own engine does it.
    const act = async (button, confirm, reason) => {
      await panel.getByRole("button", { name: button, exact: true }).click();
      await page.getByRole("textbox").last().fill(reason);
      await page.getByRole("button", { name: confirm, exact: true }).last().click();
    };
    await act("Pause", "Pause", "E2E: disk alerts on the pilot machines");
    await page.getByText("Paused", { exact: true }).first().waitFor();
    if ((await status())?.status !== "paused") throw new Error("the backend does not show the release paused");

    await act("Resume with a reason", "Resume", "E2E: alerts cleared");
    await page.getByText("Rolling out", { exact: true }).first().waitFor();
    if ((await status())?.status !== "rolling") throw new Error("the backend does not show the release rolling again");

    const before = (await status()).ring;
    await act("Promote", "Promote", "E2E: pilot looks healthy");
    await page.waitForFunction(() => !document.querySelector('[role="alert"]'), null, { timeout: 5000 }).catch(() => {});
    const after = await status();
    if (!(after.ring > before)) throw new Error(`promote left the release in ring ${after.ring} (was ${before})`);
    // Every step is on its history.
    for (const word of ["Paused", "Resumed", "Promoted"]) {
      await page.getByLabel("History").getByText(new RegExp(word, "i")).first().waitFor();
    }
    await page.screenshot({ path: path.join(OUT, "light", "flow-release-actions.png"), fullPage: true });
    assertClean("flow: release actions", watcher.state);
  });

  await step("flow: v2 the old Publish & rollout address lands on Releases and its settings moved", async () => {
    await budget.reserve("v2 rollout redirect flow");
    watcher.reset();
    await open("/rollout");
    await page.waitForURL(/\/releases$/);
    await page.getByRole("heading", { name: "Releases" }).waitFor();
    await open("/settings/rollout");
    await page.getByRole("heading", { name: "Rollout" }).waitFor();
    await page.getByLabel("Promotion window and freezes").waitFor();
    assertClean("flow: v2 rollout redirect", watcher.state);
  });

  await step("flow: v2 ask for approval, see its step, and the requester cannot decide it", async () => {
    await budget.reserve("v2 request flow");
    watcher.reset();
    const title = `E2E: temporary access ${Date.now()}`;
    await open("/approval-inbox");
    await page.getByRole("button", { name: "Ask for approval" }).click();
    await page.locator("#nr-title").fill(title);
    await page.locator("#nr-reason").fill("E2E: quarterly audit needs read access this week");
    await page.getByRole("button", { name: "Submit" }).click();
    const row = page.locator("tbody tr", { hasText: title }).first();
    await row.waitFor();
    // The row says which step the request is at.
    await row.getByText("Approval 0/1").waitFor();
    await row.getByRole("button", { name: "Open" }).click();
    await page.getByText("the requester cannot decide their own request").waitFor();
    // The requester can still withdraw it; it then leaves the waiting list.
    await page.getByRole("button", { name: "Withdraw" }).click();
    await page.locator("tbody tr", { hasText: title }).first().waitFor({ state: "detached" });
    await page.screenshot({ path: path.join(OUT, "light", "flow-request.png"), fullPage: true });
    assertClean("flow: v2 request", watcher.state);
  });

  return finish(browser);
}

async function finish(browser) {
  await browser.close();
  const grouped = groupedWarnings();
  const result = { passed, warnings: grouped, failures, traffic };
  fs.writeFileSync(path.join(OUT, "result.json"), JSON.stringify(result, null, 2));

  console.log("");
  console.log(`${passed.length} passed, ${grouped.length} distinct warnings, ${failures.length} failed`);
  if (grouped.length) {
    console.log("warnings (not failures):");
    for (const w of grouped) {
      const where = w.steps.length > 3 ? `${w.steps.length} steps, e.g. ${w.steps.slice(0, 3).join(", ")}` : w.steps.join(", ");
      console.log(`  - ${w.message}\n    seen in: ${where}`);
    }
  }
  if (failures.length) {
    console.log("failures:");
    for (const f of failures) console.log(`  - ${f.step}: ${f.message.split("\n").join(" / ")}`);
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error("e2e smoke could not run:", err instanceof Error ? err.stack ?? err.message : err);
  process.exitCode = 1;
});
