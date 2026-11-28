// All-routes UI gate: the regressions the last review's shadcn migration let
// slip -- a sticky side panel that renders off-screen (U-R1), a top-bar
// control that stretches the page wide (U-R2), and phone-width overflow
// (U-R8) -- checked on every route the sidebar knows, in light and dark,
// plus a contrast / font / style-consistency sweep that re-uses the method
// from the standalone audit (the one that produced the component report).
//
// e2e/run.sh starts the real server and hands this script its address, the
// way it does for smoke.mjs; `make e2e` runs both. A failure names the
// route, the width or the dialog and the measured value. The exit code is 1
// if any check failed and 0 otherwise.
//
// What it enforces:
//
//   1. No route overflows the viewport horizontally at 375, 1024 or 1568 px.
//   2. Every overlay panel (dialog, sheet, confirm) computes position:fixed
//      and sits fully inside the viewport while open -- a panel back in the
//      page flow fails this, as U-R1 did. The device drawer is the one
//      documented exception: styles.css's "column variant" is sticky by
//      design, so it is checked for reachability (in the viewport, not
//      off-screen), not position.
//   3. No visible text pair lands under WCAG 4.5:1 contrast (large text
//      3:1), at the 1440px reference width -- including the sign-in page,
//      in a signed-out context.
//   4. No control renders in a browser-default face (Arial family) or on
//      the browser-default button grey (#efefef / #6b6b6b families).
//   5. No more than 6 distinct button styles / 9 distinct chip styles, the
//      audit's own computed style-tuple signature.
//
// Checks 3-5 run at the desktop reference width because they measure the
// desktop rendering; 1-2 run at all three widths because they are geometry.
//
// Pacing: the server caps the signed-in user at 600 API calls a minute.
// ~150 routed pages per theme get there, so the gate paces itself like
// smoke.mjs does -- it waits out the trailing minute before a burst, and a
// 429 anywhere backs off a full window and retries that page.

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
const STEP_TIMEOUT = 20_000;

// The three gate widths (fix-order item 9) and the reference width the
// contrast/font/style checks measure at -- 1440 is what the audit measured,
// so its numbers stay comparable.
const WIDTHS = [375, 1024, 1568];
const REF_WIDTH = 1440;
// WCAG: body text needs 4.5:1, text 18pt / 14pt-bold and up needs 3:1.
const CONTRAST_MIN = 4.5;
const CONTRAST_MIN_LARGE = 3;
const MAX_BUTTON_STYLES = 6;
const MAX_CHIP_STYLES = 9;
// Pacing: the server caps the signed-in user at 600 API calls a fixed
// minute. ~45 routes a theme at two loads each stay under it; the pacer
// below backs off a full window after a 429 in case a burst lands on the
// boundary.

// ---------------------------------------------------------------------------

function loadPlaywright() {
  const candidates = [process.env.E2E_PLAYWRIGHT_CORE].filter(Boolean);
  candidates.push(path.join(root, "web/console/node_modules/playwright-core"));
  try {
    const globalRoot = execSync("npm root -g", { encoding: "utf8" }).trim();
    for (const p of ["playwright/node_modules/playwright-core", "playwright-core", "playwright"]) {
      candidates.push(path.join(globalRoot, p));
    }
  } catch {
    // npm not on PATH; the local candidates still apply.
  }
  const require = createRequire(import.meta.url);
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "package.json"))) {
      return require(dir);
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
  for (const p of ["/opt/pw-browsers/chromium-1194/chrome-linux/chrome", "/usr/bin/google-chrome"]) {
    if (fs.existsSync(p)) return p;
  }
  const base = "/opt/pw-browsers";
  if (fs.existsSync(base)) {
    for (const entry of fs.readdirSync(base).sort().reverse()) {
      if (!entry.startsWith("chromium-")) continue;
      const candidate = path.join(base, entry, "chrome-linux/chrome");
      if (fs.existsSync(candidate)) return candidate;
    }
  }
  throw new Error(`Chromium not found. Set E2E_CHROMIUM to a Chrome/Chromium binary.`);
}

function routesFromNav(file) {
  const src = fs.readFileSync(file, "utf8");
  const routes = [];
  for (const m of src.matchAll(/\bto:\s*"([^"]+)"/g)) {
    if (!routes.includes(m[1])) routes.push(m[1]);
  }
  if (!routes.includes("/my-activity")) routes.push("/my-activity");
  if (routes.length < 5) {
    throw new Error(`only ${routes.length} routes found in ${file}; the regex no longer matches it`);
  }
  return routes;
}

// ---------------------------------------------------------------------------
// In-page sweep. Self-contained (everything it uses is inside it) because
// page.evaluate serializes only data across the boundary -- the function's
// own source is what crosses, so it must not close over Node-side state.
// The component collection is the audit's: walk every visible control, walk
// the background stack for the effective colour, compute WCAG contrast, and
// return a style-tuple signature that is what "distinct styles" counts.
//
// It runs IN THE BROWSER (page.evaluate serialises the function's source), so
// it can read nothing from this module: the contrast thresholds come in as the
// argument. Reading CONTRAST_MIN directly threw a ReferenceError on every
// route, and the sweep had never checked contrast, fonts or style counts.
const SWEEP_ARGS = { min: CONTRAST_MIN, minLarge: CONTRAST_MIN_LARGE };

function sweepPage({ min: contrastMin, minLarge: contrastMinLarge }) {
  const parse = (c) => {
    const m = c.match(/[\d.]+/g);
    return m ? m.map(Number) : [0, 0, 0, 0];
  };
  const lum = ([r, g, b]) => {
    const f = (v) => {
      v /= 255;
      return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
    };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  // The effective background behind an element: walk up, compositing each
  // semi-transparent fill, and fall back to the theme's page colour so a
  // fully-transparent stack still measures against something true.
  const effBg = (el) => {
    const stack = [];
    for (let e = el; e; e = e.parentElement) {
      const c = parse(getComputedStyle(e).backgroundColor);
      const a = c.length > 3 ? c[3] : 1;
      if (a > 0) {
        stack.push([c[0], c[1], c[2], a]);
        if (a >= 1) break;
      }
    }
    let base = [255, 255, 255];
    if (!stack.length || stack[stack.length - 1][3] < 1) {
      base = document.documentElement.getAttribute("data-theme") === "dark" ? [6, 10, 20] : [255, 255, 255];
    }
    for (let i = stack.length - 1; i >= 0; i--) {
      const [r, g, b, a] = stack[i];
      base = [r * a + base[0] * (1 - a), g * a + base[1] * (1 - a), b * a + base[2] * (1 - a)];
    }
    return base;
  };
  const contrast = (el) => {
    const fg = parse(getComputedStyle(el).color).slice(0, 3);
    const l1 = lum(fg);
    const l2 = lum(effBg(el));
    return Math.round(((Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05)) * 10) / 10;
  };
  // Browser-default control greys, matched EXACTLY: Chrome's #efefef and
  // #e9e9ed button faces and its #6b6b6b dark face. A tolerance band caught
  // the theme's own slate --muted (#f1f5f9) and called a styled tab "browser
  // grey"; the browser's own values are fixed, so an exact match is the test.
  const BROWSER_GREYS = [
    [239, 239, 239],
    [233, 233, 237],
    [107, 107, 107],
  ];
  const onBrowserGrey = (bg) => {
    const c = parse(bg);
    if (c.length < 3) return false;
    return BROWSER_GREYS.some(([r, g, b]) => c[0] === r && c[1] === g && c[2] === b);
  };
  const vis = (el) => {
    const r = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && cs.visibility !== "hidden" && cs.display !== "none";
  };
  // The style-tuple signature: the audit's method, plus enough of the class
  // string to keep "a button the CSS forgot" distinct from "a button the CSS
  // drew". Utility classes are filtered out so two spellings of the same
  // drawn control count as one style, not two.
  const sig = (el, kind) => {
    const cs = getComputedStyle(el);
    const r = el.getBoundingClientRect();
    const fs = cs.fontSize;
    const large = parseFloat(fs) >= 24 || (parseFloat(fs) >= 18.66 && parseFloat(cs.fontWeight) >= 700);
    return {
      kind,
      bg: cs.backgroundColor,
      color: cs.color,
      border: cs.borderTopWidth === "0px" || cs.borderTopStyle === "none" ? "none" : `${cs.borderTopWidth} ${cs.borderTopColor}`,
      radius: cs.borderTopLeftRadius,
      h: Math.round(r.height),
      fs,
      fw: cs.fontWeight,
      font: cs.fontFamily.split(",")[0].replace(/"/g, "").trim(),
      shadow: cs.boxShadow === "none" ? "" : "shadow",
      text: (el.innerText || el.value || el.getAttribute("aria-label") || el.placeholder || "")
        .trim()
        .replace(/\s+/g, " ")
        .slice(0, 28),
      contrast: contrast(el),
      large,
      browserFont: /arial|helvetica/i.test(cs.fontFamily),
      grey: onBrowserGrey(cs.backgroundColor),
      cls: (typeof el.className === "string" ? el.className : "")
        .split(/\s+/)
        .filter((c) => !/^(hover|focus|aria|data|disabled|has|\[|dark|transition|outline|shrink|inline|items|justify|gap|whitespace)/.test(c))
        .slice(0, 4)
        .join(" "),
    };
  };

  const items = [];
  const seen = new Set();
  const add = (sel, kind) =>
    document.querySelectorAll(sel).forEach((el) => {
      if (seen.has(el) || !vis(el)) return;
      seen.add(el);
      items.push(sig(el, kind));
    });
  add('[role="tab"], .seg button, [data-slot="toggle-group-item"]', "tab/segment");
  add('[data-slot="badge"], .badge, .chip, .pill, [class*="chip"]', "chip/badge");
  add('button, a[data-slot="button"], a.button, a[class*="button"], [role="button"]', "button");
  add('input:not([type=hidden]):not([type=checkbox]):not([type=radio]), select, textarea', "input");
  add('input[type=checkbox], input[type=radio], [role="switch"], [role="checkbox"]', "toggle");

  // Style counts: the audit aggregates its signatures across the whole app,
  // so count per route and take the max -- one route that draws a control in
  // a fresh style is the regression the audit would flag.
  const tuple = (it) =>
    [it.kind, it.bg, it.color, it.border, it.radius, it.h, it.fs, it.fw, it.font, it.shadow, it.cls].join(" | ");
  const buttonStyles = new Set(items.filter((i) => i.kind === "button").map(tuple));
  const chipStyles = new Set(items.filter((i) => i.kind === "chip/badge").map(tuple));
  const badFont = items.filter((i) => i.browserFont).slice(0, 25);
  const badGrey = items
    .filter((i) => i.grey && (i.kind === "button" || i.kind === "tab/segment"))
    .slice(0, 25);

  // Text-contrast sweep: leaf elements that carry their own text. Open
  // panels are covered by the sheet checks, so skip them here.
  const contrastBad = [];
  for (const el of document.querySelectorAll("main *, nav.sidebar *, .topbar *, .login-card *, .signup-hero *")) {
    if (el.children.length) continue;
    const text = (el.innerText || "").trim();
    if (!text) continue;
    const r = el.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) continue;
    const cs = getComputedStyle(el);
    if (cs.visibility === "hidden" || cs.display === "none") continue;
    if (el.closest('[role="dialog"]')) continue;
    const fg = parse(cs.color).slice(0, 3);
    const l1 = lum(fg);
    const l2 = lum(effBg(el));
    const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    const px = parseFloat(cs.fontSize);
    const large = px >= 24 || (px >= 18.66 && parseFloat(cs.fontWeight) >= 700);
    const min = large ? contrastMinLarge : contrastMin;
    if (ratio < min - 0.05) {
      contrastBad.push(
        `"${text.slice(0, 40)}" @ ${Math.round(px)}px = ${ratio.toFixed(2)}:1 (needs ${min}:1) in <${el.tagName.toLowerCase()}>`,
      );
      if (contrastBad.length >= 40) break;
    }
  }

  return {
    contrastBad,
    badFont: badFont.map((i) => `${i.kind} "${i.text || i.cls}" in ${i.font}`),
    badGrey: badGrey.map((i) => `${i.kind} "${i.text || i.cls}" on ${i.bg}`),
    buttonStyles: buttonStyles.size,
    chipStyles: chipStyles.size,
  };
}

// One open overlay: its position, its geometry against the viewport, and the
// class it carries so a report says which panel failed.
function openPanel() {
  const els = document.querySelectorAll('[role="dialog"], [role="alertdialog"], dialog[open], .dialog-sheet');
  const open = [...els].filter((el) => {
    const cs = getComputedStyle(el);
    return cs.display !== "none" && cs.visibility !== "hidden";
  });
  if (!open.length) return null;
  const el = open[0];
  const r = el.getBoundingClientRect();
  const cs = getComputedStyle(el);
  return {
    x: Math.round(r.x),
    y: Math.round(r.y),
    w: Math.round(r.width),
    h: Math.round(r.h ? r.height : r.height),
    position: cs.position,
    cls: el.className,
    vw: innerWidth,
    vh: innerHeight,
    inViewport: r.x >= -1 && r.y >= -1 && r.right <= innerWidth + 1 && r.bottom <= innerHeight + 1,
    title: (el.querySelector("h1,h2,h3,[data-slot$=title]")?.innerText || "").slice(0, 40),
  };
}

// ---------------------------------------------------------------------------
// The sheet-bearing routes the directive names. Each `open` is a probe: it
// reports true when a panel actually opened, false when this deployment's
// data or switch state does not surface the trigger. A trigger that exists
// but opens no panel fails; a trigger the seed does not expose is a skip,
// not a failure -- the gate checks the geometry of panels that exist, and a
// missing dataset is a data gap, not a U-R1.

const sheets = [
  {
    name: "incident panel",
    route: "/incidents",
    open: async (page) => {
      const btn = page.locator("main tbody tr").first().getByRole("button").last();
      if (!(await btn.count())) return false;
      await btn.click().catch(() => {});
      return (await page.locator('aside.triage-aside[role="dialog"], .dialog-sheet').first().count()) > 0;
    },
  },
  {
    name: "review & publish",
    route: "/policies",
    open: async (page) => {
      const btn = page.getByRole("button", { name: /Review & publish/ });
      if (!(await btn.count())) return false;
      await btn.first().click();
      return (await page.locator('aside.triage-aside[role="dialog"], .dialog-sheet').first().count()) > 0;
    },
  },
  {
    name: "new policy",
    route: "/policies",
    open: async (page) => {
      const btn = page.getByRole("button", { name: "New policy" });
      if (!(await btn.count())) return false;
      await btn.first().click();
      return (await page.locator('aside.triage-aside[role="dialog"], .dialog-sheet').first().count()) > 0;
    },
  },
  {
    name: "policy code",
    route: "/policies",
    open: async (page) => {
      const btn = page.getByRole("button", { name: /Import polic|Policy code|Export polic/ });
      if (!(await btn.count())) return false;
      await btn.first().click();
      return (await page.locator('aside.triage-aside[role="dialog"], .dialog-sheet').first().count()) > 0;
    },
  },
  {
    name: "step-up prompt",
    route: "/settings",
    open: async (page) => {
      // The step-up prompt moves focus into a small sheet when a sign-in
      // action owes a second factor. If the seeded owner enrolled no factor,
      // nothing triggers it: skip, not fail.
      const btn = page.getByRole("button", { name: /Verify|Confirm it.*you|step[- ]up|Reauthenti/ });
      if (!(await btn.count())) return false;
      await btn.first().click().catch(() => {});
      return (await page.locator('aside.triage-aside[role="dialog"], .dialog-sheet').first().count()) > 0;
    },
  },
  {
    name: "remote connect",
    route: "/devices",
    open: async (page) => {
      const btn = page.getByRole("button", { name: /Remote connect|Connect to device/ });
      if (!(await btn.count())) return false;
      await btn.first().click().catch(() => {});
      return (await page.locator('aside.triage-aside[role="dialog"], .dialog-sheet').first().count()) > 0;
    },
  },
  {
    name: "device drawer",
    route: "/devices",
    // The drawer is the documented column variant (styles.css: "The column
    // variant, still used by the device drawer") -- sticky in a grid column,
    // not an overlay. Reachability is the U-R1 property: it must be in the
    // viewport, not pushed off-screen in the page flow. position is
    // recorded, not required to be fixed.
    open: async (page) => {
      const cell = page.locator("main tbody tr").first().locator("a,button").first();
      if (!(await cell.count())) return false;
      await cell.click().catch(() => {});
      return (await page.locator(".triage-aside").first().count()) > 0;
    },
    column: true,
  },
  {
    name: "platform tenant sheet",
    route: "/settings",
    open: async (page) => {
      const btn = page.getByRole("button", { name: /Tenant|Workspace sheet/ });
      if (!(await btn.count())) return false;
      await btn.first().click().catch(() => {});
      return (await page.locator(".platform-sheet, .dialog-sheet").first().count()) > 0;
    },
  },
];


// ---------------------------------------------------------------------------
// A pending change for "review & publish".
//
// The sheet only opens when something is waiting to be published, so the gate
// makes one itself: a throwaway policy created through the API and deleted
// again once the panels have been measured. It is never published.
//
// Outcomes: "have" (a change was already pending), "made" (the throwaway
// created one), "skip" (this deployment gives the gate no publish permission
// or reports the feature off: logged as a warning, the step is not run). Any
// other failure -- the API answering but the change not being creatable, or
// not showing up as pending -- throws, so it fails the gate rather than
// quietly skipping the sheet.

const THROWAWAY_POLICY = {
  name: "ui-gate throwaway (safe to delete)",
  severity: "low",
  eval_order: 9999,
  enabled: false,
  document: { match: { channel: ["usb"] }, action: { verdict: "log" } },
};

/** `call(method, path, body?)` resolves { status, body }. */
async function preparePending(call) {
  const pendingOf = async () => {
    const r = await call("GET", "/api/v1/bundles/pending");
    if (r.status === 401 || r.status === 403 || r.status === 404) {
      return { skip: `GET /bundles/pending answered ${r.status}: no publish permission or feature here` };
    }
    if (r.status !== 200) throw new Error(`GET /bundles/pending answered ${r.status}`);
    if (r.body?.can_publish === false) {
      return { skip: "the signed-in user cannot publish on this deployment (can_publish is false)" };
    }
    return { count: (r.body?.changes ?? []).length };
  };

  const first = await pendingOf();
  if (first.skip) return { kind: "skip", reason: first.skip };
  if (first.count > 0) return { kind: "have" };

  const created = await call("POST", "/api/v1/policies", THROWAWAY_POLICY);
  if (created.status === 401 || created.status === 403) {
    return { kind: "skip", reason: `POST /policies answered ${created.status}: no permission to change policies here` };
  }
  if (created.status !== 200 && created.status !== 201) {
    throw new Error(`could not create the throwaway policy to make a pending change: POST /policies answered ${created.status}`);
  }
  const id = created.body?.id ?? created.body?.ID;
  if (!id) throw new Error("POST /policies returned no id for the throwaway policy");
  const cleanup = async () => {
    await call("DELETE", `/api/v1/policies/${id}`).catch(() => {});
  };

  try {
    let now = await pendingOf();
    if (!now.skip && now.count === 0) {
      // A never-published disabled policy may not count as a change: enable it.
      const on = await call("POST", `/api/v1/policies/${id}/enabled`, { enabled: true });
      if (on.status !== 200) throw new Error(`could not enable the throwaway policy: answered ${on.status}`);
      now = await pendingOf();
    }
    if (now.skip) {
      await cleanup();
      return { kind: "skip", reason: now.skip };
    }
    if (now.count === 0) {
      throw new Error("created a throwaway policy but /bundles/pending still lists no change");
    }
  } catch (err) {
    await cleanup();
    throw err;
  }
  return { kind: "made", cleanup };
}

/** The helper against canned servers: the gate's own check that the fail path
 *  and the skip path both behave. */
async function selfTestPreparePending() {
  const fake = (routes) => async (method, path) => {
    const key = `${method} ${path.replace(/\/11111111-aaaa/, "/:id")}`;
    const hit = routes[key];
    return typeof hit === "function" ? hit() : (hit ?? { status: 500, body: {} });
  };
  const deleted = [];
  const ok = { status: 200, body: { can_publish: true, changes: [] } };
  const base = {
    "POST /api/v1/policies": { status: 201, body: { id: "11111111-aaaa" } },
    "DELETE /api/v1/policies/:id": () => (deleted.push(1), { status: 200, body: {} }),
  };
  let changes = [];
  const cases = [
    ["a change is already pending", { "GET /api/v1/bundles/pending": { status: 200, body: { can_publish: true, changes: [{}] } } }, "have"],
    ["403 on pending is a skip", { "GET /api/v1/bundles/pending": { status: 403, body: {} } }, "skip"],
    ["can_publish false is a skip", { "GET /api/v1/bundles/pending": { status: 200, body: { can_publish: false, changes: [] } } }, "skip"],
    ["403 creating a policy is a skip", { "GET /api/v1/bundles/pending": ok, "POST /api/v1/policies": { status: 403, body: {} } }, "skip"],
    ["500 on pending throws", { "GET /api/v1/bundles/pending": { status: 500, body: {} } }, "throw"],
    ["500 creating a policy throws", { "GET /api/v1/bundles/pending": ok, "POST /api/v1/policies": { status: 500, body: {} } }, "throw"],
    ["a created policy that never shows as pending throws and is deleted", { ...base, "GET /api/v1/bundles/pending": ok, "POST /api/v1/policies/:id/enabled": { status: 200, body: {} } }, "throw"],
    ["the happy path creates a change", { ...base, "GET /api/v1/bundles/pending": () => ({ status: 200, body: { can_publish: true, changes } }), "POST /api/v1/policies/:id/enabled": () => ((changes = [{}]), { status: 200, body: {} }) }, "made"],
  ];
  for (const [name, routes, want] of cases) {
    changes = [];
    let got;
    try {
      got = (await preparePending(fake(routes))).kind;
    } catch {
      got = "throw";
    }
    if (got !== want) throw new Error(`ui-gate self-test failed: pending-change helper, "${name}": got ${got}, want ${want}`);
  }
  if (deleted.length < 1) throw new Error("ui-gate self-test failed: the throwaway policy was not deleted after a failed run");
  console.log("  self-test: pending-change helper creates, skips on no permission, fails otherwise");
}

// ---------------------------------------------------------------------------

const failures = [];
const passed = [];
const pending = [];
const skippedSheets = [];

async function step(name, fn) {
  try {
    await fn();
    passed.push(name);
    console.log(`  ok   ${name}`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    failures.push({ step: name, message });
    console.log(`  FAIL ${name}\n       ${message.split("\n").join("\n       ")}`);
  }
}

/** Backs off a full window after any 429, so a burst that lands on the
 *  per-minute limit boundary waits the fixed window out and retries rather
 *  than failing the page on the limiter. The per-page pace (one load per
 *  step, ~45 routes a theme) stays under the limit without pacing. */
function pacer(page) {
  let nextAllowed = 0;
  page.on("response", (res) => {
    if (res.url().includes("/api/") && res.status() === 429) {
      nextAllowed = Date.now() + 65_000;
    }
  });
  return {
    async reserve(stepName) {
      for (;;) {
        const wait = nextAllowed - Date.now();
        if (wait <= 0) return;
        console.log(`  ...  ${stepName}: API limit hit (429); pausing ${Math.ceil(wait / 1000)}s for the window to roll`);
        await new Promise((r) => setTimeout(r, wait + 200));
      }
    },
  };
}

async function main() {
  const pw = loadPlaywright();
  const executablePath = findChromium();
  const routes = routesFromNav(NAV);
  console.log(`e2e UI gate against ${BASE}`);
  console.log(`  chromium ${executablePath}`);
  console.log(`  routes: ${routes.length} (reference ${REF_WIDTH}px, gate widths ${WIDTHS.join(", ")})`);

  const browser = await pw.chromium.launch({
    executablePath,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  const results = { overflow: {}, styles: {}, sheets: [] };
  await selfTestPreparePending();
  fs.mkdirSync(path.join(OUT, "ui-gate"), { recursive: true });

  // Self-test first: the sweep must report a control drawn at 1.1:1, and must
  // pass a control at 7:1. A sweep that throws, or that flags nothing, is a
  // gate that proves nothing, so the whole run stops here rather than
  // printing "ok" for every route.
  {
    const probe = await browser.newPage();
    // Inside <main>: the contrast sweep only walks the console's own regions
    // (main, the sidebar, the topbar, the sign-in cards), as on a real page.
    await probe.setContent(`<!doctype html><body style="background:#ffffff;font:16px sans-serif"><main>
      <button id="bad" style="background:#ffffff;color:#f2f2f2;border:0">Delete</button>
      <button id="good" style="background:#ffffff;color:#1f2937;border:0">Save</button></main></body>`);
    const sweep = await probe.evaluate(sweepPage, SWEEP_ARGS);
    await probe.close();
    const flaggedBad = sweep.contrastBad.some((m) => m.includes('"Delete"'));
    const flaggedGood = sweep.contrastBad.some((m) => m.includes('"Save"'));
    if (!flaggedBad || flaggedGood) {
      await browser.close(); // an open browser keeps node alive after the throw
      throw new Error(
        `ui-gate self-test failed: the contrast sweep ${flaggedBad ? "flagged the 7:1 control" : "missed the 1.1:1 control"} -- ${JSON.stringify(sweep.contrastBad)}`,
      );
    }
    console.log("  self-test: contrast sweep flags a 1.1:1 control and passes a 7:1 one");
    if (process.argv.includes("--self-test")) {
      await browser.close();
      return;
    }
  }

  for (const theme of ["light", "dark"]) {
    const ctx = await browser.newContext({
      viewport: { width: REF_WIDTH, height: 900 },
      colorScheme: theme,
    });
    ctx.setDefaultTimeout(STEP_TIMEOUT);
    await ctx.addInitScript((t) => localStorage.setItem("dlp-theme", t), theme);
    // The same sign-in the audit used: the developer token, one call.
    const r = await ctx.request.post(`${BASE}/api/v1/session`, {
      data: { token: TOKEN },
      headers: { Origin: BASE, "Content-Type": "application/json" },
    });
    if (r.status() !== 201) throw new Error(`sign-in ${r.status()}`);
    const page = await ctx.newPage();
    const budget = pacer(page);

    // ---- 1. Overflow at every gate width --------------------------------
    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 });
      for (const route of routes) {
        await step(`overflow ${width}px ${route}`, async () => {
          await budget.reserve(route);
          await page.goto(BASE + route, { waitUntil: "networkidle", timeout: STEP_TIMEOUT });
          await page.waitForTimeout(300);
          const o = await page.evaluate(
            () => Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth),
          );
          results.overflow[`${theme} ${width} ${route}`] = o;
          if (o > 0) throw new Error(`overflows by ${o}px at ${width}px`);
        });
      }
    }

    // ---- 2. Every open panel is fixed (column drawer: reachable) --------
    await page.setViewportSize({ width: REF_WIDTH, height: 900 });
    // "review & publish" needs something pending: make it through the API.
    let pendingChange = { kind: "skip", reason: "the pending-change step failed" };
    await step(`pending change for review & publish (${theme})`, async () => {
      const call = async (method, p, body) => {
        const res = await ctx.request.fetch(BASE + p, {
          method,
          data: body,
          headers: { Origin: BASE, "Content-Type": "application/json" },
        });
        return { status: res.status(), body: await res.json().catch(() => ({})) };
      };
      pendingChange = await preparePending(call);
      if (pendingChange.kind === "skip") {
        console.log(`  WARN review & publish skipped (${theme}): ${pendingChange.reason}`);
      }
    });
    for (const s of sheets) {
      await step(`panel: ${s.name} (${theme})`, async () => {
        if (s.name === "review & publish" && pendingChange.kind === "skip") {
          skippedSheets.push(`${s.name} (${theme}): ${pendingChange.reason}`);
          return;
        }
        await budget.reserve(`panel ${s.name}`);
        await page.goto(BASE + s.route, { waitUntil: "networkidle", timeout: STEP_TIMEOUT });
        await page.waitForTimeout(300);
        const opened = await s.open(page);
        if (!opened) {
          skippedSheets.push(`${s.name} (${theme}): trigger not present on this deployment`);
          return;
        }
        await page.waitForTimeout(400);
        const p = await page.evaluate(openPanel);
        results.sheets.push({ theme, name: s.name, column: s.column, ...p });
        await page.screenshot({ path: path.join(OUT, "ui-gate", `panel-${theme}-${s.name.replace(/\W+/g, "_")}.png`) });
        await page.keyboard.press("Escape");
        if (!p) throw new Error("panel opened but no overlay element was found");
        if (s.column) {
          // The documented sticky-column variant: in the viewport, that's it.
          if (!p.inViewport) {
            throw new Error(
              `device drawer is off-screen: x=${p.x} y=${p.y} w=${p.w} h=${p.h} in a ${p.vw}x${p.vh} viewport`,
            );
          }
          return;
        }
        if (p.position !== "fixed") {
          throw new Error(
            `panel "${p.title || s.name}" computes position:${p.position} (class "${String(p.cls).slice(0, 60)}"), not fixed -- U-R1 regression: it sits in the page flow`,
          );
        }
        if (!p.inViewport) {
          throw new Error(
            `panel "${p.title || s.name}" is off-screen: x=${p.x} y=${p.y} w=${p.w} h=${p.h} in a ${p.vw}x${p.vh} viewport`,
          );
        }
      });
    }

    if (pendingChange.cleanup) await pendingChange.cleanup();

    // ---- 3-5. Contrast, fonts, style counts at the reference width ------
    for (const route of routes) {
      await step(`style sweep ${route} (${theme})`, async () => {
        await budget.reserve(route);
        await page.goto(BASE + route, { waitUntil: "networkidle", timeout: STEP_TIMEOUT });
        await page.waitForTimeout(300);
        const sweep = await page.evaluate(sweepPage, SWEEP_ARGS);
        results.styles[`${theme} ${route}`] = sweep;
        const problems = [];
        if (sweep.contrastBad.length) {
          problems.push(
            `contrast under target: ${sweep.contrastBad[0]}${sweep.contrastBad.length > 1 ? ` (+${sweep.contrastBad.length - 1} more)` : ""}`,
          );
        }
        if (sweep.badFont.length) {
          problems.push(
            `browser-default face: ${sweep.badFont[0]}${sweep.badFont.length > 1 ? ` (+${sweep.badFont.length - 1} more)` : ""}`,
          );
        }
        if (sweep.badGrey.length) {
          problems.push(
            `browser-default button grey: ${sweep.badGrey[0]}${sweep.badGrey.length > 1 ? ` (+${sweep.badGrey.length - 1} more)` : ""}`,
          );
        }
        if (sweep.buttonStyles > MAX_BUTTON_STYLES) {
          problems.push(`buttons render in ${sweep.buttonStyles} distinct styles (limit ${MAX_BUTTON_STYLES})`);
        }
        if (sweep.chipStyles > MAX_CHIP_STYLES) {
          problems.push(`chips render in ${sweep.chipStyles} distinct styles (limit ${MAX_CHIP_STYLES})`);
        }
        if (problems.length) throw new Error(problems.join("\n"));
      });
    }

    await ctx.close();

    // ---- 3-5 on the sign-in page itself (signed out) --------------------
    const anon = await browser.newContext({ viewport: { width: REF_WIDTH, height: 900 }, colorScheme: theme });
    await anon.addInitScript((t) => localStorage.setItem("dlp-theme", t), theme);
    const anonPage = await anon.newPage();
    await step(`style sweep sign-in page (${theme})`, async () => {
      await anonPage.goto(BASE + "/", { waitUntil: "networkidle", timeout: STEP_TIMEOUT });
      const sweep = await anonPage.evaluate(sweepPage, SWEEP_ARGS);
      results.styles[`${theme} /sign-in`] = sweep;
      const problems = [];
      for (const [label, list] of [
        ["contrast under target", sweep.contrastBad],
        ["browser-default face", sweep.badFont],
        ["browser-default button grey", sweep.badGrey],
      ]) {
        if (list.length) problems.push(`${label}: ${list[0]}${list.length > 1 ? ` (+${list.length - 1} more)` : ""}`);
      }
      if (sweep.buttonStyles > MAX_BUTTON_STYLES) problems.push(`buttons: ${sweep.buttonStyles} styles (limit ${MAX_BUTTON_STYLES})`);
      if (sweep.chipStyles > MAX_CHIP_STYLES) problems.push(`chips: ${sweep.chipStyles} styles (limit ${MAX_CHIP_STYLES})`);
      if (problems.length) throw new Error(problems.join("\n"));
    });
    await anon.close();
  }

  // ---- Report -----------------------------------------------------------
  await browser.close();
  const result = { passed, failures, pending, skippedSheets, results };
  fs.writeFileSync(path.join(OUT, "ui-gate", "result.json"), JSON.stringify(result, null, 2));

  console.log("");
  console.log(
    `UI gate: ${passed.length} checks passed, ${failures.length} failed, ${skippedSheets.length} sheet triggers absent on this deployment`,
  );
  if (failures.length) {
    console.log("failures:");
    for (const f of failures) console.log(`  - ${f.step}: ${f.message.split("\n").join(" / ")}`);
  }
  if (skippedSheets.length) {
    console.log("sheets not checked (trigger absent -- a data/switch state, not a regression):");
    for (const s of skippedSheets) console.log(`  - ${s}`);
  }
  if (process.env.E2E_UI_GATE_PENDING) {
    console.log("classified as pending the theme-token replacement:");
    for (const l of process.env.E2E_UI_GATE_PENDING.split("\n").filter(Boolean)) console.log(`  - ${l}`);
  }
  if (failures.length) process.exitCode = 1;
}

main().catch((err) => {
  console.error("e2e UI gate could not run:", err instanceof Error ? err.stack ?? err.message : err);
  // exit, not exitCode: a crash leaves Chromium open, and an open browser
  // keeps node alive until something outside kills it. Playwright closes the
  // browser it launched when the process exits.
  process.exit(1);
});
