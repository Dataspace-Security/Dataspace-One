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
const PHONE_WIDTH = 375;
const REF_WIDTH = 1440;
// WCAG: body text needs 4.5:1, text 18pt / 14pt-bold and up needs 3:1.
const CONTRAST_MIN = 4.5;
const CONTRAST_MIN_LARGE = 3;
const MAX_BUTTON_STYLES = 6;
const MAX_CHIP_STYLES = 9;
// Style-count debt, as a ratchet. The caps above are the audit's targets.
// When the gate first ran to completion (December 2026) most routes drew more
// button styles than that -- shell controls, sort headers, row titles, small
// and default sizes -- debt the gate had never been able to report, because
// the E2E job never reached it. e2e/ui-gate-baseline.json records each such
// route's count at that point. A route may not exceed max(cap, its baseline):
// a new style on a page that already had too many still fails, a route not
// in the file is held to the cap, and a count that drops below its baseline
// is reported so the file can be lowered. Contrast, font and browser-grey
// findings have no baseline; they are fixed, not recorded.
//
// E2E_UI_GATE_WRITE_BASELINE=1 rewrites the file from this run's counts
// (only the over-cap ones); review the diff like any other change -- a
// number going up there is a regression being accepted.
const BASELINE_FILE = path.join(here, "ui-gate-baseline.json");
const BASELINE = fs.existsSync(BASELINE_FILE) ? JSON.parse(fs.readFileSync(BASELINE_FILE, "utf8")) : {};
const observedOverCap = {};
const baselineSlack = [];

/** The sweep's findings for one page as failure lines (empty: it passed). */
function judgeSweep(key, sweep) {
  const problems = [];
  for (const [label, list] of [
    ["contrast under target", sweep.contrastBad],
    ["browser-default face", sweep.badFont],
    ["browser-default button grey", sweep.badGrey],
  ]) {
    if (list.length) problems.push(`${label}: ${list[0]}${list.length > 1 ? ` (+${list.length - 1} more)` : ""}`);
  }
  const known = BASELINE.styles?.[key] ?? {};
  for (const [what, count, cap, base] of [
    ["buttons", sweep.buttonStyles, MAX_BUTTON_STYLES, known.buttons],
    ["chips", sweep.chipStyles, MAX_CHIP_STYLES, known.chips],
  ]) {
    if (count > cap) (observedOverCap[key] ??= {})[what] = count;
    const allowed = Math.max(cap, base ?? 0);
    if (count > allowed) {
      problems.push(
        base
          ? `${what} render in ${count} distinct styles, more than the ${base} recorded for this page in ui-gate-baseline.json (cap ${cap})`
          : `${what} render in ${count} distinct styles (limit ${cap})`,
      );
    } else if (base && count < base) {
      baselineSlack.push(`${key}: ${what} ${count} < baseline ${base}`);
    }
  }
  return problems;
}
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
  // Routes that exist only behind the v2 flag (lib/v2flag.ts) are not mounted
  // in a default console, so a default-flag sweep must not visit them.
  const v2Only = new Set(["/releases"]);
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
  // Any computed colour as [r, g, b, a] (0-255, alpha 0-1). Computed styles
  // are not always rgb(): a color-mix() (the topbar's translucent
  // background) computes to color(srgb r g b / a) with 0-1 channels, and
  // Tailwind v4's palette is oklch(). Reading their numbers as 0-255 rgb made
  // a light background near-black, and every breadcrumb on every route
  // "failed" at 1.88:1. So the browser converts: paint one pixel in the
  // colour and read it back.
  const swatch = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
  const parsed = new Map();
  const parse = (c) => {
    const hit = parsed.get(c);
    if (hit) return hit;
    let out = [0, 0, 0, 0];
    const m = /^rgba?\(([^)]*)\)$/.exec(c);
    if (m) {
      const n = m[1].split(/[\s,/]+/).filter(Boolean).map(Number);
      out = [n[0], n[1], n[2], n.length > 3 ? n[3] : 1];
    } else if (swatch && c && c !== "transparent") {
      swatch.clearRect(0, 0, 1, 1);
      swatch.fillStyle = "rgba(0,0,0,0)";
      swatch.fillStyle = c;
      swatch.fillRect(0, 0, 1, 1);
      const [r, g, b, a] = swatch.getImageData(0, 0, 1, 1).data;
      out = [r, g, b, Math.round((a / 255) * 1000) / 1000];
    }
    parsed.set(c, out);
    return out;
  };
  const lum = ([r, g, b]) => {
    const f = (v) => {
      v /= 255;
      return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
    };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  // The effective backgrounds behind an element: walk up, compositing each
  // semi-transparent fill, and fall back to the theme's page colour so a
  // fully-transparent stack still measures against something true. A
  // gradient (the primary button's, the selected segment's) is a layer too:
  // its background-color is transparent, so a walk that read colours only
  // measured white text against the page behind the button and failed every
  // primary button at ~1.1:1. Each colour stop is a candidate, and the
  // check takes the worst of them -- on a control-sized box (a button, a
  // segment, a chip), where the text sits across the whole gradient. A
  // panel-sized gradient is a decorative wash (the page glow, DESIGN-SYSTEM
  // §2: a faint radial tint in one corner of the content panel); its stops
  // say nothing about the pixels under a given line of text, so a large
  // surface is measured by its fill, as before.
  const CONTROL_MAX_HEIGHT = 64;
  const STOP = /(?:rgba?|hsla?|oklch|oklab|lab|lch|color)\([^()]*\)|#[0-9a-f]{3,8}\b|\btransparent\b/gi;
  const effBgs = (el) => {
    const layers = [];
    for (let e = el; e; e = e.parentElement) {
      const cs = getComputedStyle(e);
      let opaque = false;
      if (
        cs.backgroundImage &&
        cs.backgroundImage.includes("gradient(") &&
        (cs.webkitBackgroundClip || cs.backgroundClip) !== "text" &&
        e.getBoundingClientRect().height <= CONTROL_MAX_HEIGHT
      ) {
        const stops = (cs.backgroundImage.match(STOP) ?? []).map(parse);
        if (stops.length) {
          layers.push(stops);
          opaque = stops.every((c) => c[3] >= 1);
        }
      }
      if (opaque) break;
      const c = parse(cs.backgroundColor);
      if (c[3] > 0) {
        layers.push([c]);
        if (c[3] >= 1) break;
      }
    }
    const pageBg = document.documentElement.getAttribute("data-theme") === "dark" ? [6, 10, 20] : [255, 255, 255];
    let bases = [pageBg];
    for (let i = layers.length - 1; i >= 0; i--) {
      const next = [];
      for (const base of bases) {
        for (const [r, g, b, a] of layers[i]) {
          next.push([r * a + base[0] * (1 - a), g * a + base[1] * (1 - a), b * a + base[2] * (1 - a)]);
        }
      }
      bases = next.slice(0, 16);
    }
    return bases;
  };
  const ratioOf = (fg, bg) => {
    const l1 = lum(fg);
    const l2 = lum(bg);
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  };
  const worstRatio = (el, color) => {
    const cs = getComputedStyle(el);
    const clip = cs.webkitBackgroundClip || cs.backgroundClip;
    if (clip === "text" && cs.backgroundImage.includes("gradient(")) {
      // Gradient-filled text (the hero's .grad-text): the glyphs are painted
      // with the gradient and the fill colour is transparent, so the stops
      // are the foreground and the background is the parent's.
      const fgs = (cs.backgroundImage.match(STOP) ?? []).map(parse).filter((c) => c[3] > 0);
      const bgs = effBgs(el.parentElement ?? el);
      let worst = Infinity;
      for (const fg of fgs) for (const bg of bgs) worst = Math.min(worst, ratioOf(fg.slice(0, 3), bg));
      if (worst !== Infinity) return worst;
    }
    const fg = parse(color).slice(0, 3);
    return Math.min(...effBgs(el).map((bg) => ratioOf(fg, bg)));
  };
  const contrast = (el) => Math.round(worstRatio(el, getComputedStyle(el).color) * 10) / 10;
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
  //
  // Colour is counted per family, not per hue, for the purpose tints of
  // DESIGN-SYSTEM §4 (components/ui/button.tsx's `intent`: neutral, approve,
  // export, refresh, share, configure, help, remote, undo, danger). The
  // design colours a button by what it does, so an Export beside an Assign
  // is one style in two sanctioned tints, not two styles; the audit's cap
  // predates that palette. A fill that is not one of the tints -- a button
  // the CSS drew in an ad-hoc colour -- still counts on its own.
  const intentFills = new Set();
  {
    const probe = document.createElement("div");
    document.body.appendChild(probe);
    for (const name of ["neutral", "approve", "export", "refresh", "share", "configure", "help", "remote", "undo", "danger"]) {
      probe.style.backgroundColor = "";
      probe.style.backgroundColor = `var(--intent-${name})`;
      const c = getComputedStyle(probe).backgroundColor;
      if (c && c !== "rgba(0, 0, 0, 0)") intentFills.add(c);
    }
    probe.remove();
  }
  const sig = (el, kind) => {
    const cs = getComputedStyle(el);
    const r = el.getBoundingClientRect();
    const fs = cs.fontSize;
    const large = parseFloat(fs) >= 24 || (parseFloat(fs) >= 18.66 && parseFloat(cs.fontWeight) >= 700);
    const intent = kind === "button" && intentFills.has(cs.backgroundColor);
    const hasBorder = !(cs.borderTopWidth === "0px" || cs.borderTopStyle === "none");
    return {
      kind,
      bg: intent ? "intent tint" : cs.backgroundColor,
      color: intent ? "intent ink" : cs.color,
      border: !hasBorder ? "none" : `${cs.borderTopWidth} ${intent ? "intent edge" : cs.borderTopColor}`,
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
  // Toggles before buttons: a Radix checkbox or switch is a <button
  // role="checkbox|switch">, and taken by the button selector first it was
  // counted as a "button style" -- three or four of the styles on any page
  // with a checkbox column or a switch.
  add('input[type=checkbox], input[type=radio], [role="switch"], [role="checkbox"], [role="radio"]', "toggle");
  add('button, a[data-slot="button"], a.button, a[class*="button"], [role="button"]', "button");
  add('input:not([type=hidden]):not([type=checkbox]):not([type=radio]), select, textarea', "input");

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
    const ratio = worstRatio(el, cs.color);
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
    // What the counts counted, for whoever reads result.json after a
    // failure: each distinct signature with one control that drew it.
    buttonKinds: [...buttonStyles].map((t) => `${t}  e.g. "${items.find((i) => i.kind === "button" && tuple(i) === t)?.text ?? ""}"`),
    chipKinds: [...chipStyles].map((t) => `${t}  e.g. "${items.find((i) => i.kind === "chip/badge" && tuple(i) === t)?.text ?? ""}"`),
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

// Whether clicking a trigger opened an overlay. Waited for, not counted the
// instant the click returns: a Radix sheet mounts a frame or two later, and
// an immediate count read every panel as "trigger not present", so the
// position checks below never ran. Any dialog counts (the shadcn sheets carry
// role="dialog", not the old .triage-aside/.dialog-sheet classes).
async function overlayOpened(page, sel = '[role="dialog"], [role="alertdialog"], dialog[open], .dialog-sheet') {
  try {
    await page.locator(sel).first().waitFor({ state: "visible", timeout: 5_000 });
    return true;
  } catch {
    return false;
  }
}

const sheets = [
  {
    name: "incident panel",
    route: "/incidents",
    open: async (page) => {
      const btn = page.locator("main tbody tr").first().getByRole("button").last();
      if (!(await btn.count())) return false;
      await btn.click().catch(() => {});
      return overlayOpened(page);
    },
  },
  {
    name: "review & publish",
    route: "/policies",
    open: async (page) => {
      const btn = page.getByRole("button", { name: /Review & publish/ });
      if (!(await btn.count())) return false;
      await btn.first().click();
      return overlayOpened(page);
    },
  },
  {
    name: "new policy",
    route: "/policies",
    open: async (page) => {
      const btn = page.getByRole("button", { name: "New policy" });
      if (!(await btn.count())) return false;
      await btn.first().click();
      return overlayOpened(page);
    },
  },
  {
    name: "policy code",
    route: "/policies",
    open: async (page) => {
      const btn = page.getByRole("button", { name: /Import polic|Policy code|Export polic/ });
      if (!(await btn.count())) return false;
      await btn.first().click();
      return overlayOpened(page);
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
      return overlayOpened(page);
    },
  },
  {
    name: "remote connect",
    route: "/devices",
    open: async (page) => {
      const btn = page.getByRole("button", { name: /Remote connect|Connect to device/ });
      if (!(await btn.count())) return false;
      await btn.first().click().catch(() => {});
      return overlayOpened(page);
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
      return overlayOpened(page, ".triage-aside");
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
      return overlayOpened(page, ".platform-sheet, .dialog-sheet, [role=\"dialog\"]");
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
const results = {};

function writeResult(extra = {}) {
  fs.mkdirSync(path.join(OUT, "ui-gate"), { recursive: true });
  const result = { passed, failures, pending, skippedSheets, results, ...extra };
  fs.writeFileSync(path.join(OUT, "ui-gate", "result.json"), JSON.stringify(result, null, 2));
}

// A hard ceiling on one step, whatever it is waiting on. Playwright's own
// timeouts cover navigation and locators but not page.evaluate, and a page
// whose renderer is wedged (a render loop, a busy script) never answers one:
// the gate once sat silent for half an hour until CI's job timeout killed it,
// with nothing in the log to say which page. A step past this deadline fails
// naming the route and the address the tab was on, the wedged tab is thrown
// away for a fresh one (see onHang), and after MAX_HUNG_STEPS hung steps in a
// row the gate stops rather than spend minutes per remaining step.
const STEP_DEADLINE_MS = Number(process.env.E2E_UI_GATE_STEP_DEADLINE_MS ?? 90_000);
const MAX_HUNG_STEPS = 3;
let hungInARow = 0;
/** Set by main: replaces the current tab after a hung step; returns the
 *  address the hung tab was on. */
let onHang;

class StepHung extends Error {}

// The whole gate's time budget. CI gives the job 45 minutes for the builds,
// the smoke test and this gate together; a gate that ran past them was
// cancelled mid-sweep with no summary, which read as a hang. Past this budget
// the gate stops, writes what it has, and fails saying so.
const GATE_BUDGET_MS = Number(process.env.E2E_UI_GATE_BUDGET_MIN ?? 25) * 60_000;
const gateStarted = Date.now();

// Time the pacer spent waiting out the rate limit: a step's own wait, not a
// hang, so it does not count against the step's deadline.
let pacedMs = 0;

async function step(name, fn) {
  if (Date.now() - gateStarted > GATE_BUDGET_MS) {
    const minutes = Math.round((Date.now() - gateStarted) / 60_000);
    failures.push({ step: name, message: `not run: the gate passed its ${GATE_BUDGET_MS / 60_000}-minute budget` });
    writeResult({ aborted: `time budget (${minutes} min) exhausted before ${name}` });
    throw new Error(
      `aborting: the UI gate has run ${minutes} minutes, past its ${GATE_BUDGET_MS / 60_000}-minute budget (E2E_UI_GATE_BUDGET_MIN), with ${passed.length} checks passed and ${failures.length - 1} failed; stopped before "${name}"`,
    );
  }
  let timer;
  const started = Date.now();
  const pacedAtStart = pacedMs;
  const deadline = new Promise((_, reject) => {
    timer = setInterval(() => {
      const working = Date.now() - started - (pacedMs - pacedAtStart);
      if (working > STEP_DEADLINE_MS) {
        reject(new StepHung(`did not finish within ${STEP_DEADLINE_MS / 1000}s`));
      }
    }, 1_000);
  });
  const run = fn();
  // The abandoned run may still reject once its tab is closed; that is the
  // hang's aftermath, already reported, not a second failure.
  run.catch(() => {});
  try {
    await Promise.race([run, deadline]);
    hungInARow = 0;
    passed.push(name);
    console.log(`  ok   ${name}`);
  } catch (err) {
    let message = err instanceof Error ? err.message : String(err);
    // A crashed renderer is the other way a tab stops answering: every later
    // call on it fails at once with "Target crashed", so without replacing
    // it one crash failed all ~700 remaining checks.
    const crashed = /(Target|Page) crashed|Target page, context or browser has been closed/i.test(message);
    if (err instanceof StepHung || crashed) {
      hungInARow++;
      const where = onHang ? await onHang().catch(() => "") : "";
      message += crashed
        ? `: the tab crashed${where ? ` (on ${where})` : ""}; the tab was replaced`
        : `: the page never settled${where ? ` (tab was on ${where})` : ""}; the tab was replaced`;
    } else {
      hungInARow = 0;
    }
    failures.push({ step: name, message });
    console.log(`  FAIL ${name}\n       ${message.split("\n").join("\n       ")}`);
    if (hungInARow >= MAX_HUNG_STEPS) {
      writeResult({ aborted: `${hungInARow} steps in a row hung or crashed` });
      throw new Error(
        `aborting: ${hungInARow} steps in a row hung (over ${STEP_DEADLINE_MS / 1000}s) or crashed their tab, a fresh tab each time (last: ${name}); the browser or the page is broken, see the failures above`,
      );
    }
  } finally {
    clearInterval(timer);
  }
}

/** Closes a tab without waiting on it: a wedged renderer may never answer a
 *  polite close either. */
async function discard(page) {
  await Promise.race([
    page.close({ runBeforeUnload: false }).catch(() => {}),
    new Promise((r) => setTimeout(r, 10_000)),
  ]);
}

/**
 * Keeps the gate under the server's per-user API limit (600 calls a minute,
 * internal/server/api/ratelimit.go), the way smoke.mjs does: before a page
 * load it counts the context's API calls in the trailing minute and waits
 * until a page's worth of headroom has rolled off. It used to react only to
 * a 429 -- by then the load that drew it had rendered errors, and the 65 s
 * back-off on top of the burst left the gate at ~19 checks a minute, which
 * ran it past the CI job's 45 minutes. A 429 still backs off a window, in
 * case something outside the pacer spent the budget.
 */
const API_LIMIT_PER_MINUTE = 600;
const API_BUDGET_PER_PAGE = 150;

function pacer(ctx, page) {
  const stamps = [];
  let nextAllowed = 0;
  let current = page;
  ctx.on("request", (req) => {
    if (req.url().includes("/api/")) stamps.push(Date.now());
  });
  ctx.on("response", (res) => {
    if (res.url().includes("/api/") && res.status() === 429) {
      nextAllowed = Date.now() + 65_000;
    }
  });
  const recent = () => {
    const cutoff = Date.now() - 60_000;
    while (stamps.length && stamps[0] < cutoff) stamps.shift();
    return stamps.length;
  };
  const pause = async (ms) => {
    const t = Date.now();
    await new Promise((r) => setTimeout(r, ms));
    pacedMs += Date.now() - t;
  };
  return {
    watch(p) {
      current = p;
    },
    async reserve(stepName) {
      for (let round = 0; ; round++) {
        const limited = nextAllowed - Date.now();
        const used = recent();
        const headroomWait =
          API_LIMIT_PER_MINUTE - used >= API_BUDGET_PER_PAGE ? 0 : stamps[0] + 60_000 - Date.now() + 500;
        const wait = Math.max(limited, headroomWait);
        if (wait <= 0) return;
        // Park the tab first: left on the last page, its own polling keeps
        // spending the budget being waited for, and its 429s push the wait
        // out again.
        if (round === 0) await current.goto("about:blank").catch(() => {});
        if (round >= 6) {
          throw new Error(
            `the API rate limit did not recover after ${round} waits with the tab parked: something else is spending this user's calls`,
          );
        }
        console.log(
          limited > 0
            ? `  ...  ${stepName}: API limit hit (429); pausing ${Math.ceil(wait / 1000)}s for the window to roll`
            : `  ...  ${stepName}: ${used} API calls in the last minute; pausing ${Math.ceil(wait / 1000)}s to stay under the rate limit`,
        );
        await pause(wait);
      }
    },
  };
}

async function main() {
  const pw = loadPlaywright();
  const executablePath = findChromium();
  const routes = routesFromNav(NAV);
  // The first-run checklist is reached by redirect, not from the sidebar.
  if (!routes.includes("/welcome")) routes.push("/welcome");
  // E2E_ROUTES="/audit,/siem" narrows the run to those routes, as it does
  // for smoke.mjs: for debugging one page, never for CI.
  if (process.env.E2E_ROUTES) {
    const only = process.env.E2E_ROUTES.split(",").map((r) => r.trim()).filter(Boolean);
    routes.splice(0, routes.length, ...only);
  }
  console.log(`e2e UI gate against ${BASE}`);
  console.log(`  chromium ${executablePath}`);
  console.log(`  routes: ${routes.length} (reference ${REF_WIDTH}px, gate widths ${WIDTHS.join(", ")})`);

  const browser = await pw.chromium.launch({
    executablePath,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  results.overflow = {};
  results.styles = {};
  results.sheets = [];
  await selfTestPreparePending();
  fs.mkdirSync(path.join(OUT, "ui-gate"), { recursive: true });

  // Self-test first: the sweep must report a control drawn at 1.1:1, and must
  // pass a control at 7:1. A sweep that throws, or that flags nothing, is a
  // gate that proves nothing, so the whole run stops here rather than
  // printing "ok" for every route.
  {
    const probe = await browser.newPage();
    probe.setDefaultTimeout(STEP_TIMEOUT);
    // Inside <main>: the contrast sweep only walks the console's own regions
    // (main, the sidebar, the topbar, the sign-in cards), as on a real page.
    let sweep;
    try {
      sweep = await Promise.race([
        (async () => {
          await probe.setContent(`<!doctype html><body style="background:#ffffff;font:16px sans-serif"><main>
      <button id="bad" style="background:#ffffff;color:#f2f2f2;border:0">Delete</button>
      <button id="good" style="background:#ffffff;color:#1f2937;border:0">Save</button>
      <div style="background:color-mix(in srgb, #ecf5f7 72%, transparent)"><a style="color:#3b4a5e">Workspace</a></div>
      <button style="background:linear-gradient(#0a7e93, #076b7c);color:#ffffff;border:0">Publish</button>
      <button style="background:linear-gradient(#ffffff, #f4f4f4);color:#ffffff;border:0">Hidden</button>
      <h2><em style="background-image:linear-gradient(90deg,#f0f0f0,#fafafa);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;color:#000000">Faint</em></h2></main></body>`);
          return probe.evaluate(sweepPage, SWEEP_ARGS);
        })(),
        new Promise((_, reject) =>
          setTimeout(
            () => reject(new Error(`ui-gate self-test failed: the contrast sweep did not finish within ${STEP_DEADLINE_MS / 1000}s on a two-button page`)),
            STEP_DEADLINE_MS,
          ),
        ),
      ]);
    } catch (err) {
      await browser.close().catch(() => {});
      throw err;
    }
    await discard(probe);
    const flaggedBad = sweep.contrastBad.some((m) => m.includes('"Delete"'));
    const flaggedGood = sweep.contrastBad.some((m) => m.includes('"Save"'));
    const flaggedMix = sweep.contrastBad.some((m) => m.includes('"Workspace"'));
    const flaggedGradient = sweep.contrastBad.some((m) => m.includes('"Publish"'));
    const flaggedPale = sweep.contrastBad.some((m) => m.includes('"Hidden"'));
    const flaggedFaint = sweep.contrastBad.some((m) => m.includes('"Faint"'));
    if (!flaggedBad || flaggedGood || flaggedMix || flaggedGradient || !flaggedPale || !flaggedFaint) {
      await browser.close(); // an open browser keeps node alive after the throw
      throw new Error(
        `ui-gate self-test failed: the contrast sweep ${
          !flaggedBad
            ? "missed the 1.1:1 control"
            : flaggedGood
              ? "flagged the 7:1 control"
              : flaggedMix
                ? "flagged 8:1 text on a translucent color-mix() background (colour parsing)"
                : flaggedGradient
                  ? "flagged white text on a dark gradient button (gradient backgrounds unread)"
                  : !flaggedPale
                    ? "missed white text on a near-white gradient"
                    : "missed near-white gradient-filled text (measured its fallback colour)"
        } -- ${JSON.stringify(sweep.contrastBad)}`,
      );
    }
    console.log("  self-test: contrast sweep flags a 1.1:1 control, passes a 7:1 one, reads color-mix(), gradient backgrounds and gradient text");
    if (process.argv.includes("--self-test")) {
      await browser.close();
      return;
    }
  }

  // One signed-in context for both themes. The console's theme is a pure
  // stylesheet switch -- store/theme.ts writes data-theme on <html>, which is
  // all index.css's dark variant keys on, and no page reads the store for a
  // colour -- so each load is measured in light, then switched in place to
  // dark (data-theme plus prefers-color-scheme for the no-JS fallback block)
  // and measured again. Fresh loads always start light.
  const ctx = await browser.newContext({
    viewport: { width: REF_WIDTH, height: 900 },
    colorScheme: "light",
  });
  ctx.setDefaultTimeout(STEP_TIMEOUT);
  await ctx.addInitScript(() => localStorage.setItem("dlp-theme", "light"));
  // The same sign-in the audit used: the developer token, one call.
  const r = await ctx.request.post(`${BASE}/api/v1/session`, {
    data: { token: TOKEN },
    headers: { Origin: BASE, "Content-Type": "application/json" },
  });
  if (r.status() !== 201) throw new Error(`sign-in ${r.status()}`);
  // The console sends an owner whose workspace has not finished the
  // first-run checklist from "/" to /welcome once per browser session
  // (App.tsx; lib/onboarding.ts's welcomeOfferedKey). In a fresh context
  // that offer swallowed "/", so the dashboard was never measured. Mark it
  // made, the way a second visit in one session finds it; /welcome is swept
  // as a route of its own.
  const me = await (await ctx.request.get(`${BASE}/api/v1/session`)).json();
  if (!me?.tenant_id || !me?.user_id) throw new Error("GET /api/v1/session named no tenant_id/user_id");
  await ctx.addInitScript((key) => {
    try {
      sessionStorage.setItem(key, "1");
    } catch {
      // about:blank has no storage; the console's own origin does.
    }
  }, `dlp.welcome.offered:${me.tenant_id}:${me.user_id}`);
  let page = await ctx.newPage();
  const budget = pacer(ctx, page);
  onHang = async () => {
    const where = (() => {
      try {
        return new URL(page.url()).pathname;
      } catch {
        return "";
      }
    })();
    await discard(page);
    page = await ctx.newPage();
    budget.watch(page);
    return where;
  };

  const setTheme = async (theme) => {
    await page.emulateMedia({ colorScheme: theme });
    await page.evaluate((t) => {
      document.documentElement.dataset.theme = t;
    }, theme);
    // Colours ease over 150-200 ms (transition-colors); measure after.
    await page.waitForTimeout(400);
  };
  const load = async (route, width) => {
    await budget.reserve(route);
    await page.setViewportSize({ width, height: 900 });
    await page.emulateMedia({ colorScheme: "light" });
    await page.goto(BASE + route, { waitUntil: "networkidle", timeout: STEP_TIMEOUT });
    await page.waitForTimeout(300);
  };
  const overflowNow = async (theme, route, width) => {
    await page.waitForTimeout(300);
    const o = await page.evaluate(
      () => Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth),
    );
    results.overflow[`${theme} ${width} ${route}`] = o;
    if (o > 0) throw new Error(`overflows by ${o}px at ${width}px`);
  };
  const sweepNow = async (theme, route) => {
    const sweep = await page.evaluate(sweepPage, SWEEP_ARGS);
    results.styles[`${theme} ${route}`] = sweep;
    const problems = judgeSweep(`${theme} ${route}`, sweep);
    if (problems.length) throw new Error(problems.join("\n"));
  };

  // ---- 1, 3-5. Overflow at every gate width; contrast, fonts, styles ------
  //
  // Two loads per route: the server allows this user 600 API calls a minute
  // and a page load costs ~40, so loads are the gate's clock. One load per
  // width per theme plus one per sweep (eight a route) ran the gate past the
  // CI job's 45 minutes. The desktop widths share one load at the reference
  // width -- swept there, then the window resized to 1568 and 1024, which
  // the layout follows (CSS and its matchMedia hooks) -- and the phone width
  // gets a fresh load, since a page may pick its phone layout once, on
  // mount. Each load is measured in both themes.
  for (const route of routes) {
    // The tab the desktop load landed in; a hung step replaces the tab, and
    // a fresh one has nothing loaded to resize or re-theme.
    let loadedIn;
    const desktop = async () => {
      if (loadedIn === page) return;
      await load(route, REF_WIDTH);
      loadedIn = page;
    };
    for (const theme of ["light", "dark"]) {
      await step(`style sweep ${route} (${theme})`, async () => {
        await desktop();
        await page.setViewportSize({ width: REF_WIDTH, height: 900 });
        await setTheme(theme);
        await sweepNow(theme, route);
      });
      for (const width of WIDTHS.filter((w) => w !== PHONE_WIDTH)) {
        await step(`overflow ${width}px ${route} (${theme})`, async () => {
          await desktop();
          await page.setViewportSize({ width, height: 900 });
          await setTheme(theme);
          await overflowNow(theme, route, width);
        });
      }
    }
    let phoneIn;
    await step(`overflow ${PHONE_WIDTH}px ${route} (light)`, async () => {
      loadedIn = undefined;
      await load(route, PHONE_WIDTH);
      phoneIn = page;
      await overflowNow("light", route, PHONE_WIDTH);
    });
    await step(`overflow ${PHONE_WIDTH}px ${route} (dark)`, async () => {
      if (phoneIn !== page) {
        await load(route, PHONE_WIDTH);
        phoneIn = page;
      }
      await setTheme("dark");
      await overflowNow("dark", route, PHONE_WIDTH);
    });
  }

  // ---- 2. Every open panel is fixed (column drawer: reachable) ----------
  // "review & publish" needs something pending: make it through the API.
  let pendingChange = { kind: "skip", reason: "the pending-change step failed" };
  await step("pending change for review & publish", async () => {
    await budget.reserve("pending change");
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
      console.log(`  WARN review & publish skipped: ${pendingChange.reason}`);
    }
  });
  for (const theme of ["light", "dark"]) {
    for (const s of sheets) {
      await step(`panel: ${s.name} (${theme})`, async () => {
        if (s.name === "review & publish" && pendingChange.kind === "skip") {
          skippedSheets.push(`${s.name} (${theme}): ${pendingChange.reason}`);
          return;
        }
        await load(s.route, REF_WIDTH);
        await setTheme(theme);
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
  }

  if (pendingChange.cleanup) await pendingChange.cleanup();

  onHang = undefined;
  await ctx.close();

  // ---- 3-5 on the sign-in page itself (signed out) ----------------------
  for (const theme of ["light", "dark"]) {
    const anon = await browser.newContext({ viewport: { width: REF_WIDTH, height: 900 }, colorScheme: theme });
    await anon.addInitScript((t) => localStorage.setItem("dlp-theme", t), theme);
    const anonPage = await anon.newPage();
    await step(`style sweep sign-in page (${theme})`, async () => {
      await anonPage.goto(BASE + "/", { waitUntil: "networkidle", timeout: STEP_TIMEOUT });
      await anonPage.waitForTimeout(300);
      const sweep = await anonPage.evaluate(sweepPage, SWEEP_ARGS);
      results.styles[`${theme} /sign-in`] = sweep;
      const problems = judgeSweep(`${theme} /sign-in`, sweep);
      if (problems.length) throw new Error(problems.join("\n"));
    });
    await anon.close();
  }

  // ---- Report -----------------------------------------------------------
  await browser.close();
  writeResult({ baselineSlack });
  if (process.env.E2E_UI_GATE_WRITE_BASELINE === "1") {
    const sorted = Object.fromEntries(Object.entries(observedOverCap).sort(([a], [b]) => a.localeCompare(b)));
    fs.writeFileSync(
      BASELINE_FILE,
      JSON.stringify(
        {
          note: "Style-count debt the UI gate tolerates per page (see MAX_BUTTON_STYLES in ui-gate.mjs). Lower these; never raise them without a reason in the commit.",
          caps: { buttons: MAX_BUTTON_STYLES, chips: MAX_CHIP_STYLES },
          styles: sorted,
        },
        null,
        2,
      ) + "\n",
    );
    console.log(`  wrote ${Object.keys(sorted).length} over-cap pages to ${BASELINE_FILE}`);
  }
  if (baselineSlack.length) {
    console.log(`style counts below their recorded baseline (lower ui-gate-baseline.json): ${baselineSlack.length}`);
    for (const l of baselineSlack.slice(0, 20)) console.log(`  - ${l}`);
  }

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
