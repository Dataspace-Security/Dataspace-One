import { beforeAll, describe, expect, it } from "vitest";

// Vitest hands back an empty string for a stylesheet imported with ?raw, and
// this project carries no Node typings, so read the file through a specifier
// TypeScript cannot resolve (it types the result as any).
let css = "";
let tokens = "";
beforeAll(async () => {
  const fs = await import("node:" + "fs");
  css = fs.readFileSync(new URL("./styles.css", import.meta.url), "utf8");
  tokens = fs.readFileSync(new URL("./index.css", import.meta.url), "utf8");
});

// The body of the first rule whose selector is exactly `selector`.
function rule(selector: string): string {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = new RegExp(`(?:^|\\})\\s*${escaped}\\s*\\{([^}]*)\\}`, "m").exec(
    css,
  );
  const body = m?.[1];
  if (body === undefined) throw new Error(`no rule for ${selector}`);
  return body;
}

describe("toggle switch", () => {
  // The checkbox inside a switch is visually hidden with position: absolute.
  // If the switch is not itself positioned, that checkbox is placed against the
  // dialog sheet's frame instead, which stretches the frame's scrollable
  // height; focusing a toggle then scrolls the overflow:hidden frame and the
  // sheet's header disappears, leaving a blank panel.
  it("contains its own hidden checkbox", () => {
    expect(rule(".switch input")).toMatch(/position:\s*absolute/);
    expect(rule(".switch")).toMatch(/position:\s*relative/);
  });
});

describe("severity and channel colours", () => {
  // The colour values live in index.css (theme §1-§3); styles.css only
  // aliases its legacy names onto them.
  it("gives severity four distinct colours in every theme", () => {
    const bands = [
      ...tokens.matchAll(
        /--band-(low|medium|high|critical):\s*(#[0-9a-f]{6})/g,
      ),
    ];
    // Light, dark under prefers-color-scheme, and dark forced.
    expect(bands.length).toBe(12);
    for (let i = 0; i < bands.length; i += 4) {
      const set = new Set(bands.slice(i, i + 4).map((m) => m[2]));
      expect(set.size).toBe(4);
    }
    expect(tokens).not.toMatch(/--band-low:\s*#9bdbe6/);
  });

  it("defines the eight channel colours in every theme", () => {
    for (const ch of [
      "browser-upload",
      "ai-prompt",
      "usb",
      "clipboard",
      "email",
      "print",
      "cloud-sync",
      "file",
    ]) {
      expect(tokens.match(new RegExp(`--ch-${ch}:`, "g"))?.length).toBe(3);
    }
    // The legacy underscore names still resolve.
    for (const ch of ["browser_upload", "ai_prompt", "cloud_sync"]) {
      expect(css).toMatch(new RegExp(`--ch-${ch}:\\s*var\\(--ch-`));
    }
  });

  it("tints each of the six sections", () => {
    for (const s of [
      "home",
      "incidents",
      "protect",
      "devices",
      "reports",
      "settings",
    ]) {
      expect(rule(`[data-section="${s}"]`)).toMatch(new RegExp(`--tint-${s}`));
    }
  });
});

describe("DSS ONE teal tokens (final, DESIGN-SYSTEM §2)", () => {
  // The first value of a token in the light :root and in the forced-dark
  // block of index.css.
  function token(name: string, theme: "light" | "dark"): string | undefined {
    const block =
      theme === "light"
        ? /:root \{([^}]*)\}/.exec(tokens)?.[1]
        : /:root\[data-theme="dark"\] \{([^}]*)\}/.exec(tokens)?.[1];
    return new RegExp(`--${name}:\\s*([^;]+);`).exec(block ?? "")?.[1];
  }

  it("sets the core light and dark values", () => {
    // "Airy" light surfaces: no pure white anywhere (DESIGN-SYSTEM §1).
    expect(token("background", "light")).toBe("#ecf5f7");
    expect(token("background", "dark")).toBe("#0a1120");
    expect(token("card", "light")).toBe("#f6fbfc");
    expect(token("card", "dark")).toBe("#0e1628");
    expect(token("primary", "light")).toBe("#0a7e93");
    expect(token("primary", "dark")).toBe("#22c3dc");
    expect(token("link", "light")).toBe("#076f80");
    expect(token("link", "dark")).toBe("#5fdcf0");
    expect(token("ring", "light")).toBe("#0fa9c2");
    expect(token("ring", "dark")).toBe("#5fdcf0");
    expect(token("destructive", "light")).toBe("#dc2626");
  });

  it("defines the tokens shadcn was missing, in both themes", () => {
    for (const name of [
      "primary-hover",
      "destructive-text",
      "destructive-border",
      "overlay",
      "shadow-sm",
      "foreground-secondary",
      "input",
      // The chart channel colours and the button-intent families.
      "chart-1",
      "chart-2",
      "chart-3",
      "chart-4",
      "chart-5",
      "chart-6",
      "intent-neutral",
      "intent-approve",
      "intent-danger",
    ]) {
      expect(token(name, "light"), name).toBeTruthy();
      expect(token(name, "dark"), name).toBeTruthy();
      expect(tokens).toMatch(
        new RegExp(`@theme inline \\{[^}]*--[a-z0-9-]*${name}:`),
      );
    }
  });

  it("aliases the legacy names instead of giving them colours", () => {
    expect(css).toMatch(/--surface-1:\s*var\(--card\)/);
    expect(css).toMatch(/--text-muted:\s*var\(--muted-foreground\)/);
    expect(css).toMatch(/--accent-text:\s*var\(--link\)/);
    // BreakGlass.tsx reads --serious; it is the sev-high step.
    expect(css).toMatch(/--serious:\s*var\(--sev-high-fg\)/);
    // Every section tint is the one accent.
    for (const s of [
      "home",
      "incidents",
      "protect",
      "devices",
      "reports",
      "settings",
    ]) {
      expect(tokens).toMatch(new RegExp(`--tint-${s}:\\s*var\\(--primary\\)`));
    }
    // Teal is the only theme: the old slate/indigo accent set is gone.
    expect(tokens).not.toMatch(/--primary:\s*#4f46e5/);
    expect(tokens).toMatch(/--primary:\s*#0a7e93/);
    expect(tokens).toMatch(/--primary:\s*#22c3dc/);
  });
});

describe("UI revamp parity", () => {
  it("draws the sidebar's groups without list bullets", () => {
    const body = rule(".nav-group-items");
    expect(body).toMatch(/list-style:\s*none/);
    expect(body).toMatch(/padding:\s*0/);
  });

  it("lets a long sidebar label wrap rather than cutting it off", () => {
    const body = rule(".nav-item .nav-label");
    expect(body).not.toMatch(/text-overflow:\s*ellipsis/);
    expect(body).not.toMatch(/white-space:\s*nowrap/);
  });

  it("shows the SIEM, Ticketing and Playbooks tabs once: the shell's settings strip, no page-level copy to hide", () => {
    expect(css).not.toMatch(/integrations-tabs/);
  });
});

describe("stacked and card table rows size to their content", () => {
  // Every table cell is 52 px (the design's row). A cell restyled as a
  // block -- a phone or tablet card, a stacked row -- would be pinned at
  // 52 px and spill into the row below, so those cells set height: auto.
  it("lets a card cell grow with its content", () => {
    expect(rule("td")).toMatch(/height:\s*52px/);
    expect(rule(".table-cards td")).toMatch(/height:\s*auto/);
  });

  it("does not pin the stacked phone cells or the device cards", async () => {
    const fs = await import("node:" + "fs");
    const read = (p: string) =>
      fs.readFileSync(new URL(p, import.meta.url), "utf8") as string;
    // Compliance's What to fix and My activity's console actions stack below
    // sm: each of their cells drops the row height there.
    for (const page of ["./pages/Compliance.tsx", "./pages/MyActivity.tsx"]) {
      const src = read(page);
      const stackedRow = /max-sm:flex[^"]*max-sm:h-auto/.exec(src);
      expect(stackedRow, page).not.toBeNull();
      const after = src.slice(stackedRow!.index, stackedRow!.index + 2500);
      const cells = after.match(/<td\b[^>]*className="[^"]*"/g)!.slice(0, 3);
      expect(cells.length).toBe(3);
      for (const td of cells) expect(td, page).toContain("max-sm:h-auto");
    }
    // Devices keeps its 54 px rows only while it is a table (from 900 px).
    expect(read("./pages/Devices.tsx")).toContain(
      "min-[900px]:[&_td]:h-[54px]",
    );
    expect(read("./pages/Devices.tsx")).not.toMatch(
      /table-cards \[&_td\]:h-\[54px\]/,
    );
  });
});

describe("three-line phone cards (RESPONSIVE §4)", () => {
  it("lays a data-cards=lines row out as title + badge, meta, chips", () => {
    expect(rule('.table-cards[data-cards="lines"] tr')).toMatch(
      /flex-wrap:\s*wrap/,
    );
    expect(
      rule('.table-cards[data-cards="lines"] td[data-card="title"]'),
    ).toMatch(/order:\s*1/);
    expect(
      rule('.table-cards[data-cards="lines"] td[data-card="badge"]'),
    ).toMatch(/order:\s*2/);
    expect(rule('.table-cards[data-cards="lines"] tr::before')).toMatch(
      /order:\s*3/,
    );
    expect(rule('.table-cards[data-cards="lines"] td')).toMatch(/order:\s*4/);
    expect(css).toMatch(/\[data-cards="lines"\] tr::after \{\s*order:\s*5;/);
    expect(
      rule('.table-cards[data-cards="lines"] td[data-card="chips"]'),
    ).toMatch(/order:\s*6/);
  });

  it("shows the row checkbox only in Select mode", () => {
    expect(
      rule('.table-cards[data-cards="lines"] td[data-card="select"]'),
    ).toMatch(/display:\s*none/);
    expect(
      rule(
        '.table-cards[data-cards="lines"][data-selecting] td[data-card="select"]',
      ),
    ).toMatch(/display:\s*block/);
  });
});

describe("the app frame", () => {
  // The document must never scroll under the shell: only the panel does.
  // The panel used to be position: static, so an absolutely positioned
  // element inside it with no positioned ancestor (a .sr-only label, the
  // hidden <input> a Radix checkbox renders) was placed against the page:
  // the panel's overflow did not clip it, and at its static position deep
  // in the panel's content it stretched the document, which then scrolled
  // with a second scrollbar, took the sidebar off the top and showed a
  // blank strip below the panel.
  it("makes the panel the containing block of what is positioned inside it", () => {
    expect(rule(".main-col")).toMatch(/position:\s*relative/);
    expect(rule(".main-col")).toMatch(/overflow:\s*auto/);
  });

  it("is exactly the viewport and clips whatever is inside it", () => {
    const shell = rule(".shell");
    expect(shell).toMatch(/height:\s*100dvh/);
    expect(shell).not.toMatch(/min-height/);
    expect(shell).toMatch(/overflow:\s*hidden/);
    expect(shell).toMatch(/position:\s*relative/);
  });

  it("paints the canvas on <html> as well as the body, in both themes", () => {
    expect(rule("html")).toMatch(
      /background(-color)?:\s*var\(--shell-canvas\)/,
    );
    expect(rule("body")).toMatch(
      /background(-color)?:\s*var\(--shell-canvas\)/,
    );
  });
});
