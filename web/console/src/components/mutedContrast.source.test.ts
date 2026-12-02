import { beforeAll, describe, expect, it } from "vitest";

// --muted-foreground (#64748b) on --muted (#f1f5f9) is 4.34:1, below AA for
// small text. P-1 (d4af7a8) moved the Avatar to text-foreground-secondary;
// this keeps the pair from coming back.
//
// What a source scan can see: one className that carries both `bg-muted` and
// `text-muted-foreground`. What it cannot: a `bg-muted` container whose child
// (possibly in another component, or a legacy `.muted` class on a --wash /
// --hover surface) draws muted text -- that needs the rendered tree, so the
// live UI gate's contrast sweep covers it. The two legacy-CSS cases found so
// far (.needs-row, the current-page sidebar footer) are pinned below.
let sources: { path: string; text: string }[] = [];
let css = "";
beforeAll(async () => {
  const fs = await import("node:" + "fs");
  const path = await import("node:" + "path");
  const root = new URL(".", import.meta.url).pathname.replace(
    /components\/$/,
    "",
  );
  const walk = (dir: string): string[] =>
    fs
      .readdirSync(dir, { withFileTypes: true })
      .flatMap((e: { name: string; isDirectory: () => boolean }) =>
        e.isDirectory()
          ? walk(path.join(dir, e.name))
          : /\.(tsx|ts)$/.test(e.name) && !e.name.includes(".test.")
            ? [path.join(dir, e.name)]
            : [],
      );
  sources = walk(root).map((p: string) => ({
    path: p.slice(root.length),
    text: fs.readFileSync(p, "utf8"),
  }));
  css = fs.readFileSync(path.join(root, "styles.css"), "utf8");
});

describe("muted text on a muted surface", () => {
  it("finds the console's sources", () => {
    expect(sources.length).toBeGreaterThan(50);
  });

  it("never pairs bg-muted with text-muted-foreground in one className", () => {
    const offenders: string[] = [];
    for (const f of sources) {
      // Every quoted string / template chunk that holds both tokens.
      for (const m of f.text.matchAll(/(["'`])((?:(?!\1)[^\\]|\\.)*)\1/g)) {
        const tokens = (m[2] ?? "").split(/\s+/);
        if (
          tokens.includes("bg-muted") &&
          tokens.includes("text-muted-foreground")
        )
          offenders.push(f.path);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("keeps .muted readable on the Needs-you rows", () => {
    expect(css).toMatch(/\.needs-row \.muted\s*\{[^}]*foreground-secondary/);
    // The user row's new home, the avatar menu's label: its role line is
    // pinned to the readable secondary text, as the old row's .muted was.
    expect(css).toMatch(/\.avatar-menu-who span\s*\{[^}]*foreground-secondary/);
    // The sidebar's user row (`.sidebar-footer-who .muted`) is gone as of S1:
    // the profile moved to the top bar's avatar menu, and its readability pin
    // moved with it (markup legitimately relocated, not weakened). The
    // Needs-you rows pin above keeps the behaviour this test guards.
  });
});
