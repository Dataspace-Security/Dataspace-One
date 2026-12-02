import { beforeAll, describe, expect, it } from "vitest";

// The legacy .button/.chip classes drew their own heights (30, 36, 28 px)
// and radii (9 px, 999 px) beside the shadcn buttons. Nothing outside the two
// files another workstream owns may bring them back.
const LEGACY_ALLOWED = new Set([
  "pages/Enrollment.tsx",
  "components/DeviceIsolation.tsx",
]);

let sources: { path: string; text: string }[] = [];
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
          : e.name.endsWith(".tsx") && !e.name.includes(".test.")
            ? [path.join(dir, e.name)]
            : [],
      );
  sources = walk(root).map((p: string) => ({
    path: p.slice(root.length),
    text: fs.readFileSync(p, "utf8"),
  }));
});

describe("no hand-rolled button classes", () => {
  it("finds the console's sources", () => {
    expect(sources.length).toBeGreaterThan(50);
  });

  it("uses buttonVariants, not the legacy .button classes", () => {
    const offenders = sources
      .filter((f) => !LEGACY_ALLOWED.has(f.path))
      .filter((f) =>
        /["'`]button (button-|button")|className="button"/.test(f.text),
      )
      .map((f) => f.path);
    expect(offenders).toEqual([]);
  });

  it("uses filterChipClass, not the legacy pill .chip buttons", () => {
    const offenders = sources
      .filter((f) =>
        /"chip chip-on"|className="chip"\s*\n\s*aria-pressed/.test(f.text),
      )
      .map((f) => f.path);
    expect(offenders).toEqual([]);
  });
});
