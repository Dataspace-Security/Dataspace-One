import { beforeAll, describe, expect, it } from "vitest";

// Vitest hands back an empty string for a stylesheet imported with ?raw, and
// this project carries no Node typings, so read the file through a specifier
// TypeScript cannot resolve (it types the result as any).
let css = "";
beforeAll(async () => {
  const fs = await import("node:" + "fs");
  css = fs.readFileSync(new URL("./styles.css", import.meta.url), "utf8");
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
