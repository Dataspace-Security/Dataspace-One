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

describe("severity and channel colours", () => {
  // The four teal --band-* steps were one hue; severity is now four hues.
  it("gives severity four distinct colours in every theme", () => {
    const bands = [
      ...css.matchAll(/--band-(low|medium|high|critical):\s*(#[0-9a-f]{6})/g),
    ];
    // Light, dark under prefers-color-scheme, and dark forced.
    expect(bands.length).toBe(12);
    for (let i = 0; i < bands.length; i += 4) {
      const set = new Set(bands.slice(i, i + 4).map((m) => m[2]));
      expect(set.size).toBe(4);
    }
    expect(css).not.toMatch(/--band-low:\s*#9bdbe6/);
  });

  it("defines the eight channel colours in every theme", () => {
    for (const ch of [
      "browser_upload",
      "ai_prompt",
      "usb",
      "clipboard",
      "email",
      "print",
      "cloud_sync",
      "file",
    ]) {
      expect(css.match(new RegExp(`--ch-${ch}:`, "g"))?.length).toBe(3);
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
