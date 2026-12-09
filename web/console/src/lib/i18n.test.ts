import { describe, expect, it } from "vitest";
import { LANGUAGES, TABLES, browserLang, dirOf, resolveLang, t } from "./i18n";

// The script each regional table must be written in (by Unicode block), so a
// table pasted into the wrong language fails here.
const SCRIPT: Record<string, [number, number]> = {
  hi: [0x0900, 0x097f],
  mr: [0x0900, 0x097f],
  ta: [0x0b80, 0x0bff],
  te: [0x0c00, 0x0c7f],
  bn: [0x0980, 0x09ff],
  kn: [0x0c80, 0x0cff],
  gu: [0x0a80, 0x0aff],
};

describe("portal string tables (PRD 40)", () => {
  it("offers the eight languages the server lists, in its order", () => {
    // Keep in step with portalLanguages in internal/server/api/servicerequests.go.
    expect(LANGUAGES.map((l) => l.code)).toEqual([
      "en",
      "hi",
      "mr",
      "ta",
      "te",
      "bn",
      "kn",
      "gu",
    ]);
    for (const l of LANGUAGES) expect(TABLES[l.code]).toBeDefined();
  });

  it("has every string in every language, in that language's script", () => {
    const keys = Object.keys(TABLES.en!);
    for (const [code, table] of Object.entries(TABLES)) {
      expect(Object.keys(table).sort(), code).toEqual([...keys].sort());
      for (const k of keys) {
        const s = table[k as keyof typeof table];
        expect(s.trim(), `${code}.${k}`).not.toBe("");
        const range = SCRIPT[code];
        if (!range) continue;
        const letters = [...s].filter(
          (c) => c.codePointAt(0)! > 0x7f && c !== "…",
        );
        const inScript = letters.filter((c) => {
          const p = c.codePointAt(0)!;
          return p >= range[0] && p <= range[1];
        });
        expect(
          inScript.length / Math.max(letters.length, 1),
          `${code}.${k}`,
        ).toBeGreaterThan(0.85);
      }
    }
  });

  it("falls back from the exact tag to the base language to English", () => {
    expect(resolveLang("ta-IN")).toBe("ta");
    expect(resolveLang("MR")).toBe("mr");
    expect(resolveLang("fr-FR")).toBe("en");
    expect(resolveLang(undefined)).toBe("en");
    expect(t("gu-IN", "action.send")).toBe(TABLES.gu!["action.send"]);
    expect(t("xx", "action.send")).toBe("Send request");
  });

  it("starts in the first browser language the portal has", () => {
    expect(browserLang({ languages: ["fr-FR", "bn-IN", "en"] })).toBe("bn");
    expect(browserLang({ languages: ["en-GB", "hi"] })).toBe("en");
    expect(browserLang(undefined)).toBe("en");
  });

  it("lays a right-to-left language out right to left", () => {
    expect(dirOf("ur")).toBe("rtl");
    expect(dirOf("ar-EG")).toBe("rtl");
    for (const l of LANGUAGES) expect(dirOf(l.code)).toBe("ltr");
  });
});
