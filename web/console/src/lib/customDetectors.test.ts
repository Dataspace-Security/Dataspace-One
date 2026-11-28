import { describe, expect, it } from "vitest";
import {
  parseKeywords,
  requestFor,
  slugFromName,
  tryResultText,
  rejectionText,
  contentFeaturesLine,
  type CustomDetectorForm,
} from "./customDetectors";

describe("slugFromName", () => {
  it("suggests an id the server accepts", () => {
    expect(slugFromName("Project Falcon (deal)")).toBe("project_falcon_deal");
    expect(slugFromName("  2026 Board pack ")).toBe("board_pack");
    expect(slugFromName("x")).toBe("");
    expect(slugFromName("a".repeat(60)).length).toBe(41);
  });
});

describe("parseKeywords", () => {
  it("takes one per line or comma-separated, drops blanks and repeats", () => {
    expect(
      parseKeywords(
        "Project Falcon\nFALCON-DEAL, falcon-deal\n\n  board pack ",
      ),
    ).toEqual(["Project Falcon", "FALCON-DEAL", "board pack"]);
  });
});

describe("requestFor", () => {
  const form: CustomDetectorForm = {
    name: " Project Falcon ",
    slug: "project_falcon",
    mode: "keywords",
    keywords: "Project Falcon",
    pattern: "CUST-\\d{8}",
    context: "deal, acquisition",
    requireContext: false,
    label: "RESTRICTED",
  };

  it("sends only the chosen half", () => {
    const kw = requestFor(form);
    expect(kw.keywords).toEqual(["Project Falcon"]);
    expect(kw.pattern).toBe("");
    expect(kw.name).toBe("Project Falcon");
    expect(kw.context).toEqual(["deal", "acquisition"]);
    const re = requestFor({ ...form, mode: "pattern" });
    expect(re.keywords).toEqual([]);
    expect(re.pattern).toBe("CUST-\\d{8}");
  });
});

describe("tryResultText", () => {
  it("says what the sample would become", () => {
    expect(tryResultText(0, "INTERNAL")).toBe("No matches in the sample.");
    // Says why when the sample holds a test-data word (whole words only).
    expect(tryResultText(0, "INTERNAL", "codename falcon test")).toMatch(/contains “test”.*test data/);
    expect(tryResultText(0, "INTERNAL", "the latest falcon")).toBe("No matches in the sample.");
    expect(tryResultText(1, "RESTRICTED")).toBe(
      "1 match · the sample would be labelled RESTRICTED.",
    );
    expect(tryResultText(3, "INTERNAL")).toBe("3 matches.");
  });
});

describe("device rejections and content features", () => {
  it("names the device count and the reason", () => {
    expect(rejectionText({ devices: 1, reason: "bad regex" })).toBe(
      "Rejected on 1 device: bad regex",
    );
    expect(rejectionText({ devices: 3, reason: "too old" })).toBe(
      "Rejected on 3 devices: too old",
    );
  });

  it("says nothing when every content feature runs", () => {
    expect(contentFeaturesLine(undefined)).toBeUndefined();
    expect(
      contentFeaturesLine({
        key_encryption_key: true,
        custom_detectors: true,
        datasets: true,
        fingerprints: true,
      }),
    ).toBeUndefined();
  });

  it("blames the missing key encryption key when there is none", () => {
    expect(
      contentFeaturesLine({
        key_encryption_key: false,
        custom_detectors: false,
        datasets: false,
        fingerprints: false,
      }),
    ).toBe(
      "Content features inactive: no key encryption key configured. Custom detectors, datasets and document fingerprints are not shipped to devices.",
    );
  });

  it("does not blame the key when one is configured", () => {
    expect(
      contentFeaturesLine({
        key_encryption_key: true,
        custom_detectors: true,
        datasets: false,
        fingerprints: true,
      }),
    ).toBe(
      "Content features inactive: datasets not configured. Datasets are not shipped to devices.",
    );
  });
});
