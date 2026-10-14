import { describe, expect, it } from "vitest";
import {
  parseKeywords,
  requestFor,
  slugFromName,
  tryResultText,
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
    expect(tryResultText(1, "RESTRICTED")).toBe(
      "1 match · the sample would be labelled RESTRICTED.",
    );
    expect(tryResultText(3, "INTERNAL")).toBe("3 matches.");
  });
});
