import { describe, expect, it } from "vitest";
import { advisoryAnchor, certTone, safeLink } from "./trust";

describe("certTone", () => {
  it("colours only a completed certification as good", () => {
    expect(certTone("complete")).toBe("good");
    expect(certTone("in_progress")).toBe("info");
    expect(certTone("audit_window_not_opened")).toBe("neutral");
    expect(certTone("not_started")).toBe("neutral");
  });
});

describe("safeLink", () => {
  it("follows https and site-relative links", () => {
    expect(safeLink("https://example.com/dpa.pdf")).toBe(
      "https://example.com/dpa.pdf",
    );
    expect(safeLink("/public/trust/advisories/DSSONE-SA-2026-001")).toBe(
      "/public/trust/advisories/DSSONE-SA-2026-001",
    );
  });

  it("refuses everything else", () => {
    expect(safeLink("")).toBeNull();
    expect(safeLink("http://example.com")).toBeNull();
    expect(safeLink("javascript:alert(1)")).toBeNull();
    expect(safeLink("//evil.example/x")).toBeNull();
    expect(safeLink("not a url")).toBeNull();
  });
});

describe("advisoryAnchor", () => {
  it("is stable per id", () => {
    expect(advisoryAnchor("DSSONE-SA-2026-001")).toBe(
      "advisory-DSSONE-SA-2026-001",
    );
  });
});
