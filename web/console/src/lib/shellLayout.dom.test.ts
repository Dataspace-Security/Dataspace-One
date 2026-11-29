// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { visibleText } from "./shellLayout";

describe("visibleText", () => {
  it("leaves out the screen-reader-only prefix of a heading", () => {
    const h1 = document.createElement("h1");
    h1.innerHTML = '<span class="sr-only">Remote session · </span>ACME-BLR-005';
    expect(visibleText(h1)).toBe("ACME-BLR-005");
  });
});
