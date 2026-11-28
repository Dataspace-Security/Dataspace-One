// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { render } from "@testing-library/react";
import { OsApple, OsLinux, OsWindows } from "./index";

// The OS brand marks (lucide has none): a single path, currentColor, and
// the three sizes the device/OS tiles use.
describe.each([
  ["Windows", OsWindows],
  ["Apple", OsApple],
  ["Linux", OsLinux],
] as const)("%s mark", (name, Mark) => {
  it(`the ${name} mark is a decorative currentColor svg at 16 / 20 / 24 px`, () => {
    for (const size of [16, 20, 24]) {
      const { container } = render(<Mark size={size} />);
      const svg = container.querySelector("svg")!;
      expect(svg.getAttribute("width")).toBe(String(size));
      expect(svg.getAttribute("aria-hidden")).toBe("true");
      expect(svg.getAttribute("fill")).toBe("currentColor");
      // One path per mark — no multi-colour brand art in production UI.
      expect(svg.querySelectorAll("path")).toHaveLength(1);
    }
  });
});
