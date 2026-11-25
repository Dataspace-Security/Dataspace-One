// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render } from "@testing-library/react";
import { ICON_TILE_TONES, IconTile } from "./icon-tile";

afterEach(cleanup);

describe("IconTile", () => {
  it("uses each tone's own tile colours and stays decorative", () => {
    for (const tone of ICON_TILE_TONES) {
      const { container } = render(<IconTile tone={tone}>i</IconTile>);
      const tile = container.firstElementChild as HTMLElement;
      expect(tile.getAttribute("aria-hidden")).toBe("true");
      expect(tile.className).toContain(`--tile-${tone}-bg`);
      expect(tile.className).toContain(`--tile-${tone}-fg`);
      cleanup();
    }
  });

  it("is 36 px by default and 28 px when small", () => {
    const { container } = render(
      <>
        <IconTile>a</IconTile>
        <IconTile size="sm">b</IconTile>
      </>,
    );
    const [big, small] = Array.from(container.children) as HTMLElement[];
    expect(big!.className).toContain("size-9");
    expect(small!.className).toContain("size-7");
  });
});
