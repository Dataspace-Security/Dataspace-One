// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { TooltipProvider } from "@/components/ui/tooltip";
import { RowMenu } from "./RowMenu";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

/** Puts the ⋯ trigger at `left`..`right` and gives the menu a 210 px width,
 *  in a viewport `vw` wide (jsdom lays nothing out). */
function layout(left: number, right: number, vw: number) {
  vi.spyOn(window, "innerWidth", "get").mockReturnValue(vw);
  vi.spyOn(window, "innerHeight", "get").mockReturnValue(844);
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(
    function (this: HTMLElement) {
      if (this.classList.contains("row-menu-trigger"))
        return { left, right, top: 400, bottom: 432, width: right - left, height: 32, x: left, y: 400, toJSON() {} } as DOMRect;
      return { left: 0, right: 0, top: 0, bottom: 0, width: 0, height: 0, x: 0, y: 0, toJSON() {} } as DOMRect;
    },
  );
  vi.spyOn(HTMLElement.prototype, "offsetWidth", "get").mockImplementation(
    function (this: HTMLElement) {
      return this.getAttribute("role") === "menu" ? 210 : 0;
    },
  );
}

function menu() {
  render(
    <TooltipProvider>
      <table>
        <tbody>
          <tr>
            <RowMenu
              subject="ACME-BLR-002"
              items={[
                { id: "query", label: "Query" },
                { id: "retire", label: "Retire", danger: true, dividerBefore: true },
              ]}
              onAction={() => {}}
            />
          </tr>
        </tbody>
      </table>
    </TooltipProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Actions for ACME-BLR-002" }));
  return screen.getByRole("menu");
}

describe("RowMenu placement", () => {
  it("right-aligns to a trigger in a table's last column", () => {
    layout(1350, 1382, 1440);
    const m = menu();
    expect(m.style.right).toBe(`${1440 - 1382}px`);
    expect(m.style.left).toBe("");
  });

  it("opens from the trigger's left edge when right-aligning would run off a phone screen", () => {
    // A card's ⋯ at the bottom-left of a 390 px phone.
    layout(45, 77, 390);
    const m = menu();
    expect(m.style.right).toBe("");
    expect(m.style.left).toBe("45px");
  });

  it("stays 8 px inside the screen however close to the edge the trigger is", () => {
    layout(2, 30, 390);
    expect(menu().style.left).toBe("8px");
  });
});
