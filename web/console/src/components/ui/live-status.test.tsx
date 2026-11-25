// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { LiveStatus } from "./live-status";

afterEach(cleanup);

describe("LiveStatus", () => {
  it("waits, then shows what arrived with its action", () => {
    const { rerender, container } = render(
      <LiveStatus
        done={false}
        waiting="Waiting for the device to check in…"
        title="FIN-LT-042 joined"
        action={<button type="button">Open device</button>}
      />,
    );
    const root = container.firstElementChild as HTMLElement;
    expect(root.getAttribute("aria-live")).toBe("polite");
    expect(root.dataset.state).toBe("waiting");
    expect(
      screen.getByText("Waiting for the device to check in…"),
    ).toBeTruthy();
    expect(screen.queryByText("FIN-LT-042 joined")).toBeNull();

    rerender(
      <LiveStatus
        done
        waiting="Waiting for the device to check in…"
        title="FIN-LT-042 joined"
        meta="Windows 11 · Finance laptops · 14 s ago"
        action={<button type="button">Open device</button>}
      />,
    );
    expect(root.dataset.state).toBe("done");
    expect(screen.getByText("FIN-LT-042 joined")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Open device" })).toBeTruthy();
    expect(
      screen.queryByText("Waiting for the device to check in…"),
    ).toBeNull();
  });
});
