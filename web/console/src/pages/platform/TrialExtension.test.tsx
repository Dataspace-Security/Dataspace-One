// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { platformApi } from "../../lib/platformApi";
import type { PlatformTenantDetail } from "../../lib/platform";
import { TrialExtension } from "./TenantSheet";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const tenant = (plan: string, trial_ends_at: string | null) =>
  ({ slug: "acme", plan, trial_ends_at }) as unknown as PlatformTenantDetail;

describe("TrialExtension", () => {
  it("extends an ended trial with a reason", async () => {
    const extend = vi
      .spyOn(platformApi, "extendTrial")
      .mockResolvedValue({ trial_ends_at: "2026-12-23T00:00:00Z" });
    const act = vi.fn(async (_done: string, change: () => Promise<unknown>) => {
      await change();
    });
    render(
      <TrialExtension
        t={tenant("trial", "2026-12-02T00:00:00Z")}
        busy={false}
        act={act}
      />,
    );
    expect(screen.getByText(/Trial ended/)).toBeTruthy();
    const button = screen.getByRole("button", {
      name: "Extend trial",
    }) as HTMLButtonElement;
    expect(button.disabled).toBe(true); // a reason is required
    fireEvent.keyDown(screen.getByLabelText("Extend by"), { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "30 days" }));
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "customer still evaluating" },
    });
    fireEvent.click(button);
    await waitFor(() =>
      expect(extend).toHaveBeenCalledWith(
        "acme",
        30,
        "customer still evaluating",
      ),
    );
    expect(act.mock.calls[0]![0]).toBe("Trial extended by 30 days.");
  });

  it("is not offered to a paying workspace", () => {
    render(
      <TrialExtension t={tenant("team", null)} busy={false} act={vi.fn()} />,
    );
    expect(screen.queryByRole("button", { name: "Extend trial" })).toBeNull();
  });

  it("is not offered for a trial with no end date", () => {
    render(
      <TrialExtension t={tenant("trial", null)} busy={false} act={vi.fn()} />,
    );
    expect(screen.queryByRole("button", { name: "Extend trial" })).toBeNull();
  });
});
