// @vitest-environment jsdom
import {
  cleanup,
  render,
  screen,
  fireEvent,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { QuarantineControls } from "./QuarantineControls";
import { api } from "../lib/api";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("QuarantineControls", () => {
  it("queues a release with the reason an admin gives", async () => {
    const spy = vi
      .spyOn(api, "quarantineAction")
      .mockResolvedValue({ command_id: "c", status: "pending" });
    vi.spyOn(window, "prompt").mockReturnValue("needed for audit");
    render(
      <QuarantineControls
        deviceID="d1"
        quarantineID={"ab".repeat(16)}
        canAct
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Release" }));
    await waitFor(() =>
      expect(spy).toHaveBeenCalledWith(
        "d1",
        "ab".repeat(16),
        "release",
        "needed for audit",
      ),
    );
    expect(await screen.findByText(/Release queued/)).toBeTruthy();
  });

  it("shows no actions to someone who is not an admin", () => {
    render(
      <QuarantineControls
        deviceID="d1"
        quarantineID={"ab".repeat(16)}
        canAct={false}
      />,
    );
    expect(screen.queryByRole("button", { name: "Release" })).toBeNull();
  });

  it("says why a file was not quarantined", () => {
    render(
      <QuarantineControls deviceID="d1" quarantineError="too large" canAct />,
    );
    expect(screen.getByText(/Not quarantined: too large/)).toBeTruthy();
  });
});
