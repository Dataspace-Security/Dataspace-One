// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { PolicyStateStep } from "./PolicyStateStep";
import { api } from "../lib/api";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("PolicyStateStep", () => {
  it("shows the State and moves one step toward Enforcing", async () => {
    const move = vi
      .spyOn(api, "setPolicyStage")
      .mockResolvedValue({ stage: "notify", previous: "simulate" });
    const onDone = vi.fn();
    render(
      <PolicyStateStep
        policyId="p1"
        stage="simulate"
        onDone={onDone}
        onError={() => {}}
      />,
    );
    expect(screen.getByText("Monitoring")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: "Move policy toward Enforcing" }),
    );
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("notify"));
    expect(move).toHaveBeenCalledWith("p1", "notify", "incident page");
  });
  it("offers no step when already enforcing, and reports a failure", async () => {
    render(
      <PolicyStateStep
        policyId="p1"
        stage="enforce"
        onDone={() => {}}
        onError={() => {}}
      />,
    );
    expect(screen.queryByRole("button")).toBeNull();
    cleanup();
    vi.spyOn(api, "setPolicyStage").mockRejectedValue(new Error("nope"));
    const onError = vi.fn();
    render(
      <PolicyStateStep
        policyId="p1"
        stage="notify"
        onDone={() => {}}
        onError={onError}
      />,
    );
    fireEvent.click(screen.getByRole("button"));
    await waitFor(() => expect(onError).toHaveBeenCalledWith("nope"));
  });
});
