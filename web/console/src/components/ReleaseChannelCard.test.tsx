// @vitest-environment jsdom
// PRD 31: the channel card appears only when beta is offered (or already
// chosen); an admin moves the workspace to beta and back.
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { ReleaseChannelCard } from "./ReleaseChannelCard";

afterEach(cleanup);

describe("ReleaseChannelCard", () => {
  it("is absent when beta is not offered", async () => {
    const get = vi
      .fn()
      .mockResolvedValue({ channel: "stable", beta_available: false });
    const { container } = render(
      <ReleaseChannelCard canEdit api={{ get, set: vi.fn() }} />,
    );
    await waitFor(() => expect(get).toHaveBeenCalled());
    expect(container.textContent).toBe("");
  });

  it("moves to beta and back", async () => {
    const set = vi.fn().mockResolvedValue({});
    render(
      <ReleaseChannelCard
        canEdit
        api={{
          get: vi
            .fn()
            .mockResolvedValue({ channel: "stable", beta_available: true }),
          set,
        }}
      />,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Move to beta" }),
    );
    await waitFor(() => expect(set).toHaveBeenCalledWith("beta"));
    fireEvent.click(
      await screen.findByRole("button", { name: "Move back to stable" }),
    );
    await waitFor(() => expect(set).toHaveBeenCalledWith("stable"));
  });

  it("shows the channel but no button to someone who cannot change it", async () => {
    render(
      <ReleaseChannelCard
        canEdit={false}
        api={{
          get: vi
            .fn()
            .mockResolvedValue({ channel: "beta", beta_available: true }),
          set: vi.fn(),
        }}
      />,
    );
    expect(
      await screen.findByText(/pre-release agent builds can be rolled out/),
    ).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
  });
});
