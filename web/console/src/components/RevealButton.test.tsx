// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";

/*
 * Four-eyes reveal on the incident (PRD 38): ask with a reason, wait for a
 * second person, approve or deny someone else's request -- and the one-click
 * "open case" only where the workspace switched four-eyes off.
 */

vi.mock("../lib/privacy", () => ({
  privacyApi: {
    revealRequests: vi.fn(),
    requestReveal: vi.fn(),
    decideReveal: vi.fn(),
    cancelReveal: vi.fn(),
    revealIncident: vi.fn(),
  },
}));

import { privacyApi } from "../lib/privacy";
import type { Incident } from "../lib/api";
import { RevealButton } from "./RevealButton";

const m = vi.mocked(privacyApi);

const incident = {
  id: "inc-1",
  user_ref: "User 7F3A2C",
  user_pseudonymous: true,
} as unknown as Incident;

const request = (over: Record<string, unknown> = {}) => ({
  id: "rq-1",
  incident_id: "inc-1",
  requested_by: "u-1",
  requested_by_email: "analyst@alpha.example",
  reason: "Manager follow-up on repeated USB copies",
  requested_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 86400000).toISOString(),
  status: "pending" as const,
  mine: false,
  can_decide: true,
  ...over,
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("RevealButton under four-eyes", () => {
  it("asks for a reason before a reveal can be requested", async () => {
    m.revealRequests
      .mockResolvedValueOnce({
        requires_approval: true,
        reveal_window_hours: 24,
        requests: [],
      })
      .mockResolvedValueOnce({
        requires_approval: true,
        reveal_window_hours: 24,
        requests: [request({ mine: true, can_decide: false })],
      });
    m.requestReveal.mockResolvedValue(request({ mine: true }));
    render(<RevealButton incident={incident} />);

    const button = await screen.findByRole("button", {
      name: "Request reveal",
    });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(
      screen.getByRole("textbox", { name: "Why you need to see who this is" }),
      { target: { value: "Manager follow-up on repeated USB copies" } },
    );
    expect((button as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(button);

    await screen.findByText(/waiting for a second person to approve/);
    expect(m.requestReveal).toHaveBeenCalledWith(
      "inc-1",
      "Manager follow-up on repeated USB copies",
    );
    expect(screen.getByRole("button", { name: "Withdraw" })).toBeTruthy();
    // Nobody can approve their own request: no Approve button for the asker.
    expect(screen.queryByRole("button", { name: "Approve reveal" })).toBeNull();
  });

  it("lets a different member approve, and then shows the name", async () => {
    m.revealRequests.mockResolvedValue({
      requires_approval: true,
      reveal_window_hours: 24,
      requests: [request()],
    });
    m.decideReveal.mockResolvedValue({
      request: request({ status: "approved", can_decide: false }),
      user_ref: "priya@alpha.example",
    });
    render(<RevealButton incident={incident} />);

    await screen.findByText(/analyst@alpha.example asked to see who this is/);
    fireEvent.click(screen.getByRole("button", { name: "Approve reveal" }));
    await screen.findByText(/priya@alpha.example/);
    expect(m.decideReveal).toHaveBeenCalledWith("rq-1", true);
  });

  it("shows a pending request read-only to someone who may not decide it", async () => {
    m.revealRequests.mockResolvedValue({
      requires_approval: true,
      reveal_window_hours: 24,
      requests: [request({ can_decide: false })],
    });
    render(<RevealButton incident={incident} />);
    await screen.findByText("Waiting for a second person.");
    expect(screen.queryByRole("button", { name: "Approve reveal" })).toBeNull();
  });
});

describe("RevealButton without four-eyes", () => {
  it("opens the case in one audited click", async () => {
    m.revealRequests.mockResolvedValue({
      requires_approval: false,
      reveal_window_hours: 24,
      requests: [],
    });
    m.revealIncident.mockResolvedValue({
      user_ref: "priya@alpha.example",
      identity_revealed: true,
    });
    render(<RevealButton incident={incident} />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Open case to see name" }),
    );
    await waitFor(() =>
      expect(screen.getByText(/priya@alpha.example/)).toBeTruthy(),
    );
  });

  it("is not shown for a case that names its user", () => {
    render(
      <RevealButton
        incident={{ ...incident, user_pseudonymous: false } as Incident}
      />,
    );
    expect(m.revealRequests).not.toHaveBeenCalled();
  });
});
