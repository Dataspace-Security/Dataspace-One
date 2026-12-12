// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { WhereItStands, previewLine } from "./WhereItStands";
import { api, policyApi, type PolicyDocument } from "../lib/api";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const doc = { action: { verdict: "block" } } as unknown as PolicyDocument;
const props = {
  policyId: "p1",
  name: "No cards",
  severity: "high",
  document: doc,
  stage: "simulate" as const,
  enabled: true,
  canChange: true,
};

describe("previewLine", () => {
  const base = {
    evaluated: 100,
    available: 100,
    since: "",
    matched: 4,
    by_verdict: {},
    newly_blocked: 3,
    affected_users: 2,
    affected_devices: 2,
    samples: null,
  };
  it("says what a block would have stopped", () => {
    expect(previewLine(base, "block", 7)).toBe(
      "In the last 7 days it would have stopped 3 of 4 matches, reaching 2 people on 2 devices.",
    );
  });
  it("says so when nothing was stored or matched", () => {
    expect(previewLine({ ...base, evaluated: 0 }, "block", 7)).toMatch(
      /No stored activity/,
    );
    expect(previewLine({ ...base, matched: 0 }, "block", 7)).toMatch(
      /matched nothing/,
    );
  });
});

describe("WhereItStands", () => {
  it("offers the next State and moves through the stage API", async () => {
    const move = vi
      .spyOn(api, "setPolicyStage")
      .mockResolvedValue({ stage: "notify", previous: "simulate" });
    const onMoved = vi.fn();
    render(<WhereItStands {...props} onMoved={onMoved} />);
    fireEvent.click(screen.getByRole("button", { name: "Move to Warning" }));
    await waitFor(() => expect(onMoved).toHaveBeenCalledWith("notify"));
    expect(move).toHaveBeenCalledWith("p1", "notify", "policy page");
  });

  it("previews last week from the simulator", async () => {
    vi.spyOn(policyApi, "simulate").mockResolvedValue({
      evaluated: 10,
      available: 10,
      since: "",
      matched: 0,
      by_verdict: {},
      newly_blocked: 0,
      affected_users: 0,
      affected_devices: 0,
      samples: null,
    });
    render(<WhereItStands {...props} />);
    fireEvent.click(screen.getByRole("button", { name: "Preview last week" }));
    expect(await screen.findByText(/matched nothing/)).toBeTruthy();
  });

  it("turns an Off policy on in Monitoring", async () => {
    const move = vi
      .spyOn(api, "setPolicyStage")
      .mockResolvedValue({ stage: "simulate", previous: "enforce" });
    const enable = vi
      .spyOn(policyApi, "setEnabled")
      .mockResolvedValue(undefined as never);
    const onMoved = vi.fn();
    render(
      <WhereItStands
        {...props}
        stage="enforce"
        enabled={false}
        onMoved={onMoved}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Move to Monitoring" }));
    await waitFor(() => expect(onMoved).toHaveBeenCalledWith("simulate"));
    expect(move).toHaveBeenCalledWith("p1", "simulate", "policy page");
    expect(enable).toHaveBeenCalledWith("p1", true);
  });

  it("offers nothing to move to at the end of a Log goal or to a reader", () => {
    const { rerender } = render(
      <WhereItStands
        {...props}
        stage="enforce"
        document={{ action: { verdict: "log" } } as unknown as PolicyDocument}
      />,
    );
    expect(screen.queryByRole("button", { name: /Move to/ })).toBeNull();
    rerender(<WhereItStands {...props} canChange={false} />);
    expect(screen.queryByRole("button", { name: /Move to/ })).toBeNull();
  });

  it("keeps the move in the compact form, with the heading for screen readers only", () => {
    render(<WhereItStands {...props} compact />);
    expect(screen.getByRole("button", { name: /Move to/ })).toBeTruthy();
    expect(
      screen.getByRole("heading", { name: "Where it stands" }).className,
    ).toContain("sr-only");
  });
});
