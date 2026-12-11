// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { CheckinHistory, checkinRuns } from "./CheckinHistory";

afterEach(cleanup);

const ago = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();

// Newest first, as /checkins returns them: hourly rows, three versions.
const checkins = [
  { seen_at: ago(0.5), agent_version: "0.2.23", bundle_version: 8 },
  { seen_at: ago(2), agent_version: "0.2.23", bundle_version: 8 },
  { seen_at: ago(3), agent_version: "0.2.21", bundle_version: 8 },
  { seen_at: ago(4), agent_version: "0.2.21", bundle_version: 8 },
  { seen_at: ago(21), agent_version: "0.0.0-dev", bundle_version: 7 },
];

describe("check-in history", () => {
  it("folds hourly check-ins into one row per change", () => {
    const runs = checkinRuns(checkins);
    expect(runs.map((r) => [r.agent, r.policy, r.count])).toEqual([
      ["0.2.23", 8, 2],
      ["0.2.21", 8, 2],
      ["0.0.0-dev", 7, 1],
    ]);
    expect(runs[0]!.newest).toBe(checkins[0]!.seen_at);
    expect(runs[0]!.oldest).toBe(checkins[1]!.seen_at);
  });

  it("shows one line, and the changes only when asked", () => {
    const { container } = render(<CheckinHistory checkins={checkins} />);
    expect(screen.getByText(/Agent 0.2.23 · policy 8 since/)).toBeTruthy();
    // No bullet list of every check-in in the header.
    expect(container.querySelector("ul")).toBeNull();
    const details = container.querySelector("details")!;
    expect(details.open).toBe(false);
    fireEvent.click(screen.getByText("Check-in history (3 changes)"));
    expect(container.querySelectorAll("tbody tr")).toHaveLength(3);
  });

  it("says nothing without check-ins, and has no history for one stretch", () => {
    const { container, rerender } = render(<CheckinHistory checkins={[]} />);
    expect(container.innerHTML).toBe("");
    rerender(<CheckinHistory checkins={checkins.slice(0, 2)} />);
    expect(screen.getByText("Agent 0.2.23 · policy 8")).toBeTruthy();
    expect(container.querySelector("details")).toBeNull();
  });
});
