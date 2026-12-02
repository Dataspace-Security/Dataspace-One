// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen } from "@testing-library/react";

vi.mock("../lib/itOps", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/itOps")>("../lib/itOps");
  return {
    ...actual,
    itOpsApi: { retrievals: vi.fn(), requestRetrieval: vi.fn() },
  };
});

import { itOpsApi } from "../lib/itOps";
import { FileRetrievals } from "./FileRetrievals";

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const base = {
  capability_enabled: true,
  can_retrieve: true,
  can_download: true,
  notify_employee: false,
  max_mb: 50,
  candidates: [],
  retrievals: [],
};

/*
 * The incident page frames this panel as a card through `className`. The
 * card belongs to the panel's own element, so when the panel has nothing to
 * show no empty card is drawn.
 */
describe("FileRetrievals card framing", () => {
  it("draws no card when file retrieval is switched off", async () => {
    vi.mocked(itOpsApi.retrievals).mockResolvedValue({
      ...base,
      capability_enabled: false,
    });
    const { container } = render(
      <FileRetrievals
        incidentId="i-1"
        resolved={false}
        className="test-card"
      />,
    );
    await vi.waitFor(() =>
      expect(itOpsApi.retrievals).toHaveBeenCalledWith("i-1"),
    );
    // Let the resolved fetch land and the panel re-render with its answer.
    await act(async () => {});
    expect(container.querySelector(".test-card")).toBeNull();
    expect(container.innerHTML).toBe("");
  });

  it("draws no card for someone who cannot retrieve and has nothing retrieved", async () => {
    vi.mocked(itOpsApi.retrievals).mockResolvedValue({
      ...base,
      can_retrieve: false,
    });
    const { container } = render(
      <FileRetrievals
        incidentId="i-1"
        resolved={false}
        className="test-card"
      />,
    );
    await vi.waitFor(() =>
      expect(itOpsApi.retrievals).toHaveBeenCalledWith("i-1"),
    );
    // Let the resolved fetch land and the panel re-render with its answer.
    await act(async () => {});
    expect(container.innerHTML).toBe("");
  });

  it("puts the card on the panel itself when there is something to show", async () => {
    vi.mocked(itOpsApi.retrievals).mockResolvedValue(base);
    render(
      <FileRetrievals
        incidentId="i-1"
        resolved={false}
        className="test-card"
      />,
    );
    const panel = await screen.findByRole("region", { name: "Original files" });
    expect(panel.classList.contains("test-card")).toBe(true);
  });
});
