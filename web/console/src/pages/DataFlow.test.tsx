// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return { ...actual, api: { ...actual.api, dataFlow: vi.fn() } };
});

import { api, type DataFlowEdge } from "../lib/api";
import { DataFlow } from "./DataFlow";

const m = vi.mocked(api);

const edges: DataFlowEdge[] = [
  {
    label: "PAN",
    channel: "usb",
    destination_kind: "removable",
    events: 6,
    blocked: 2,
    max_risk: 78,
    last_seen: "2026-11-25T10:00:00Z",
  },
  {
    label: "Aadhaar",
    channel: "email",
    destination_kind: "",
    events: 4,
    blocked: 0,
    max_risk: 51,
    last_seen: "2026-11-24T10:00:00Z",
  },
];

const page = () =>
  render(
    <MemoryRouter>
      <DataFlow onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("DataFlow", () => {
  it("opens on the last 30 days and asks with a since", async () => {
    m.dataFlow.mockResolvedValue(edges);
    page();
    await screen.findByText("Events by path");
    expect(
      screen.getByRole("tab", { name: "Last 30 days" }).getAttribute("aria-selected"),
    ).toBe("true");
    const since = m.dataFlow.mock.calls[0]![0];
    expect(typeof since).toBe("string");
  });

  it("All time sends no since", async () => {
    m.dataFlow.mockResolvedValue(edges);
    page();
    await screen.findByText("Events by path");
    fireEvent.click(screen.getByRole("tab", { name: "All time" }));
    await waitFor(() =>
      expect(m.dataFlow.mock.calls.at(-1)![0]).toBeUndefined(),
    );
  });

  it("keeps the four totals and every path with its numbers", async () => {
    m.dataFlow.mockResolvedValue(edges);
    page();
    await screen.findByText("Events by path");
    expect(screen.getByText("blocked · 20% of events on these paths")).toBeTruthy();
    expect(screen.getByText("paths tracked")).toBeTruthy();
    expect(screen.getByText("highest risk · out of 100")).toBeTruthy();
    // Both paths, with the destination ("—" when none) and the risk.
    expect(screen.getByText("removable")).toBeTruthy();
    expect(screen.getByText("—")).toBeTruthy();
    expect(screen.getAllByText("78").length).toBeGreaterThan(0);
    expect(
      screen.getByTitle("2 blocked, 4 reached its destination"),
    ).toBeTruthy();
  });

  it("shows the empty state when nothing labelled moved", async () => {
    m.dataFlow.mockResolvedValue([]);
    page();
    expect(
      await screen.findByText("No labelled data moved in this window."),
    ).toBeTruthy();
  });

  it("shows the server's error with a retry", async () => {
    m.dataFlow.mockRejectedValue(new Error("boom from server"));
    page();
    expect(await screen.findByText("boom from server")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Retry/ }));
    await waitFor(() => expect(m.dataFlow).toHaveBeenCalledTimes(2));
  });
});
