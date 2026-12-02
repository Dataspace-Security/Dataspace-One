// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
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

vi.mock("../lib/api-p6", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p6")>("../lib/api-p6");
  return { ...actual, p6Api: { ...actual.p6Api, dataFlowByGroup: vi.fn() } };
});

import { api, type DataFlowEdge } from "../lib/api";
import { p6Api, type DataFlowByGroup } from "../lib/api-p6";
import { DataFlow, fitSideName } from "./DataFlow";

const m = vi.mocked(api);
const p6 = vi.mocked(p6Api);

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

const byTeam: DataFlowByGroup = {
  range: "7d",
  since: "",
  total: 10,
  outcomes: { allowed: 3, warned: 1, would_block: 4, blocked: 2 },
  flows: [
    {
      group_id: "g1",
      group_name: "Finance laptops",
      channel: "usb",
      allowed: 0,
      warned: 0,
      would_block: 4,
      blocked: 2,
      top_destination: "USB 0781:5583",
      top_label: "pan",
    },
    {
      group_id: "",
      group_name: "Other",
      channel: "email",
      allowed: 3,
      warned: 1,
      would_block: 0,
      blocked: 0,
      top_destination: "gmail.com",
      top_label: "aadhaar",
    },
  ],
};

const empty: DataFlowByGroup = {
  ...byTeam,
  total: 0,
  outcomes: { allowed: 0, warned: 0, would_block: 0, blocked: 0 },
  flows: [],
};

const page = (path = "/data-flow") =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <DataFlow onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

beforeEach(() => {
  p6.dataFlowByGroup.mockResolvedValue(byTeam);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("DataFlow", () => {
  it("opens on the last 7 days and asks both views for it", async () => {
    m.dataFlow.mockResolvedValue(edges);
    page();
    await screen.findByText("Events by path");
    expect(
      screen
        .getByRole("tab", { name: "Last 7 days" })
        .getAttribute("aria-selected"),
    ).toBe("true");
    expect(typeof m.dataFlow.mock.calls[0]![0]).toBe("string");
    expect(p6.dataFlowByGroup).toHaveBeenCalledWith("7d");
  });

  it("reads the range from the address", async () => {
    m.dataFlow.mockResolvedValue(edges);
    page("/data-flow?range=30d");
    await screen.findByText("Events by path");
    expect(p6.dataFlowByGroup).toHaveBeenCalledWith("30d");
  });

  it("All time sends no since", async () => {
    m.dataFlow.mockResolvedValue(edges);
    page();
    await screen.findByText("Events by path");
    fireEvent.click(screen.getByRole("tab", { name: "All time" }));
    await waitFor(() =>
      expect(m.dataFlow.mock.calls.at(-1)![0]).toBeUndefined(),
    );
    await waitFor(() =>
      expect(p6.dataFlowByGroup).toHaveBeenLastCalledWith("all"),
    );
  });

  it("shows the team totals, the top would-block path and the top flows", async () => {
    m.dataFlow.mockResolvedValue(edges);
    page();
    await screen.findByText("Top flows");
    expect(screen.getByText("would block · 40%")).toBeTruthy();
    expect(screen.getByText("warned the person")).toBeTruthy();
    expect(screen.getByText("top would-block path · 4")).toBeTruthy();
    expect(
      screen.getAllByText("Team → channel → outcome").length,
    ).toBeGreaterThan(0);
    expect(screen.getAllByText("USB 0781:5583").length).toBeGreaterThan(0);
    expect(screen.getByText("Top 2 of 2 team and channel pairs")).toBeTruthy();
    const ev = screen.getAllByRole("link", { name: "Events" })[0]!;
    expect(ev.getAttribute("href")).toBe("/events?channel=usb&range=7d");
  });

  it("says every event is under Other when no device is in a group, and how to split it (L16)", async () => {
    m.dataFlow.mockResolvedValue(edges);
    p6.dataFlowByGroup.mockResolvedValue({
      ...byTeam,
      flows: byTeam.flows.map((f) => ({
        ...f,
        group_id: "",
        group_name: "Other",
      })),
    });
    page();
    expect(
      await screen.findByText(
        "Every event is under Other because no device is in a device group yet.",
      ),
    ).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "Devices" }).getAttribute("href"),
    ).toBe("/devices");
    // The paths table says in words how its split differs from the chart's.
    expect(
      screen.getByText(
        /Reached counts every event that was not actually stopped/,
      ),
    ).toBeTruthy();
  });

  it("cuts a long side name to fit beside its node, never at the edge (L16)", () => {
    expect(fitSideName("Finance")).toBe("Finance");
    const cut = fitSideName("Branch laptops in the western region offices");
    expect(cut.endsWith("…")).toBe(true);
    expect(cut.length).toBeLessThanOrEqual(19);
    expect(fitSideName("Personal webmail", 9).length).toBeLessThanOrEqual(10);
  });

  it("keeps every label path with its numbers", async () => {
    m.dataFlow.mockResolvedValue(edges);
    page();
    await screen.findByText("Events by path");
    expect(screen.getByText("removable")).toBeTruthy();
    expect(screen.getAllByText("78").length).toBeGreaterThan(0);
    expect(
      screen.getByTitle("2 blocked, 4 reached its destination"),
    ).toBeTruthy();
  });

  it("shows the empty state when nothing sensitive moved", async () => {
    m.dataFlow.mockResolvedValue([]);
    p6.dataFlowByGroup.mockResolvedValue(empty);
    page();
    expect(
      await screen.findByText("No sensitive data moved in this range."),
    ).toBeTruthy();
    expect(
      screen
        .getByRole("link", { name: /Export/ })
        .getAttribute("aria-disabled"),
    ).toBe("true");
  });

  it("shows the server's error with a retry", async () => {
    m.dataFlow.mockResolvedValue(edges);
    p6.dataFlowByGroup.mockRejectedValue(new Error("boom from server"));
    page();
    expect(await screen.findByText("boom from server")).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button", { name: /Retry/ })[0]!);
    await waitFor(() => expect(p6.dataFlowByGroup).toHaveBeenCalledTimes(2));
  });

  it("exports the server CSV for the range, and the paths as a browser CSV", async () => {
    m.dataFlow.mockResolvedValue(edges);
    let blob: Blob | undefined;
    const create = vi.fn((b: Blob) => {
      blob = b;
      return "blob:x";
    });
    URL.createObjectURL = create as unknown as typeof URL.createObjectURL;
    URL.revokeObjectURL = vi.fn();
    const click = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});
    page();
    await screen.findByText("Events by path");
    expect(
      screen.getByRole("link", { name: /Export/ }).getAttribute("href"),
    ).toBe("/api/v1/analytics/data-flow.csv?range=7d");
    expect(
      screen
        .getAllByRole("link", { name: /Open all in Events/ })[0]!
        .getAttribute("href"),
    ).toBe("/events?range=7d");
    fireEvent.click(screen.getByRole("button", { name: /Paths CSV/ }));
    expect(create).toHaveBeenCalledTimes(1);
    const text = await blob!.text();
    expect(text.split("\n")[0]).toBe(
      "label,channel,destination_kind,events,reached_destination,blocked,highest_risk,last_seen",
    );
    expect(text).toContain("PAN,usb,removable,6,4,2,78,2026-11-25T10:00:00Z");
    click.mockRestore();
  });

  it("highlights a team's flows on click and clears on a second click", async () => {
    m.dataFlow.mockResolvedValue(edges);
    page();
    await screen.findByText("Top flows");
    const node = screen.getByRole("button", {
      name: /^Finance laptops: 6 events/,
    });
    fireEvent.click(node);
    expect(node.getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(node);
    expect(node.getAttribute("aria-pressed")).toBe("false");
  });
});
