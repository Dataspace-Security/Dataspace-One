// @vitest-environment jsdom
// The pre-revamp File integrity behaviour the revamp must keep: every change
// of a day on screen, a failed refresh that keeps the last good load with
// Try again, and the server's message on a failed first load.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

vi.mock("../lib/itOps", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/itOps")>("../lib/itOps");
  return {
    ...actual,
    itOpsApi: {
      ...actual.itOpsApi,
      fimSummary: vi.fn(),
      capabilities: vi.fn(),
    },
  };
});

vi.mock("../lib/api-p7", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p7")>("../lib/api-p7");
  return {
    ...actual,
    fleetApi: {
      ...actual.fleetApi,
      fimWatches: vi.fn(),
      fimChanges: vi.fn(),
      reviewFimChange: vi.fn(),
      addFimWatch: vi.fn(),
    },
  };
});

import { itOpsApi, type FimLoad } from "../lib/itOps";
import { fleetApi } from "../lib/api-p7";
import { Fim } from "./Fim";

const summary: FimLoad = {
  forbidden: false,
  capability_enabled: true,
  days: [
    {
      day: "2026-11-26",
      devices: 1,
      changes: 14,
      suppressed: 0,
      groups: Array.from({ length: 14 }, (_, i) => ({
        device_id: "d1",
        hostname: "laptop-one",
        path: `/etc/watched-${i}`,
        kind: "modified",
        category: "system",
        count: 1,
        suppressed_count: 0,
        first_at: "2026-11-26T10:00:00Z",
        last_at: "2026-11-26T10:00:00Z",
      })),
    },
  ],
};

function page() {
  return render(
    <TooltipProvider>
      <MemoryRouter>
        <Fim
          session={{
            user_id: "u",
            tenant_id: "t",
            email: "o@example.com",
            role: "owner",
            may_view_evidence: true,
          }}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.stubGlobal(
    "matchMedia",
    (query: string) =>
      ({
        matches: false,
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }) as unknown as MediaQueryList,
  );
  vi.mocked(itOpsApi.fimSummary).mockResolvedValue(summary);
  vi.mocked(fleetApi.fimWatches).mockResolvedValue({
    capability_enabled: true,
    days: 7,
    watches: [],
    from_security_controls: [],
    can_edit: true,
  });
  vi.mocked(fleetApi.fimChanges).mockResolvedValue({
    capability_enabled: true,
    days: 7,
    changes: [],
  });
  vi.mocked(itOpsApi.capabilities).mockResolvedValue({
    can_change: false,
    capabilities: [],
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("File integrity", () => {
  it("shows every change of a day with no pager", async () => {
    page();
    expect(await screen.findByText("/etc/watched-13")).toBeTruthy();
    expect(screen.getByText("/etc/watched-0")).toBeTruthy();
    expect(screen.queryByText(/Rows per page/)).toBeNull();
  });

  it("keeps the last good load and offers Try again when a refresh fails", async () => {
    page();
    await screen.findByText("/etc/watched-0");
    vi.mocked(itOpsApi.fimSummary).mockRejectedValue(
      new Error("summary timed out"),
    );
    fireEvent.click(screen.getByRole("button", { name: "30 days" }));
    expect(await screen.findByText(/summary timed out/)).toBeTruthy();
    expect(
      screen.getByText(/What is shown below is from the last successful load/),
    ).toBeTruthy();
    expect(screen.getByText("/etc/watched-0")).toBeTruthy();
    vi.mocked(itOpsApi.fimSummary).mockResolvedValue(summary);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    await vi.waitFor(() =>
      expect(screen.queryByText(/summary timed out/)).toBeNull(),
    );
  });

  it("shows the server's message when the first load fails", async () => {
    vi.mocked(itOpsApi.fimSummary).mockRejectedValue(new Error("fim offline"));
    page();
    expect(await screen.findByText("fim offline")).toBeTruthy();
  });
});

describe("File integrity while it is off", () => {
  it("still opens Add watched path, and says nothing is watched until it is switched on", async () => {
    vi.mocked(itOpsApi.fimSummary).mockResolvedValue({
      ...summary,
      capability_enabled: false,
      days: [],
    });
    page();
    expect(
      await screen.findByText(
        "File integrity is turned off in Security controls.",
      ),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Add watched path/ }));
    const dialog = await screen.findByRole("alertdialog");
    expect(
      within(dialog).getByText(/nothing is watched until it is switched on/),
    ).toBeTruthy();
    vi.mocked(fleetApi.addFimWatch).mockResolvedValue({
      id: "w1",
      path: "/etc",
      group_name: "",
      ops: ["modified"],
      enabled: true,
      scan_sensitive: false,
    } as unknown as Awaited<ReturnType<typeof fleetApi.addFimWatch>>);
    fireEvent.change(within(dialog).getByLabelText("Path"), {
      target: { value: "/etc" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: /Add path/ }));
    expect(
      await screen.findByText(
        /\/etc added for every device\. Nothing is watched until File integrity is switched on/,
      ),
    ).toBeTruthy();
  });
});

describe("File integrity as fim.html draws it", () => {
  it("links each device to its Device 360 Files tab and labels the change", async () => {
    page();
    const links = await screen.findAllByRole("link", { name: "laptop-one" });
    expect(links[0]!.getAttribute("href")).toBe("/devices/d1?tab=files");
    expect(screen.getAllByText("Modified").length).toBe(14);
  });

  it("filters the changes by path and says when nothing matches", async () => {
    page();
    const box = await screen.findByRole("textbox", {
      name: "Filter changes by path or device",
    });
    fireEvent.change(box, { target: { value: "watched-13" } });
    expect(
      screen.getAllByText(/\/etc\/watched-/).map((n) => n.textContent),
    ).toEqual(["/etc/watched-13"]);
    fireEvent.change(box, { target: { value: "nothing-like-this" } });
    expect(screen.getByText("No change matches these filters.")).toBeTruthy();
  });

  it("counts the watched paths in the band", async () => {
    vi.mocked(itOpsApi.capabilities).mockResolvedValue({
      capabilities: [
        {
          name: "fim",
          enabled: true,
          options: { extra_paths: ["/opt/a", "/opt/b"] },
        },
      ],
    } as never);
    page();
    const label = await screen.findByText(/watched paths ·/);
    await within(label.parentElement!).findByText("2");
  });
});

import { fimCsv, whenWords } from "../lib/fimTable";
describe("fim table helpers", () => {
  it("writes the CSV of what is shown, guarded against formulas", () => {
    const csv = fimCsv(
      [
        {
          ...summary.days[0]!,
          groups: [{ ...summary.days[0]!.groups[0]!, path: "=cmd" }],
        },
      ],
      { q: "", kinds: [], devices: [] },
      false,
    );
    expect(csv.split("\n")[1]).toContain("'=cmd");
  });

  it("words the time as Today or a date", () => {
    const now = new Date("2026-11-28T12:00:00");
    expect(whenWords("2026-11-28T10:42:00", now)).toBe("Today, 10:42");
    expect(whenWords("2026-11-25T16:31:00", now)).toBe("25 Nov, 16:31");
  });
});

describe("File integrity: watched paths and change detail (GB7)", () => {
  it("lists the watched paths per group with their change kinds, scan mode and switch", async () => {
    vi.mocked(itOpsApi.capabilities).mockResolvedValue({
      capabilities: [],
    } as never);
    vi.mocked(fleetApi.fimWatches).mockResolvedValue({
      capability_enabled: true,
      days: 7,
      can_edit: true,
      from_security_controls: [],
      watches: [
        {
          id: "w1",
          device_group_id: "g1",
          group_name: "Finance laptops",
          path: "C:\\Finance\\Payroll",
          ops: ["created", "modified", "deleted", "permissions"],
          scan_sensitive: true,
          enabled: true,
          changes: 19,
          devices: 2,
          created_at: "",
          updated_at: "",
        },
      ],
    });
    page();
    const card = await screen.findByRole("region", { name: "Watched paths" });
    expect(await within(card).findByText("Finance laptops")).toBeTruthy();
    expect(within(card).getByText("19 in 7 d")).toBeTruthy();
    expect(within(card).getByRole("switch", { name: /Watch C:/ })).toBeTruthy();
    expect(
      within(card)
        .getByRole("button", { name: "Permissions" })
        .getAttribute("aria-pressed"),
    ).toBe("true");
  });

  it("shows owner, mode change and found data, filters to Need review, and marks one reviewed", async () => {
    vi.mocked(itOpsApi.capabilities).mockResolvedValue({
      capabilities: [],
    } as never);
    vi.mocked(itOpsApi.fimSummary).mockResolvedValue({
      forbidden: false,
      capability_enabled: true,
      days: [
        {
          day: "2026-11-26",
          devices: 1,
          changes: 2,
          suppressed: 0,
          groups: [
            {
              device_id: "d1",
              hostname: "rr-linux-01",
              path: "/etc/sudoers",
              kind: "permissions",
              category: "sudoers",
              count: 1,
              suppressed_count: 0,
              first_at: "2026-11-26T10:00:00Z",
              last_at: "2026-11-26T10:00:00Z",
            },
            {
              device_id: "d1",
              hostname: "rr-linux-01",
              path: "/root/Documents/pay.csv",
              kind: "changed",
              category: "custom",
              count: 1,
              suppressed_count: 0,
              first_at: "2026-11-26T09:00:00Z",
              last_at: "2026-11-26T09:00:00Z",
            },
          ],
        },
      ],
    } as never);
    vi.mocked(fleetApi.fimChanges).mockResolvedValue({
      capability_enabled: true,
      days: 7,
      changes: [
        {
          device_id: "d1",
          hostname: "rr-linux-01",
          day: "2026-11-26",
          path: "/etc/sudoers",
          kind: "permissions",
          category: "sudoers",
          count: 1,
          suppressed_count: 0,
          first_at: "",
          last_at: "",
          mode_before: "0440",
          mode_after: "0644",
          owner: "root",
          review_state: "needs_review",
          matches: [],
        },
        {
          device_id: "d1",
          hostname: "rr-linux-01",
          day: "2026-11-26",
          path: "/root/Documents/pay.csv",
          kind: "changed",
          category: "custom",
          count: 1,
          suppressed_count: 0,
          first_at: "",
          last_at: "",
          matches: [{ detector: "pan", count: 41 }],
        },
      ],
    });
    vi.mocked(fleetApi.reviewFimChange).mockResolvedValue({} as never);
    page();
    expect(await screen.findByText("mode 0440 → mode 0644")).toBeTruthy();
    expect(screen.getByText("root")).toBeTruthy();
    expect(screen.getByText(/×41/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Need review 1/ }));
    expect(screen.queryByText("/root/Documents/pay.csv")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Mark reviewed" }));
    await vi.waitFor(() =>
      expect(vi.mocked(fleetApi.reviewFimChange)).toHaveBeenCalledWith(
        expect.objectContaining({ path: "/etc/sudoers", kind: "permissions" }),
      ),
    );
  });
});

describe("File integrity while it is off, with paths set (Protect live test N2)", () => {
  it("lists the paths with Remove and counts them truthfully", async () => {
    vi.mocked(itOpsApi.fimSummary).mockResolvedValue({
      ...summary,
      capability_enabled: false,
      days: [],
    });
    vi.mocked(fleetApi.fimWatches).mockResolvedValue({
      capability_enabled: false,
      days: 7,
      from_security_controls: [],
      can_edit: true,
      watches: [
        {
          id: "w1",
          device_group_id: null,
          group_name: "",
          path: "/srv/finance",
          ops: ["modified"],
          scan_sensitive: false,
          enabled: true,
          changes: 0,
          devices: 0,
          created_at: "2026-11-01T00:00:00Z",
          updated_at: "2026-11-01T00:00:00Z",
        },
      ],
    });
    page();
    expect(
      await screen.findByText(
        "File integrity is turned off in Security controls.",
      ),
    ).toBeTruthy();
    expect(await screen.findByText("/srv/finance")).toBeTruthy();
    // Remove lives in the path's actions menu.
    expect(screen.getByRole("button", { name: "Path actions" })).toBeTruthy();
    expect(screen.getByText(/path set · 1 group/)).toBeTruthy();
    expect(screen.getByText("not watched while off")).toBeTruthy();
  });
});

describe("File integrity: events from policies (round-5 low)", () => {
  it("says how many policy FIM events are not counted on this page and links them", async () => {
    const { api } = await import("../lib/api");
    const spy = vi.spyOn(api, "events").mockResolvedValue({
      events: [{ id: "e1" }, { id: "e2" }] as never,
      nextBefore: undefined,
    });
    page();
    const note = await screen.findByRole("note");
    expect(note.textContent).toMatch(
      /2 file integrity events from policies in the last 7 days are not counted here/,
    );
    expect(
      within(note)
        .getByRole("link", { name: "Open them in Events" })
        .getAttribute("href"),
    ).toBe("/events?channel=fim&range=7d");
    expect(spy.mock.calls[0]![0]).toMatchObject({ channel: "fim" });
    spy.mockRestore();
  });

  it("says nothing when there are none", async () => {
    const { api } = await import("../lib/api");
    const spy = vi
      .spyOn(api, "events")
      .mockResolvedValue({ events: [], nextBefore: undefined });
    page();
    await screen.findByText("/etc/watched-0");
    expect(screen.queryByRole("note")).toBeNull();
    spy.mockRestore();
  });
});
