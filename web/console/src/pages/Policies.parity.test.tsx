// @vitest-environment jsdom
// The pre-revamp Policies behaviour the revamp must keep: the rollout status
// line, the Order and Status columns, the Draft tag's in_bundle wording,
// one-click turn off, every row on one page, and the server's own message
// on a failed load.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      policies: vi.fn(),
      bundlePending: vi.fn(),
      bundles: vi.fn(),
      deviceGroups: vi.fn(),
      rolloutStatus: vi.fn(),
      policyEvidence: vi.fn(),
      home: vi.fn(),
      summaryRange: vi.fn(),
      exportPolicies: vi.fn(),
      pauseRollout: vi.fn(),
      resumeRollout: vi.fn(),
    },
    policyApi: {
      ...actual.policyApi,
      versions: vi.fn(),
      setEnabled: vi.fn(),
    },
  };
});
vi.mock("sonner", () => ({ toast: vi.fn() }));
vi.mock("../lib/v2flag", () => ({
  v2Enabled: () => false,
}));
vi.mock("./PolicyPublish", () => ({
  ImpactPreview: () => null,
  PendingBar: () => null,
  PublishedVersions: () => null,
  ReviewPublishSheet: () => null,
  useImpactPreview: () => ({
    preview: undefined,
    busy: false,
    error: undefined,
    run: () => {},
    clear: () => {},
  }),
}));
vi.mock("./PolicyEditor", () => ({
  PolicyEditor: () => null,
  emptyEditorState: () => ({}),
  stateFromDetail: () => ({}),
}));
vi.mock("./PolicyChannels", () => ({ PolicyChannels: () => null }));
vi.mock("./PolicyCode", () => ({
  downloadPolicies: () => Promise.resolve(),
  ImportPoliciesSheet: () => null,
}));

import {
  api,
  policyApi,
  type BundlePending,
  type Policy,
  type RolloutStatus,
} from "../lib/api";
import { toast } from "sonner";
import { Policies } from "./Policies";

const rows: Policy[] = [
  {
    ID: "p-1",
    TenantID: "t",
    Name: "Aadhaar to removable media",
    Enabled: true,
    Severity: "high",
    EvalOrder: 10,
    CurrentVersion: 4,
  },
  {
    ID: "p-2",
    TenantID: "t",
    Name: "Print of confidential documents",
    Enabled: true,
    Severity: "low",
    EvalOrder: 20,
    CurrentVersion: 1,
  },
  {
    ID: "p-3",
    TenantID: "t",
    Name: "Legacy rule",
    Enabled: true,
    Severity: "low",
    EvalOrder: 30,
    CurrentVersion: 1,
  },
];

const pending = {
  scope: { name: "All devices", pending: 1 },
  scopes: [],
  changes: [],
  policy_count: 3,
  classifier_count: 0,
  can_publish: false,
  own_bundle_groups: [],
  policies: {
    "p-1": { state: "changed", live_version: 9, in_bundle: 3 },
    "p-2": { state: "live", live_version: 9, in_bundle: 1 },
    "p-3": { state: "mystery" },
  },
} as unknown as BundlePending;

function rollout(over: Partial<RolloutStatus> = {}): RolloutStatus {
  return {
    rings: [{ ring: 0, name: "pilot", devices: 2, pinned: 0 }],
    recent: [],
    enforcement: { disabled: false },
    ...over,
  };
}

function stubWide() {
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
}

function page() {
  return render(
    <TooltipProvider>
      <MemoryRouter initialEntries={["/policies"]}>
        <Policies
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
  stubWide();
  vi.mocked(api.policies).mockResolvedValue(rows);
  vi.mocked(api.bundlePending).mockResolvedValue(pending);
  vi.mocked(api.bundles).mockResolvedValue([]);
  vi.mocked(api.deviceGroups).mockResolvedValue([]);
  vi.mocked(api.rolloutStatus).mockResolvedValue(rollout());
  vi.mocked(api.policyEvidence).mockResolvedValue([]);
  vi.mocked(api.home).mockRejectedValue(new Error("offline"));
  vi.mocked(api.summaryRange).mockRejectedValue(new Error("offline"));
  vi.mocked(api.exportPolicies).mockRejectedValue(new Error("offline"));
  vi.mocked(policyApi.versions).mockResolvedValue([]);
  vi.mocked(policyApi.setEnabled).mockResolvedValue(undefined as never);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("Policies table parity", () => {
  it("has the Order column and every lifecycle status with its hint", async () => {
    page();
    await screen.findByRole("table");
    expect(screen.getByRole("columnheader", { name: /Order/ })).toBeTruthy();
    expect(screen.getByText("10")).toBeTruthy();
    expect(screen.getByRole("columnheader", { name: /Status/ })).toBeTruthy();
    expect(await screen.findByText("Live")).toBeTruthy();
    const changed = screen.getByText("Changed since v9");
    expect(changed.getAttribute("title")).toMatch(/carries version 3/);
    expect(screen.getByText("Unknown")).toBeTruthy();
  });

  it("quotes the policy's own version in the bundle on the Draft tag", async () => {
    page();
    const draft = await screen.findByText("Draft v4");
    const title = draft.getAttribute("title") ?? "";
    expect(title).toMatch(/carries version 3/);
    expect(title).not.toMatch(/version 9/);
  });

  it("shows every row with no pager", async () => {
    const many: Policy[] = Array.from({ length: 30 }, (_, i) => ({
      ID: `m-${i}`,
      TenantID: "t",
      Name: `Policy number ${i}`,
      Enabled: true,
      Severity: "low",
      EvalOrder: i,
      CurrentVersion: 1,
    }));
    vi.mocked(api.policies).mockResolvedValue(many);
    page();
    expect(await screen.findByText("Policy number 29")).toBeTruthy();
    expect(screen.getByText("Policy number 0")).toBeTruthy();
    expect(screen.queryByText(/Rows per page/)).toBeNull();
  });

  it("turns a policy off in one click, with no confirm", async () => {
    page();
    // The table's cells remount as the page's other reads land (the columns
    // are rebuilt when their inputs arrive), so click the switch that is in
    // the document each time until the click takes.
    await screen.findByRole("switch", {
      name: "Turn off Aadhaar to removable media",
    });
    await waitFor(() => {
      fireEvent.click(
        screen.getByRole("switch", {
          name: "Turn off Aadhaar to removable media",
        }),
      );
      expect(policyApi.setEnabled).toHaveBeenCalledWith("p-1", false);
    });
    expect(screen.queryByRole("alertdialog")).toBeNull();
    // No toast either: the pre-revamp Disable gave none.
    expect(toast).not.toHaveBeenCalled();
  });

  it("bulk-turns off only the selected rows still shown, then clears the selection", async () => {
    page();
    await screen.findByText("Aadhaar to removable media");
    // Select the first two rows (by name order the table shows).
    const rowOf = (name: string) => screen.getByText(name).closest("tr")!;
    fireEvent.click(
      within(rowOf("Aadhaar to removable media")).getByRole("checkbox"),
    );
    fireEvent.click(
      within(rowOf("Print of confidential documents")).getByRole("checkbox"),
    );
    expect(await screen.findByText("2 of 3 selected")).toBeTruthy();
    // A search hides one of them: it stays selected in the table, but the
    // bulk action and its count cover only the row still shown.
    fireEvent.change(screen.getByRole("textbox", { name: "Search" }), {
      target: { value: "Print" },
    });
    expect(await screen.findByText("1 of 3 selected")).toBeTruthy();
    fireEvent.click(
      within(
        screen.getByRole("region", { name: "Bulk policy actions" }),
      ).getByRole("button", {
        name: /Turn off/,
      }),
    );
    await waitFor(() => expect(toast).toHaveBeenCalled());
    expect(vi.mocked(policyApi.setEnabled).mock.calls).toEqual([
      ["p-2", false],
    ]);
    // The selection is cleared afterwards.
    await waitFor(() =>
      expect(
        screen.queryByRole("region", { name: "Bulk policy actions" }),
      ).toBeNull(),
    );
    for (const box of screen.getAllByRole("checkbox"))
      expect(
        box.getAttribute("aria-checked") ?? box.getAttribute("data-state"),
      ).not.toMatch(/^(true|checked)$/);
  });

  it("bulk Turn on skips policies already on, and says nothing changed (L3)", async () => {
    page();
    await screen.findByText("Aadhaar to removable media");
    const rowOf = (name: string) => screen.getByText(name).closest("tr")!;
    fireEvent.click(within(rowOf("Legacy rule")).getByRole("checkbox"));
    expect(await screen.findByText("1 of 3 selected")).toBeTruthy();
    fireEvent.click(
      within(
        screen.getByRole("region", { name: "Bulk policy actions" }),
      ).getByRole("button", {
        name: /Turn on/,
      }),
    );
    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(
        "The selected policy is already on; nothing changed.",
      ),
    );
    expect(policyApi.setEnabled).not.toHaveBeenCalled();
  });

  it("shows the server's message when the list fails to load", async () => {
    vi.mocked(api.policies).mockRejectedValue(new Error("database is down"));
    page();
    expect(await screen.findByText("database is down")).toBeTruthy();
  });
});

describe("Policies rollout line", () => {
  it("says a halted rollout stopped, with its reason and the others rolling", async () => {
    const halted = {
      id: "r1",
      bundle_id: "b",
      bundle_version: 7,
      ring: 0,
      ring_name: "pilot",
      status: "halted" as const,
      halt_reason: "agents unhealthy",
      started_at: "2026-11-27T00:00:00Z",
      ring_entered_at: "2026-11-27T00:00:00Z",
      auto_promote: true,
    };
    vi.mocked(api.rolloutStatus).mockResolvedValue(
      rollout({
        active: halted,
        rolling: [halted, { ...halted, id: "r2", status: "rolling" }],
      }),
    );
    page();
    const line = await screen.findByTestId("rollout-line");
    expect(line.textContent).toMatch(/Halted/);
    expect(line.textContent).toMatch(
      /v7 stopped at the pilot ring: agents unhealthy \(and 1 more rolling\)/,
    );
  });

  it("says a held rollout waits, with its reason", async () => {
    const held = {
      id: "r1",
      bundle_id: "b",
      bundle_version: 5,
      ring: 0,
      ring_name: "pilot",
      status: "rolling" as const,
      held_at: "2026-11-27T00:00:00Z",
      held_reason: "blocks doubled",
      started_at: "2026-11-27T00:00:00Z",
      ring_entered_at: "2026-11-27T00:00:00Z",
      auto_promote: true,
    };
    vi.mocked(api.rolloutStatus).mockResolvedValue(
      rollout({ active: held, rolling: [held] }),
    );
    page();
    const line = await screen.findByTestId("rollout-line");
    expect(line.textContent).toMatch(/Held/);
    expect(line.textContent).toMatch(/blocks doubled/);
  });

  it("names an empty ring the rollout is on Checking, not skipped, as the rollout page does", async () => {
    const atPilot = {
      id: "r1",
      bundle_id: "b",
      bundle_version: 3,
      ring: 0,
      ring_name: "pilot",
      status: "rolling" as const,
      started_at: "2026-11-27T00:00:00Z",
      ring_entered_at: "2026-11-27T00:00:00Z",
      auto_promote: true,
    };
    vi.mocked(api.rolloutStatus).mockResolvedValue(
      rollout({
        active: atPilot,
        rolling: [atPilot],
        rings: [
          { ring: 0, name: "pilot", devices: 0, pinned: 0 },
          { ring: 1, name: "canary", devices: 0, pinned: 0 },
          { ring: 2, name: "broad", devices: 8, pinned: 0 },
        ],
      }),
    );
    page();
    const rings = await screen.findByRole("list", { name: "Rollout rings" });
    const items = rings.querySelectorAll(":scope > li");
    expect(items).toHaveLength(3);
    expect(items[0]!.textContent).toContain("Checking");
    expect(items[1]!.textContent).toContain("Waiting");
    expect(items[2]!.textContent).toContain("Waiting");
    expect(rings.textContent).not.toMatch(/skipped/i);
  });

  it("says an empty ring the rollout has passed was passed through, with an empty meter (L18)", async () => {
    const atBroad = {
      id: "r1",
      bundle_id: "b",
      bundle_version: 3,
      ring: 2,
      ring_name: "broad",
      status: "rolling" as const,
      started_at: "2026-11-27T00:00:00Z",
      ring_entered_at: "2026-11-27T00:00:00Z",
      auto_promote: true,
    };
    vi.mocked(api.rolloutStatus).mockResolvedValue(
      rollout({
        active: atBroad,
        rolling: [atBroad],
        rings: [
          { ring: 0, name: "pilot", devices: 0, pinned: 0 },
          { ring: 1, name: "canary", devices: 3, pinned: 0 },
          { ring: 2, name: "broad", devices: 8, pinned: 0 },
        ],
      }),
    );
    page();
    const rings = await screen.findByRole("list", { name: "Rollout rings" });
    const items = rings.querySelectorAll(":scope > li");
    expect(items[0]!.textContent).toContain("Passed through");
    expect(items[0]!.textContent).not.toContain("Delivered");
    expect(
      within(items[0] as HTMLElement)
        .getByRole("img")
        .getAttribute("aria-label"),
    ).toBe("pilot: no devices in this ring");
    expect(items[1]!.textContent).toContain("Delivered");
  });

  it("pauses from the card with a confirm and a required reason (round 6)", async () => {
    vi.mocked(api.pauseRollout).mockResolvedValue({
      status: "paused",
      ring: 0,
      ring_name: "pilot",
      reason: "x",
    });
    const atPilot = {
      id: "r1",
      bundle_id: "b",
      bundle_version: 3,
      ring: 0,
      ring_name: "pilot",
      status: "rolling" as const,
      started_at: "2026-11-27T00:00:00Z",
      ring_entered_at: "2026-11-27T00:00:00Z",
      auto_promote: true,
    };
    vi.mocked(api.rolloutStatus).mockResolvedValue(
      rollout({ active: atPilot, rolling: [atPilot], can_promote: true }),
    );
    page();
    fireEvent.click(await screen.findByRole("button", { name: "Pause…" }));
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain("Pause bundle v3?");
    expect(dialog.textContent).toContain(
      "Resume continues from the pilot ring",
    );
    const confirm = within(dialog).getByRole("button", {
      name: "Pause",
    }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "pilot laptops slow" },
    });
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(api.pauseRollout).toHaveBeenCalledWith("r1", "pilot laptops slow"),
    );
  });

  it("shows a paused rollout as Paused, offers Resume, and shows a held resume in amber", async () => {
    vi.mocked(api.resumeRollout).mockResolvedValue({ approval_id: "a-1" });
    const paused = {
      id: "r1",
      bundle_id: "b",
      bundle_version: 3,
      ring: 0,
      ring_name: "pilot",
      status: "paused" as const,
      paused_at: "2026-11-27T01:00:00Z",
      pause_reason: "pilot laptops slow",
      started_at: "2026-11-27T00:00:00Z",
      ring_entered_at: "2026-11-27T00:00:00Z",
      auto_promote: true,
    };
    vi.mocked(api.rolloutStatus).mockResolvedValue(
      rollout({ active: paused, rolling: [paused], can_promote: true }),
    );
    page();
    const line = await screen.findByTestId("rollout-line");
    expect(line.textContent).toMatch(/Paused/);
    expect(line.textContent).toMatch(
      /v3 is paused at the pilot ring: pilot laptops slow/,
    );
    const rings = screen.getByRole("list", { name: "Rollout rings" });
    expect(rings.textContent).toContain("Paused");
    expect(screen.queryByRole("button", { name: /Promote to/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Resume from pilot…" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "vendor fixed it" },
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Resume from pilot" }),
    );
    await waitFor(() =>
      expect(api.resumeRollout).toHaveBeenCalledWith("r1", "vendor fixed it"),
    );
    const held = await screen.findByText(/waits for a second Owner or Admin/);
    expect(held.closest(".bg-tone-warning-bg")).toBeTruthy();
    expect(held.closest(".bg-tone-success-bg")).toBeNull();
  });

  it("says when nothing has been published", async () => {
    page();
    expect((await screen.findByTestId("rollout-line")).textContent).toMatch(
      /Nothing has been published yet/,
    );
  });

  it("says when the last rollout was rolled back", async () => {
    vi.mocked(api.rolloutStatus).mockResolvedValue(
      rollout({
        recent: [
          {
            id: "r1",
            bundle_id: "b",
            bundle_version: 3,
            ring: 1,
            ring_name: "broad",
            status: "rolled_back",
            started_at: "2026-11-27T00:00:00Z",
            ring_entered_at: "2026-11-27T00:00:00Z",
            auto_promote: true,
          },
        ],
      }),
    );
    page();
    const line = await screen.findByTestId("rollout-line");
    expect(line.textContent).toMatch(/Rolled back/);
    expect(line.textContent).toMatch(/v3 was rolled back/);
  });
});
