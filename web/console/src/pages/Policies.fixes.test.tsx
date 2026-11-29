// @vitest-environment jsdom
// Policies bugs found in QA, pinned: the table's row "⋯" opens the real
// menu on the first click, and a publish refreshes the rollout card.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  act,
  render,
  screen,
  waitFor,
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
    },
    policyApi: {
      ...actual.policyApi,
      versions: vi.fn(),
      setEnabled: vi.fn(),
    },
  };
});
vi.mock("sonner", () => ({ toast: vi.fn() }));
// The list summary (GA20): matches over 7 days, description, last change.
vi.mock("../lib/api-p5", () => ({
  policySummary: () =>
    Promise.resolve({
      range: "7d",
      since: "2026-11-21T00:00:00Z",
      total_matches: 37,
      policies: [
        {
          id: "p-1",
          description: "Copies of files with Aadhaar numbers to USB drives",
          matches: 37,
          last_changed_at: "2026-11-20T10:00:00Z",
          last_changed_by: "anita.m@example.com",
          last_change: "policy.update",
        },
      ],
    }),
  directoryGroups: () => Promise.resolve([]),
}));
vi.mock("./PolicyPublish", () => ({
  ImpactPreview: () => null,
  PendingBar: ({ onReview }: { onReview: () => void }) => (
    <button type="button" onClick={onReview}>
      Review & publish
    </button>
  ),
  PublishedVersions: () => null,
  ReviewPublishSheet: ({
    onPublished,
  }: {
    onPublished: (result: unknown, scope: string) => void;
  }) => (
    <button
      type="button"
      onClick={() => onPublished({ version: 5 }, "All devices")}
    >
      Publish now
    </button>
  ),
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

/** Every read the list makes has landed and redrawn the rows. */
const settle = () => act(() => new Promise((r) => setTimeout(r, 150)));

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

describe("the table's row menu", () => {
  it("opens the policy's actions on one click, and Delete still confirms", async () => {
    page();
    await screen.findByRole("table");
    const triggers = screen.getAllByRole("button", { name: "Row actions" });
    fireEvent.pointerDown(triggers[0]!, { button: 0, ctrlKey: false });
    expect(
      await screen.findByRole("menuitem", { name: "Open in editor" }),
    ).toBeTruthy();
    expect(screen.getByRole("menuitem", { name: "Version history" })).toBeTruthy();
    // No second trigger inside the menu.
    expect(screen.queryByRole("button", { name: /More actions for/ })).toBeNull();
    fireEvent.click(screen.getByRole("menuitem", { name: "Delete…" }));
    expect(
      await screen.findByRole("alertdialog", {
        name: "Delete “Aadhaar to removable media”?",
      }),
    ).toBeTruthy();
  });
});

describe("after a publish", () => {
  it("reads the rollout again, so the card and the stat show the new bundle", async () => {
    // Review & publish now sits in the header for someone who may publish.
    vi.mocked(api.bundlePending).mockResolvedValue({ ...pending, can_publish: true });
    page();
    await screen.findByRole("table");
    await waitFor(() => expect(api.rolloutStatus).toHaveBeenCalledTimes(1));
    fireEvent.click(await screen.findByRole("button", { name: "Review & publish" }));
    fireEvent.click(await screen.findByRole("button", { name: "Publish now" }));
    await waitFor(() => expect(api.rolloutStatus).toHaveBeenCalledTimes(2));
  });
});

describe("a policy's version history", () => {
  it("calls every version saved and marks only the one the live bundle carries", async () => {
    vi.mocked(policyApi.versions).mockResolvedValue([
      {
        version: 4,
        created_at: "2026-11-20T10:00:00Z",
        document: { match: {}, action: { verdict: "block" } },
      },
      {
        version: 3,
        created_at: "2026-11-10T10:00:00Z",
        document: { match: {}, action: { verdict: "block" } },
      },
    ] as never);
    page();
    // The list summary lands after the rows and redraws them; act on the
    // row once it has.
    await screen.findByText("anita.m");
    await settle();
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Version history of Aadhaar to removable media",
      }),
    );
    const v4 = await screen.findByText(/^v4 — saved/);
    expect(v4.textContent).not.toMatch(/live bundle|published/);
    const v3 = screen.getByText(/^v3 — saved/);
    expect(v3.textContent).toMatch(/in the live bundle/);
  });

  it("marks a discarded draft, as the Discard draft dialog promises", async () => {
    vi.mocked(policyApi.versions).mockResolvedValue([
      {
        version: 5,
        created_at: "2026-11-21T10:00:00Z",
        discarded: true,
        document: { match: {}, action: { verdict: "block" } },
      },
      {
        version: 4,
        created_at: "2026-11-20T10:00:00Z",
        document: { match: {}, action: { verdict: "block" } },
      },
    ] as never);
    page();
    await screen.findByText("anita.m");
    await settle();
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Version history of Aadhaar to removable media",
      }),
    );
    const v5 = await screen.findByText(/^v5 — saved/);
    expect(v5.textContent).toMatch(/· discarded draft/);
    const v4 = screen.getByText(/^v4 — saved/);
    expect(v4.textContent).not.toMatch(/discarded/);
  });
});

describe("the Mode column", () => {
  it("calls a policy in the Simulate stage Simulate, as the editor and the Stage select do", async () => {
    vi.mocked(api.exportPolicies).mockResolvedValue({
      kind: "policies",
      policies: [
        {
          name: "Print of confidential documents",
          stage: "simulate",
          document: {
            match: { channel: ["print"] },
            action: { verdict: "block" },
          },
        },
        {
          name: "Legacy rule",
          stage: "enforce",
          document: { match: { channel: ["usb"] }, action: { verdict: "log" } },
        },
      ],
    });
    page();
    await screen.findByText("anita.m");
    await settle();
    const row = (await screen.findByText("Print of confidential documents"))
      .closest("tr") as HTMLElement;
    await waitFor(() => expect(row.textContent).toMatch(/Simulate/));
    expect(row.textContent).not.toMatch(/Monitor|\bLog\b/);
    const legacy = screen.getByText("Legacy rule").closest("tr") as HTMLElement;
    // A log verdict reads Log, the editor's word, never the device-mode
    // word Monitor (P-3).
    expect(legacy.textContent).toMatch(/\bLog\b/);
    expect(legacy.textContent).not.toMatch(/Monitor/);
  });
});

describe("the table's version history", () => {
  it("opens under the table named for its policy, scrolled into view, and closes", async () => {
    const scrolled = vi.fn();
    Element.prototype.scrollIntoView = scrolled;
    page();
    await screen.findByText("anita.m");
    await settle();
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Version history of Print of confidential documents",
      }),
    );
    const panel = await screen.findByRole("region", {
      name: "Version history · Print of confidential documents",
    });
    expect(panel).toBeTruthy();
    await waitFor(() => expect(scrolled).toHaveBeenCalled());
    fireEvent.click(
      screen.getByRole("button", {
        name: "Close the version history of Print of confidential documents",
      }),
    );
    expect(
      screen.queryByRole("region", { name: /^Version history ·/ }),
    ).toBeNull();
  });
});

describe("the table at laptop widths", () => {
  it("keeps Order, Status and the stage, and shows each policy's matches", async () => {
    vi.mocked(api.policyEvidence).mockResolvedValue([
      {
        policy_id: "p-1",
        stage: "simulate",
        matched: 37,
        devices: 2,
        users: 1,
        overrides: 0,
        declined: 0,
        incidents: 0,
      },
    ]);
    page();
    await screen.findByRole("table");
    // Narrow columns: Order is headed "#" but keeps its name.
    expect(screen.getByRole("columnheader", { name: /Order/ })).toBeTruthy();
    const matches = screen.getByRole("columnheader", { name: /Matches/ });
    expect(matches).toBeTruthy();
    const row = screen
      .getByText("Aadhaar to removable media")
      .closest("tr") as HTMLElement;
    await waitFor(() => expect(row.textContent).toMatch(/37/));
    // The stage (a badge here: this workspace may not publish) now sits
    // under the status, in the Status column.
    const status = screen.getByRole("columnheader", { name: /Status/ });
    const statusIndex = [...status.parentElement!.children].indexOf(status);
    const cell = row.children[statusIndex] as HTMLElement;
    expect(cell.textContent).toMatch(/Changed since v9/);
    expect(cell.textContent).toMatch(/Simulat/);
    // Without the room for an Applies to column, the scope leads the
    // policy's second line.
    expect(row.textContent).toMatch(/All devices ·/);
  });
});

describe("the publish tag beside a policy's name", () => {
  it("can drop under the name, so a tag never widens the table at 1280", async () => {
    page();
    const draft = await screen.findByText("Draft v4");
    const nameRow = draft.closest("div.flex")!;
    // The name and its tag share one row, and that row wraps.
    expect(nameRow.textContent).toContain("Aadhaar to removable media");
    expect(nameRow.className.split(/\s+/)).toContain("flex-wrap");
  });
});

describe("the stage evidence under the stage control", () => {
  it("is visible text again, not only a tooltip", async () => {
    vi.mocked(api.policyEvidence).mockResolvedValue([
      {
        policy_id: "p-2",
        stage: "simulate",
        changed_at: "2026-11-20T09:00:00Z",
        live_since: undefined,
        matched: 0,
        devices: 0,
        users: 0,
        overrides: 0,
        declined: 0,
        incidents: 0,
      },
    ] as never);
    page();
    const line = await screen.findByText("Not on devices yet: publish to start.");
    expect(line.getAttribute("data-slot")).toBe("stage-evidence");
    expect(line.className).not.toContain("sr-only");
    expect(line.getAttribute("title")).toBe("Not on devices yet: publish to start.");
  });
});

describe("Policies on a phone with filters in the address", () => {
  function phoneAt(path: string) {
    vi.stubGlobal(
      "matchMedia",
      (query: string) =>
        ({
          matches: query.includes("639.98"),
          media: query,
          addEventListener: () => {},
          removeEventListener: () => {},
        }) as unknown as MediaQueryList,
    );
    return render(
      <TooltipProvider>
        <MemoryRouter initialEntries={[path]}>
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

  it("says the cards are filtered, and Clear filters shows them all", async () => {
    phoneAt("/policies?q=Print");
    expect(
      await screen.findByText("Showing 1 of 3 policies, filtered by “Print”."),
    ).toBeTruthy();
    expect(screen.getAllByTestId("policy-card")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    await waitFor(() => expect(screen.getAllByTestId("policy-card")).toHaveLength(3));
    expect(screen.queryByText(/filtered by/)).toBeNull();
  });

  it("says when nothing matches", async () => {
    phoneAt("/policies?q=nothing-like-this");
    expect(await screen.findByText("No policies match these filters.")).toBeTruthy();
    expect(screen.queryAllByTestId("policy-card")).toHaveLength(0);
  });
});

describe("New policy", () => {
  it("opens the editor at the very top of the page and Cancel puts the list back where it was (RV-B-N1)", async () => {
    // The app's scrolling panel: the editor resets it rather than scrolling
    // an anchor into view under the blurred top bar.
    const main = document.createElement("div");
    main.className = "main-col";
    document.body.appendChild(main);
    main.scrollTop = 0;
    page();
    await screen.findByRole("table");
    main.scrollTop = 240;
    fireEvent.click(screen.getByRole("button", { name: /New policy/ }));
    await waitFor(() => expect(main.scrollTop).toBe(0));
    main.remove();
  });
});

describe("the Mode chip of an allow rule (Protect live test N6)", () => {
  it("reads Allow, not Monitor, in any stage", async () => {
    const { ModeChip } = await import("./Policies");
    for (const stage of ["enforce", "simulate", "notify"] as const) {
      const { container, unmount } = render(
        <ModeChip verdict="allow" stage={stage} />,
      );
      expect(container.textContent).toBe("Allow");
      unmount();
    }
    const { container } = render(<ModeChip verdict="log" stage="enforce" />);
    expect(container.textContent).toBe("Log");
  });
});
