// @vitest-environment jsdom
// Round-4 Policies fixes, pinned. P-1: the Matches 7 d sort (the default)
// and the Mode sort read reads that land after the list, and the table must
// re-read its sort values when they do. P-2: an all-Monitor fleet is said
// in a banner, online or not.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  act,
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
    },
    policyApi: {
      ...actual.policyApi,
      versions: vi.fn(),
      setEnabled: vi.fn(),
    },
  };
});
vi.mock("sonner", () => ({ toast: vi.fn() }));
// The list summary lands after the list: a deferred the test resolves.
const summaryGate: { resolve?: (v: unknown) => void } = {};
vi.mock("../lib/api-p5", () => ({
  policySummary: () =>
    new Promise((resolve) => {
      summaryGate.resolve = resolve;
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

import { api, policyApi, type Policy } from "../lib/api";
import { Policies } from "./Policies";

const policy = (id: string, name: string, order: number): Policy => ({
  ID: id,
  TenantID: "t",
  Name: name,
  Enabled: true,
  Severity: "low",
  EvalOrder: order,
  CurrentVersion: 1,
});
const rows = [
  policy("p-1", "Log aadhaar", 10),
  policy("p-2", "Block PAN", 20),
  policy("p-3", "Warn passports", 30),
];

function stubMedia() {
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

const settle = () => act(() => new Promise((r) => setTimeout(r, 120)));

/** The policy ids in the order the table draws them. */
const order = () =>
  [
    ...document.querySelectorAll<HTMLElement>(
      "tr[data-slot='dt-row'] [data-policy-id]",
    ),
  ].map((el) => el.getAttribute("data-policy-id"));

const exportGate: { resolve?: (v: unknown) => void } = {};

beforeEach(() => {
  stubMedia();
  vi.mocked(api.policies).mockResolvedValue(rows);
  vi.mocked(api.bundlePending).mockRejectedValue(new Error("offline"));
  vi.mocked(api.bundles).mockResolvedValue([]);
  vi.mocked(api.deviceGroups).mockResolvedValue([]);
  vi.mocked(api.rolloutStatus).mockRejectedValue(new Error("offline"));
  vi.mocked(api.policyEvidence).mockResolvedValue([]);
  vi.mocked(api.home).mockRejectedValue(new Error("offline"));
  vi.mocked(api.summaryRange).mockRejectedValue(new Error("offline"));
  vi.mocked(api.exportPolicies).mockImplementation(
    () =>
      new Promise((resolve) => {
        exportGate.resolve = resolve as (v: unknown) => void;
      }) as never,
  );
  vi.mocked(policyApi.versions).mockResolvedValue([]);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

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

describe("sorting by reads that land after the list (P-1)", () => {
  it("puts the busiest policy first once the summary arrives", async () => {
    page();
    await screen.findByRole("table");
    await settle();
    // Before the summary, evaluation order.
    expect(order()).toEqual(["p-1", "p-2", "p-3"]);
    await act(async () => {
      summaryGate.resolve?.({
        range: "7d",
        since: "2026-11-21T00:00:00Z",
        total_matches: 13,
        policies: [
          { id: "p-1", description: "", matches: 4 },
          { id: "p-2", description: "", matches: 9 },
          { id: "p-3", description: "", matches: 0 },
        ],
      });
    });
    await settle();
    await waitFor(() => expect(order()).toEqual(["p-2", "p-1", "p-3"]));
  });

  it("re-sorts by Mode when the verdicts the export brings arrive", async () => {
    page();
    await screen.findByRole("table");
    await settle();
    // Sorted by Mode before the export lands: every row reads as Log.
    fireEvent.click(
      within(screen.getByRole("table")).getByRole("button", { name: /^Mode/ }),
    );
    await settle();
    expect(order()).toEqual(["p-1", "p-2", "p-3"]);
    await act(async () => {
      exportGate.resolve?.({
        kind: "dssone.policies",
        policies: [
          {
            name: "Log aadhaar",
            enabled: true,
            document: { match: {}, action: { verdict: "log" } },
          },
          {
            name: "Block PAN",
            enabled: true,
            document: { match: {}, action: { verdict: "block" } },
          },
          {
            name: "Warn passports",
            enabled: true,
            document: { match: {}, action: { verdict: "warn" } },
          },
        ],
      });
    });
    await settle();
    // A numeric column sorts strictest first on the first click.
    await waitFor(() => expect(order()).toEqual(["p-2", "p-3", "p-1"]));
  });
});

describe("an all-Monitor fleet (P-2)", () => {
  const counts = (over: Record<string, number>) => ({
    devices: [],
    counts: {
      live: 0,
      protected: 0,
      enforcing: 0,
      monitoring: 0,
      offline: 14,
      quarantined: 0,
      no_policies: 0,
      os_cannot_block: 0,
      emergency_stop: 0,
      uninstalled: 0,
      enrolled: 14,
      enrolled_monitor: 14,
      ...over,
    },
    emergency_stop: false,
  });

  it("says nothing is blocked yet when every device is in Monitor, even offline", async () => {
    vi.mocked(api.home).mockResolvedValue(counts({}) as never);
    page();
    const notice = await screen.findByText(
      "Every device is in Monitor mode, so nothing is blocked yet.",
    );
    expect(
      notice.closest("[data-slot='all-monitor-notice']")?.textContent,
    ).toContain("All 14 enrolled devices are set to Monitor, online or not");
  });

  it("says nothing of the kind while one device enforces", async () => {
    vi.mocked(api.home).mockResolvedValue(
      counts({ enrolled_monitor: 13 }) as never,
    );
    page();
    await screen.findByRole("table");
    await settle();
    expect(
      screen.queryByText(
        "Every device is in Monitor mode, so nothing is blocked yet.",
      ),
    ).toBeNull();
  });
});
