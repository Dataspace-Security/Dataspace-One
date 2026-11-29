// @vitest-environment jsdom
// Round-5 Policies lows, pinned. L13: the search reads the description too,
// and the sort is kept in the URL so a reload or a shared link keeps it.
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
import { MemoryRouter, useLocation } from "react-router-dom";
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

let lastSearch = "";
function LocationProbe() {
  lastSearch = useLocation().search;
  return null;
}

function page(path = "/policies") {
  return render(
    <TooltipProvider>
      <MemoryRouter initialEntries={[path]}>
        <LocationProbe />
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

const summary = {
  range: "7d",
  since: "2026-11-21T00:00:00Z",
  total_matches: 13,
  policies: [
    { id: "p-1", description: "Aadhaar numbers copied to USB", matches: 4 },
    { id: "p-2", description: "Card numbers in chat", matches: 9 },
    { id: "p-3", description: "", matches: 0 },
  ],
};

describe("search and sort (L13)", () => {
  it("finds a policy by its description, not only its name", async () => {
    page("/policies?q=chat");
    // Before the summary lands no name holds "chat", so nothing matches.
    await screen.findAllByText("No policies match these filters.");
    await act(async () => {
      summaryGate.resolve?.(summary);
    });
    await settle();
    await waitFor(() => expect(order()).toEqual(["p-2"]));
  });

  it("writes a chosen sort to the URL and leaves the default out", async () => {
    page();
    await screen.findByRole("table");
    await act(async () => {
      summaryGate.resolve?.(summary);
    });
    await settle();
    expect(lastSearch).not.toMatch(/sort=/);
    const header = within(screen.getByRole("table")).getByRole("button", {
      name: /^Policy/,
    });
    fireEvent.click(header);
    await waitFor(() => expect(lastSearch).toMatch(/sort=policy/));
  });

  it("opens with the sort a link carries", async () => {
    page("/policies?sort=-order");
    await screen.findByRole("table");
    await act(async () => {
      summaryGate.resolve?.(summary);
    });
    await settle();
    await waitFor(() => expect(order()).toEqual(["p-3", "p-2", "p-1"]));
  });
});
