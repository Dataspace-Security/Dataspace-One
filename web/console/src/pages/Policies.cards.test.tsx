// @vitest-environment jsdom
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
    },
    policyApi: { ...actual.policyApi, versions: vi.fn() },
  };
});
// The publish, editor, channel and import pieces have their own tests; here
// only the list's shape matters.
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

import { api, policyApi, type Policy } from "../lib/api";
import { Policies, POLICY_CARDS_QUERY } from "./Policies";

const rows: Policy[] = [
  {
    ID: "p-1",
    TenantID: "t",
    Name: "Aadhaar to removable media",
    Enabled: true,
    Severity: "high",
    EvalOrder: 10,
    CurrentVersion: 2,
  },
  {
    ID: "p-2",
    TenantID: "t",
    Name: "Print of confidential documents",
    Enabled: false,
    Severity: "low",
    EvalOrder: 20,
    CurrentVersion: 1,
  },
];

function viewport(matching: string[]) {
  vi.stubGlobal(
    "matchMedia",
    (query: string) =>
      ({
        matches: matching.includes(query),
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
  vi.mocked(api.policies).mockResolvedValue(rows);
  vi.mocked(api.bundlePending).mockRejectedValue(new Error("offline"));
  vi.mocked(api.bundles).mockResolvedValue([]);
  vi.mocked(api.deviceGroups).mockResolvedValue([]);
  vi.mocked(api.rolloutStatus).mockRejectedValue(new Error("offline"));
  vi.mocked(api.policyEvidence).mockResolvedValue([]);
  vi.mocked(policyApi.versions).mockResolvedValue([]);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("Policies list width", () => {
  it("is a table from 640 px up", async () => {
    viewport([]);
    page();
    expect(await screen.findByRole("table")).toBeTruthy();
    expect(screen.queryAllByTestId("policy-card")).toHaveLength(0);
  });

  it("is a stack of cards below 640 px, each with its name, chips and actions", async () => {
    viewport([POLICY_CARDS_QUERY]);
    page();
    const cards = await screen.findAllByTestId("policy-card");
    expect(screen.queryByRole("table")).toBeNull();
    expect(cards).toHaveLength(2);

    const first = within(cards[0]!);
    expect(first.getByText("Aadhaar to removable media")).toBeTruthy();
    expect(first.getByText("Order 10")).toBeTruthy();
    expect(first.getByText("v2")).toBeTruthy();
    expect(first.getByRole("button", { name: "Disable" })).toBeTruthy();
    expect(first.getByRole("button", { name: "Edit" })).toBeTruthy();
    expect(
      first.getByRole("button", {
        name: "More actions for Aadhaar to removable media",
      }),
    ).toBeTruthy();
    expect(
      within(cards[1]!).getByRole("button", { name: "Enable" }),
    ).toBeTruthy();

    // History opens inside the card it belongs to.
    fireEvent.click(
      first.getByRole("button", {
        name: "Version history of Aadhaar to removable media",
      }),
    );
    expect(await first.findByText(/No versions published yet/)).toBeTruthy();
    expect(policyApi.versions).toHaveBeenCalledWith("p-1");
  });
});
