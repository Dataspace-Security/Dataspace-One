// @vitest-environment jsdom
// The policy editor as a page of its own (policy-editor.html), the whole-row
// click into it, and the rollout card's Promote and Roll back.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter, useLocation, useNavigate } from "react-router-dom";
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
      promoteRollout: vi.fn(),
      rollbackRollout: vi.fn(),
      setPolicyStage: vi.fn(),
    },
    policyApi: {
      ...actual.policyApi,
      get: vi.fn(),
      versions: vi.fn(),
      setEnabled: vi.fn(),
    },
  };
});
vi.mock("sonner", () => ({ toast: vi.fn() }));
vi.mock("./PolicyPublish", () => ({
  ImpactPreview: () => null,
  PendingBar: () => <div>Pending bar</div>,
  PublishedVersions: () => <div>Published versions list</div>,
  ReviewPublishSheet: () => null,
  ChangeList: () => null,
  useImpactPreview: () => ({
    preview: undefined,
    busy: false,
    error: undefined,
    run: () => {},
    clear: () => {},
  }),
}));
vi.mock("./PolicyEditor", () => ({
  PolicyEditor: ({
    policyId,
    onCancel,
    onSaved,
    back,
    initialStep,
    onStepChange,
  }: {
    policyId?: string;
    onCancel: () => void;
    onSaved: () => void;
    back?: { label: string; onBack: () => void };
    initialStep?: string;
    onStepChange?: (step: "where") => void;
  }) => (
    <div
      data-testid="editor"
      data-policy={policyId ?? "new"}
      data-step={initialStep ?? ""}
    >
      <button type="button" onClick={() => onStepChange?.("where")}>
        Go to Where
      </button>
      {back ? (
        <button type="button" onClick={back.onBack}>
          ← {back.label}
        </button>
      ) : null}
      <button type="button" onClick={onCancel}>
        Cancel editing
      </button>
      <button type="button" onClick={onSaved}>
        Save editing
      </button>
    </div>
  ),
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
  type PolicyDetail,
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
    CurrentVersion: 1,
  },
  {
    ID: "p-2",
    TenantID: "t",
    Name: "PAN in AI prompts",
    Enabled: true,
    Severity: "medium",
    EvalOrder: 20,
    CurrentVersion: 1,
  },
];

const pending = {
  scope: { name: "All devices", pending: 0 },
  scopes: [],
  changes: [],
  policy_count: 2,
  classifier_count: 0,
  can_publish: true,
  own_bundle_groups: [],
  policies: {},
} as unknown as BundlePending;

const activeRow = {
  id: "r-7",
  bundle_id: "b-7",
  bundle_version: 3,
  ring: 0,
  ring_name: "pilot",
  status: "rolling" as const,
  rollback_to: 2,
  started_at: "2026-11-27T08:05:00Z",
  ring_entered_at: "2026-11-27T08:05:00Z",
  auto_promote: true,
};

function rollout(over: Partial<RolloutStatus> = {}): RolloutStatus {
  return {
    active: activeRow,
    assessment: { ring: 0, promote: false, reason: "soaking", soaked: false },
    rings: [
      { ring: 0, name: "pilot", devices: 2, pinned: 0 },
      { ring: 1, name: "broad", devices: 5, pinned: 0 },
      { ring: 2, name: "general", devices: 7, pinned: 0 },
    ],
    recent: [],
    enforcement: { disabled: false },
    can_promote: true,
    ...over,
  } as RolloutStatus;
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

/** The browser's own Back, and the address, for the test to read. */
function BrowserBack() {
  const navigate = useNavigate();
  const location = useLocation();
  return (
    <>
      <button type="button" onClick={() => navigate(-1)}>
        Browser back
      </button>
      <output data-testid="address">
        {location.pathname + location.search}
      </output>
    </>
  );
}

function page(at = "/policies", role = "owner") {
  return render(
    <TooltipProvider>
      <MemoryRouter initialEntries={[at]}>
        <Policies
          session={{
            user_id: "u",
            tenant_id: "t",
            email: "o@example.com",
            role,
            may_view_evidence: true,
          }}
          onUnauthenticated={() => {}}
        />
        <BrowserBack />
      </MemoryRouter>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  stubWide();
  Element.prototype.scrollIntoView = vi.fn();
  vi.mocked(api.policies).mockResolvedValue(rows);
  vi.mocked(api.bundlePending).mockResolvedValue(pending);
  vi.mocked(api.bundles).mockResolvedValue([]);
  vi.mocked(api.deviceGroups).mockResolvedValue([]);
  vi.mocked(api.rolloutStatus).mockResolvedValue(rollout());
  vi.mocked(api.policyEvidence).mockResolvedValue([]);
  vi.mocked(api.home).mockRejectedValue(new Error("offline"));
  vi.mocked(api.summaryRange).mockRejectedValue(new Error("offline"));
  vi.mocked(api.exportPolicies).mockRejectedValue(new Error("offline"));
  vi.mocked(api.setPolicyStage).mockResolvedValue(undefined as never);
  vi.mocked(policyApi.versions).mockResolvedValue([]);
  vi.mocked(policyApi.setEnabled).mockResolvedValue(undefined as never);
  vi.mocked(policyApi.get).mockResolvedValue({
    document: { match: {}, action: { verdict: "block" } },
  } as unknown as PolicyDetail);
  vi.mocked(api.promoteRollout).mockResolvedValue({
    ring_name: "broad",
  } as never);
  vi.mocked(api.rollbackRollout).mockResolvedValue({
    version: 4,
    restored_from: 2,
  } as never);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

/** The list's own furniture: none of it may show around the editor. */
function expectListGone() {
  expect(screen.queryByRole("table")).toBeNull();
  expect(screen.queryByRole("heading", { name: "Policies" })).toBeNull();
  expect(screen.queryByText("Pending bar")).toBeNull();
  expect(screen.queryByText("Published versions list")).toBeNull();
  expect(screen.queryByRole("link", { name: /Open release/ })).toBeNull();
}

describe("the editor page", () => {
  it("opens New policy on its own, with a back link, and Back returns to the list", async () => {
    page();
    await screen.findByRole("table");
    fireEvent.click(screen.getByRole("button", { name: /New policy/ }));
    fireEvent.click(
      await screen.findByRole("button", { name: /Blank policy/ }),
    );
    const editor = await screen.findByTestId("editor");
    expect(editor.getAttribute("data-policy")).toBe("new");
    expectListGone();
    expect(screen.getByRole("button", { name: "← Policies" })).toBeTruthy();
    // The editor has an address of its own (E-1).
    expect(screen.getByTestId("address").textContent).toBe("/policies/new");

    fireEvent.click(screen.getByRole("button", { name: "Browser back" }));
    expect(await screen.findByRole("table")).toBeTruthy();
    expect(screen.queryByTestId("editor")).toBeNull();
  });

  it("leaves through the back link, Cancel and a save alike", async () => {
    page();
    await screen.findByRole("table");
    for (const leave of ["← Policies", "Cancel editing", "Save editing"]) {
      fireEvent.click(screen.getByRole("button", { name: /New policy/ }));
      fireEvent.click(
        await screen.findByRole("button", { name: /Blank policy/ }),
      );
      await screen.findByTestId("editor");
      fireEvent.click(screen.getByRole("button", { name: leave }));
      expect(await screen.findByRole("table")).toBeTruthy();
      expect(screen.queryByTestId("editor")).toBeNull();
    }
    // A save re-reads the list.
    expect(vi.mocked(api.policies).mock.calls.length).toBeGreaterThan(1);
  });

  it("turns an old ?edit=<id> link into the editor's address, and Back lands on the filtered list", async () => {
    page("/policies?edit=p-2&q=pan");
    const editor = await screen.findByTestId("editor");
    expect(editor.getAttribute("data-policy")).toBe("p-2");
    expect(policyApi.get).toHaveBeenCalledWith("p-2");
    expectListGone();
    // v2: the editor's own address is /policies/<id>/edit.
    expect(screen.getByTestId("address").textContent).toBe(
      "/policies/p-2/edit",
    );
    fireEvent.click(screen.getByRole("button", { name: "Browser back" }));
    expect(await screen.findByRole("table")).toBeTruthy();
    expect(screen.getByTestId("address").textContent).toBe("/policies?q=pan");
  });

  it("opens /policies/<id>/edit straight from a link or a reload, and leaving lands on the policy's page", async () => {
    page("/policies/p-2/edit?step=then");
    const editor = await screen.findByTestId("editor");
    expect(editor.getAttribute("data-policy")).toBe("p-2");
    // The step in the address is the step it opens on.
    expect(editor.getAttribute("data-step")).toBe("then");
    expect(policyApi.get).toHaveBeenCalledWith("p-2");
    expectListGone();
    // A step change rides in the address, on the same entry.
    fireEvent.click(screen.getByRole("button", { name: "Go to Where" }));
    expect(screen.getByTestId("address").textContent).toBe(
      "/policies/p-2/edit?step=where",
    );
    // Arriving by link, the back link leads to the policy's own page (v2).
    fireEvent.click(screen.getByRole("button", { name: "← Policy" }));
    await waitFor(() =>
      expect(screen.getByTestId("address").textContent).toBe("/policies/p-2"),
    );
    expect(screen.queryByTestId("editor")).toBeNull();
  });

  it("opens /policies/new on the template gallery, then a blank policy", async () => {
    page("/policies/new");
    fireEvent.click(
      await screen.findByRole("button", { name: /Blank policy/ }),
    );
    const editor = await screen.findByTestId("editor");
    expect(editor.getAttribute("data-policy")).toBe("new");
    expect(policyApi.get).not.toHaveBeenCalled();
  });

  it("says why a policy address does not open, and shows the list", async () => {
    vi.mocked(policyApi.get).mockRejectedValue(new Error("not found"));
    page("/policies/nope");
    expect(
      await screen.findByText("Could not open the policy: not found"),
    ).toBeTruthy();
    expect(await screen.findByRole("table")).toBeTruthy();
    expect(screen.getByTestId("address").textContent).toBe("/policies");
  });

  it("does not open the editor's address for a reader without the editor's role", async () => {
    page("/policies/p-2/edit", "analyst");
    expect(
      await screen.findByText("Editing policies needs an owner or admin role."),
    ).toBeTruthy();
    expect(await screen.findByRole("table")).toBeTruthy();
    expect(screen.queryByTestId("editor")).toBeNull();
    expect(policyApi.get).not.toHaveBeenCalled();
  });
});

describe("a table row", () => {
  it("opens its policy's own page from anywhere in the row (v2)", async () => {
    page();
    const table = await screen.findByRole("table");
    const row = within(table)
      .getByRole("button", { name: /^PAN in AI prompts/ })
      .closest("tr")!;
    // The Order cell: plain text, no control of its own.
    fireEvent.click(within(row).getByText("20"));
    await waitFor(() =>
      expect(screen.getByTestId("address").textContent).toBe("/policies/p-2"),
    );
    expect(screen.queryByTestId("editor")).toBeNull();
  });

  it("leaves the row's own controls to do their own job", async () => {
    page();
    const table = await screen.findByRole("table");
    const row = within(table)
      .getByRole("button", { name: /^Aadhaar to removable media/ })
      .closest("tr")!;
    fireEvent.click(within(row).getByRole("switch"));
    await waitFor(() =>
      expect(policyApi.setEnabled).toHaveBeenCalledWith("p-1", false),
    );
    const stage = within(row).getByRole("combobox", { name: "Stage" });
    fireEvent.keyDown(stage, { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "Simulate" }));
    await waitFor(() =>
      expect(api.setPolicyStage).toHaveBeenCalledWith("p-1", "simulate"),
    );
    fireEvent.click(
      within(row).getByRole("button", { name: /Version history of/ }),
    );
    fireEvent.click(within(row).getByRole("checkbox"));
    fireEvent.click(within(row).getByRole("button", { name: "Row actions" }));
    expect(screen.queryByTestId("editor")).toBeNull();
    expect(policyApi.get).not.toHaveBeenCalled();
  });

  it("opens only the read-only page for a reader without the editor's role", async () => {
    page("/policies", "analyst");
    const table = await screen.findByRole("table");
    fireEvent.click(within(table).getByText("20"));
    await waitFor(() =>
      expect(screen.getByTestId("address").textContent).toBe("/policies/p-2"),
    );
    expect(screen.queryByTestId("editor")).toBeNull();
  });
});

describe("the rollout card", () => {
  it("promotes to the next ring at once, as /rollout does, and keeps Open release", async () => {
    page();
    const promote = await screen.findByRole("button", {
      name: "Promote to broad",
    });
    expect(screen.getByRole("link", { name: /Open release/ })).toBeTruthy();
    fireEvent.click(promote);
    // Confirmed first, with a reason, as on /rollout (FL-5).
    expect(api.promoteRollout).not.toHaveBeenCalled();
    fireEvent.change(await screen.findByLabelText("Reason"), {
      target: { value: "pilot is clean" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Promote to broad" }));
    await waitFor(() =>
      expect(api.promoteRollout).toHaveBeenCalledWith(
        "r-7",
        false,
        "pilot is clean",
      ),
    );
    expect(
      await screen.findByText("Bundle v3 is now at the broad ring."),
    ).toBeTruthy();
  });

  it("asks for a reason before rolling back", async () => {
    page();
    fireEvent.click(
      await screen.findByRole("button", { name: /Roll back to v2/ }),
    );
    const confirm = await screen.findByRole("button", {
      name: "Roll back to v2",
    });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(confirm);
    expect(api.rollbackRollout).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "agents restarting" },
    });
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(api.rollbackRollout).toHaveBeenCalledWith(
        "r-7",
        "agents restarting",
      ),
    );
  });

  it("names the rings the bundle has not reached", async () => {
    page();
    expect(await screen.findByText(/broad and general/i)).toBeTruthy();
    expect(screen.getByText(/not been offered/)).toBeTruthy();
  });

  it("disables Promote while a failed gate needs Promote anyway", async () => {
    vi.mocked(api.rolloutStatus).mockResolvedValue(
      rollout({
        assessment: {
          ring: 0,
          promote: false,
          reason: "health over threshold",
          soaked: true,
        },
      } as Partial<RolloutStatus>),
    );
    page();
    const promote = await screen.findByRole("button", {
      name: "Promote to broad",
    });
    expect((promote as HTMLButtonElement).disabled).toBe(true);
  });

  it("offers neither to a reader without the role, nor Promote without rollout.manage", async () => {
    page("/policies", "analyst");
    await screen.findByRole("link", { name: /Open release/ });
    expect(screen.queryByRole("button", { name: /Promote to/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Roll back/ })).toBeNull();
    cleanup();

    vi.mocked(api.rolloutStatus).mockResolvedValue(
      rollout({ can_promote: false }),
    );
    page();
    await screen.findByRole("button", { name: /Roll back to v2/ });
    expect(screen.queryByRole("button", { name: /Promote to/ })).toBeNull();
  });
});
