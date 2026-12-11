// @vitest-environment jsdom
// v2: the policy's own read-only page at /policies/<id>, its tabs, Edit into
// the editor at /policies/<id>/edit, and v2 off still opening the editor.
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
      devices: vi.fn(),
      rolloutStatus: vi.fn(),
      policyEvidence: vi.fn(),
      home: vi.fn(),
      summaryRange: vi.fn(),
      exportPolicies: vi.fn(),
      customDetectors: vi.fn(),
      approvals: vi.fn(),
      decidedApprovals: vi.fn(),
      setPolicyStage: vi.fn(),
    },
    policyApi: {
      ...actual.policyApi,
      get: vi.fn(),
      versions: vi.fn(),
      setEnabled: vi.fn(),
      simulate: vi.fn(),
    },
  };
});
vi.mock("../lib/api-p5", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p5")>("../lib/api-p5");
  return { ...actual, policySummary: vi.fn(), directoryGroups: vi.fn() };
});
vi.mock("../lib/inbox", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/inbox")>("../lib/inbox");
  return { ...actual, inboxApi: { ...actual.inboxApi, tuning: vi.fn() } };
});
vi.mock("../lib/policyContext", async () => {
  const actual = await vi.importActual<typeof import("../lib/policyContext")>(
    "../lib/policyContext",
  );
  return {
    ...actual,
    contextApi: { ...actual.contextApi, analysis: vi.fn() },
  };
});
vi.mock("sonner", () => ({ toast: vi.fn() }));
vi.mock("./PolicyPublish", () => ({
  ImpactPreview: () => null,
  PendingBar: () => null,
  PublishedVersions: () => null,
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
    back,
  }: {
    policyId?: string;
    back?: { label: string; onBack: () => void };
  }) => (
    <div data-testid="editor" data-policy={policyId ?? "new"}>
      {back ? (
        <button type="button" onClick={back.onBack}>
          ← {back.label}
        </button>
      ) : null}
    </div>
  ),
  emptyEditorState: () => ({}),
  stateFromDetail: () => ({ name: "Aadhaar to USB" }),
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
} from "../lib/api";
import { directoryGroups, policySummary } from "../lib/api-p5";
import { inboxApi } from "../lib/inbox";
import { contextApi } from "../lib/policyContext";
import { Policies } from "./Policies";

const policy: Policy = {
  ID: "p-1",
  TenantID: "t",
  Name: "Aadhaar to USB",
  Enabled: true,
  Severity: "high",
  EvalOrder: 10,
  CurrentVersion: 2,
};

const detail = {
  ...policy,
  document: {
    match: { all: [{ channel: ["usb"] }, { data: { detector: "aadhaar" } }] },
    action: { verdict: "block" },
  },
} as unknown as PolicyDetail;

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

function Address() {
  const location = useLocation();
  const navigate = useNavigate();
  return (
    <>
      <output data-testid="address">
        {location.pathname + location.search}
      </output>
      <button type="button" onClick={() => navigate(-1)}>
        Browser back
      </button>
    </>
  );
}

function page(at = "/policies/p-1", role = "owner") {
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
        <Address />
      </MemoryRouter>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  localStorage.removeItem("dssone.v2");
  stubWide();
  Element.prototype.scrollIntoView = vi.fn();
  vi.mocked(api.policies).mockResolvedValue([policy]);
  vi.mocked(api.bundlePending).mockResolvedValue({
    scope: { name: "All devices", pending: 0 },
    scopes: [],
    changes: [],
    policy_count: 1,
    classifier_count: 0,
    can_publish: true,
    own_bundle_groups: [],
    policies: {},
  } as unknown as BundlePending);
  vi.mocked(api.bundles).mockResolvedValue([]);
  vi.mocked(api.deviceGroups).mockResolvedValue([
    { ID: "g-1", Name: "Finance" } as never,
  ]);
  vi.mocked(api.devices).mockResolvedValue([
    { ID: "d-1", DeviceGroupID: "g-1", Hostname: "fin-01" } as never,
  ]);
  vi.mocked(api.rolloutStatus).mockRejectedValue(new Error("offline"));
  vi.mocked(api.policyEvidence).mockResolvedValue([
    {
      policy_id: "p-1",
      stage: "enforce",
      matched: 3,
      devices: 1,
      users: 1,
      overrides: 0,
      declined: 0,
      incidents: 0,
    },
  ]);
  vi.mocked(api.home).mockRejectedValue(new Error("offline"));
  vi.mocked(api.summaryRange).mockRejectedValue(new Error("offline"));
  vi.mocked(api.exportPolicies).mockRejectedValue(new Error("offline"));
  vi.mocked(api.customDetectors).mockResolvedValue([]);
  vi.mocked(api.approvals).mockResolvedValue([]);
  vi.mocked(api.decidedApprovals).mockResolvedValue([
    {
      id: "r-1",
      kind: "exception",
      policy_id: "p-1",
      requested_at: new Date().toISOString(),
      status: "approved",
    } as never,
  ]);
  vi.mocked(policySummary).mockResolvedValue({
    range: "7d",
    since: "2026-12-05T00:00:00Z",
    total_matches: 12,
    policies: [
      { id: "p-1", description: "", matches: 12, last_changed_by: "a@x.in" },
    ],
  });
  vi.mocked(directoryGroups).mockResolvedValue([]);
  vi.mocked(inboxApi.tuning).mockResolvedValue({
    days: 7,
    policies: [
      {
        policy_id: "p-1",
        policy_name: "Aadhaar to USB",
        stage: "enforce",
        resolved: 4,
        false_positives: 2,
        rate: 0.5,
      },
    ],
    detectors: [],
    suggestions: [],
    warnings: [],
  });
  vi.mocked(contextApi.analysis).mockResolvedValue({
    findings: [],
    schedules: {},
  });
  vi.mocked(policyApi.get).mockResolvedValue(detail);
  vi.mocked(policyApi.setEnabled).mockResolvedValue(undefined as never);
  vi.mocked(policyApi.simulate).mockResolvedValue({
    evaluated: 40,
    available: 40,
    since: "2026-12-05T00:00:00Z",
    matched: 3,
    by_verdict: { block: 3 },
    newly_blocked: 0,
    affected_users: 1,
    affected_devices: 1,
    by_channel: { usb: 3 },
    devices: [
      {
        device_id: "d-1",
        hostname: "fin-01",
        mode: "enforce",
        matched: 3,
        would_stop: 3,
      },
    ],
    samples: [
      {
        event_id: "e-1",
        occurred_at: new Date().toISOString(),
        user: "riya@acme.in",
        channel: "usb",
        actual: "block",
        simulated: "block",
      },
    ],
  });
  vi.mocked(policyApi.versions).mockResolvedValue([
    {
      version: 2,
      document: detail.document,
      created_at: "2026-12-10T10:00:00Z",
      created_by_email: "a@x.in",
    },
    {
      version: 1,
      document: { match: {}, action: { verdict: "log" } },
      created_at: "2026-12-01T10:00:00Z",
      created_by_email: "a@x.in",
    },
  ]);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
  localStorage.removeItem("dssone.v2");
});

function tab(name: string) {
  // Radix tabs switch on mouse down.
  fireEvent.mouseDown(screen.getByRole("tab", { name: new RegExp(name) }), {
    button: 0,
  });
}

describe("the policy page (v2)", () => {
  it("shows the summary, where it stands and the overview, not the editor", async () => {
    page();
    expect(
      await screen.findByRole("heading", { level: 1, name: "Aadhaar to USB" }),
    ).toBeTruthy();
    expect(screen.queryByTestId("editor")).toBeNull();
    const sentence = screen.getByRole("region", { name: "Policy summary" });
    expect(sentence.textContent).toMatch(/^When someone sends .+ to USB, /);
    expect(sentence.textContent).toContain("it is blocked");
    expect(screen.getByText("12 matches in 7 days")).toBeTruthy();
    expect(
      screen.getByRole("region", { name: "Where it stands" }),
    ).toBeTruthy();
    // Overview: by channel, by group, people's feedback.
    const byChannel = await screen.findByRole("region", {
      name: "Matches by channel",
    });
    expect(within(byChannel).getByText("3")).toBeTruthy();
    expect(
      await screen.findByRole("region", { name: "Matches by group" }),
    ).toBeTruthy();
    expect(screen.getByText("Finance")).toBeTruthy();
    const feedback = await screen.findByRole("region", {
      name: "People's feedback",
    });
    expect(
      within(feedback).getByText("Closed as a false positive"),
    ).toBeTruthy();
    expect(within(feedback).getByText("Asked for an exception")).toBeTruthy();
  });

  it("switches between its tabs", async () => {
    page();
    await screen.findByRole("heading", { level: 1, name: "Aadhaar to USB" });

    tab("Matches");
    const matches = await screen.findByRole("region", { name: "Matches" });
    expect(within(matches).getByText("riya@acme.in")).toBeTruthy();
    const link = within(matches).getAllByRole("link")[0]!;
    expect(link.getAttribute("href")).toBe("/events?open=e-1");
    expect(
      within(matches).getByText(/Every row links to its event/),
    ).toBeTruthy();
    expect(screen.getByTestId("address").textContent).toBe(
      "/policies/p-1?tab=matches",
    );

    tab("Settings");
    const settings = await screen.findByRole("region", { name: "Settings" });
    expect(within(settings).getByText("Evaluation order")).toBeTruthy();
    expect(within(settings).getByText("Always active")).toBeTruthy();
    expect(within(settings).getByText("View as JSON")).toBeTruthy();

    tab("History");
    const history = await screen.findByRole("region", { name: "History" });
    expect(within(history).getByText("v2")).toBeTruthy();
    expect(within(history).getByText("Created")).toBeTruthy();
    expect(
      within(history)
        .getByRole("link", { name: "release history" })
        .getAttribute("href"),
    ).toBe("/releases");

    tab("Overview");
    expect(
      await screen.findByRole("region", { name: "Matches by channel" }),
    ).toBeTruthy();
  });

  it("opens the editor at /policies/<id>/edit from Edit, and its back link returns", async () => {
    page();
    fireEvent.click(await screen.findByRole("button", { name: /Edit/ }));
    const editor = await screen.findByTestId("editor");
    expect(editor.getAttribute("data-policy")).toBe("p-1");
    expect(screen.getByTestId("address").textContent).toBe(
      "/policies/p-1/edit",
    );
    fireEvent.click(screen.getByRole("button", { name: "← Aadhaar to USB" }));
    expect(
      await screen.findByRole("heading", { level: 1, name: "Aadhaar to USB" }),
    ).toBeTruthy();
    expect(screen.getByTestId("address").textContent).toBe("/policies/p-1");
  });

  it("turns the policy off with the list's own call", async () => {
    page();
    fireEvent.click(await screen.findByRole("button", { name: /Turn off/ }));
    await waitFor(() =>
      expect(policyApi.setEnabled).toHaveBeenCalledWith("p-1", false),
    );
  });

  it("is read-only for a reader without the editor's role", async () => {
    page("/policies/p-1", "analyst");
    await screen.findByRole("heading", { level: 1, name: "Aadhaar to USB" });
    expect(
      (screen.getByRole("button", { name: /Edit/ }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    expect(
      (screen.getByRole("button", { name: /Turn off/ }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
  });

  it("is where a list row leads", async () => {
    page("/policies");
    const table = await screen.findByRole("table");
    fireEvent.click(
      within(table).getByRole("button", { name: /^Aadhaar to USB/ }),
    );
    expect(
      await screen.findByRole("heading", { level: 1, name: "Aadhaar to USB" }),
    ).toBeTruthy();
    expect(screen.getByTestId("address").textContent).toBe("/policies/p-1");
    fireEvent.click(screen.getByRole("link", { name: "Policies" }));
    expect(await screen.findByRole("table")).toBeTruthy();
  });
});

describe("with v2 off", () => {
  it("opens /policies/<id> straight in the editor, as before", async () => {
    localStorage.setItem("dssone.v2", "0");
    page();
    const editor = await screen.findByTestId("editor");
    expect(editor.getAttribute("data-policy")).toBe("p-1");
    expect(screen.queryByRole("region", { name: "Policy summary" })).toBeNull();
    expect(policyApi.simulate).not.toHaveBeenCalled();
  });
});
