// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import {
  MemoryRouter,
  Navigate,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

vi.mock("../../lib/patchLive", async () => {
  const actual = await vi.importActual<typeof import("../../lib/patchLive")>(
    "../../lib/patchLive",
  );
  return {
    ...actual,
    patchLiveApi: { ...actual.patchLiveApi, updates: vi.fn() },
  };
});
// The panels load their own data; here only which one a tab shows matters.
vi.mock("./Deploy", () => ({
  DeploymentsPanel: () => <p>deployments panel</p>,
}));
vi.mock("./Approve", () => ({ ApprovalsPanel: () => <p>approvals panel</p> }));
vi.mock("./Controls", () => ({ ControlsPanel: () => <p>controls panel</p> }));
vi.mock("./Automation", () => ({
  AutomationPanel: () => <p>automation panel</p>,
}));
vi.mock("./Catalog", () => ({ CatalogPanel: () => <p>catalogue panel</p> }));

import {
  legacyRedirect,
  patchLiveApi,
  type PatchCompliance,
} from "../../lib/patchLive";
import { Patches } from "./Patches";

const compliance: PatchCompliance = {
  percent: 100,
  compliant: 4,
  total: 4,
  missing: 0,
  unknown: 0,
  not_reporting: 0,
  excepted: 0,
  approved_packages: 0,
  kev_outstanding: 0,
  reboot_pending: 0,
  freshness_hours: 72,
  computed_at: "",
};

function Where() {
  return <output data-testid="where">{useLocation().pathname}</output>;
}

function renderAt(path: string, role = "owner") {
  const session = {
    user_id: "u",
    tenant_id: "t",
    email: "o@example.com",
    role,
    may_view_evidence: true,
  };
  return render(
    <TooltipProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route
            path="/patches/:tab"
            element={
              <>
                <Patches session={session} onUnauthenticated={() => {}} />
                <Where />
              </>
            }
          />
          {(["catalog", "approve", "deploy"] as const).map((view) => (
            <Route
              key={view}
              path={`/patches/${view}`}
              element={<Navigate to={legacyRedirect(view)} replace />}
            />
          ))}
        </Routes>
      </MemoryRouter>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.mocked(patchLiveApi.updates).mockResolvedValue({
    compliance,
    updates: [],
    groups: [],
    classifications: [],
    kev_import: null,
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Patches tabs", () => {
  it("shows five tabs and only the Needed list on /patches/needed", async () => {
    renderAt("/patches/needed");
    const list = await screen.findByRole("tablist", { name: "Patches" });
    const tabs = within(list).getAllByRole("tab");
    expect(tabs.map((t) => t.textContent)).toEqual([
      "Needed",
      "Deployments",
      "Approvals",
      "Automation",
      "Catalogue",
    ]);
    expect(
      screen.getByRole("tab", { name: "Needed" }).getAttribute("data-state"),
    ).toBe("active");
    expect(screen.getByText(/No patches in the catalogue yet/)).toBeTruthy();
    expect(screen.queryByText("deployments panel")).toBeNull();
    expect(screen.queryByText("catalogue panel")).toBeNull();
  });

  it("opens the tab its address names", async () => {
    renderAt("/patches/approvals");
    expect(await screen.findByText("approvals panel")).toBeTruthy();
    expect(screen.getByText("controls panel")).toBeTruthy();
    expect(
      screen.getByRole("tab", { name: "Approvals" }).getAttribute("data-state"),
    ).toBe("active");
  });

  it("keeps the old sub-page links working, each on its tab", async () => {
    renderAt("/patches/deploy");
    expect(await screen.findByText("deployments panel")).toBeTruthy();
    expect(screen.getByTestId("where").textContent).toBe(
      "/patches/deployments",
    );
  });

  it("hides Automation from an analyst and sends its address to Needed", async () => {
    renderAt("/patches/automation", "analyst");
    await waitFor(() =>
      expect(screen.getByTestId("where").textContent).toBe("/patches/needed"),
    );
    expect(screen.queryByRole("tab", { name: "Automation" })).toBeNull();
    expect(screen.queryByText("automation panel")).toBeNull();
  });

  it("draws all five KPI cards the same way: padded, each with an icon tile", async () => {
    renderAt("/patches/needed");
    await screen.findByText("Patch compliance");
    const row = screen.getByLabelText("Patch compliance", {
      selector: "div.tile-row",
    });
    const cards = row.querySelectorAll('[data-slot="card"]');
    expect(cards).toHaveLength(5);
    for (const card of cards) {
      expect(card.className).toMatch(/(^|\s)px-4(\s|$)/);
      expect(card.querySelector('[data-slot="icon-tile"]')).not.toBeNull();
    }
  });

  it("says — and 'No catalogue yet' while nothing is approved", async () => {
    renderAt("/patches/needed");
    const tile = await screen.findByText("Patch compliance");
    const card = tile.parentElement!;
    expect(card.textContent).toContain("—");
    expect(card.textContent).toContain("No catalogue yet");
    expect(card.textContent).not.toContain("%");
  });
});
