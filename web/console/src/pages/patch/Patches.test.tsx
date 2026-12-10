// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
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
  DeploymentsPanel: ({ deployFor }: { deployFor?: string }) => (
    <p>deployments panel{deployFor ? ` for ${deployFor}` : ""}</p>
  ),
}));
// The needed list and the deployments stay pending: only the page matters.
vi.mock("../../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../../lib/api")>("../../lib/api");
  return {
    ...actual,
    api: new Proxy(actual.api, {
      get: (t, name: string) =>
        name === "patchNeeded" || name === "patchDeployments"
          ? () => new Promise(() => {})
          : (t as Record<string, unknown>)[name],
    }),
  };
});
vi.mock("./Approve", () => ({ ApprovalsPanel: () => <p>approvals panel</p> }));
vi.mock("./Controls", () => ({ ControlsPanel: () => <p>controls panel</p> }));
vi.mock("./Automation", () => ({
  AutomationPanel: () => <p>automation panel</p>,
}));
vi.mock("./Catalog", () => ({ CatalogPanel: () => <p>catalogue panel</p> }));
vi.mock("./Operations", () => ({
  PatchOperations: () => <p>operations panel</p>,
}));
vi.mock("./ExtrasPanels", () => ({
  LibraryPanel: () => <p>library panel</p>,
  ImportsPanel: () => <p>imports panel</p>,
  WindowsPanel: () => <p>windows panel</p>,
  ExceptionsPanel: () => <p>exceptions panel</p>,
  ReportsPanel: () => <p>reports panel</p>,
}));

import {
  legacyRedirect,
  patchLiveApi,
  type PatchCompliance,
  type PatchUpdate,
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

function update(
  id: string,
  title: string,
  status: PatchUpdate["status"],
): PatchUpdate {
  return {
    package_id: id,
    title,
    vendor: "Contoso",
    kind: "msu",
    version: "1",
    kb: "",
    severity: "important",
    classification: "security",
    package_state: status === "approved" ? "approved" : "quarantined",
    approvals: 0,
    approved_by: [],
    approvals_required: 1,
    release_date: "",
    created_at: "",
    cves: [],
    kev: [],
    status,
    applicable: 1,
    missing: 1,
    unconfirmed: 0,
    installed: 0,
    excepted: 0,
    groups: [],
    controls: 0,
  };
}

function Where() {
  const l = useLocation();
  return (
    <output data-testid="where">
      {l.pathname}
      {l.search}
    </output>
  );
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
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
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
  vi.unstubAllGlobals();
});

describe("Patches tabs", () => {
  it("shows the patch tabs and only the Needed list on /patches/needed", async () => {
    renderAt("/patches/needed");
    const list = await screen.findByRole("tablist", { name: "Patches" });
    const tabs = within(list).getAllByRole("tab");
    expect(tabs.map((t) => t.textContent)).toEqual([
      // The Needed tab counts what is needed (patches.html "Needed 3").
      "Needed0",
      "Deployments",
      "Catalogue & intake",
      "Automation & rules",
      "Safety & software",
      "Trend",
    ]);
    expect(
      screen.getByRole("tab", { name: /^Needed/ }).getAttribute("data-state"),
    ).toBe("active");
    expect(screen.getByText(/No patches in the catalogue yet/)).toBeTruthy();
    expect(screen.queryByText("deployments panel")).toBeNull();
    expect(screen.queryByText("catalogue panel")).toBeNull();
  });

  it("opens the tab its address names", async () => {
    renderAt("/patches/automation");
    expect(await screen.findByText("automation panel")).toBeTruthy();
    expect(screen.getByText("windows panel")).toBeTruthy();
    expect(screen.getByText("exceptions panel")).toBeTruthy();
    expect(screen.getByText("controls panel")).toBeTruthy();
    expect(
      screen
        .getByRole("tab", { name: "Automation & rules" })
        .getAttribute("data-state"),
    ).toBe("active");
  });

  it("keeps the old sub-page links working, each on its tab", async () => {
    renderAt("/patches/deploy");
    expect(await screen.findByText("deployments panel")).toBeTruthy();
    expect(screen.getByTestId("where").textContent).toBe(
      "/patches/deployments",
    );
  });

  it("hides Automation panel from an analyst while keeping windows and exceptions", async () => {
    renderAt("/patches/automation", "analyst");
    expect(await screen.findByText("windows panel")).toBeTruthy();
    expect(screen.getByText("exceptions panel")).toBeTruthy();
    expect(screen.queryByText("automation panel")).toBeNull();
  });

  it("draws the band as patches.html does: fully patched, missing, KEV, then not confirmed and restart", async () => {
    renderAt("/patches/needed");
    await screen.findByText("fully patched");
    // One shared stat band (DESIGN-SYSTEM §8.1), a cell each.
    const row = screen.getByRole("group", { name: "Patch compliance" });
    const labels = [...row.querySelectorAll("[aria-label]")]
      .map((n) => n.getAttribute("aria-label"))
      .filter((l) => l !== "Page summary");
    expect(labels).toEqual([
      "fully patched",
      "devices need updates",
      "KEV still missing",
      "not confirmed",
      "restart pending",
    ]);
    expect(row.querySelectorAll('[data-slot="icon-tile"]')).toHaveLength(5);
  });

  it("hands a row's Deploy to the Deployments form through the address", async () => {
    vi.mocked(patchLiveApi.updates).mockResolvedValue({
      compliance,
      updates: [
        {
          ...update("p9", "Chrome 131", "approved"),
          package_state: "approved" as const,
        },
      ],
      groups: [],
      classifications: [],
      kev_import: null,
    });
    renderAt("/patches/needed?status=approved");
    fireEvent.click(await screen.findByRole("button", { name: "Deploy" }));
    expect(await screen.findByText("deployments panel for p9")).toBeTruthy();
    expect(screen.getByTestId("where").textContent).toBe(
      "/patches/deployments?status=approved&deploy=p9",
    );
    // It is a one-time hand-off: another tab does not carry it.
    fireEvent.mouseDown(screen.getByRole("tab", { name: /Needed/ }));
    await waitFor(() =>
      expect(screen.getByTestId("where").textContent).toBe(
        "/patches/needed?status=approved",
      ),
    );
  });

  it("filters by status with a select, so no second row of tabs starts with Needed", async () => {
    vi.mocked(patchLiveApi.updates).mockResolvedValue({
      compliance,
      updates: [
        update("p1", "Needed one", "needed"),
        update("p2", "Approved one", "approved"),
        update("p3", "Approved two", "approved"),
      ],
      groups: [],
      classifications: [],
      kev_import: null,
    });
    renderAt("/patches/needed?severity=");
    const status = await screen.findByRole("combobox", {
      name: "Status",
    });
    // The only tab list on the page is the five sections.
    expect(
      screen.getAllByRole("tablist").map((t) => t.getAttribute("aria-label")),
    ).toEqual(["Patches"]);
    expect(status.textContent).toContain("Status: Needed (1)");
    fireEvent.keyDown(status, { key: "ArrowDown" });
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual([
      "Status: Needed (1)",
      "Status: Approved (2)",
      "Status: Deploying (0)",
      "Status: Installed (0)",
      "Status: Failed (0)",
      "Status: Deferred (0)",
      "Every status",
    ]);
    expect(screen.getByText("Needed one")).toBeTruthy();
    expect(screen.queryByText("Approved one")).toBeNull();
    fireEvent.click(
      screen.getByRole("option", { name: "Status: Approved (2)" }),
    );
    await waitFor(() =>
      expect(
        screen.getByRole("combobox", { name: "Status" }).textContent,
      ).toContain("Status: Approved (2)"),
    );
    expect(screen.getByText("Approved one")).toBeTruthy();
    expect(screen.getByText("Approved two")).toBeTruthy();
    expect(screen.queryByText("Needed one")).toBeNull();
  });

  it("searches the loaded rows by package, KB or CVE, and Reset clears it", async () => {
    vi.mocked(patchLiveApi.updates).mockResolvedValue({
      compliance,
      updates: [
        {
          ...update("p1", "Cumulative Update for Windows 11", "needed"),
          kb: "KB5044284",
        },
        { ...update("p2", "Chrome 131", "needed"), cves: ["CVE-2026-1234"] },
        update("p3", "7-Zip 24.08", "needed"),
      ],
      groups: [],
      classifications: [],
      kev_import: null,
    });
    renderAt("/patches/needed");
    const search = await screen.findByRole("textbox", {
      name: "Search patches",
    });
    expect(await screen.findByText("7-Zip 24.08")).toBeTruthy();
    const calls = vi.mocked(patchLiveApi.updates).mock.calls.length;
    fireEvent.change(search, { target: { value: "kb5044" } });
    expect(screen.getByText("Cumulative Update for Windows 11")).toBeTruthy();
    expect(screen.queryByText("Chrome 131")).toBeNull();
    fireEvent.change(search, { target: { value: "cve-2026-1234" } });
    expect(screen.getByText("Chrome 131")).toBeTruthy();
    expect(screen.queryByText("7-Zip 24.08")).toBeNull();
    // No new request: the search narrows what is loaded.
    expect(vi.mocked(patchLiveApi.updates).mock.calls.length).toBe(calls);
    // The status filter keeps its address and its meaning.
    expect(
      screen.getByRole("combobox", { name: "Status" }).textContent,
    ).toContain("Status: Needed (3)");
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect((search as HTMLInputElement).value).toBe("");
    expect(screen.getByText("7-Zip 24.08")).toBeTruthy();
  });

  it("shows KB, vendor, classification, version and up to four CVEs at every width", async () => {
    vi.mocked(patchLiveApi.updates).mockResolvedValue({
      compliance,
      updates: [
        {
          ...update("p1", "Cumulative Update for Windows 11", "needed"),
          kb: "KB5044284",
          version: "26100.2314",
          cves: [
            "CVE-2026-1",
            "CVE-2026-2",
            "CVE-2026-3",
            "CVE-2026-4",
            "CVE-2026-5",
          ],
        },
      ],
      groups: [],
      classifications: [],
      kev_import: null,
    });
    renderAt("/patches/needed");
    const pkg = (
      await screen.findByText("Cumulative Update for Windows 11")
    ).closest("td")!;
    expect(pkg.textContent).toContain("KB5044284 · Contoso · ");
    expect(pkg.textContent).toContain("26100.2314");
    // The package cell carries the CVEs below 1440 (no CVEs column there).
    const cves = pkg.querySelector('[data-slot="package-cves"]')!;
    expect(cves.textContent).toBe(
      "CVE-2026-1, CVE-2026-2, CVE-2026-3, CVE-2026-4 +1",
    );
    expect(cves.className).toContain("min-[1440px]:hidden");
    // From 1440 the CVEs column shows the first and how many more, with
    // every ID in its tooltip.
    const col = pkg.closest("tr")!.querySelector('td[data-label="CVEs"]')!;
    expect(col.textContent).toBe("CVE-2026-1 +4 more");
    expect(col.querySelector("[title]")!.getAttribute("title")).toBe(
      "CVE-2026-1, CVE-2026-2, CVE-2026-3, CVE-2026-4, CVE-2026-5",
    );
  });

  it("says — and 'No catalogue yet' while nothing is approved", async () => {
    renderAt("/patches/needed");
    const tile = await screen.findByText("fully patched");
    const card = tile.parentElement!;
    expect(card.textContent).toContain("—");
    expect(card.textContent).toContain("No catalogue yet");
    expect(card.textContent).not.toContain("%");
  });

  it("shows — for KEV and restart pending while they are unknown, never 0 (FL-3)", async () => {
    // Patches approved, but no KEV list and no device inventory yet.
    vi.mocked(patchLiveApi.updates).mockResolvedValue({
      compliance: {
        ...compliance,
        approved_packages: 3,
        compliant: 0,
        missing: 0,
        unknown: 4,
        percent: 0,
      },
      updates: [],
      groups: [],
      classifications: [],
      kev_import: null,
    });
    renderAt("/patches/needed");
    await screen.findByText("fully patched");
    const cell = (label: string) =>
      screen
        .getByRole("group", { name: "Patch compliance" })
        .querySelector(`[aria-label="${label}"]`)!;
    for (const label of [
      "KEV still missing",
      "restart pending",
      "devices need updates",
    ]) {
      expect(cell(label).textContent).toContain("—");
      expect(cell(label).textContent).not.toMatch(/(^|\D)0(\D|$)/);
    }
  });

  it("shows the KEV and restart figures once a KEV list and an inventory exist", async () => {
    vi.mocked(patchLiveApi.updates).mockResolvedValue({
      compliance: {
        ...compliance,
        approved_packages: 3,
        kev_outstanding: 0,
        reboot_pending: 1,
      },
      updates: [],
      groups: [],
      classifications: [],
      kev_import: {
        catalog_version: "2026.11.28",
        imported_at: new Date().toISOString(),
      } as never,
    });
    renderAt("/patches/needed");
    await screen.findByText("fully patched");
    const row = screen.getByRole("group", { name: "Patch compliance" });
    expect(
      row.querySelector('[aria-label="KEV still missing"]')!.textContent,
    ).toContain("0");
    expect(
      row.querySelector('[aria-label="restart pending"]')!.textContent,
    ).toContain("1");
  });

  it("marks a known-exploited row and colours each row action by its purpose", async () => {
    const kev = {
      ...update("p1", "KB5051987 cumulative update", "approved"),
      package_state: "approved" as const,
      severity: "critical",
      kev: [{ cve: "CVE-2026-21412" }] as unknown as PatchUpdate["kev"],
    };
    const plain = {
      ...update("p2", "Chrome 131", "approved"),
      package_state: "approved" as const,
    };
    vi.mocked(patchLiveApi.updates).mockResolvedValue({
      compliance,
      updates: [kev, plain],
      groups: [],
      classifications: [],
      kev_import: null,
    });
    renderAt("/patches/needed?status=approved");
    const kevRow = (
      await screen.findByText("KB5051987 cumulative update")
    ).closest("tr")!;
    expect(kevRow.getAttribute("data-kev")).toBe("true");
    expect(
      within(kevRow)
        .getByText("Known exploited")
        .closest('[data-slot="status-chip"]')!
        .getAttribute("data-variant"),
    ).toBe("tint");
    expect(within(kevRow).getByText("KEV")).toBeTruthy();
    // Deploy is the main action on a known-exploited row, a quiet one elsewhere.
    const deployKev = within(kevRow).getByRole("button", { name: "Deploy" });
    expect(deployKev.getAttribute("data-intent")).toBeNull();
    // The rest sit behind the row's ⋯ (patches.html: one button per row).
    fireEvent.pointerDown(
      within(kevRow).getByRole("button", {
        name: /More actions for KB5051987/,
      }),
      { button: 0, ctrlKey: false },
    );
    const items = (await screen.findAllByRole("menuitem")).map(
      (m) => m.textContent,
    );
    expect(items).toEqual(["Defer", "Expedite now", "CVEs", "Request import"]);
    fireEvent.keyDown(document.activeElement ?? document.body, {
      key: "Escape",
    });
    const plainRow = screen.getByText("Chrome 131").closest("tr")!;
    expect(plainRow.getAttribute("data-kev")).toBeNull();
    expect(
      within(plainRow)
        .getByRole("button", { name: "Deploy" })
        .getAttribute("data-intent"),
    ).toBe("neutral");
  });
});

describe("Patches: gaps-p7 additions", () => {
  it("does not go blank when a search empties the bulk Approve confirm (NEW-1), and states each patch's rule (NEW-2)", async () => {
    vi.mocked(patchLiveApi.updates).mockResolvedValue({
      compliance,
      updates: [
        {
          ...update("p1", "Cumulative Update for Windows 11", "needed"),
          approvals_required: 2,
        },
        update("p2", "Chrome 131", "needed"),
      ],
      groups: [],
      classifications: [],
      kev_import: null,
    });
    renderAt("/patches/needed");
    fireEvent.click(
      await screen.findByRole("checkbox", { name: "Select every patch shown" }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Approve…" }));
    expect(
      await screen.findByText(/needs 2 people at this severity/),
    ).toBeTruthy();
    expect(screen.getByText(/one approval publishes it/)).toBeTruthy();
    fireEvent.change(screen.getByRole("textbox", { name: "Search patches" }), {
      target: { value: "nothing matches this" },
    });
    // The page is still there (no TypeError), and the confirm is gone.
    expect(
      screen.getByRole("textbox", { name: "Search patches" }),
    ).toBeTruthy();
    await waitFor(() =>
      expect(screen.queryByText(/one approval publishes it/)).toBeNull(),
    );
  });

  it("filters by the OS each package names", async () => {
    vi.mocked(patchLiveApi.updates).mockResolvedValue({
      compliance,
      updates: [
        {
          ...update("p1", "Cumulative Update for Windows 11", "needed"),
          os: "windows",
        },
        { ...update("p2", "Zoom Workplace", "needed"), os: "linux" },
      ],
      groups: [],
      classifications: [],
      oses: ["linux", "windows"],
      kev_import: null,
    });
    renderAt("/patches/needed");
    const os = await screen.findByRole("combobox", {
      name: "OS",
    });
    fireEvent.keyDown(os, { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: /Linux/i }));
    expect(screen.getByText("Zoom Workplace")).toBeTruthy();
    expect(screen.queryByText("Cumulative Update for Windows 11")).toBeNull();
  });

  it("puts Running now and Rings and windows under the table (NEW-5)", async () => {
    vi.mocked(patchLiveApi.updates).mockResolvedValue({
      compliance,
      updates: [update("p1", "Chrome 131", "needed")],
      groups: [],
      classifications: [],
      kev_import: null,
    });
    renderAt("/patches/needed");
    const table = (await screen.findByText("Chrome 131")).closest("table")!;
    const running = screen.getByRole("region", { name: "Running now" });
    const rings = screen.getByRole("region", { name: "Rings and windows" });
    expect(
      table.compareDocumentPosition(running) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(
      running.compareDocumentPosition(rings) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });
});
