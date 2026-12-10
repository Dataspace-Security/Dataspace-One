// @vitest-environment jsdom
// The pre-revamp Scripts behaviour the revamp must keep, and copy that must
// stay true: who approved a run and why it ran, Enter submits the run form,
// every library row on one page, only the high tier needs a second
// approver, devices still to report are not "waiting for approval", and the
// output retention is the workspace's own setting.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

vi.mock("../lib/scripts", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/scripts")>("../lib/scripts");
  return {
    ...actual,
    scriptsApi: {
      ...actual.scriptsApi,
      library: vi.fn(),
      templates: vi.fn(),
      runs: vi.fn(),
      run: vi.fn(),
      archive: vi.fn(),
      restore: vi.fn(),
      get: vi.fn(),
      lint: vi.fn(),
      revise: vi.fn(),
    },
  };
});
vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      devices: vi.fn(),
      deviceGroups: vi.fn(),
      changeApprovals: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import {
  scriptsApi,
  type Library,
  type RunSummary,
  type Script,
  type Tier,
} from "../lib/scripts";
import { Scripts } from "./Scripts";

// Radix measures its open menus; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver;

function script(id: string, name: string, tier: Tier): Script {
  return {
    id,
    name,
    description: "",
    kind: "single",
    current_version: 1,
    created_at: "2026-11-01T00:00:00Z",
    updated_at: "2026-11-01T00:00:00Z",
    current: {
      script_id: id,
      version: 1,
      shell: "bash",
      tier,
      body: "echo",
      timeout_seconds: 60,
      digest: "x",
      created_at: "2026-11-01T00:00:00Z",
    },
  };
}

function library(scripts: Script[]): Library {
  return {
    scripts,
    rules: [],
    settings: { allow_user_installs: false, output_retention_days: 45 },
    capability: { name: "script.run", enabled: true, wired: true },
    can_run: true,
    can_sign: true,
    is_owner: true,
  };
}

const run: RunSummary = {
  run: {
    id: "r1",
    script_id: "s1",
    version: 1,
    script_name: "Restart spooler",
    kind: "single",
    shell: "bash",
    tier: "high",
    mode: "run",
    reason: "Printers stuck on floor 3",
    target_device_ids: ["d1", "d2"],
    target_group_ids: null,
    requested_by_email: "asha@example.com",
    approved_by_email: "ravi@example.com",
    source: "console",
    created_at: new Date().toISOString(),
    expires_at: new Date().toISOString(),
    counts: {},
  },
  pending: 1,
  compliant: 0,
  would_fix: 0,
  fixed: 0,
  succeeded: 1,
  failed: 0,
  skipped: 0,
  done: false,
};

function Where() {
  const l = useLocation();
  return <output data-testid="where">{l.pathname + l.search}</output>;
}

function page(path = "/scripts") {
  return render(
    <TooltipProvider>
      <MemoryRouter initialEntries={[path]}>
        <Where />
        <Scripts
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
  vi.mocked(scriptsApi.library).mockResolvedValue(
    library([
      script("s1", "Restart spooler", "change"),
      script("s2", "Install agent", "high"),
    ]),
  );
  vi.mocked(scriptsApi.templates).mockResolvedValue([]);
  vi.mocked(scriptsApi.runs).mockResolvedValue([run]);
  vi.mocked(api.devices).mockResolvedValue([
    { ID: "d1", Hostname: "laptop-one", OS: "linux" } as never,
  ]);
  vi.mocked(api.deviceGroups).mockResolvedValue([]);
  vi.mocked(api.changeApprovals).mockResolvedValue([]);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("Scripts run history", () => {
  it("shows who approved a run and the reason it ran", async () => {
    page();
    expect(
      await screen.findByText("approved by ravi@example.com"),
    ).toBeTruthy();
    expect(screen.getByText("Printers stuck on floor 3")).toBeTruthy();
  });

  it("never calls devices still to report a wait for approval", async () => {
    page();
    await screen.findByText("approved by ravi@example.com");
    // No run is shown as waiting; the band's approval figure counts change
    // approvals only (none here).
    expect(screen.queryByText(/Waiting for approval/)).toBeNull();
    const cell = screen.getByText("runs awaiting approval").parentElement!;
    expect(cell.textContent).toContain("0");
    expect(screen.getByText(/1 waiting/)).toBeTruthy();
  });

  it("quotes the workspace's own output retention", async () => {
    page();
    expect(
      await screen.findByText(
        "Results per device. Output is kept for 45 days.",
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/kept for 30 days/)).toBeNull();
  });
});

describe("Scripts library", () => {
  it("asks a second approver of the high tier only", async () => {
    page();
    // The library is the first table; the run history is the second.
    const table = (await screen.findAllByRole("table"))[0]!;
    const rows = within(table).getAllByRole("row");
    const change = rows.find((r) =>
      r.textContent?.includes("Restart spooler"),
    )!;
    const high = rows.find((r) => r.textContent?.includes("Install agent"))!;
    expect(change.textContent).toMatch(/Not needed/);
    expect(high.textContent).toMatch(/Second approver/);
    expect(
      screen.queryByText(/Scripts that change a device need a second approver/),
    ).toBeNull();
  });

  it("shows every script with no pager", async () => {
    vi.mocked(scriptsApi.library).mockResolvedValue(
      library(
        Array.from({ length: 14 }, (_, i) =>
          script(`s${i}`, `Script number ${i}`, "read_only"),
        ),
      ),
    );
    page();
    expect(await screen.findByText("Script number 13")).toBeTruthy();
    expect(screen.getByText("Script number 0")).toBeTruthy();
    expect(screen.queryByText(/Rows per page/)).toBeNull();
  });

  it("says a filter matched nothing, not that the library is empty, and Reset clears it", async () => {
    page();
    await screen.findAllByText("Install agent");
    fireEvent.change(screen.getByPlaceholderText("Filter scripts…"), {
      target: { value: "zzz" },
    });
    expect(await screen.findByText("No scripts match “zzz”.")).toBeTruthy();
    expect(screen.queryByText("No scripts yet.")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Reset/ }));
    expect(
      (await screen.findAllByText("Install agent")).length,
    ).toBeGreaterThan(0);
    expect(screen.queryByText("No scripts match “zzz”.")).toBeNull();
  });

  it("shows the server's message when the library fails to load", async () => {
    vi.mocked(scriptsApi.library).mockRejectedValue(new Error("vault sealed"));
    page();
    expect(await screen.findByText("vault sealed")).toBeTruthy();
  });
});

describe("Scripts run form", () => {
  it("submits on Enter in the reason", async () => {
    vi.mocked(scriptsApi.run).mockResolvedValue({
      run: run.run,
      summary: { ...run, pending: 1, succeeded: 0 },
    });
    page();
    fireEvent.click(await screen.findByRole("button", { name: /Run script/ }));
    const form = await screen.findByRole("form", {
      name: "Run Restart spooler",
    });
    fireEvent.click(await within(form).findByLabelText(/laptop-one/));
    const reason = within(form).getByLabelText(/Reason/);
    fireEvent.change(reason, { target: { value: "Printers stuck again" } });
    fireEvent.submit(reason.closest("form")!);
    await waitFor(() => expect(scriptsApi.run).toHaveBeenCalled());
    expect(vi.mocked(scriptsApi.run).mock.calls[0]![1]).toMatchObject({
      device_ids: ["d1"],
      reason: "Printers stuck again",
    });
  });
});

describe("Scripts run form device filter", () => {
  it("says no devices match when the filter matches none", async () => {
    page();
    fireEvent.click(await screen.findByRole("button", { name: /Run script/ }));
    const form = await screen.findByRole("form", {
      name: "Run Restart spooler",
    });
    await within(form).findByLabelText(/laptop-one/);
    expect(within(form).queryByText(/No devices match/)).toBeNull();
    fireEvent.change(within(form).getByPlaceholderText("Filter by name"), {
      target: { value: "zzz" },
    });
    expect(within(form).getByText("No devices match “zzz”.")).toBeTruthy();
    fireEvent.change(within(form).getByPlaceholderText("Filter by name"), {
      target: { value: "laptop" },
    });
    expect(within(form).queryByText(/No devices match/)).toBeNull();
    expect(within(form).getByLabelText(/laptop-one/)).toBeTruthy();
  });
});

describe("the header's Run script", () => {
  it("is off, with the reason, when running scripts is blocked", async () => {
    vi.mocked(scriptsApi.library).mockResolvedValue({
      ...library([script("s1", "Restart spooler", "change")]),
      capability: { name: "script.run", enabled: false, wired: true },
    });
    page();
    const button = await screen.findByRole("button", { name: /Run script/ });
    await waitFor(() =>
      expect((button as HTMLButtonElement).disabled).toBe(true),
    );
    expect(button.getAttribute("title")).toMatch(
      /Running scripts is switched off/,
    );
  });

  it("opens a lower-tier script before a high-tier one", async () => {
    vi.mocked(scriptsApi.library).mockResolvedValue(
      library([
        script("s2", "Install agent", "high"),
        script("s1", "Restart spooler", "change"),
      ]),
    );
    page();
    fireEvent.click(await screen.findByRole("button", { name: /Run script/ }));
    expect(
      await screen.findByRole("form", { name: "Run Restart spooler" }),
    ).toBeTruthy();
    expect(
      screen.queryByRole("form", { name: "Run Install agent" }),
    ).toBeNull();
  });
});

describe("the library row's ⋯ menu", () => {
  /** Opens the ⋯ of a library row (Radix opens on pointer down). */
  async function openRowMenu(name: string) {
    const table = (await screen.findAllByRole("table"))[0]!;
    const row = within(table)
      .getAllByRole("row")
      .find((r) => r.textContent?.includes(name))!;
    fireEvent.pointerDown(
      within(row).getByRole("button", { name: "Row actions" }),
      {
        button: 0,
        ctrlKey: false,
      },
    );
    return screen.findByRole("menu");
  }

  /** Presses a key on whatever has focus. */
  const press = (key: string) =>
    fireEvent.keyDown(document.activeElement ?? document.body, { key });

  it("offers Run, Edit, Version history and Archive as menu items the arrow keys reach", async () => {
    page();
    const menu = await openRowMenu("Restart spooler");
    const items = within(menu).getAllByRole("menuitem");
    expect(items.map((i) => i.textContent)).toEqual([
      "Run",
      "Edit",
      "Version history",
      "Archive",
    ]);
    press("ArrowDown");
    await waitFor(() =>
      expect(document.activeElement?.textContent).toBe("Run"),
    );
    press("ArrowDown");
    await waitFor(() =>
      expect(document.activeElement?.textContent).toBe("Edit"),
    );
    press("ArrowDown");
    await waitFor(() =>
      expect(document.activeElement?.textContent).toBe("Version history"),
    );
    press("ArrowDown");
    await waitFor(() =>
      expect(document.activeElement?.textContent).toBe("Archive"),
    );
  });

  it("Enter on Run opens the run form", async () => {
    page();
    await openRowMenu("Restart spooler");
    press("ArrowDown");
    await waitFor(() =>
      expect(document.activeElement?.textContent).toBe("Run"),
    );
    press("Enter");
    expect(
      await screen.findByRole("form", { name: "Run Restart spooler" }),
    ).toBeTruthy();
  });

  it("archives only on the second Enter, the menu staying open between", async () => {
    vi.mocked(scriptsApi.archive).mockResolvedValue(undefined as never);
    page();
    const menu = await openRowMenu("Restart spooler");
    press("ArrowUp");
    await waitFor(() =>
      expect(document.activeElement?.textContent).toBe("Archive"),
    );
    press("Enter");
    expect(await within(menu).findByText("Confirm archive")).toBeTruthy();
    expect(scriptsApi.archive).not.toHaveBeenCalled();
    expect(screen.getByRole("menu")).toBe(menu);
    press("Enter");
    await waitFor(() => expect(scriptsApi.archive).toHaveBeenCalledWith("s1"));
    // The notice says what happened and offers it back.
    vi.mocked(scriptsApi.restore).mockResolvedValue(undefined as never);
    expect(
      await screen.findByText(/Restart spooler archived: it can no longer run/),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Undo" }));
    await waitFor(() => expect(scriptsApi.restore).toHaveBeenCalledWith("s1"));
    expect(
      await screen.findByText(/Restart spooler restored to the library/),
    ).toBeTruthy();
  });

  it("shows each version with what changed, and restores an old one as a new version", async () => {
    const v1 = {
      ...script("s1", "Restart spooler", "change").current,
      body: "echo one",
      note: "first",
    };
    const v2 = {
      ...v1,
      version: 2,
      body: "echo two",
      tier: "high" as Tier,
      note: "louder",
      created_by_email: "asha@example.com",
    };
    vi.mocked(scriptsApi.get).mockResolvedValue({
      script: {
        ...script("s1", "Restart spooler", "high"),
        current_version: 2,
        current: v2,
      },
      versions: [v1, v2],
      lint: { floor: "read_only", prohibited: [], raised: [] } as never,
    });
    vi.mocked(scriptsApi.revise).mockResolvedValue({} as never);
    page();
    await openRowMenu("Restart spooler");
    fireEvent.click(screen.getByRole("menuitem", { name: "Version history" }));
    const versions = await screen.findByRole("list", { name: "Versions" });
    expect(within(versions).getByText("Current")).toBeTruthy();
    expect(await screen.findByText(/tier Change → High/)).toBeTruthy();
    expect(screen.getByText("echo two")).toBeTruthy();
    expect(screen.getByText("echo one")).toBeTruthy();
    fireEvent.click(within(versions).getByRole("button", { name: /v1/ }));
    fireEvent.click(await screen.findByRole("button", { name: "Restore v1" }));
    await waitFor(() => expect(scriptsApi.revise).toHaveBeenCalled());
    const [id, base, draft] = vi.mocked(scriptsApi.revise).mock.calls[0]!;
    expect([id, base]).toEqual(["s1", 2]);
    expect(draft).toMatchObject({
      body: "echo one",
      tier: "change",
      note: "Restored from v1",
    });
  });

  it("moving off an armed Archive disarms it", async () => {
    page();
    const menu = await openRowMenu("Restart spooler");
    press("ArrowUp");
    await waitFor(() =>
      expect(document.activeElement?.textContent).toBe("Archive"),
    );
    press("Enter");
    expect(await within(menu).findByText("Confirm archive")).toBeTruthy();
    press("ArrowUp");
    await waitFor(() => expect(within(menu).getByText("Archive")).toBeTruthy());
    expect(within(menu).queryByText("Confirm archive")).toBeNull();
    expect(scriptsApi.archive).not.toHaveBeenCalled();
  });
});

describe("Scripts as scripts.html draws it", () => {
  it("opens the run sheet prefilled from ?device=, then drops the link", async () => {
    page("/scripts?device=d1");
    const form = await screen.findByRole("form", {
      name: "Run Restart spooler",
    });
    expect(
      await within(form).findByRole("button", { name: "Remove laptop-one" }),
    ).toBeTruthy();
    await waitFor(() =>
      expect(screen.getByTestId("where").textContent).toBe("/scripts"),
    );
  });

  it("changes the script in the sheet and previews what it runs", async () => {
    page();
    fireEvent.click(await screen.findByRole("button", { name: /Run script/ }));
    const form = await screen.findByRole("form", {
      name: "Run Restart spooler",
    });
    const pick = within(form).getByLabelText("Script");
    fireEvent.keyDown(pick, { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: /Install agent/ }));
    expect(
      await screen.findByRole("form", { name: "Run Install agent" }),
    ).toBeTruthy();
    expect(
      screen.getByLabelText("Install agent v1, read only").textContent,
    ).toBe("echo");
    // The high tier asks for approval rather than running.
    expect(
      screen.getByRole("button", { name: "Ask for approval" }),
    ).toBeTruthy();
  });

  it("shows a visible Run… on each row and an OS column", async () => {
    page();
    await screen.findAllByText("Restart spooler");
    const row = screen
      .getAllByText("Restart spooler")
      .map((n) => n.closest("tr")!)
      .find((tr) => tr && within(tr).queryByRole("button", { name: "Run…" }))!;
    expect(within(row).getByRole("button", { name: "Run…" })).toBeTruthy();
    expect(within(row).getByText("Linux, macOS")).toBeTruthy();
  });

  it("counts high-tier runs waiting for approval and lists them in the history", async () => {
    vi.mocked(api.changeApprovals).mockResolvedValue([
      {
        id: "a1",
        action: "script.run.high",
        params: {
          script_name: "Install agent",
          version: 1,
          mode: "run",
          devices: 2,
        },
        reason: "Roll out the new agent",
        requested_by: "u",
        requested_by_email: "asha@example.com",
        requested_at: new Date().toISOString(),
        expires_at: new Date().toISOString(),
        status: "pending",
      } as never,
    ]);
    page();
    const label = await screen.findByText("runs awaiting approval");
    await waitFor(
      () => expect(label.parentElement!.textContent).toContain("1"),
      { timeout: 3000 },
    );
    expect(screen.getByText("Waiting for approval")).toBeTruthy();
    expect(screen.getByText("run Install agent v1 on 2 devices")).toBeTruthy();
  });
});

describe("Scripts: gaps-p7", () => {
  it("runs on a ring (GB6), sending the ring for the server to resolve", async () => {
    vi.mocked(api.devices).mockResolvedValue([
      {
        ID: "d1",
        Hostname: "laptop-one",
        OS: "linux",
        RolloutRing: 3,
      } as never,
      {
        ID: "d2",
        Hostname: "laptop-two",
        OS: "linux",
        RolloutRing: 3,
      } as never,
    ]);
    vi.mocked(scriptsApi.run).mockResolvedValue({
      run: { ...run.run, target_device_ids: [], target_rings: [3] },
      summary: { ...run, pending: 2, succeeded: 0 },
    });
    page();
    fireEvent.click(await screen.findByRole("button", { name: /Run script/ }));
    const form = await screen.findByRole("form", {
      name: "Run Restart spooler",
    });
    fireEvent.click(within(form).getByRole("radio", { name: /Ring/ }));
    fireEvent.click(await within(form).findByLabelText(/Broad ring/));
    const reason = within(form).getByLabelText(/Reason/);
    fireEvent.change(reason, {
      target: { value: "Printers stuck on the broad ring" },
    });
    fireEvent.submit(reason.closest("form")!);
    await waitFor(() => expect(scriptsApi.run).toHaveBeenCalled());
    expect(vi.mocked(scriptsApi.run).mock.calls[0]![1]).toMatchObject({
      device_ids: [],
      group_ids: [],
      rings: [3],
    });
  });

  it("says so when ?run= names a script that is not in the library (NEW-7)", async () => {
    page("/scripts?run=nope");
    expect(
      await screen.findByText(/That script is not in the library/),
    ).toBeTruthy();
    expect(screen.queryByRole("form", { name: /Run / })).toBeNull();
  });
});

describe("Scripts: round-5 lows", () => {
  it("lists archived scripts on Show archived, each with Restore", async () => {
    vi.mocked(scriptsApi.library).mockImplementation(
      async (archived?: boolean) =>
        library(
          archived
            ? [
                script("s1", "Restart spooler", "change"),
                {
                  ...script("s9", "Old cleanup", "change"),
                  archived_at: "2026-11-20T00:00:00Z",
                },
              ]
            : [script("s1", "Restart spooler", "change")],
        ),
    );
    vi.mocked(scriptsApi.restore).mockResolvedValue(undefined as never);
    page();
    fireEvent.click(
      await screen.findByRole("button", { name: "Show archived" }),
    );
    const list = await screen.findByRole("region", {
      name: "Archived scripts",
    });
    expect(await within(list).findByText("Old cleanup")).toBeTruthy();
    expect(within(list).queryByText("Restart spooler")).toBeNull();
    fireEvent.click(within(list).getByRole("button", { name: /Restore/ }));
    await waitFor(() => expect(scriptsApi.restore).toHaveBeenCalledWith("s9"));
  });

  it("says a tier refusal once, in the findings, not again as an error", async () => {
    vi.mocked(scriptsApi.lint).mockResolvedValue({
      ok: false,
      error:
        'this script needs at least the high tier: line 1 of the script deletes files ("rm")',
      lint: {
        floor: "high",
        prohibited: [],
        raised: [
          {
            line: 1,
            part: "body",
            why: "deletes files",
            match: "rm",
            tier: "high",
          },
        ],
      } as never,
    });
    page();
    fireEvent.click(await screen.findByRole("button", { name: /New script/ }));
    fireEvent.click(await screen.findByRole("button", { name: /Check/ }));
    expect(await screen.findByText(/It cannot be saved as/)).toBeTruthy();
    expect(screen.queryByText(/needs at least the high tier/)).toBeNull();
    expect(
      screen.queryByText(/The lowest tier this can be saved under/),
    ).toBeNull();
  });

  it("opens the run form hand-off's refusal as one warning, not two", async () => {
    vi.mocked(scriptsApi.library).mockResolvedValue({
      ...library([script("s1", "Restart spooler", "change")]),
      capability: { name: "script.run", enabled: false, wired: true },
    });
    page("/scripts?device=d1");
    expect(
      await screen.findByText(
        /The run form did not open: Running scripts is switched off/,
      ),
    ).toBeTruthy();
    expect(screen.getAllByText(/Running scripts is switched off/)).toHaveLength(
      1,
    );
  });
});
