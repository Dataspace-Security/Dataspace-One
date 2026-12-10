// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/workflows", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/workflows")>(
      "../lib/workflows",
    );
  return {
    ...actual,
    workflowsApi: {
      catalogue: vi.fn(),
      list: vi.fn(),
      runs: vi.fn(),
      create: vi.fn(),
      newVersion: vi.fn(),
      setEnabled: vi.fn(),
      dryRun: vi.fn(),
      runNow: vi.fn(),
      remove: vi.fn(),
    },
  };
});

import {
  workflowsApi,
  type Catalogue,
  type RunDetail,
  type Workflow,
} from "../lib/workflows";
import { Workflows } from "./Workflows";
import { RunView } from "./WorkflowRun";

const m = vi.mocked(workflowsApi);

const session = {
  user_id: "u-1",
  tenant_id: "t-1",
  email: "admin@alpha.example",
  role: "admin",
  may_view_evidence: false,
};

const catalogue: Catalogue = {
  triggers: [
    {
      name: "incident_created",
      label: "An incident is created (or reopened)",
      fields: [
        { name: "severity", type: "string", label: "Severity" },
        { name: "risk_score", type: "number", label: "Risk score" },
        { name: "device_id", type: "uuid", label: "Device" },
      ],
    },
    {
      name: "schedule",
      label: "On a schedule",
      fields: [{ name: "slot", type: "string", label: "Slot" }],
    },
  ],
  operators: {
    string: ["eq", "neq", "in", "contains", "exists"],
    number: ["eq", "neq", "in", "gte", "lte", "exists"],
    uuid: ["eq", "neq", "in", "exists"],
    bool: ["eq", "neq", "exists"],
    list: ["contains", "exists"],
  },
  actions: [
    {
      type: "tag",
      label: "Tag the incident",
      risk: "R2",
      risk_note: "Adds a label.",
      target: "incident",
      default_max_targets: 1,
      params: [{ name: "tag", type: "string", label: "Tag", required: true }],
    },
    {
      type: "isolate_device",
      label: "Isolate a device",
      risk: "R4",
      risk_note: "Takes a device off the network.",
      target: "device",
      default_max_targets: 1,
      params: [
        {
          name: "device_source",
          type: "enum",
          label: "Which devices",
          required: true,
          enum: ["trigger", "list"],
        },
        {
          name: "duration_hours",
          type: "int",
          label: "Hours",
          required: true,
          min: 1,
          max: 168,
        },
        { name: "reason", type: "text", label: "Reason", required: true },
      ],
    },
  ],
  risk_levels: [],
  script_tier_risk: { read_only: "R2", change: "R3", high: "R4" },
  approvals_enabled: false,
};

const saved: Workflow = {
  id: "wf-1",
  name: "Contain exfiltration",
  description: "",
  enabled: true,
  current_version: 2,
  trigger: "incident_created",
  created_at: "2026-12-01T10:00:00Z",
  updated_at: "2026-12-01T10:00:00Z",
  current: {
    workflow_id: "wf-1",
    version: 2,
    trigger: "incident_created",
    author_email: "owner@alpha.example",
    note: "",
    created_at: "2026-12-01T10:00:00Z",
    definition: {
      trigger: { type: "incident_created" },
      conditions: {
        match: "all",
        rules: [{ field: "risk_score", op: "gte", value: 80 }],
      },
      actions: [
        { type: "tag", params: { tag: "exfil" }, risk: "R2", max_targets: 1 },
        {
          type: "isolate_device",
          params: {
            device_source: "trigger",
            duration_hours: 4,
            reason: "contain it",
          },
          risk: "R4",
          max_targets: 1,
          recovery_plan: "Release from Devices.",
        },
      ],
      stop: { max_failures: 5, max_failure_ratio: 0 },
    },
  },
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function renderPage() {
  return render(
    <MemoryRouter>
      <Workflows session={session} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

describe("Workflows", () => {
  it("lists workflows with a risk badge per action, and says R3/R4 are refused with no approval engine", async () => {
    m.catalogue.mockResolvedValue(catalogue);
    m.list.mockResolvedValue([saved]);
    m.runs.mockResolvedValue([]);
    renderPage();
    const list = await screen.findByRole("region", { name: "Workflows" });
    expect(within(list).getByText("Contain exfiltration")).toBeTruthy();
    expect(
      within(list)
        .getAllByTestId("risk-badge")
        .map((b) => b.textContent),
    ).toEqual(["R2", "R4"]);
    // Each badge names its action, not only its risk level.
    expect(within(list).getByText("Tag the incident")).toBeTruthy();
    expect(within(list).getByText("Isolate a device")).toBeTruthy();
    expect(
      screen.getByText(/No approval engine is connected yet/),
    ).toBeTruthy();
  });

  it("deletes a workflow only on the confirming second click", async () => {
    m.catalogue.mockResolvedValue(catalogue);
    m.list.mockResolvedValue([saved]);
    m.runs.mockResolvedValue([]);
    m.remove.mockResolvedValue(undefined);
    renderPage();
    const list = await screen.findByRole("region", { name: "Workflows" });
    fireEvent.click(within(list).getByRole("button", { name: "Delete" }));
    expect(m.remove).not.toHaveBeenCalled();
    m.list.mockResolvedValue([]);
    fireEvent.click(
      within(list).getByRole("button", { name: "Confirm delete" }),
    );
    await waitFor(() => expect(m.remove).toHaveBeenCalledWith(saved.id));
    expect(await screen.findByText("No workflows yet.")).toBeTruthy();
  });

  it("says why a delete was refused", async () => {
    m.catalogue.mockResolvedValue(catalogue);
    m.list.mockResolvedValue([saved]);
    m.runs.mockResolvedValue([]);
    m.remove.mockRejectedValue(
      new Error("this workflow has a run in progress"),
    );
    renderPage();
    const list = await screen.findByRole("region", { name: "Workflows" });
    fireEvent.click(within(list).getByRole("button", { name: "Delete" }));
    fireEvent.click(
      within(list).getByRole("button", { name: "Confirm delete" }),
    );
    expect(await screen.findByText(/has a run in progress/)).toBeTruthy();
  });

  it("builds trigger, conditions and actions, and asks for a recovery plan before saving an R4 action", async () => {
    m.catalogue.mockResolvedValue(catalogue);
    m.list.mockResolvedValue([]);
    m.runs.mockResolvedValue([]);
    m.create.mockResolvedValue({ ...saved, current_version: 1 });
    renderPage();
    fireEvent.click(
      await screen.findByRole("button", { name: /New workflow/ }),
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "Contain" },
    });

    fireEvent.click(screen.getByRole("button", { name: "Add condition" }));
    fireEvent.keyDown(screen.getByLabelText("Condition 1 field"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Risk score" }));
    fireEvent.keyDown(screen.getByLabelText("Condition 1 operator"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "gte" }));
    fireEvent.change(screen.getByLabelText("Condition 1 value"), {
      target: { value: "80" },
    });

    fireEvent.keyDown(screen.getByLabelText("Add action"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: /Isolate a device/ }));
    const action = screen.getByTestId("action");
    expect(within(action).getByTestId("risk-badge").textContent).toBe("R4");
    fireEvent.change(within(action).getByLabelText("Hours"), {
      target: { value: "4" },
    });
    fireEvent.change(within(action).getByLabelText("Reason"), {
      target: { value: "contain an exfiltration" },
    });

    const save = screen.getByRole("button", {
      name: "Save",
    }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    expect(within(action).getByText(/needs a recovery plan/)).toBeTruthy();
    fireEvent.change(within(action).getByLabelText(/Recovery plan/), {
      target: { value: "Release it from Devices; the SOC lead owns it." },
    });
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    await waitFor(() => expect(m.create).toHaveBeenCalled());
    const body = m.create.mock.calls[0]![0];
    expect(body.name).toBe("Contain");
    expect(body.definition.conditions.rules).toEqual([
      { field: "risk_score", op: "gte", value: 80 },
    ]);
    expect(body.definition.actions[0]).toMatchObject({
      type: "isolate_device",
      params: {
        device_source: "trigger",
        duration_hours: 4,
        reason: "contain an exfiltration",
      },
      recovery_plan: "Release it from Devices; the SOC lead owns it.",
    });
  });

  it("dry-runs a saved workflow and shows each action's targets and gate", async () => {
    m.catalogue.mockResolvedValue(catalogue);
    m.list.mockResolvedValue([saved]);
    m.runs.mockResolvedValue([]);
    m.dryRun.mockResolvedValue({
      workflow_id: "wf-1",
      version: 2,
      trigger: "incident_created",
      conditions_hold: true,
      steps: [
        {
          index: 0,
          action: "tag",
          label: "Tag the incident",
          risk: "R2",
          gate: "run",
          gate_reason: "R2 (low impact) runs without approval",
          target_count: 1,
          max_targets: 1,
          hard_cap: 200,
          within_bound: true,
          would: [{ id: "i-1", label: "tag incident 1234 exfil" }],
        },
        {
          index: 1,
          action: "isolate_device",
          label: "Isolate a device",
          risk: "R4",
          gate: "refuse",
          gate_reason:
            "R4 always needs an approval, and no approval engine is connected; refused (fail closed)",
          target_count: 1,
          max_targets: 1,
          hard_cap: 10,
          within_bound: true,
          would: [{ id: "d-1", label: "isolate fin-laptop-07 for 4 hours" }],
        },
      ],
    });
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    fireEvent.change(screen.getByLabelText(/Sample event fields/), {
      target: { value: '{"risk_score": 90, "device_id": "d-1"}' },
    });
    fireEvent.click(screen.getByRole("button", { name: "Dry run" }));
    await waitFor(() =>
      expect(screen.getAllByTestId("preview-step")).toHaveLength(2),
    );
    expect(m.dryRun).toHaveBeenCalledWith("wf-1", {
      risk_score: 90,
      device_id: "d-1",
    });
    const [tag, iso] = screen.getAllByTestId("preview-step");
    expect(within(tag!).getByText("Would run")).toBeTruthy();
    expect(within(iso!).getByText("Would be refused")).toBeTruthy();
    expect(
      within(iso!).getByText("isolate fin-laptop-07 for 4 hours"),
    ).toBeTruthy();
  });

  it("lists runs newest first, each opening its detail", async () => {
    m.catalogue.mockResolvedValue(catalogue);
    m.list.mockResolvedValue([saved]);
    m.runs.mockResolvedValue([
      {
        id: "run-2",
        workflow_id: "wf-1",
        workflow_name: "Contain exfiltration",
        version: 2,
        trigger: "incident_created",
        triggered_by_email: "",
        status: "refused",
        attempted: 1,
        failures: 0,
        stop_reason: "",
        created_at: new Date().toISOString(),
      },
    ]);
    renderPage();
    const runs = await screen.findByRole("region", { name: "Runs" });
    await waitFor(() => expect(within(runs).getByText("refused")).toBeTruthy());
    expect(within(runs).getByRole("link").getAttribute("href")).toBe(
      "/workflows/runs/run-2",
    );
  });
});

describe("a workflow run", () => {
  it("shows each step's gate and outcome, each target's verification, and the log", () => {
    const detail: RunDetail = {
      run: {
        id: "run-1",
        workflow_id: "wf-1",
        workflow_name: "Contain exfiltration",
        version: 2,
        trigger: "incident_created",
        triggered_by_email: "",
        status: "partial",
        attempted: 2,
        failures: 1,
        stop_reason: "",
        created_at: "2026-12-01T10:00:00Z",
      },
      steps: [
        {
          index: 0,
          action: "collect_diagnostics",
          risk: "R0",
          status: "partial",
          gate: "run",
          gate_reason: "R0 (read) runs without approval",
          targets: 2,
          succeeded: 1,
          failed: 1,
          skipped: 0,
        },
      ],
      targets: [
        {
          step_index: 0,
          target: "d-1",
          target_label: "fin-laptop-07",
          status: "succeeded",
          detail: "agent 3.2",
          verified: true,
        },
        {
          step_index: 0,
          target: "d-2",
          target_label: "fin-laptop-08",
          status: "failed",
          detail:
            "verification failed: the device record could not be read back",
          verified: false,
        },
      ],
      logs: [
        {
          level: "info",
          message: "queued by the incident_created trigger (version 2)",
          at: "2026-12-01T10:00:00Z",
        },
      ],
    };
    render(
      <MemoryRouter>
        <RunView detail={detail} />
      </MemoryRouter>,
    );
    expect(screen.getAllByText("partial")).toHaveLength(2); // the run and its one step
    expect(within(screen.getByTestId("run-step")).getByText("R0")).toBeTruthy();
    expect(screen.getByText("verified")).toBeTruthy();
    expect(screen.getByText("not verified")).toBeTruthy();
    expect(screen.getByText(/verification failed/)).toBeTruthy();
    expect(
      screen.getByText(/queued by the incident_created trigger/),
    ).toBeTruthy();
  });
});
