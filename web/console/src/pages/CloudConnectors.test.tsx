// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  connectorsApi,
  type Connector,
  type ConnectorFinding,
} from "../lib/connectors";
import { CloudConnectors } from "./CloudConnectors";

Element.prototype.scrollIntoView = vi.fn();

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const base: Connector = {
  id: "c1",
  kind: "m365",
  name: "Microsoft 365",
  config: { directory_id: "d", client_id: "c" },
  enabled: true,
  remediate: false,
  interval_minutes: 360,
  stale_days: 365,
  next_run_at: "2026-12-09T00:00:00Z",
  health: "ok",
  last_sync_at: "2026-12-09T00:00:00Z",
  consecutive_failures: 0,
  items_seen: 10,
  items_inspected: 4,
  item_errors: 0,
  created_at: "2026-12-01T00:00:00Z",
  findings: 1,
};

const finding: ConnectorFinding = {
  id: "f1",
  connector_id: "c1",
  connector_name: "Microsoft 365",
  kind: "m365",
  item_ref: "d/i",
  path: "OneDrive asha@alpha.example/payroll.csv",
  size_bytes: 100,
  label: "RESTRICTED",
  matches: { credit_card: 3 },
  owner: "asha@alpha.example",
  exposure: "public",
  sharing: [{ kind: "link", scope: "public", who: "anyone with the link" }],
  stale: true,
  duplicates: 2,
  first_seen: "2026-12-01T00:00:00Z",
  last_seen: "2026-12-09T00:00:00Z",
};

function mockApi(connector: Connector) {
  vi.spyOn(connectorsApi, "list").mockResolvedValue({
    connectors: [connector],
    note: "",
  });
  vi.spyOn(connectorsApi, "findings").mockResolvedValue({
    findings: [finding],
  });
}

describe("CloudConnectors", () => {
  it("labels cloud control as after the fact and shows findings with their exposure", async () => {
    mockApi(base);
    render(<CloudConnectors canEdit onUnauthenticated={vi.fn()} />);
    expect(
      screen.getByText(/Cloud control is after the fact, not inline/),
    ).toBeTruthy();
    expect(await screen.findByText(finding.path)).toBeTruthy();
    expect(screen.getByText("Public")).toBeTruthy();
    fireEvent.keyDown(screen.getByLabelText("Exposure"), { key: "ArrowDown" });
    expect(screen.getByRole("option", { name: "Public" })).toBeTruthy();
    fireEvent.keyDown(screen.getByRole("option", { name: "Public" }), {
      key: "Escape",
    });
    expect(screen.getByText(/stale/)).toBeTruthy();
    expect(screen.getByText(/same content in 2 other places/)).toBeTruthy();
    expect(screen.getByText("Monitor only")).toBeTruthy();
  });

  it("adds a connector monitor-only and does not keep the credential", async () => {
    mockApi(base);
    const create = vi.spyOn(connectorsApi, "create").mockResolvedValue(base);
    render(<CloudConnectors canEdit onUnauthenticated={vi.fn()} />);
    await screen.findByText(finding.path);
    fireEvent.keyDown(screen.getByLabelText("Connector kind"), {
      key: "ArrowDown",
    });
    fireEvent.click(
      screen.getByRole("option", { name: "PostgreSQL database" }),
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "CRM" },
    });
    fireEvent.change(screen.getByLabelText("Host"), {
      target: { value: "db.internal" },
    });
    fireEvent.change(screen.getByLabelText("Database"), {
      target: { value: "crm" },
    });
    fireEvent.change(screen.getByLabelText("Username"), {
      target: { value: "dss_ro" },
    });
    fireEvent.change(screen.getByLabelText(/Tables to sample/), {
      target: { value: "public.customers, sales.leads" },
    });
    const secret = screen.getByLabelText("Credential") as HTMLInputElement;
    expect(secret.type).toBe("password");
    fireEvent.change(secret, { target: { value: "s3cret" } });
    fireEvent.click(screen.getByRole("button", { name: "Add connector" }));
    await waitFor(() =>
      expect(create).toHaveBeenCalledWith({
        kind: "postgres",
        name: "CRM",
        config: {
          host: "db.internal",
          database: "crm",
          username: "dss_ro",
          tables: ["public.customers", "sales.leads"],
        },
        secret: "s3cret",
        remediate: false,
        interval_minutes: 360,
      }),
    );
    expect(await screen.findByText(/added in monitor-only mode/)).toBeTruthy();
    expect(
      (screen.getByLabelText("Credential") as HTMLInputElement).value,
    ).toBe("");
  });

  it("keeps remediation unavailable while monitor-only", async () => {
    mockApi(base);
    const remediate = vi.spyOn(connectorsApi, "remediate");
    render(<CloudConnectors canEdit onUnauthenticated={vi.fn()} />);
    await screen.findByText(finding.path);
    const btn = await screen.findByRole("button", {
      name: "Remove public link",
    });
    expect((btn as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/turn remediation on to act/)).toBeTruthy();
    expect(remediate).not.toHaveBeenCalled();
  });

  it("acts on a finding only after confirmation", async () => {
    mockApi({ ...base, remediate: true });
    const remediate = vi.spyOn(connectorsApi, "remediate").mockResolvedValue({
      id: "a1",
      connector_id: "c1",
      path: finding.path,
      action: "remove_public_link",
      status: "done",
      detail: "removed 1 public grant(s)",
      origin: "console",
      created_at: "2026-12-09T00:00:00Z",
    });
    render(<CloudConnectors canEdit onUnauthenticated={vi.fn()} />);
    const btn = await screen.findByRole("button", {
      name: "Remove public link",
    });
    await waitFor(() =>
      expect((btn as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.click(btn);
    expect(
      await screen.findByText(/People who use the link afterwards are refused/),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(remediate).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Remove public link" }));
    const dialogButtons = await screen.findAllByRole("button", {
      name: "Remove public link",
    });
    fireEvent.click(dialogButtons[dialogButtons.length - 1]!);
    await waitFor(() =>
      expect(remediate).toHaveBeenCalledWith("f1", "remove_public_link"),
    );
    expect(await screen.findByText(/Remove public link: done/)).toBeTruthy();
  });

  it("turns remediation on only after confirmation", async () => {
    mockApi(base);
    const update = vi
      .spyOn(connectorsApi, "update")
      .mockResolvedValue({ ...base, remediate: true });
    render(<CloudConnectors canEdit onUnauthenticated={vi.fn()} />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Turn remediation on" }),
    );
    expect(await screen.findByText(/Every change is audited/)).toBeTruthy();
    const buttons = screen.getAllByRole("button", {
      name: "Turn remediation on",
    });
    fireEvent.click(buttons[buttons.length - 1]!);
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith(
        "c1",
        expect.objectContaining({ remediate: true }),
      ),
    );
    // The edit sends no credential: the stored one is kept.
    expect(update.mock.calls[0]![1].secret).toBeUndefined();
  });

  it("shows findings but no management to other roles", async () => {
    const list = vi.spyOn(connectorsApi, "list");
    vi.spyOn(connectorsApi, "findings").mockResolvedValue({
      findings: [finding],
    });
    render(<CloudConnectors canEdit={false} onUnauthenticated={vi.fn()} />);
    expect(await screen.findByText(finding.path)).toBeTruthy();
    expect(list).not.toHaveBeenCalled();
    expect(screen.queryByRole("form", { name: "Add a connector" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Remove public link" }),
    ).toBeNull();
    expect(screen.getByText(/after the fact/)).toBeTruthy();
  });
});
