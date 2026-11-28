// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/integrations", async () => {
  const actual = await vi.importActual<typeof import("../lib/integrations")>(
    "../lib/integrations",
  );
  return {
    ...actual,
    integrationsApi: {
      ...actual.integrationsApi,
      playbooks: vi.fn(async () => []),
      playbookRuns: vi.fn(),
      updatePlaybook: vi.fn(),
      deletePlaybook: vi.fn(),
    },
  };
});

import { integrationsApi, type Playbook, type PlaybookRun } from "../lib/integrations";
import { relativeTime } from "../lib/format";
import { Playbooks } from "./Playbooks";

const m = vi.mocked(integrationsApi);

const session = {
  user_id: "u-1",
  tenant_id: "t-1",
  email: "admin@alpha.example",
  role: "admin",
  may_view_evidence: false,
};

const run = (id: string, started_at: string): PlaybookRun => ({
  id,
  playbook_id: "pb-1",
  playbook_name: "Tag and ticket",
  incident_id: `inc-${id}`,
  trigger: "opened",
  status: "ok",
  results: [],
  started_at,
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Playbooks", () => {
  it("lists the newest run first (the server lists newest first)", async () => {
    const newest = new Date(Date.now() - 5 * 60_000).toISOString();
    const oldest = new Date(Date.now() - 3 * 24 * 3600_000).toISOString();
    m.playbookRuns.mockResolvedValue([run("r-2", newest), run("r-1", oldest)]);
    const { container } = render(
      <MemoryRouter>
        <Playbooks session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await waitFor(() =>
      expect(container.querySelector("tbody tr td")?.textContent).toBe(
        relativeTime(newest),
      ),
    );
  });

  it("shows the Integrations band every tab shares: SIEM, lag, ticketing tool, playbooks on", async () => {
    m.playbookRuns.mockResolvedValue([]);
    render(
      <MemoryRouter>
        <Playbooks session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(await screen.findByText("SIEM connected")).toBeTruthy();
    expect(screen.getByText("delivery lag")).toBeTruthy();
    expect(screen.getByText("playbooks on")).toBeTruthy();
  });

  it("shows the server's message when runs cannot load", async () => {
    m.playbookRuns.mockRejectedValue(new Error("the database is not reachable"));
    render(
      <MemoryRouter>
        <Playbooks session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(
      await screen.findByText("the database is not reachable"),
    ).toBeTruthy();
  });

  it("replaces an earlier saved notice with what the delete did", async () => {
    const pb: Playbook = {
      id: "pb-1",
      name: "Tag and ticket",
      enabled: true,
      triggers: ["opened"],
      policy_ids: [],
      channels: [],
      steps: [],
      created_at: "2026-11-01T00:00:00Z",
      updated_at: "2026-11-01T00:00:00Z",
    };
    m.playbooks.mockResolvedValue([pb]);
    m.playbookRuns.mockResolvedValue([]);
    m.updatePlaybook.mockResolvedValue(pb);
    m.deletePlaybook.mockResolvedValue(undefined as never);
    render(
      <MemoryRouter>
        <Playbooks session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    // Saving an edit leaves a notice behind.
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    fireEvent.click(screen.getByRole("button", { name: "Save playbook" }));
    expect(await screen.findByText("Tag and ticket saved.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm delete" }));
    expect(await screen.findByText("Deleted Tag and ticket.")).toBeTruthy();
    expect(screen.queryByText(/saved\./)).toBeNull();
  });

  it("holds a playbook's switch while its save is in flight", async () => {
    const pb: Playbook = {
      id: "pb-1",
      name: "Tag and ticket",
      enabled: true,
      triggers: ["opened"],
      policy_ids: [],
      channels: [],
      steps: [],
      created_at: "2026-11-01T00:00:00Z",
      updated_at: "2026-11-01T00:00:00Z",
    };
    m.playbooks.mockResolvedValue([pb]);
    m.playbookRuns.mockResolvedValue([]);
    let finish: (v: Playbook) => void = () => {};
    m.updatePlaybook.mockImplementation(() => new Promise((r) => (finish = r)));
    render(
      <MemoryRouter>
        <Playbooks session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const sw = await screen.findByRole("switch", { name: "Tag and ticket on or off" });
    fireEvent.click(sw);
    await waitFor(() => expect((sw as HTMLButtonElement).disabled).toBe(true));
    fireEvent.click(sw);
    expect(m.updatePlaybook).toHaveBeenCalledTimes(1);
    finish(pb);
    await waitFor(() => expect((sw as HTMLButtonElement).disabled).toBe(false));
  });
});
