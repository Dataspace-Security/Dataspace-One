// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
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
    },
  };
});

import { integrationsApi, type PlaybookRun } from "../lib/integrations";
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
  it("reports the newest run as the last run (the server lists newest first)", async () => {
    const newest = new Date(Date.now() - 5 * 60_000).toISOString();
    const oldest = new Date(Date.now() - 3 * 24 * 3600_000).toISOString();
    m.playbookRuns.mockResolvedValue([run("r-2", newest), run("r-1", oldest)]);
    render(
      <MemoryRouter>
        <Playbooks session={session} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await waitFor(() =>
      expect(screen.getByLabelText("last run").textContent).toBe(
        relativeTime(newest),
      ),
    );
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
});
