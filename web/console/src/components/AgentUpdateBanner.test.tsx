// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/agentUpdate", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/agentUpdate")>(
      "../lib/agentUpdate",
    );
  return {
    ...actual,
    agentUpdateApi: {
      status: vi.fn(),
      start: vi.fn(),
      promote: vi.fn(),
      promoteAll: vi.fn(),
      halt: vi.fn(),
      rollback: vi.fn(),
    },
  };
});

vi.mock("../lib/patchLive", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/patchLive")>(
      "../lib/patchLive",
    );
  return {
    ...actual,
    patchLiveApi: {
      compliance: vi.fn(),
    },
  };
});

import { agentUpdateApi, type AgentUpdateStatus } from "../lib/agentUpdate";
import { patchLiveApi, type PatchCompliance } from "../lib/patchLive";
import { PlanContext } from "./PlanNotice";
import type { AccountState } from "../lib/api";
import { AgentUpdateBanner } from "./AgentUpdateBanner";

const m = vi.mocked(agentUpdateApi);
const patchCompliance = vi.mocked(patchLiveApi.compliance);

const agent = (over: Partial<AgentUpdateStatus> = {}): AgentUpdateStatus =>
  ({
    configured: true,
    releases: [{ version: "1.2.0", platforms: [] }],
    general_version: "1.1.0",
    recent: [],
    rings: [],
    states: [],
    ...over,
  }) as AgentUpdateStatus;

const compliance = (over: Partial<PatchCompliance> = {}): PatchCompliance =>
  ({
    percent: 75,
    compliant: 3,
    total: 4,
    missing: 1,
    unknown: 0,
    not_reporting: 0,
    excepted: 0,
    approved_packages: 2,
    kev_outstanding: 0,
    reboot_pending: 0,
    freshness_hours: 24,
    computed_at: "",
    ...over,
  }) as PatchCompliance;

// A Patcher account, the same shape the dashboard's patch posture gate uses.
const patcherAccount = {
  products: { patcher: { core: true } },
} as unknown as AccountState;

function renderBanner(account?: AccountState) {
  return render(
    <PlanContext.Provider value={{ account, isOwner: true }}>
      <MemoryRouter>
        <AgentUpdateBanner onUnauthenticated={() => {}} />
      </MemoryRouter>
    </PlanContext.Provider>,
  );
}

afterEach(() => {
  cleanup();
  localStorage.clear();
  m.status.mockReset();
  patchCompliance.mockReset();
});

describe("AgentUpdateBanner", () => {
  it("asks for the agent update the fleet is not yet offered, and says nothing else", async () => {
    m.status.mockResolvedValue(agent());
    const { container } = renderBanner();
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain(
        "A new version of the DSS ONE agent is available (1.2.0)",
      ),
    );
    expect(
      screen
        .getByRole("link", { name: "Update the agents" })
        .getAttribute("href"),
    ).toBe("/rollout#agent-version");
    expect(
      screen.queryByRole("link", { name: "Deploy the patches" }),
    ).toBeNull();
    void container;
  });

  it("asks for the waiting patches when a Patcher tenant is behind", async () => {
    m.status.mockResolvedValue(agent({ configured: false }));
    patchCompliance.mockResolvedValue(compliance());
    renderBanner(patcherAccount);
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain(
        "1 of 4 devices are missing at least one approved patch",
      ),
    );
    expect(
      screen
        .getByRole("link", { name: "Deploy the patches" })
        .getAttribute("href"),
    ).toBe("/patches/needed");
  });

  it("says nothing when the fleet is current and the patches are deployed", async () => {
    m.status.mockResolvedValue(
      agent({
        general_version: "1.2.0",
        rings: [
          {
            ring: 4,
            name: "general",
            devices: 4,
            target: "1.2.0",
            versions: [],
          },
        ],
      }),
    );
    patchCompliance.mockResolvedValue(
      compliance({ missing: 0, percent: 100, compliant: 4 }),
    );
    const { container } = renderBanner(patcherAccount);
    await new Promise((r) => setTimeout(r, 20));
    expect(container.innerHTML).toBe("");
  });

  it("does not ask a non-Patcher tenant for patches", async () => {
    m.status.mockResolvedValue(agent({ configured: false }));
    const { container } = renderBanner(undefined);
    await new Promise((r) => setTimeout(r, 20));
    expect(container.innerHTML).toBe("");
    expect(patchCompliance).not.toHaveBeenCalled();
  });

  it("dismisses for the day, and comes back the moment a newer release lands", async () => {
    m.status.mockResolvedValue(agent());
    const { container } = renderBanner();
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Dismiss for today" }),
      ).toBeTruthy(),
    );
    fireEvent.click(screen.getByRole("button", { name: "Dismiss for today" }));
    expect(container.innerHTML).toBe("");
    // The same facts: the dismissal holds for the day.
    m.status.mockResolvedValue(agent());
    renderBanner();
    await new Promise((r) => setTimeout(r, 20));
    expect(document.querySelector(".account-banner")).toBeNull();
    // A newer release: the prompt comes back the same day.
    m.status.mockResolvedValue(
      agent({ releases: [{ version: "1.3.0", platforms: [] }] }),
    );
    renderBanner();
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("(1.3.0)"),
    );
  });
});
