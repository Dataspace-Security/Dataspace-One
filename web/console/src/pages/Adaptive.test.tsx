// @vitest-environment jsdom
// The watch picker offers only what the server accepts: a watch tightens an
// enforcing policy, and the server refuses one still in Simulate or Notify.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      policies: vi.fn(),
      policyEvidence: vi.fn(),
      deviceGroups: vi.fn(),
    },
  };
});
vi.mock("../lib/adaptive", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/adaptive")>("../lib/adaptive");
  return {
    ...actual,
    adaptiveApi: {
      ...actual.adaptiveApi,
      settings: vi.fn(),
      watches: vi.fn(),
      escalations: vi.fn(),
      createWatch: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import { adaptiveApi } from "../lib/adaptive";
import { Adaptive } from "./Adaptive";

const session = {
  user_id: "u",
  tenant_id: "t",
  email: "admin@example.com",
  role: "admin",
  may_view_evidence: true,
};

function policy(id: string, name: string) {
  return {
    ID: id,
    TenantID: "t",
    Name: name,
    Enabled: true,
    Severity: "high",
    EvalOrder: 100,
    CurrentVersion: 1,
  };
}

function evidence(id: string, stage: "simulate" | "notify" | "enforce") {
  return {
    policy_id: id,
    stage,
    matched: 0,
    devices: 0,
    users: 0,
    overrides: 0,
    declined: 0,
    incidents: 0,
  };
}

beforeEach(() => {
  vi.mocked(adaptiveApi.settings).mockResolvedValue({
    watchlist_enabled: true,
    strict_repeat_enabled: false,
    strict_repeat_threshold: 3,
    can_configure: false,
    can_manage: true,
  });
  vi.mocked(adaptiveApi.watches).mockResolvedValue([]);
  vi.mocked(adaptiveApi.escalations).mockResolvedValue([]);
  vi.mocked(api.deviceGroups).mockResolvedValue([
    { ID: "g1", Name: "Finance laptops" } as never,
  ]);
  vi.mocked(api.policies).mockResolvedValue([
    policy("p1", "Aadhaar to USB"),
    policy("p2", "PAN in prompts"),
    policy("p3", "Payroll by email"),
  ]);
  vi.mocked(api.policyEvidence).mockResolvedValue([
    evidence("p1", "enforce"),
    evidence("p2", "simulate"),
    evidence("p3", "notify"),
  ]);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const page = () =>
  render(
    <MemoryRouter>
      <Adaptive session={session} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

describe("the watch picker", () => {
  it("marks policies still in Simulate or Notify unavailable, with the reason", async () => {
    page();
    const enforcing = (await screen.findByLabelText(
      "While watched, Aadhaar to USB",
    )) as HTMLSelectElement;
    await waitFor(() =>
      expect(
        (
          screen.getByLabelText(
            "While watched, PAN in prompts",
          ) as HTMLSelectElement
        ).disabled,
      ).toBe(true),
    );
    expect(enforcing.disabled).toBe(false);
    expect(
      (
        screen.getByLabelText(
          "While watched, Payroll by email",
        ) as HTMLSelectElement
      ).disabled,
    ).toBe(true);
    expect(
      screen.getByText(
        "Still in Simulate: a watch only tightens enforcing policies.",
      ),
    ).toBeTruthy();
    expect(
      screen.getByText(
        "Still in Notify: a watch only tightens enforcing policies.",
      ),
    ).toBeTruthy();
  });

  it("still offers every enabled policy when the stages can't be read", async () => {
    vi.mocked(api.policyEvidence).mockRejectedValue(new Error("no"));
    page();
    const sim = (await screen.findByLabelText(
      "While watched, PAN in prompts",
    )) as HTMLSelectElement;
    expect(sim.disabled).toBe(false);
  });

  it("sends only the enforcing policy's rule", async () => {
    vi.mocked(adaptiveApi.createWatch).mockResolvedValue({
      refresh: {},
    } as never);
    page();
    await waitFor(() =>
      expect(
        (
          screen.getByLabelText(
            "While watched, PAN in prompts",
          ) as HTMLSelectElement
        ).disabled,
      ).toBe(true),
    );
    fireEvent.keyDown(screen.getByLabelText("Device group"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Finance laptops" }));
    fireEvent.keyDown(
      screen.getByLabelText("While watched, Aadhaar to USB"),
      { key: "ArrowDown" },
    );
    fireEvent.click(
      screen.getByRole("option", { name: /Block/i }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Start watch" }));
    await waitFor(() => expect(adaptiveApi.createWatch).toHaveBeenCalled());
    const draft = vi.mocked(adaptiveApi.createWatch).mock.calls[0]![0];
    expect(Object.entries(draft.rules).filter(([, v]) => v)).toEqual([
      ["p1", "block"],
    ]);
  });
});
