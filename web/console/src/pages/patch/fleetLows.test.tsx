// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

/*
 * Round-5 lows on the Patches page: the ring sizes and the names under them
 * agree (devices not seen for 60 days are left out of both, and counted), and
 * a compensating control picks devices by name instead of pasted ids.
 */
const answers: Record<string, unknown> = {};
const sent: { path: string; body?: unknown }[] = [];
vi.mock("../../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../../lib/api")>("../../lib/api");
  const api = new Proxy(
    {},
    {
      get: (_t, name: string) => () =>
        name in answers
          ? Promise.resolve(answers[name])
          : new Promise(() => {}),
    },
  );
  return {
    ...actual,
    api,
    request: (path: string, init?: { body?: string }) => {
      sent.push({ path, body: init?.body ? JSON.parse(init.body) : undefined });
      if (path.startsWith("/api/v1/patch/controls") && !init?.body)
        return Promise.resolve({
          controls: [],
          kinds: { isolated_network: "Isolated network" },
        });
      return Promise.resolve({});
    },
  };
});

import { RingsAndWindowsCard } from "./fleet-p7";
import { ControlsPanel } from "./Controls";

const dev = (ID: string, Hostname: string, RolloutRing: number) => ({
  ID,
  Hostname,
  RolloutRing,
  OS: "windows",
  RetiredAt: null,
});

beforeEach(() => {
  for (const k of Object.keys(answers)) delete answers[k];
  sent.length = 0;
});
afterEach(cleanup);

describe("Rings and windows", () => {
  it("leaves devices not seen for 60 days out of the names, as the size does, and says how many", async () => {
    answers.rolloutStatus = {
      rings: [{ ring: 4, name: "general", devices: 1, pinned: 0 }],
    };
    answers.rolloutWindow = null;
    answers.devices = [
      dev("a", "ACME-MUM-001", 4),
      dev("b", "ACME-BLR-011", 4),
    ];
    answers.quarantinedDevices = [{ ID: "b" }];
    render(
      <TooltipProvider>
        <MemoryRouter>
          <RingsAndWindowsCard canEdit={false} onUnauthenticated={() => {}} />
        </MemoryRouter>
      </TooltipProvider>,
    );
    const card = await screen.findByRole("region", {
      name: "Rings and windows",
    });
    await vi.waitFor(() =>
      expect(
        within(card).getByText(/1 not seen in 60 days not counted/),
      ).toBeTruthy(),
    );
    expect(within(card).getByText(/ACME-MUM-001/)).toBeTruthy();
    expect(within(card).queryByText(/ACME-BLR-011/)).toBeNull();
  });
});

describe("Compensating control form", () => {
  it("picks devices by name and sends their ids", async () => {
    answers.devices = [
      dev("d-1", "ACME-MUM-004", 2),
      dev("d-2", "ACME-MUM-007", 2),
    ];
    render(
      <TooltipProvider>
        <MemoryRouter>
          <ControlsPanel isAdmin updates={[]} onChanged={() => {}} />
        </MemoryRouter>
      </TooltipProvider>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Record a control" }),
    );
    expect(screen.queryByText(/Device ids/)).toBeNull();
    fireEvent.change(screen.getByLabelText("CVE"), {
      target: { value: "CVE-2026-1" },
    });
    fireEvent.change(screen.getByLabelText("Owner"), {
      target: { value: "IT" },
    });
    const list = await screen.findByRole("group", { name: "Devices" });
    fireEvent.click(within(list).getByLabelText("ACME-MUM-007"));
    expect(
      screen.getByRole("button", { name: "Remove ACME-MUM-007" }),
    ).toBeTruthy();
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Record control" }));
    });
    const post = sent.find(
      (s) => s.body && s.path.startsWith("/api/v1/patch/controls"),
    );
    expect((post!.body as { endpoint_ids: string[] }).endpoint_ids).toEqual([
      "d-2",
    ]);
  });
});
