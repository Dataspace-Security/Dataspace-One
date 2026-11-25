// @vitest-environment jsdom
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
    // deviceControlApi.rules and .reorder go through request.
    request: vi.fn(),
    api: { deviceGroups: vi.fn(), setPolicyStage: vi.fn() },
    policyApi: { create: vi.fn(), setEnabled: vi.fn(), update: vi.fn() },
  };
});

import { api, policyApi, request } from "../lib/api";
import { DeviceControl } from "./DeviceControl";

const m = {
  request: request as unknown as ReturnType<typeof vi.fn>,
  deviceGroups: api.deviceGroups as unknown as ReturnType<typeof vi.fn>,
  setPolicyStage: api.setPolicyStage as unknown as ReturnType<typeof vi.fn>,
  create: policyApi.create as unknown as ReturnType<typeof vi.fn>,
  setEnabled: policyApi.setEnabled as unknown as ReturnType<typeof vi.fn>,
};

const session = {
  user_id: "u",
  tenant_id: "t",
  email: "admin@acme.in",
  role: "admin",
  may_view_evidence: false,
};

const blockAll = {
  policy_id: "block-1",
  name: "Block all USB storage",
  enabled: true,
  stage: "enforce",
  eval_order: 1000,
  version: 1,
  rule: { match: { kind: "any_removable" }, action: "block" },
  updated_at: "",
};

const GROUP = "11111111-1111-4111-8111-111111111111";

beforeEach(() => {
  m.request.mockImplementation((path: string) =>
    path === "/api/v1/device-control/rules"
      ? Promise.resolve({ rules: [blockAll] })
      : Promise.resolve({ policy_ids: [] }),
  );
  m.deviceGroups.mockResolvedValue([
    { ID: GROUP, TenantID: "t", Name: "Finance", CreatedAt: "" },
  ]);
  m.create.mockResolvedValue({ ID: "new-1" });
  m.setPolicyStage.mockResolvedValue({ stage: "enforce", previous: "enforce" });
  m.setEnabled.mockResolvedValue({});
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function open(query: string) {
  render(
    <MemoryRouter initialEntries={[`/device-control?${query}`]}>
      <DeviceControl session={session} />
    </MemoryRouter>,
  );
}

const select = (label: string) =>
  screen.getByLabelText(label) as HTMLSelectElement;

describe("Allow this USB device, opened from an event", () => {
  it("defaults to the computer's group and the deciding rule's stage", async () => {
    open(`allow_serial=S1&vid=0781&pid=5583&group=${GROUP}&policy=block-1`);
    await screen.findByText("New device rule");
    expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe(
      "Allow USB device S1 (0781:5583)",
    );
    expect(select("Applies to").value).toBe(GROUP);
    expect(
      screen.getByText("Set to the group of the computer in the event."),
    ).toBeTruthy();
    expect(select("Stage").value).toBe("enforce");
    expect(
      screen.getByText(
        'The stage of "Block all USB storage", the device rule that decided the event.',
      ),
    ).toBeTruthy();
    expect(screen.getByRole("note").textContent).toBe(
      "Takes effect after the next publish.",
    );
  });

  it("falls back to all devices and Simulate, and says so", async () => {
    open("allow_serial=S1&group=22222222-2222-4222-8222-222222222222");
    await screen.findByText("New device rule");
    expect(select("Applies to").value).toBe("");
    expect(
      screen.getByText(
        "All devices: the computer in the event is in no device group.",
      ),
    ).toBeTruthy();
    expect(select("Stage").value).toBe("simulate");
    expect(
      screen.getByText("Simulate: no device rule decided the event."),
    ).toBeTruthy();
    expect(screen.getByRole("note").textContent).toMatch(
      /^Takes effect after the next publish\. In Simulate it records/,
    );
  });

  it("offers an expiry only for an Allow, and sends none otherwise", async () => {
    open(`allow_serial=S1&group=${GROUP}&policy=block-1`);
    await screen.findByText("New device rule");
    fireEvent.change(select("Expires"), { target: { value: "7d" } });
    fireEvent.change(select("Action"), { target: { value: "block" } });
    expect(screen.queryByLabelText("Expires")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    await waitFor(() => expect(m.create).toHaveBeenCalled());
    const rule = m.create.mock.calls[0]![0].document.device_control;
    expect(rule.action).toBe("block");
    expect(rule.expires_at).toBeUndefined();
  });

  it("clears the expiry when the action leaves Allow, so switching back starts with none", async () => {
    open(`allow_serial=S1&group=${GROUP}&policy=block-1`);
    await screen.findByText("New device rule");
    fireEvent.change(select("Expires"), { target: { value: "30d" } });
    fireEvent.change(select("Action"), { target: { value: "block" } });
    expect(screen.queryByLabelText("Expires")).toBeNull();
    fireEvent.change(select("Action"), { target: { value: "allow" } });
    expect(select("Expires").value).toBe("none");
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    await waitFor(() => expect(m.create).toHaveBeenCalled());
    const rule = m.create.mock.calls[0]![0].document.device_control;
    expect(rule.action).toBe("allow");
    expect(rule.expires_at).toBeUndefined();
  });

  it("offers No expiry, 1, 7 and 30 days, and saves the chosen expiry in the chosen stage", async () => {
    open(`allow_serial=S1&group=${GROUP}&policy=block-1`);
    await screen.findByText("New device rule");
    const expiry = select("Expires");
    expect(expiry.value).toBe("none");
    expect([...expiry.options].map((o) => o.textContent)).toEqual([
      "No expiry",
      "1 day",
      "7 days",
      "30 days",
    ]);
    fireEvent.change(expiry, { target: { value: "7d" } });
    const before = Date.now();
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    await waitFor(() => expect(m.setEnabled).toHaveBeenCalled());

    const body = m.create.mock.calls[0]![0];
    const rule = body.document.device_control;
    expect(rule.device_group).toBe(GROUP);
    const until = new Date(rule.expires_at).getTime();
    const week = 7 * 24 * 60 * 60 * 1000;
    expect(until).toBeGreaterThanOrEqual(before + week);
    expect(until).toBeLessThanOrEqual(Date.now() + week);
    expect(m.setPolicyStage).toHaveBeenCalledWith(
      "new-1",
      "enforce",
      "device control",
    );
    expect(
      await screen.findByText(
        /in Enforce\. Takes effect after the next publish\./,
      ),
    ).toBeTruthy();
  });
});
