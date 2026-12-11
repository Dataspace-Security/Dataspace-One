// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionInfo } from "../lib/api";
import {
  baselinesApi,
  byDevice,
  rollbackable,
  type Remediation,
} from "../lib/baselines";
import { Baselines } from "./Baselines";

const session = (role: string) => ({ role }) as unknown as SessionInfo;

const now = new Date().toISOString();
const results = [
  {
    device_id: "d1",
    hostname: "web-1",
    os: "linux",
    rule_id: "linux.ssh.root_login_disabled",
    status: "fail" as const,
    observed: "PermitRootLogin yes",
    checked_at: now,
    status_since: now,
  },
  {
    device_id: "d1",
    hostname: "web-1",
    os: "linux",
    rule_id: "linux.disk.encryption",
    status: "pass" as const,
    checked_at: now,
    status_since: now,
  },
  {
    device_id: "d2",
    hostname: "web-2",
    os: "linux",
    rule_id: "linux.ssh.root_login_disabled",
    status: "pass" as const,
    checked_at: now,
    status_since: now,
  },
];
const applied: Remediation = {
  id: "r1",
  device_id: "d2",
  hostname: "web-2",
  rule_id: "linux.ssh.root_login_disabled",
  action: "remediate",
  state: "applied",
  approved_by: "alice@x",
  approved_at: now,
  reason: "CIS",
  previous: "yes",
  detail: "now PermitRootLogin no",
};

beforeEach(() => {
  vi.spyOn(baselinesApi, "catalog").mockResolvedValue({
    checks: [
      {
        id: "linux.ssh.root_login_disabled",
        os: "linux",
        title: "SSH does not accept root logins",
        why: "w",
        remediable: true,
        roll_back: true,
        level1: true,
      },
      {
        id: "linux.disk.encryption",
        os: "linux",
        title: "The root file system is encrypted",
        why: "w",
        remediable: false,
        roll_back: false,
        level1: true,
        no_remediation: "Report only.",
      },
    ],
  });
  vi.spyOn(baselinesApi, "list").mockResolvedValue({
    baselines: [
      {
        id: "b1",
        name: "Linux Level 1",
        os: "linux",
        rules: [{ id: "linux.ssh.root_login_disabled" }],
        enabled: true,
        builtin: "level1",
        created_by: "alice",
        created_at: now,
        updated_at: now,
      },
    ],
  });
  vi.spyOn(baselinesApi, "compliance").mockResolvedValue({
    results,
    rules: [
      {
        rule_id: "linux.ssh.root_login_disabled",
        title: "SSH does not accept root logins",
        os: "linux",
        pass: 1,
        fail: 1,
        error: 0,
        not_applicable: 0,
        remediable: true,
      },
      {
        rule_id: "linux.disk.encryption",
        title: "The root file system is encrypted",
        os: "linux",
        pass: 1,
        fail: 0,
        error: 0,
        not_applicable: 0,
        remediable: false,
      },
    ],
    devices: 2,
    compliant: 1,
  });
  vi.spyOn(baselinesApi, "drift").mockResolvedValue({
    drift: [
      {
        device_id: "d1",
        hostname: "web-1",
        rule_id: "linux.ssh.root_login_disabled",
        from_status: "pass",
        to_status: "fail",
        at: now,
      },
    ],
  });
  vi.spyOn(baselinesApi, "remediations").mockResolvedValue({
    remediations: [applied],
  });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Baselines page", () => {
  it("shows per-rule and per-device compliance and drift", async () => {
    render(
      <Baselines session={session("analyst")} onUnauthenticated={() => {}} />,
    );
    expect(await screen.findByText(/pass every rule they check/)).toBeTruthy();
    expect(
      screen.getAllByText("SSH does not accept root logins").length,
    ).toBeGreaterThan(0);
    expect(screen.getByText("PermitRootLogin yes")).toBeTruthy();
    expect(screen.getByText("Report only.")).toBeTruthy();
    expect(
      screen.getByText(/web-1 · SSH does not accept root logins/),
    ).toBeTruthy();
    // A reader approves nothing.
    expect(screen.queryByRole("button", { name: /Approve fixing/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Roll back" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
  });

  it("deletes a baseline only on the confirming second click", async () => {
    const remove = vi.spyOn(baselinesApi, "remove").mockResolvedValue();
    render(
      <Baselines session={session("admin")} onUnauthenticated={() => {}} />,
    );
    const section = await screen.findByRole("region", { name: "Baselines" });
    await screen.findByText("Linux Level 1");
    fireEvent.click(within(section).getByRole("button", { name: "Delete" }));
    expect(remove).not.toHaveBeenCalled();
    fireEvent.click(
      within(section).getByRole("button", { name: "Confirm delete" }),
    );
    await waitFor(() => expect(remove).toHaveBeenCalledWith("b1"));
    expect(await screen.findByText("Linux Level 1 deleted.")).toBeTruthy();
  });

  it("approves a fix for the failing devices only, with a reason", async () => {
    const approve = vi
      .spyOn(baselinesApi, "approve")
      .mockResolvedValue({ remediations: [] });
    render(
      <Baselines session={session("admin")} onUnauthenticated={() => {}} />,
    );
    const btn = await screen.findByRole("button", {
      name: /Approve fixing SSH does not accept root logins on 1 device/,
    });
    fireEvent.click(btn);
    expect(await screen.findByText(/Give a reason first/)).toBeTruthy();
    expect(approve).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText(/Reason for an approval/), {
      target: { value: "CIS 5.2.10" },
    });
    fireEvent.click(btn);
    await waitFor(() =>
      expect(approve).toHaveBeenCalledWith({
        rule_id: "linux.ssh.root_login_disabled",
        action: "remediate",
        device_ids: ["d1"],
        reason: "CIS 5.2.10",
      }),
    );
    // The applied change can be rolled back. Roll back is disabled while the
    // approval above is still finishing, so wait for it before clicking.
    await waitFor(() =>
      expect(
        (screen.getByRole("button", { name: "Roll back" }) as HTMLButtonElement)
          .disabled,
      ).toBe(false),
    );
    fireEvent.click(screen.getByRole("button", { name: "Roll back" }));
    await waitFor(() =>
      expect(approve).toHaveBeenLastCalledWith({
        rule_id: "linux.ssh.root_login_disabled",
        action: "rollback",
        device_ids: ["d2"],
        reason: "CIS 5.2.10",
      }),
    );
  });
});

describe("baseline helpers", () => {
  it("groups by device, failing first", () => {
    const g = byDevice(results);
    expect(g.map((d) => [d.hostname, d.failing])).toEqual([
      ["web-1", 1],
      ["web-2", 0],
    ]);
  });

  it("offers a rollback only for an applied change not already undone", () => {
    const rb: Remediation = {
      ...applied,
      id: "r2",
      action: "rollback",
      state: "approved",
      rolls_back: "r1",
    };
    expect(rollbackable([applied]).map((r) => r.id)).toEqual(["r1"]);
    expect(rollbackable([applied, rb])).toEqual([]);
  });
});
