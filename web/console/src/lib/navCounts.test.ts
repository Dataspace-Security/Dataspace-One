import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "./api";
import {
  changesNavCounts,
  changesSettingsCounts,
  onNavCountsChanged,
  onSettingsCountsChanged,
} from "./navCounts";
import { integrationsApi } from "./integrations";

afterEach(() => vi.unstubAllGlobals());

describe("the sidebar's count refresh", () => {
  it("is due after a change to an incident or a request, not after a read", () => {
    expect(changesNavCounts("/api/v1/incidents/abc/status", "POST")).toBe(true);
    expect(changesNavCounts("/api/v1/approvals/abc/decide", "POST")).toBe(true);
    expect(changesNavCounts("/api/v1/incidents/abc/assign", "PUT")).toBe(true);
    expect(changesNavCounts("/api/v1/incidents", undefined)).toBe(false);
    expect(changesNavCounts("/api/v1/approvals", "GET")).toBe(false);
    expect(changesNavCounts("/api/v1/policies/x", "POST")).toBe(false);
  });

  it("is announced when a decision succeeds, whichever page made it", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ id: "a", status: "approved" }), {
          status: 200,
        }),
      ),
    );
    const heard = vi.fn();
    const off = onNavCountsChanged(heard);
    await api.decideApproval("a", true, "").catch(() => {});
    off();
    expect(heard).toHaveBeenCalledTimes(1);
  });

  it("is not announced when the change fails", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response("{}", { status: 500 })),
    );
    const heard = vi.fn();
    const off = onNavCountsChanged(heard);
    await api.decideApproval("a", true, "").catch(() => {});
    off();
    expect(heard).not.toHaveBeenCalled();
  });
});

describe("the Settings tab counts' refresh", () => {
  it("is due after an invite, a revoke, a removal or a playbook change, not a read", () => {
    expect(changesSettingsCounts("/api/v1/invitations", "POST")).toBe(true);
    expect(changesSettingsCounts("/api/v1/detectors", "POST")).toBe(true);
    expect(changesSettingsCounts("/api/v1/fingerprints/f1", "DELETE")).toBe(
      true,
    );
    expect(changesSettingsCounts("/api/v1/detectors", "GET")).toBe(false);
    expect(changesSettingsCounts("/api/v1/invitations/i1", "DELETE")).toBe(
      true,
    );
    expect(changesSettingsCounts("/api/v1/users/u1", "DELETE")).toBe(true);
    expect(changesSettingsCounts("/api/v1/playbooks", "POST")).toBe(true);
    expect(changesSettingsCounts("/api/v1/playbooks/p1", "DELETE")).toBe(true);
    expect(changesSettingsCounts("/api/v1/invitations", "GET")).toBe(false);
    expect(changesSettingsCounts("/api/v1/users", undefined)).toBe(false);
    expect(changesSettingsCounts("/api/v1/incidents/x/status", "POST")).toBe(
      false,
    );
  });

  it("is announced when an invite, a revoke or a playbook delete succeeds", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({}), { status: 200 })),
    );
    const heard = vi.fn();
    const off = onSettingsCountsChanged(heard);
    await api.createInvitations(["a@b.c"], "analyst").catch(() => {});
    await api.revokeInvitation("i1").catch(() => {});
    await integrationsApi.deletePlaybook("p1").catch(() => {});
    off();
    expect(heard).toHaveBeenCalledTimes(3);
  });
});
