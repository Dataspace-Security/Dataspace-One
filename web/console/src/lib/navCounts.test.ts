import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "./api";
import { changesNavCounts, onNavCountsChanged } from "./navCounts";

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
        new Response(JSON.stringify({ id: "a", status: "approved" }), { status: 200 }),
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
