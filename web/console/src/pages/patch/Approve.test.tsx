// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type PatchPackage } from "../../lib/api";
import { ApprovalsPanel } from "./Approve";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const session = {
  user_id: "u",
  tenant_id: "t",
  email: "o@example.com",
  role: "owner",
  may_view_evidence: true,
};

function pkg(over: Partial<PatchPackage>): PatchPackage {
  return {
    id: over.package_id ?? "id",
    package_id: "KB5000001-x64",
    bundle_id: "b",
    title: "2026-12 Cumulative Update",
    vendor: "Microsoft",
    kind: "msu",
    version: "",
    kb: "KB5000001",
    severity: "important",
    release_date: "2026-12-09",
    file_name: "a.msu",
    size: 1,
    sha256: "a",
    vendor_signature: { status: "valid", signer: "Microsoft", checked_at: "" },
    state: "quarantined",
    state_reason: "",
    state_by: "",
    state_at: "2026-12-09T00:00:00Z",
    created_at: "2026-12-09T00:00:00Z",
    approvals: [],
    approvals_required: 1,
    rollback_unsupported: "",
    ...over,
  } as PatchPackage;
}

describe("ApprovalsPanel patch record (PRD Rule 6)", () => {
  it("shows the declared recovery, its limitations and the restart before approval", async () => {
    vi.spyOn(api, "patchPackages").mockResolvedValue({
      packages: [
        pkg({
          package_id: "KB5000001-x64",
          reboot: "always",
          cves: ["CVE-2026-21001", "CVE-2026-21002"],
          recovery: {
            method: "none",
            limitations: "The servicing stack part cannot be removed.",
          },
          recovery_declared: true,
        }),
        pkg({
          package_id: "KB5000002-x64",
          id: "id2",
          title: "Older bundle update",
          reboot: "unknown",
          recovery: { method: "uninstall" },
          recovery_declared: false,
        }),
      ],
    } as never);
    vi.spyOn(api, "patchDeployments").mockResolvedValue({
      deployments: [],
    } as never);

    render(
      <MemoryRouter>
        <ApprovalsPanel
          session={session as never}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>,
    );

    expect(await screen.findByText("Restart required")).toBeTruthy();
    expect(screen.getByText("Recovery: No way back")).toBeTruthy();
    expect(
      screen.getByText("The servicing stack part cannot be removed."),
    ).toBeTruthy();
    expect(screen.getByText("Fixes 2 CVEs")).toBeTruthy();
    // An older bundle's recovery is the agent's capability, not a promise.
    expect(
      screen.getByText("Recovery: Uninstall (not declared by the bundle)"),
    ).toBeTruthy();
    expect(screen.getByText("Restart not stated")).toBeTruthy();

    // The confirmation repeats the way back before the approval is sent.
    const [approveFirst] = screen.getAllByRole("button", { name: "Approve" });
    if (!approveFirst) throw new Error("no Approve button");
    fireEvent.click(approveFirst);
    expect(
      await screen.findByText(
        /Recovery: No way back\. The servicing stack part cannot be removed\. Restart required\./,
      ),
    ).toBeTruthy();
  });
});
