// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      approvals: vi.fn(),
      decidedApprovals: vi.fn(),
      decideApproval: vi.fn(),
    },
  };
});

import { api, type ApprovalRequest } from "../lib/api";
import { Approvals } from "./Approvals";

const session = {
  user_id: "u-1",
  tenant_id: "t-1",
  email: "admin@alpha.example",
  role: "admin",
  may_view_evidence: false,
};

const exceptionRequest: ApprovalRequest = {
  id: "a-1",
  device_id: "d-1",
  dedupe_key: "exception:abc",
  channel: "browser_upload",
  actor_user: "priya",
  message: "customers.csv to drive.google.com — Exception to “No PII to Drive”",
  requested_at: "2026-11-20T09:00:00Z",
  status: "pending",
  kind: "exception",
  reason: "Sending the reconciliation to the auditor",
  duration: "1d",
  policy_id: "p-1",
  policy_name: "No PII to Drive",
};

const approvalRequest: ApprovalRequest = {
  id: "a-2",
  device_id: "d-1",
  dedupe_key: "hash",
  channel: "ai_prompt",
  message: "sent to chatgpt.com — needs approval",
  requested_at: "2026-11-20T09:05:00Z",
  status: "pending",
};

beforeEach(() => {
  vi.mocked(api.approvals).mockResolvedValue([
    exceptionRequest,
    approvalRequest,
  ]);
  vi.mocked(api.decidedApprovals).mockResolvedValue([]);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Exception requests", () => {
  it("shows an exception request's policy, time box and reason beside an approval", async () => {
    render(<Approvals session={session} onUnauthenticated={() => {}} />);

    await waitFor(() =>
      expect(screen.getByTestId("exception-detail")).toBeTruthy(),
    );
    const detail = screen.getByTestId("exception-detail");
    expect(detail.textContent).toContain("Policy: No PII to Drive");
    expect(detail.textContent).toContain("For 1 day");
    expect(detail.textContent).toContain(
      "Reason: Sending the reconciliation to the auditor",
    );
    // One detail block: the approve verdict's request has none.
    expect(screen.getAllByTestId("exception-detail")).toHaveLength(1);
    expect(screen.getAllByText("Exception").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Approval").length).toBeGreaterThan(0);
  });

  it("says plainly that approving does not yet lift the policy", async () => {
    render(<Approvals session={session} onUnauthenticated={() => {}} />);
    await waitFor(() =>
      expect(screen.getByTestId("exception-scope")).toBeTruthy(),
    );
    expect(screen.getByTestId("exception-scope").textContent).toContain(
      "does not yet change what the policy does",
    );
  });
});
