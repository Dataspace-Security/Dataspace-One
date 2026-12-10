// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/approvalFlow", async () => {
  const actual = await vi.importActual<typeof import("../lib/approvalFlow")>(
    "../lib/approvalFlow",
  );
  return {
    ...actual,
    approvalFlowApi: {
      policies: vi.fn(),
      savePolicy: vi.fn(),
      resetPolicy: vi.fn(),
      inbox: vi.fn(),
      get: vi.fn(),
      submit: vi.fn(),
      decide: vi.fn(),
      cancel: vi.fn(),
      resubmit: vi.fn(),
      emergency: vi.fn(),
    },
  };
});

vi.mock("../lib/dlpFollowUp", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/dlpFollowUp")>(
      "../lib/dlpFollowUp",
    );
  return {
    ...actual,
    serviceRequestsApi: { ...actual.serviceRequestsApi, queue: vi.fn() },
  };
});

import { serviceRequestsApi } from "../lib/dlpFollowUp";
import {
  approvalFlowApi,
  policySummary,
  progressLabel,
  stageProblem,
  stageRule,
  type FlowRequest,
  type Policy,
} from "../lib/approvalFlow";
import { ApprovalInbox, RequestDetail } from "./ApprovalInbox";
import { ApprovalPolicies } from "./ApprovalPolicies";

const m = vi.mocked(approvalFlowApi);

const session = (role: string, user_id = "u-me") => ({
  user_id,
  tenant_id: "t-1",
  email: `${role}@alpha.example`,
  role,
  may_view_evidence: false,
});

const req = (c: Partial<FlowRequest> = {}): FlowRequest => ({
  id: "r-1",
  request_type: "temporary_access",
  type_label: "Temporary access",
  title: "Admin on the build server",
  reason: "rotate the signing certificate",
  requested_by: "u-other",
  requested_by_email: "other@alpha.example",
  requested_at: new Date(Date.now() - 3600_000).toISOString(),
  status: "pending",
  current_stage: 1,
  source_kind: "native",
  version: 1,
  stages: [
    {
      name: "Team lead",
      mode: "any",
      need: 1,
      have: 1,
      state: "done",
      approvers: ["department IT"],
      by: ["lead@alpha.example"],
    },
    {
      name: "Security",
      mode: "all",
      need: 2,
      have: 0,
      state: "current",
      approvers: ["group secops", "any owner"],
      sla_hours: 8,
    },
  ],
  policy_view: { allow_emergency: true },
  waiting_for_you: true,
  overdue: false,
  decide_at: "/approval-inbox",
  ...c,
});

beforeEach(() => {
  vi.mocked(serviceRequestsApi.queue).mockResolvedValue({ requests: [] });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("approval helpers", () => {
  it("describes stages and policies in plain words", () => {
    expect(
      stageRule({
        name: "",
        mode: "any",
        min_approvals: 2,
        approvers: [
          { kind: "role", value: "admin" },
          { kind: "group", value: "cab" },
        ],
      }),
    ).toBe("any 2 of: any admin, group cab");
    expect(
      stageRule({
        name: "",
        mode: "all",
        approvers: [{ kind: "department", value: "Finance" }],
      }),
    ).toBe("every one of: department Finance");
    const def: Policy = {
      request_type: "driver",
      label: "Driver",
      native: true,
      stages: [
        { name: "Approval", mode: "any", approvers: [{ kind: "source" }] },
      ],
      allow_emergency: false,
      default: true,
    };
    expect(policySummary(def)).toMatch(/default/);
    expect(progressLabel(req())).toBe("Stage 2 of 2: 0/2");
  });

  it("refuses a stage with an unnamed approver or escalation without an SLA", () => {
    expect(
      stageProblem({
        name: "x",
        mode: "any",
        approvers: [{ kind: "group", value: " " }],
      }),
    ).toMatch(/name/);
    expect(
      stageProblem({
        name: "x",
        mode: "any",
        approvers: [{ kind: "role", value: "admin" }],
        escalate_to: { kind: "role", value: "owner" },
      }),
    ).toMatch(/SLA/);
    expect(
      stageProblem({ name: "x", mode: "any", approvers: [{ kind: "source" }] }),
    ).toBeUndefined();
  });
});

describe("Approvals inbox", () => {
  it("lists requests with their stage progress and who they wait for", async () => {
    m.inbox.mockResolvedValue([req()]);
    render(
      <MemoryRouter>
        <ApprovalInbox
          session={session("admin")}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>,
    );
    const table = await screen.findByRole("region", { name: "Requests" });
    expect(within(table).getByText("Admin on the build server")).toBeTruthy();
    expect(within(table).getByText("For you")).toBeTruthy();
    expect(within(table).getByText("Stage 2 of 2: 0/2")).toBeTruthy();
    const stages = within(table).getByRole("list", { name: "Stages" });
    expect(stages.querySelector("[data-state=done]")?.textContent).toMatch(
      /Team lead/,
    );
    expect(stages.querySelector("[data-state=current]")?.textContent).toMatch(
      /Security/,
    );
    expect(m.inbox).toHaveBeenCalledWith("pending");
  });

  it("lists self-service portal requests too, opening their own queue", async () => {
    m.inbox.mockResolvedValue([]);
    vi.mocked(serviceRequestsApi.queue).mockResolvedValue({
      requests: [
        {
          id: "sr-1",
          kind: "usb_access",
          requester_email: "dev@alpha.example",
          subject: "USB for the field laptop",
          justification: "Site survey photos",
          language: "en",
          status: "pending",
          created_at: new Date().toISOString(),
        },
      ],
    });
    render(
      <MemoryRouter>
        <ApprovalInbox
          session={session("admin")}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>,
    );
    const table = await screen.findByRole("region", { name: "Requests" });
    expect(
      await within(table).findByText("USB for the field laptop"),
    ).toBeTruthy();
    expect(within(table).getByText("Self-service: USB access")).toBeTruthy();
    expect(
      within(table).getByRole("link", { name: "Open" }).getAttribute("href"),
    ).toBe("/service-requests");
    expect(serviceRequestsApi.queue).toHaveBeenCalledWith("pending");

    // Rejected in the inbox is denied in the self-service queue; an
    // emergency approval has no self-service counterpart.
    fireEvent.click(screen.getByRole("tab", { name: "Rejected" }));
    await waitFor(() =>
      expect(serviceRequestsApi.queue).toHaveBeenLastCalledWith("denied"),
    );
    vi.mocked(serviceRequestsApi.queue).mockClear();
    fireEvent.click(screen.getByRole("tab", { name: "Emergency" }));
    await waitFor(() =>
      expect(m.inbox).toHaveBeenLastCalledWith("emergency_approved"),
    );
    expect(serviceRequestsApi.queue).not.toHaveBeenCalled();
  });

  it("approves a native request it waits on, and rejects only with a note", async () => {
    m.decide.mockResolvedValue({ final: false });
    const changed = vi.fn();
    render(
      <MemoryRouter>
        <RequestDetail
          request={req()}
          session={session("admin")}
          onChanged={changed}
        />
      </MemoryRouter>,
    );
    const reject = screen.getByRole("button", {
      name: "Reject",
    }) as HTMLButtonElement;
    expect(reject.disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(m.decide).toHaveBeenCalledWith("r-1", true, ""));
    await waitFor(() => expect(changed).toHaveBeenCalled());
    fireEvent.change(screen.getByLabelText(/Note/), {
      target: { value: "too broad" },
    });
    expect(
      (screen.getByRole("button", { name: "Reject" }) as HTMLButtonElement)
        .disabled,
    ).toBe(false);
  });

  it("sends a change to its own page instead of deciding it here", () => {
    render(
      <MemoryRouter>
        <RequestDetail
          request={req({
            source_kind: "change_approval",
            decide_at: "/change-approvals",
          })}
          session={session("admin")}
          onChanged={() => {}}
        />
      </MemoryRouter>,
    );
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(
      screen.getByRole("link", { name: "open it" }).getAttribute("href"),
    ).toBe("/change-approvals");
  });

  it("offers the emergency approval to an owner only, with a long enough reason", async () => {
    m.emergency.mockResolvedValue({ final: true });
    const { unmount } = render(
      <MemoryRouter>
        <RequestDetail
          request={req()}
          session={session("admin")}
          onChanged={() => {}}
        />
      </MemoryRouter>,
    );
    expect(
      screen.queryByRole("button", { name: /Emergency approval/ }),
    ).toBeNull();
    unmount();
    render(
      <MemoryRouter>
        <RequestDetail
          request={req()}
          session={session("owner")}
          onChanged={() => {}}
        />
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole("button", { name: /Emergency approval/ }));
    const go = screen.getByRole("button", {
      name: "Approve in an emergency",
    }) as HTMLButtonElement;
    expect(go.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/cannot wait/), {
      target: { value: "actively exploited and the board is away" },
    });
    expect(go.disabled).toBe(false);
    fireEvent.click(go);
    await waitFor(() =>
      expect(m.emergency).toHaveBeenCalledWith(
        "r-1",
        "actively exploited and the board is away",
      ),
    );
  });

  it("lets the requester resubmit a rejected request as a new version", async () => {
    m.resubmit.mockResolvedValue({ id: "r-2" });
    render(
      <MemoryRouter>
        <RequestDetail
          request={req({
            status: "rejected",
            rejection_reason: "too broad",
            requested_by: "u-me",
          })}
          session={session("analyst")}
          onChanged={() => {}}
        />
      </MemoryRouter>,
    );
    expect(screen.getByText(/Rejected: too broad/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText(/Resubmit/), {
      target: { value: "only the one server, for one hour" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Resubmit" }));
    await waitFor(() =>
      expect(m.resubmit).toHaveBeenCalledWith(
        "r-1",
        "only the one server, for one hour",
      ),
    );
  });
});

describe("Approval policies", () => {
  const policies: Policy[] = [
    {
      request_type: "usb_access",
      label: "USB access",
      native: true,
      stages: [
        { name: "Approval", mode: "any", approvers: [{ kind: "source" }] },
      ],
      allow_emergency: false,
      default: true,
    },
  ];

  it("edits a type's policy into stages with an SLA and escalation, and saves it", async () => {
    m.policies.mockResolvedValue(policies);
    m.savePolicy.mockResolvedValue({
      ...policies[0]!,
      default: false,
      version: 1,
    });
    render(
      <MemoryRouter>
        <ApprovalPolicies
          session={session("owner")}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    fireEvent.click(screen.getByRole("button", { name: /Add stage/ }));
    const second = screen.getByRole("group", { name: "Stage 2" });
    fireEvent.change(within(second).getByLabelText(/SLA \(hours/), {
      target: { value: "8" },
    });
    fireEvent.click(within(second).getByRole("switch", { name: /Escalate/ }));
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(m.savePolicy).toHaveBeenCalled());
    const [type, body] = m.savePolicy.mock.calls[0]!;
    expect(type).toBe("usb_access");
    expect(body.stages).toHaveLength(2);
    expect(body.stages[1]!.sla_hours).toBe(8);
    expect(body.stages[1]!.escalate_to).toEqual({
      kind: "role",
      value: "owner",
    });
  });

  it("does not offer editing to an analyst", async () => {
    m.policies.mockResolvedValue(policies);
    render(
      <MemoryRouter>
        <ApprovalPolicies
          session={session("analyst")}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>,
    );
    await screen.findByText("USB access");
    expect(screen.queryByRole("button", { name: "Edit" })).toBeNull();
  });
});
