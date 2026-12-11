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

// The context card (PRD 3.2), the schedule and the save-time warnings
// (PRD 3.1) in the guided editor. The API is stubbed: what is under test is
// the document the editor sends and what it tells the author.
vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      content: vi.fn(),
      customDetectors: vi.fn(),
      labels: vi.fn(),
      setPolicyStage: vi.fn(),
      deviceGroups: vi.fn(),
      bundlePending: vi.fn(),
    },
    policyApi: {
      simulate: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
      setEnabled: vi.fn(),
    },
  };
});
vi.mock("sonner", () => ({
  toast: Object.assign(vi.fn(), { warning: vi.fn(), success: vi.fn() }),
}));

import { api, policyApi, type PolicyDocument } from "../lib/api";
import { stateFromDetail } from "../lib/policyForm";
import { PolicyEditor } from "./PolicyEditor";
import { toast } from "sonner";

function usbBlock() {
  const s = stateFromDetail({
    Name: "USB after hours",
    Severity: "high",
    EvalOrder: 10,
    Enabled: false,
    document: {
      match: { channel: ["usb"] },
      action: { verdict: "block" },
    } as unknown as PolicyDocument,
  });
  return s;
}

beforeEach(() => {
  vi.mocked(api.content).mockResolvedValue({
    distributing: { confidence_ceilings: {} },
  } as never);
  vi.mocked(api.customDetectors).mockResolvedValue([]);
  vi.mocked(api.labels).mockResolvedValue([]);
  vi.mocked(api.deviceGroups).mockResolvedValue([] as never);
  vi.mocked(api.setPolicyStage).mockResolvedValue({
    stage: "simulate",
    previous: "enforce",
  } as never);
  vi.mocked(policyApi.simulate).mockResolvedValue({
    evaluated: 0,
    available: 0,
    since: "2026-11-17T00:00:00Z",
    matched: 0,
    by_verdict: {},
    newly_blocked: 0,
    affected_users: 0,
    affected_devices: 0,
    samples: [],
  } as never);
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => Response.json([])),
  );
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

describe("context conditions in the editor", () => {
  it("adds the network, risk and compliance clauses and warns about a shadowed rule on save", async () => {
    vi.mocked(policyApi.create).mockResolvedValue({
      ID: "new-id",
      warnings: [
        {
          kind: "shadowed",
          policy_id: "new-id",
          policy_name: "x",
          other_id: "o",
          other_name: "o",
          message: '"USB after hours" can never decide.',
        },
      ],
    } as never);
    const onSaved = vi.fn();
    render(
      <PolicyEditor
        initial={usbBlock()}
        onSaved={onSaved}
        onCancel={() => {}}
      />,
    );

    fireEvent.click(screen.getByRole("tab", { name: /Who it applies to/ }));
    fireEvent.click(
      within(screen.getByRole("group", { name: "Network" })).getByRole(
        "button",
        { name: "Off corporate" },
      ),
    );
    fireEvent.keyDown(screen.getByLabelText("User risk at least"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "High" }));
    fireEvent.click(screen.getByLabelText("Disk encryption on"));

    fireEvent.click(
      screen.getByRole("button", { name: "Create policy in Monitoring" }),
    );
    await waitFor(() => expect(onSaved).toHaveBeenCalled());

    const doc = vi.mocked(policyApi.create).mock.calls[0]![0]
      .document as unknown as { match: { all: unknown[] } };
    expect(doc.match.all).toContainEqual({ network: { corporate: false } });
    expect(doc.match.all).toContainEqual({ risk: { min_band: "high" } });
    expect(doc.match.all).toContainEqual({
      compliance: { checks: ["disk_encryption"], compliant: false },
    });
    expect(vi.mocked(toast.warning)).toHaveBeenCalledWith(
      '"USB after hours" can never decide.',
    );
  });

  it("writes the schedule from the review step", async () => {
    vi.mocked(policyApi.create).mockResolvedValue({
      ID: "new-id",
      warnings: [],
    } as never);
    const onSaved = vi.fn();
    render(
      <PolicyEditor
        initial={usbBlock()}
        onSaved={onSaved}
        onCancel={() => {}}
      />,
    );
    fireEvent.click(screen.getByRole("tab", { name: /Review/ }));
    fireEvent.change(screen.getByLabelText("Ends"), {
      target: { value: "2030-01-02T03:04" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Create policy in Monitoring" }),
    );
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    const doc = vi.mocked(policyApi.create).mock.calls[0]![0]
      .document as unknown as Record<string, unknown>;
    expect(typeof doc.active_until).toBe("string");
    expect(doc.active_from).toBeUndefined();
  });
});
