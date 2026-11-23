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

// The editor reads the content pack (for detector ceilings) and the custom
// detectors, replays the draft for the week's numbers, and saves through
// create/update and the stage API. All stubbed: what is under test is which
// calls a template and a rung turn into.
vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      content: vi.fn(),
      customDetectors: vi.fn(),
      setPolicyStage: vi.fn(),
    },
    policyApi: {
      simulate: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
    },
  };
});

import { api, policyApi, type PolicyDocument } from "../lib/api";
import { stateFromDetail } from "../lib/policyForm";
import { PolicyEditor } from "./PolicyEditor";

/** A template's pre-fill, built the way the gallery builds it. */
function templateState() {
  const state = stateFromDetail({
    Name: "Aadhaar to USB",
    Severity: "critical",
    EvalOrder: 110,
    Enabled: false,
    document: {
      match: {
        all: [{ channel: ["usb"] }, { data: { detector: "aadhaar" } }],
      },
      action: {
        verdict: "block",
        notify_user: true,
        message: "Aadhaar cannot go to USB.",
        create_incident: true,
        capture_evidence: "redacted",
        redact_content: false,
        sanitize_attachment: false,
      },
    } as unknown as PolicyDocument,
  });
  state.enabled = false;
  return state;
}

beforeEach(() => {
  vi.mocked(api.content).mockResolvedValue({
    distributing: { confidence_ceilings: {} },
  } as never);
  vi.mocked(api.customDetectors).mockResolvedValue([]);
  vi.mocked(api.setPolicyStage).mockResolvedValue({
    stage: "simulate",
    previous: "enforce",
  });
  vi.mocked(policyApi.simulate).mockResolvedValue({
    evaluated: 50,
    available: 50,
    since: "2026-11-17T00:00:00Z",
    matched: 4,
    by_verdict: { block: 4 },
    newly_blocked: 4,
    affected_users: 2,
    affected_devices: 2,
    samples: [],
  });
  vi.mocked(policyApi.create).mockResolvedValue({ ID: "new-id" } as never);
  vi.mocked(policyApi.update).mockResolvedValue({} as never);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

/** A rung on the mode ladder (other verdict controls share the names). */
const rung = (name: string) =>
  within(screen.getByRole("group", { name: "Mode" })).getByRole("button", {
    name,
  });

const goTo = (label: RegExp) =>
  fireEvent.click(screen.getByRole("tab", { name: label }));

describe("the three-step editor", () => {
  it("opens a template in Simulate and says what it would have blocked last week", async () => {
    render(
      <PolicyEditor
        initial={templateState()}
        onSaved={() => {}}
        onCancel={() => {}}
      />,
    );
    expect(
      screen.getByRole("button", { name: "Create policy in Simulate" }),
    ).toBeTruthy();

    goTo(/What happens/);
    expect(rung("Simulate").getAttribute("aria-pressed")).toBe("true");
    await waitFor(() =>
      expect(
        screen.getByText(
          /Once enforced: in the last 7 days this would have blocked 4 \/ warned 0\./,
        ),
      ).toBeTruthy(),
    );
    expect(vi.mocked(policyApi.simulate).mock.calls[0]![0]).toMatchObject({
      window_days: 7,
    });
    // USB on the three systems, honestly.
    expect(screen.getByText("Blocks")).toBeTruthy();
    expect(screen.getByText("Recorded only")).toBeTruthy();
    expect(screen.getByText("Not available")).toBeTruthy();
  });

  it("creates in Simulate: the rule keeps its block verdict and the stage holds it", async () => {
    const onSaved = vi.fn();
    render(
      <PolicyEditor
        initial={templateState()}
        onSaved={onSaved}
        onCancel={() => {}}
      />,
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Create policy in Simulate" }),
    );
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    const input = vi.mocked(policyApi.create).mock.calls[0]![0];
    expect(input.document.action.verdict).toBe("block");
    expect(api.setPolicyStage).toHaveBeenCalledWith(
      "new-id",
      "simulate",
      "new policy",
    );
  });

  it("moves an existing trial to Block through the stage API alone", async () => {
    const onSaved = vi.fn();
    render(
      <PolicyEditor
        initial={templateState()}
        policyId="p-1"
        stage="simulate"
        onSaved={onSaved}
        onCancel={() => {}}
      />,
    );
    goTo(/What happens/);
    fireEvent.click(rung("Block"));
    expect(screen.getByText(/Enforcement turns on/)).toBeTruthy();
    expect(screen.getByText(/Saved as a stage change/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(policyApi.update).not.toHaveBeenCalled();
    expect(api.setPolicyStage).toHaveBeenCalledWith(
      "p-1",
      "enforce",
      "policy editor",
    );
  });

  it("offers the usual reasons when the rung moves to Justify, and saves them", async () => {
    const onSaved = vi.fn();
    render(
      <PolicyEditor
        initial={templateState()}
        policyId="p-1"
        stage="enforce"
        onSaved={onSaved}
        onCancel={() => {}}
      />,
    );
    goTo(/What happens/);
    fireEvent.click(rung("Justify"));
    const falsePositive = screen.getByRole("button", {
      name: "False positive",
    });
    expect(falsePositive.getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(falsePositive);

    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    const [, input] = vi.mocked(policyApi.update).mock.calls[0]!;
    expect(input.document.action).toMatchObject({
      verdict: "justify",
      reasons: [
        "Business need, approved by manager",
        "Sending to the customer it belongs to",
        "Other (explain)",
      ],
    });
    expect(api.setPolicyStage).not.toHaveBeenCalled();
  });

  it("takes the author to the step with the problem instead of saving", async () => {
    const state = templateState();
    state.detectors = [{ detector: "", minCount: 1, minConfidence: 0 }];
    render(
      <PolicyEditor initial={state} onSaved={() => {}} onCancel={() => {}} />,
    );
    goTo(/What happens/);
    fireEvent.click(screen.getByRole("button", { name: /Create policy in/ }));
    await waitFor(() =>
      expect(
        screen.getByRole("tab", { name: /^1\. What/, selected: true }),
      ).toBeTruthy(),
    );
    expect(policyApi.create).not.toHaveBeenCalled();
  });
});
