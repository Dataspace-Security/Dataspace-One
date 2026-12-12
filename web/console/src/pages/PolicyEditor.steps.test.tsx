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
      labels: vi.fn(),
      setPolicyStage: vi.fn(),
    },
    policyApi: {
      simulate: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
      setEnabled: vi.fn(),
    },
  };
});

import { api, policyApi, type PolicyDocument } from "../lib/api";
import { emptyEditorState, stateFromDetail } from "../lib/policyForm";
import { PolicyEditor } from "./PolicyEditor";
import { MemoryRouter } from "react-router-dom";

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
  vi.mocked(api.labels).mockResolvedValue([]);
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
  within(screen.getByRole("group", { name: "Goal" })).getByRole("button", {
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
      screen.getByRole("button", { name: "Create policy in Monitoring" }),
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

  it("folds Destination and the first step's extra conditions away until a rule uses them", () => {
    render(
      <MemoryRouter>
        <PolicyEditor
          initial={{ ...templateState(), evalOrder: 100 }}
          onSaved={() => {}}
          onCancel={() => {}}
        />
      </MemoryRouter>,
    );
    const open = (name: RegExp) =>
      screen
        .getAllByText(name)
        .map((el) => el.closest("details"))
        .find((d) => d !== null)!
        .hasAttribute("open");
    expect(open(/More conditions/)).toBe(false);
    goTo(/Where it goes/);
    expect(open(/^Destination/)).toBe(false);
    goTo(/Who it applies to/);
    expect(open(/More targeting/)).toBe(false);
    goTo(/Review & save/);
    expect(open(/Evaluation order/)).toBe(false);
    cleanup();
    const used = templateState();
    used.destinationDomains = ["drive.google.com"];
    used.dataset = "customers";
    used.deviceOS = ["windows"];
    used.evalOrder = 40;
    render(
      <MemoryRouter>
        <PolicyEditor initial={used} onSaved={() => {}} onCancel={() => {}} />
      </MemoryRouter>,
    );
    expect(open(/More conditions/)).toBe(true);
    goTo(/Where it goes/);
    expect(open(/^Destination/)).toBe(true);
    goTo(/Who it applies to/);
    expect(open(/More targeting/)).toBe(true);
    goTo(/Review & save/);
    expect(open(/Evaluation order/)).toBe(true);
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
      screen.getByRole("button", { name: "Create policy in Monitoring" }),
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

  it("creates an enabled policy in Simulate switched off, sets the stage, then switches it on", async () => {
    const calls: string[] = [];
    vi.mocked(policyApi.create).mockImplementation(async (input) => {
      calls.push(`create enabled=${input.enabled}`);
      return { ID: "new-id" } as never;
    });
    vi.mocked(api.setPolicyStage).mockImplementation(async (_id, stage) => {
      calls.push(`stage ${stage}`);
      return { stage, previous: "enforce" } as never;
    });
    vi.mocked(policyApi.setEnabled).mockImplementation(async (_id, on) => {
      calls.push(`enabled ${on}`);
      return {} as never;
    });
    const state = templateState();
    state.enabled = true;
    const onSaved = vi.fn();
    render(
      <PolicyEditor initial={state} onSaved={onSaved} onCancel={() => {}} />,
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Create policy in Monitoring" }),
    );
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(calls).toEqual([
      "create enabled=false",
      "stage simulate",
      "enabled true",
    ]);
    expect(vi.mocked(policyApi.setEnabled).mock.calls[0]![0]).toBe("new-id");
  });

  it("leaves a new policy switched off when its stage cannot be set, and Save again finishes the same one", async () => {
    vi.mocked(api.setPolicyStage)
      .mockRejectedValueOnce(new Error("step_up_required"))
      .mockResolvedValue({ stage: "simulate", previous: "enforce" } as never);
    vi.mocked(policyApi.setEnabled).mockResolvedValue({} as never);
    const state = templateState();
    state.enabled = true;
    const onSaved = vi.fn();
    render(
      <PolicyEditor initial={state} onSaved={onSaved} onCancel={() => {}} />,
    );
    const create = screen.getByRole("button", {
      name: "Create policy in Monitoring",
    });
    fireEvent.click(create);
    expect(await screen.findByText("step_up_required")).toBeTruthy();
    expect(onSaved).not.toHaveBeenCalled();
    // Created switched off, and never switched on at Enforce.
    expect(vi.mocked(policyApi.create).mock.calls[0]![0].enabled).toBe(false);
    expect(policyApi.setEnabled).not.toHaveBeenCalled();
    fireEvent.click(
      screen.getByRole("button", { name: "Create policy in Monitoring" }),
    );
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    // No second policy: the same one is finished.
    expect(policyApi.create).toHaveBeenCalledTimes(1);
    expect(vi.mocked(policyApi.update).mock.calls[0]![0]).toBe("new-id");
    expect(vi.mocked(policyApi.update).mock.calls[0]![1].enabled).toBe(false);
    expect(policyApi.setEnabled).toHaveBeenCalledWith("new-id", true);
  });

  it("brings a failed create's message into view from the sticky footer", async () => {
    const scrolled: Element[] = [];
    Element.prototype.scrollIntoView = vi.fn(function (this: Element) {
      scrolled.push(this);
    });
    vi.mocked(policyApi.create).mockRejectedValueOnce(
      new Error("name already in use"),
    );
    render(
      <PolicyEditor
        initial={templateState()}
        onSaved={() => {}}
        onCancel={() => {}}
      />,
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Create policy in Monitoring" }),
    );
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("name already in use");
    await waitFor(() => expect(scrolled).toContain(alert));
  });

  it("creates an Enforce policy in one call, as asked", async () => {
    const onSaved = vi.fn();
    const state = templateState();
    state.enabled = true;
    render(
      <PolicyEditor initial={state} onSaved={onSaved} onCancel={() => {}} />,
    );
    goTo(/What happens/);
    fireEvent.click(rung("Block"));
    fireEvent.click(screen.getByRole("button", { name: /Create policy in/ }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(vi.mocked(policyApi.create).mock.calls[0]![0].enabled).toBe(true);
    expect(api.setPolicyStage).not.toHaveBeenCalled();
    expect(policyApi.setEnabled).not.toHaveBeenCalled();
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
    // Justify needs a channel that can ask: Browser upload, not USB.
    const initial = templateState();
    initial.channels = ["browser_upload"];
    render(
      <PolicyEditor
        initial={initial}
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

describe("Warn and Justify outside the browser and email channels", () => {
  const note = () =>
    document.querySelector('[data-slot="prompt-channels-note"]');

  it("says before Create that a Simulate trial of Warn on USB is refused, and goes when the trial is Block", () => {
    render(
      <PolicyEditor
        initial={templateState()}
        onSaved={() => {}}
        onCancel={() => {}}
      />,
    );
    goTo(/What happens/);
    expect(rung("Simulate").getAttribute("aria-pressed")).toBe("true");
    // The template's Block trial: nothing to say.
    expect(note()).toBeNull();
    fireEvent.click(
      within(screen.getByRole("group", { name: "Trial of" })).getByRole(
        "button",
        {
          name: "Warn",
        },
      ),
    );
    expect(note()?.textContent).toMatch(
      /Warn shows the employee a notice, even as a trial,/,
    );
    expect(note()?.textContent).toMatch(
      /refuses it for any other channel, such as USB/,
    );
    fireEvent.click(
      within(screen.getByRole("group", { name: "Trial of" })).getByRole(
        "button",
        {
          name: "Block",
        },
      ),
    );
    expect(note()).toBeNull();
  });

  it("says it for the Justify rung on USB, and not for Warn on Browser upload", () => {
    render(
      <MemoryRouter>
        <PolicyEditor
          initial={templateState()}
          onSaved={() => {}}
          onCancel={() => {}}
        />
      </MemoryRouter>,
    );
    goTo(/What happens/);
    fireEvent.click(rung("Justify"));
    expect(note()?.textContent).toMatch(
      /^Justify asks the employee why only on the Browser upload, AI prompt and Email channels/,
    );
    goTo(/Where/);
    fireEvent.click(screen.getByRole("button", { name: "USB", pressed: true }));
    fireEvent.click(
      screen.getByRole("button", { name: "Browser upload", pressed: false }),
    );
    goTo(/What happens/);
    fireEvent.click(rung("Warn"));
    expect(note()).toBeNull();
  });
});

describe("a blank policy", () => {
  it("starts at a verdict every channel accepts, and stops a Warn trial on every channel at What happens", async () => {
    const initial = emptyEditorState();
    initial.name = "Blank";
    initial.detectors = [
      { detector: "aadhaar", minCount: 1, minConfidence: 0 },
    ];
    render(
      <PolicyEditor initial={initial} onSaved={() => {}} onCancel={() => {}} />,
    );
    goTo(/What happens/);
    expect(rung("Log").getAttribute("aria-pressed")).toBe("true");
    expect(
      document.querySelector('[data-slot="prompt-channels-note"]'),
    ).toBeNull();

    fireEvent.click(rung("Simulate"));
    fireEvent.click(
      within(screen.getByRole("group", { name: "Trial of" })).getByRole(
        "button",
        { name: "Warn" },
      ),
    );
    fireEvent.click(screen.getByRole("button", { name: /Create policy in/ }));
    await waitFor(() =>
      expect(
        screen.getByRole("tab", { name: /What happens/, selected: true }),
      ).toBeTruthy(),
    );
    expect(policyApi.create).not.toHaveBeenCalled();
  });
});

describe("the editor as a page of its own", () => {
  it("leads with a back link and the title as the page's h1", () => {
    const onBack = vi.fn();
    render(
      <MemoryRouter>
        <PolicyEditor
          initial={templateState()}
          onSaved={() => {}}
          onCancel={() => {}}
          back={{ label: "Policies", to: "/policies", onBack }}
        />
      </MemoryRouter>,
    );
    expect(
      screen.getByRole("heading", { level: 1, name: /Aadhaar to USB/ }),
    ).toBeTruthy();
    const link = screen.getByRole("link", { name: "Policies" });
    expect(link.getAttribute("href")).toBe("/policies");
    fireEvent.click(link);
    expect(onBack).toHaveBeenCalledTimes(1);
  });

  it("ticks the steps behind the current one that have nothing to fix", () => {
    render(
      <PolicyEditor
        initial={templateState()}
        onSaved={() => {}}
        onCancel={() => {}}
      />,
    );
    expect(screen.queryByRole("tab", { name: /, done$/ })).toBeNull();
    goTo(/What happens/);
    expect(
      screen.getByRole("tab", { name: "1. What data, done" }),
    ).toBeTruthy();
    expect(
      screen.getByRole("tab", { name: "2. Where it goes, done" }),
    ).toBeTruthy();
    // The current step and those after it keep their numbers.
    expect(
      screen.getByRole("tab", { name: /^3\. What happens$/ }),
    ).toBeTruthy();
    expect(
      screen.getByRole("tab", { name: /^4\. Who it applies to$/ }),
    ).toBeTruthy();
  });
});
