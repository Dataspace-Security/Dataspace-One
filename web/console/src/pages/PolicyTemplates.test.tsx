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
    api: {
      policies: vi.fn(),
      content: vi.fn(),
      customDetectors: vi.fn(),
    },
    policyApi: {
      templates: vi.fn(),
      simulate: vi.fn(),
    },
  };
});
vi.mock("../lib/destinations", () => ({
  destinationsApi: { list: vi.fn().mockResolvedValue([]) },
}));

import { api, policyApi, type SessionInfo } from "../lib/api";
import { PolicyTemplates } from "./PolicyTemplates";

const tpl = (id: string, pack: string, title: string, channel: string) => ({
  id,
  pack,
  title,
  sentence: `${title}, in a sentence.`,
  severity: "high",
  verdict: "block",
  name: title,
  message: "Not this way.",
  document: {
    match: { all: [{ channel: [channel] }, { data: { detector: "aadhaar" } }] },
    action: { verdict: "block", notify_user: true, message: "" },
  },
});

const catalogue = {
  count: 3,
  countries: ["india"],
  // Framework metadata (GA25): the server derives it from each template.
  frameworks: [
    { id: "dpdp", label: "DPDP", citation: "DPDP Act 2023, Section 8(5)", count: 2 },
    { id: "pci_dss", label: "PCI DSS", citation: "PCI DSS v4.0", count: 1 },
  ],
  packs: [
    {
      id: "dpdp",
      label: "DPDP Act 2023",
      blurb: "The Act's identifiers",
      country: "india",
      count: 2,
      templates: [
        { ...tpl("a", "dpdp", "Aadhaar to USB", "usb"), frameworks: ["dpdp"] },
        { ...tpl("b", "dpdp", "Aadhaar by email", "email"), frameworks: ["dpdp"] },
      ],
    },
    {
      id: "genai",
      label: "GenAI",
      blurb: "Prompts",
      count: 1,
      templates: [
        { ...tpl("c", "genai", "Aadhaar to AI", "ai_prompt"), frameworks: ["pci_dss"] },
      ],
    },
  ],
};

const admin = { role: "admin" } as SessionInfo;

function mount(session: SessionInfo = admin) {
  return render(
    <MemoryRouter>
      <PolicyTemplates session={session} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(policyApi.templates).mockResolvedValue(catalogue as never);
  vi.mocked(api.policies).mockResolvedValue([{ EvalOrder: 50 }] as never);
  vi.mocked(api.content).mockResolvedValue({
    distributing: { confidence_ceilings: {} },
  } as never);
  vi.mocked(api.customDetectors).mockResolvedValue([]);
  vi.mocked(policyApi.simulate).mockResolvedValue({
    evaluated: 10,
    available: 10,
    since: "2026-11-20T00:00:00Z",
    matched: 3,
    by_verdict: { block: 3 },
    newly_blocked: 2,
    affected_users: 1,
    affected_devices: 2,
    samples: [],
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("the template gallery", () => {
  it("shows the server's count and every pack, and a market change re-reads the catalogue", async () => {
    mount();
    expect(await screen.findByText("Aadhaar to USB")).toBeTruthy();
    expect(screen.getByText(/^Start from a tested policy/)).toBeTruthy();
    // One flat grid: the frameworks are chips above, the pack a facet and
    // a tag on each card.
    expect(screen.getByRole("button", { name: /^PCI DSS/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Pack" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "GenAI" })).toBeNull();
    expect(screen.getAllByRole("listitem")).toHaveLength(3);
    fireEvent.change(screen.getByLabelText("Market"), {
      target: { value: "india" },
    });
    await waitFor(() =>
      expect(policyApi.templates).toHaveBeenLastCalledWith("india"),
    );
  });

  it("opens a template in the editor, in Simulate, behind the tenant's own order", async () => {
    mount();
    fireEvent.click(
      await screen.findByRole("button", { name: "Aadhaar to USB: Block" }),
    );
    expect(
      await screen.findByRole("button", { name: "Create policy in Simulate" }),
    ).toBeTruthy();
    expect(screen.getByText(/The policy was created in Simulate/)).toBeTruthy();
    // The grid gives way to the editor.
    expect(screen.queryByRole("button", { name: "Aadhaar by email: Block" })).toBeNull();
  });

  it("narrows by framework and search without changing what the server sent", async () => {
    mount();
    await screen.findByText("Aadhaar to USB");
    fireEvent.click(screen.getByRole("button", { name: /^PCI DSS/ }));
    expect(screen.queryByText("Aadhaar to USB")).toBeNull();
    expect(screen.getByText("Aadhaar to AI")).toBeTruthy();
    expect(screen.getByText("1 of 3 templates")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^All/ }));
    fireEvent.change(screen.getByLabelText("Search templates"), {
      target: { value: "email" },
    });
    expect(screen.getByText("Aadhaar by email")).toBeTruthy();
    expect(screen.queryByText("Aadhaar to AI")).toBeNull();
  });

  it("previews a template and replays it over 7 days without creating anything", async () => {
    mount();
    await screen.findByText("Aadhaar to USB");
    fireEvent.click(screen.getAllByRole("button", { name: "Preview" })[0]!);
    fireEvent.click(
      await screen.findByRole("button", { name: /Simulate on last 7 days/ }),
    );
    await screen.findByText(/would have matched/);
    expect(vi.mocked(policyApi.simulate).mock.calls[0]![0]).toMatchObject({
      name: "Aadhaar to USB",
      window_days: 7,
    });
  });

  it("tells a non-admin that saving needs an admin role, and hides Blank policy", async () => {
    mount({ role: "analyst" } as SessionInfo);
    expect(
      await screen.findByText(/saving the policy it pre-fills needs an admin role/),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Blank policy/ })).toBeNull();
  });

  it("opens the editor as a page of its own, and its back link returns to the gallery", async () => {
    mount();
    fireEvent.click(
      await screen.findByRole("button", { name: "Aadhaar to USB: Block" }),
    );
    await screen.findByRole("button", { name: "Create policy in Simulate" });
    // Only the editor: no gallery header, chips or grid around it.
    expect(screen.queryByRole("heading", { name: "Policy templates", level: 1 })).toBeNull();
    expect(screen.queryByRole("group", { name: "Pack" })).toBeNull();
    fireEvent.click(screen.getByRole("link", { name: "Policy templates" }));
    expect(await screen.findByText("Aadhaar by email")).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: "Create policy in Simulate" }),
    ).toBeNull();
  });

  it("opens Blank policy as the editor page too, and Cancel returns", async () => {
    mount();
    await screen.findByText("Aadhaar to USB");
    fireEvent.click(screen.getByRole("button", { name: /Blank policy/ }));
    await screen.findByRole("button", { name: /Create policy in/ });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(await screen.findByText("Aadhaar to USB")).toBeTruthy();
  });
});
