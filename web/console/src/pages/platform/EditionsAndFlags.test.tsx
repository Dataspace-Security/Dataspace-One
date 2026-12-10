// @vitest-environment jsdom
// The platform pricing tab's editions sheet (PRD 47) and the operator's
// feature flags (PRD 23): a flag flip goes to the API scoped to the workspace
// typed, or to every workspace when none is.
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";

vi.mock("../../lib/platformApi", () => ({
  platformApi: {
    editions: vi.fn(),
    flags: vi.fn(),
    setFlag: vi.fn(),
    clearFlag: vi.fn(),
  },
}));

import { platformApi } from "../../lib/platformApi";
import { EditionsCard, FlagsCard } from "./EditionsAndFlags";

const m = platformApi as unknown as {
  editions: ReturnType<typeof vi.fn>;
  flags: ReturnType<typeof vi.fn>;
  setFlag: ReturnType<typeof vi.fn>;
  clearFlag: ReturnType<typeof vi.fn>;
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("platform editions", () => {
  it("shows every edition, Unified included, and the vulnerability prices", async () => {
    m.editions.mockResolvedValue({
      currency: "INR",
      unit: "per endpoint per month",
      editions: [
        {
          sku: "unified",
          name: "Unified",
          description: "",
          products: ["dlp", "patcher", "vulnerability"],
          cross_module_features: ["sensitive_first_patching"],
          features: [],
          price_paise: 15000,
          sum_of_parts_paise: 18500,
        },
      ],
      products: [
        {
          product: "vulnerability",
          defaults: ["vuln_inventory"],
          paid: [{ feature: "risk_ranking", placeholder_paise: 1000 }],
        },
      ],
    });
    render(<EditionsCard onSignedOut={() => {}} />);
    expect(await screen.findByText("Unified")).toBeTruthy();
    expect(screen.getByText("₹150")).toBeTruthy();
    expect(
      screen.getByText(/Patch first where the sensitive data is/),
    ).toBeTruthy();
    expect(screen.getByText(/risk ranking ₹10/)).toBeTruthy();
  });
});

describe("platform feature flags", () => {
  it("turns a dark flag on for one workspace", async () => {
    m.flags.mockResolvedValue({
      catalogue: [
        {
          name: "unified_edition",
          description: "Offer Unified.",
          default: false,
          stage: "dark",
        },
      ],
      overrides: [],
    });
    m.setFlag.mockResolvedValue({});
    render(<FlagsCard onSignedOut={() => {}} />);
    await screen.findByText("unified_edition");
    expect(screen.getByText(/dark launch, default off/)).toBeTruthy();

    fireEvent.change(screen.getByLabelText(/Workspace address/), {
      target: { value: "acme-bank" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Turn on for workspace acme-bank" }),
    );
    await waitFor(() =>
      expect(m.setFlag).toHaveBeenCalledWith(
        "unified_edition",
        true,
        "acme-bank",
        "",
      ),
    );
    expect(
      await screen.findByText("unified_edition is on for workspace acme-bank."),
    ).toBeTruthy();
  });

  it("shows existing overrides and clears one for every workspace", async () => {
    m.flags.mockResolvedValue({
      catalogue: [
        {
          name: "support_bundles",
          description: "",
          default: true,
          stage: "on",
        },
      ],
      overrides: [
        {
          flag: "support_bundles",
          tenant_slug: "beta-nbfc",
          enabled: false,
          note: "",
          updated_by: "op",
          updated_at: "",
        },
      ],
    });
    m.clearFlag.mockResolvedValue({});
    render(<FlagsCard onSignedOut={() => {}} />);
    expect(await screen.findByText(/beta-nbfc off/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Clear override" }));
    await waitFor(() =>
      expect(m.clearFlag).toHaveBeenCalledWith("support_bundles", ""),
    );
  });
});
