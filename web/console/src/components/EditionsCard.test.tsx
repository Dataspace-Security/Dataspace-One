// @vitest-environment jsdom
// PRD 47: the billing page lists the editions with per-endpoint prices and
// the saving against buying the same features one by one; Unified's
// cross-module features are named; a failed load shows nothing.
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { EditionsCard } from "./EditionsCard";
import type { EditionsResponse } from "../lib/editions";

afterEach(cleanup);

const response: EditionsResponse = {
  currency: "INR",
  unit: "per endpoint per month",
  unified_available: true,
  editions: [
    {
      sku: "dlp",
      name: "DLP",
      description: "Data loss prevention.",
      products: ["dlp"],
      cross_module_features: null,
      features: [],
      price_paise: 9000,
      sum_of_parts_paise: 10000,
    },
    {
      sku: "unified",
      name: "Unified",
      description: "Both, on one agent.",
      products: ["dlp", "patcher", "vulnerability"],
      cross_module_features: ["unified_risk"],
      features: [],
      price_paise: 15000,
      sum_of_parts_paise: 18500,
    },
  ],
};

describe("EditionsCard", () => {
  it("lists each edition with its price, products and saving", async () => {
    render(<EditionsCard load={() => Promise.resolve(response)} />);
    const unified = await screen.findByRole("listitem", {
      name: "Unified edition",
    });
    expect(unified.textContent).toContain("₹150");
    expect(unified.textContent).toContain("DLP + Patch + Vulnerability");
    expect(unified.textContent).toContain("19% less");
    expect(unified.textContent).toContain(
      "One risk score from sensitive data and exploitable vulnerabilities",
    );
    expect(
      screen.getByRole("listitem", { name: "DLP edition" }).textContent,
    ).toContain("₹90");
  });

  it("renders nothing when the editions cannot be read", async () => {
    let rejected = false;
    const { container } = render(
      <EditionsCard
        load={() => {
          rejected = true;
          return Promise.reject(new Error("down"));
        }}
      />,
    );
    await waitFor(() => expect(rejected).toBe(true));
    expect(container.textContent).toBe("");
  });
});
