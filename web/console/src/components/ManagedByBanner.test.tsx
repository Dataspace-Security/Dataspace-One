// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ManagedByBanner } from "./ManagedByBanner";

const acme = {
  partners: [
    {
      partner_id: "p1",
      display_name: "Acme MSSP",
      support_email: "soc@acme.example",
      support_url: "https://acme.example/help",
      has_logo: false,
    },
  ],
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("ManagedByBanner", () => {
  it("names the partner and its support for the customer's own people", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Response.json(acme)),
    );
    render(<ManagedByBanner partnerSession={false} />);
    await screen.findByText(/Managed by Acme MSSP/);
    expect(
      screen
        .getByRole("link", { name: "soc@acme.example" })
        .getAttribute("href"),
    ).toBe("mailto:soc@acme.example");
    expect(
      screen.getByRole("link", { name: "support" }).getAttribute("rel"),
    ).toContain("noopener");
  });

  it("tells a partner's staff they are in a customer's workspace", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Response.json(acme)),
    );
    render(<ManagedByBanner partnerSession />);
    expect(await screen.findByRole("status")).toHaveProperty("textContent");
    await screen.findByText(/as Acme MSSP/);
  });

  it("says nothing when no partner manages the workspace", async () => {
    const fetch = vi.fn(async () => Response.json({ partners: [] }));
    vi.stubGlobal("fetch", fetch);
    const { container } = render(<ManagedByBanner partnerSession={false} />);
    await vi.waitFor(() => expect(fetch).toHaveBeenCalled());
    expect(container.textContent).toBe("");
  });
});
