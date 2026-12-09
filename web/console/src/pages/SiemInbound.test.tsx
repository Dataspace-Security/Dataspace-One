// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../lib/api";
import {
  INBOUND_EXAMPLES,
  SiemInboundDialog,
  inboundKeyName,
  inboundURL,
} from "./SiemInbound";

// Radix measures the dialog's content.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as never;

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("SIEM inbound", () => {
  it("names the key and the address after the destination", () => {
    expect(inboundKeyName("soc")).toBe("siem-in-soc");
    expect(inboundURL("https://one.example.com/", "soc")).toBe(
      "https://one.example.com/api/v1/siem-inbound/soc",
    );
  });

  it("mints a siem:inbound key once and shows it with every message type", async () => {
    const create = vi
      .spyOn(api, "createAPIKey")
      .mockResolvedValue({ token: "dsdlp_sat_SECRET", key: {} as never });
    render(
      <SiemInboundDialog destination="soc" open onOpenChange={() => {}} />,
    );
    for (const ex of INBOUND_EXAMPLES) {
      expect(screen.getByRole("region", { name: ex.title })).toBeTruthy();
    }
    expect(screen.queryByText("dsdlp_sat_SECRET")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Create inbound key" }));
    await waitFor(() =>
      expect(create).toHaveBeenCalledWith({
        name: "siem-in-soc",
        scopes: ["siem:inbound"],
        expires_in_days: 365,
      }),
    );
    expect(await screen.findByText("dsdlp_sat_SECRET")).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: "Create inbound key" }),
    ).toBeNull();
  });

  it("says why when the key waits for a second person's approval", async () => {
    vi.spyOn(api, "createAPIKey").mockResolvedValue({
      approval_id: "a1",
      message: "needs another member of this workspace to approve it",
    } as never);
    render(
      <SiemInboundDialog destination="soc" open onOpenChange={() => {}} />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Create inbound key" }));
    expect(await screen.findByText(/needs another member/)).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Create inbound key" }),
    ).toBeTruthy();
  });
});
