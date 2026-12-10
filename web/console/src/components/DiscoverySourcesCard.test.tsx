// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

Element.prototype.scrollIntoView ??= () => {};
import { api } from "../lib/api";
import {
  DiscoverySourcesCard,
  NetworkObserversCard,
} from "./DiscoverySourcesCard";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("DiscoverySourcesCard", () => {
  it("saves an LDAP source with its fields and reads it", async () => {
    vi.spyOn(api, "discoverySources").mockResolvedValue({
      sources: [
        {
          kind: "ldap",
          config: {},
          connected_at: "2026-12-09T00:00:00Z",
          read_count: 0,
        },
      ],
    });
    const put = vi.spyOn(api, "putDiscoverySource").mockResolvedValue({});
    const read = vi
      .spyOn(api, "readDiscoverySource")
      .mockResolvedValue({ read: 5, new_without_agent: 2, groups: 3 });
    render(<DiscoverySourcesCard onUnauthenticated={() => {}} />);
    fireEvent.keyDown(await screen.findByLabelText("Source kind"), {
      key: "ArrowDown",
    });
    fireEvent.click(
      screen.getByRole("option", { name: "Active Directory (LDAP)" }),
    );
    fireEvent.change(screen.getByLabelText("Server"), {
      target: { value: "ldaps://dc1:636" },
    });
    fireEvent.change(screen.getByLabelText("Base DN"), {
      target: { value: "DC=corp" },
    });
    fireEvent.change(screen.getByLabelText("Credential"), {
      target: { value: "pw" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save connection" }));
    await waitFor(() =>
      expect(put).toHaveBeenCalledWith(
        "ldap",
        { ldap_url: "ldaps://dc1:636", base_dn: "DC=corp" },
        "pw",
      ),
    );
    fireEvent.click(screen.getByRole("button", { name: "Read now" }));
    expect(
      await screen.findByText(
        /Read 5 machines, 2 new without the agent, 3 groups/,
      ),
    ).toBeTruthy();
    expect(read).toHaveBeenCalledWith("ldap");
  });
});

describe("NetworkObserversCard", () => {
  it("turns a device into an observer", async () => {
    vi.spyOn(api, "networkObservers").mockResolvedValue({ observers: [] });
    vi.spyOn(api, "devices").mockResolvedValue([
      { ID: "d1", Hostname: "lab-01" } as never,
    ]);
    const set = vi
      .spyOn(api, "setNetworkObserver")
      .mockResolvedValue({ network_observer: true });
    render(<NetworkObserversCard onUnauthenticated={() => {}} />);
    const obsTrigger = screen.getByLabelText("Device to observe from");
    await waitFor(() => {
      fireEvent.keyDown(obsTrigger, { key: "ArrowDown" });
      expect(screen.getByRole("option", { name: "lab-01" })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("option", { name: "lab-01" }));
    fireEvent.click(
      screen.getByRole("button", { name: "Observe from this device" }),
    );
    await waitFor(() => expect(set).toHaveBeenCalledWith("d1", true));
  });
});
