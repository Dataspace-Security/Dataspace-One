// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { toolsApi, type ToolAsset, type ToolConnection } from "../lib/tools";
import { ConnectedTools } from "./ConnectedTools";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const s1: ToolConnection = {
  id: "c1",
  kind: "sentinelone",
  name: "s1-prod",
  url: "https://acme.sentinelone.net",
  config: {},
  has_secret: true,
  enabled: true,
  actions_enabled: true,
  interval_minutes: 60,
  health: "ok",
  items_seen: 2,
  items_mapped: 1,
};

const host: ToolAsset = {
  connection_id: "c1",
  external_id: "agent-1",
  asset_kind: "edr_host",
  hostname: "fin-lt-042",
  risk: "high",
  open_alerts: 1,
  details: { alerts: [{ id: "t1", title: "mimikatz.exe", severity: "high" }] },
  device_id: "d1",
  matched_by: "serial",
};

function mockApi() {
  vi.spyOn(toolsApi, "list").mockResolvedValue({
    connections: [s1],
    kinds: ["sentinelone"],
  });
  vi.spyOn(toolsApi, "health").mockResolvedValue({
    integrations: [
      {
        area: "siem",
        kind: "elastic",
        name: "es",
        enabled: true,
        health: "failing",
        last_error: "401 Unauthorized",
        link: "/siem",
      },
      {
        area: "tool",
        kind: "sentinelone",
        name: "s1-prod",
        enabled: true,
        health: "ok",
        link: "/integrations/tools",
      },
    ],
  });
  vi.spyOn(toolsApi, "assets").mockResolvedValue({ assets: [host] });
}

function show(canEdit = true) {
  render(
    <MemoryRouter>
      <ConnectedTools canEdit={canEdit} onUnauthenticated={vi.fn()} />
    </MemoryRouter>,
  );
}

describe("ConnectedTools", () => {
  it("shows every integration's health, failing ones with their error", async () => {
    mockApi();
    show();
    expect(await screen.findByText("401 Unauthorized")).toBeTruthy();
    expect(screen.getAllByText("Failing").length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: "es" }).getAttribute("href")).toBe(
      "/siem",
    );
  });

  it("tests a connection and reports what it proved", async () => {
    mockApi();
    const test = vi.spyOn(toolsApi, "test").mockResolvedValue({
      ok: true,
      message: "Connected to SentinelOne; 2 agents are visible.",
    });
    show();
    fireEvent.click(
      await screen.findByRole("button", { name: "Test connection" }),
    );
    await waitFor(() => expect(test).toHaveBeenCalledWith("s1-prod"));
    expect(await screen.findByText(/2 agents are visible/)).toBeTruthy();
  });

  it("asks for approval to contain a host and never calls the EDR itself", async () => {
    mockApi();
    const ask = vi.spyOn(toolsApi, "requestAction").mockResolvedValue({
      approval_id: "a1",
      message:
        "This needs a second person to approve it. Nothing is sent to SentinelOne until they do.",
    });
    show();
    fireEvent.click(
      await screen.findByRole("button", { name: /Show what it read/ }),
    );
    expect(await screen.findByText("fin-lt-042")).toBeTruthy();
    expect(screen.getByText("matched by serial")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: /Disconnect from network/ }),
    );
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "credential theft on this laptop" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Ask for approval" }));
    await waitFor(() =>
      expect(ask).toHaveBeenCalledWith("s1-prod", {
        external_id: "agent-1",
        action: "isolate",
        reason: "credential theft on this laptop",
      }),
    );
    expect(await screen.findByText(/second person to approve/)).toBeTruthy();
  });

  it("hides the editing controls from a reader", async () => {
    mockApi();
    show(false);
    await screen.findByText("s1-prod", { selector: "strong" });
    expect(
      screen.queryByRole("button", { name: "Test connection" }),
    ).toBeNull();
    expect(
      screen.queryByRole("region", { name: "Add a connection" }),
    ).toBeNull();
  });
});
