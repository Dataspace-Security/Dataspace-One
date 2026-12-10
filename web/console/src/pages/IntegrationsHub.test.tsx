// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

/*
 * Integrations (PRD 20): every integration's last success and failure; an
 * OAuth client's secret is shown once at registration; a pushed stream
 * needs an https address and its signing secret is shown once.
 */

vi.mock("../lib/platformGaps", async (importOriginal) => {
  const real = await importOriginal<typeof import("../lib/platformGaps")>();
  return {
    ...real,
    platformApi: {
      integrationHealth: vi.fn(),
      oauthClients: vi.fn(),
      createOAuthClient: vi.fn(),
      rotateOAuthClient: vi.fn(),
      revokeOAuthClient: vi.fn(),
      streams: vi.fn(),
      createStream: vi.fn(),
      setStreamEnabled: vi.fn(),
      deleteStream: vi.fn(),
    },
  };
});

import { platformApi } from "../lib/platformGaps";
import { IntegrationsHub } from "./IntegrationsHub";

const m = vi.mocked(platformApi);
const admin = {
  user_id: "u",
  tenant_id: "t",
  email: "a@x",
  role: "admin",
  may_view_evidence: false,
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function setup() {
  m.integrationHealth.mockResolvedValue({
    integrations: [
      {
        category: "SIEM",
        name: "splunk",
        enabled: true,
        last_ok_at: "2026-12-09T10:00:00Z",
        state: "ok",
        link: "/siem",
      },
      {
        category: "LDAP sign-in",
        name: "ldaps://dc1",
        enabled: true,
        last_error: "could not reach it",
        last_error_at: "2026-12-09T11:00:00Z",
        state: "failing",
        link: "/settings/sign-in",
      },
    ],
    counts: { ok: 1, failing: 1, idle: 0, disabled: 0 },
  });
  m.oauthClients.mockResolvedValue({
    clients: [],
    scopes: ["events:read", "incidents:read"],
    token_path: "/api/v1/oauth/token",
  });
  m.streams.mockResolvedValue({ consumers: [], retention_days: 7 });
  render(
    <MemoryRouter>
      <IntegrationsHub session={admin} onUnauthenticated={vi.fn()} />
    </MemoryRouter>,
  );
}

describe("Integrations", () => {
  it("lists each integration's state, last success and last failure", async () => {
    setup();
    expect(await screen.findByText("Failing")).toBeTruthy();
    expect(screen.getByText("Working")).toBeTruthy();
    expect(screen.getByText(/could not reach it/)).toBeTruthy();
    // The heading matches the navigation entry that opens the page.
    expect(
      screen.getByRole("heading", { level: 1, name: "Integration health" }),
    ).toBeTruthy();
  });

  it("registers an OAuth client and shows its secret once", async () => {
    setup();
    m.createOAuthClient.mockResolvedValue({
      client: {
        id: "c1",
        client_id: "dsoc_abc",
        name: "soar",
        role: "analyst",
        scopes: ["events:read"],
        token_ttl_seconds: 900,
        created_at: "",
        live_tokens: 0,
      },
      client_secret: "dsdlp_ocs_SECRET",
    });
    fireEvent.change(await screen.findByLabelText("Client name"), {
      target: { value: "soar" },
    });
    fireEvent.click(screen.getByLabelText("events:read"));
    fireEvent.click(screen.getByRole("button", { name: "Register client" }));
    expect(await screen.findByText("dsdlp_ocs_SECRET")).toBeTruthy();
    expect(m.createOAuthClient).toHaveBeenCalledWith({
      name: "soar",
      scopes: ["events:read"],
    });
  });

  it("needs an https address for a pushed stream", async () => {
    setup();
    m.createStream.mockResolvedValue({
      consumer: {
        id: "s1",
        name: "soar-push",
        kinds: ["audit"],
        mode: "push",
        enabled: true,
        cursor: "1-0",
        delivered: 0,
        pending: 0,
        failures: 0,
      },
      signing_secret: "abc123",
    });
    fireEvent.change(await screen.findByLabelText("Stream name"), {
      target: { value: "soar-push" },
    });
    fireEvent.keyDown(screen.getByLabelText("Delivery"), { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "Pushed to HTTPS" }));
    const add = screen.getByRole("button", {
      name: "Add stream",
    }) as HTMLButtonElement;
    fireEvent.change(screen.getByLabelText("Push address"), {
      target: { value: "http://plain.example" },
    });
    expect(add.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Push address"), {
      target: { value: "https://soar.example/in" },
    });
    fireEvent.click(add);
    expect(await screen.findByText("abc123")).toBeTruthy();
    expect(m.createStream).toHaveBeenCalledWith({
      name: "soar-push",
      kinds: ["event"],
      mode: "push",
      push_url: "https://soar.example/in",
    });
  });
});
