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
import { MemoryRouter } from "react-router-dom";

/*
 * API & developers after the restyle: the same key and webhook flows as
 * before -- the create form submits on Enter, the token is shown once in
 * full with Copy and Done, revoke is a two-step confirm, "Never" is an
 * owner's choice, and the webhooks block is an owner-or-admin control.
 */

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      apiKeys: vi.fn(),
      apiKeyLimits: vi.fn(),
      createAPIKey: vi.fn(),
      revokeAPIKey: vi.fn(),
      webhooks: vi.fn(),
      webhookDeliveries: vi.fn(),
      createWebhook: vi.fn(),
      testWebhook: vi.fn(),
      deleteWebhook: vi.fn(),
      members: vi.fn(async () => []),
      serviceAccounts: vi.fn(async () => []),
    },
  };
});

import { api } from "../lib/api";
import { Developers } from "./Developers";

const m = vi.mocked(api);

const key = (over: Record<string, unknown> = {}) => ({
  id: "k1",
  name: "siem-export",
  prefix: "7Hq2aB9x",
  scopes: ["events:read", "incidents:write"],
  role: "analyst",
  service_account_id: "s1",
  last_used_at: null,
  expires_at: new Date(Date.now() + 90 * 86_400_000).toISOString(),
  revoked_at: null,
  created_by: null,
  created_at: "2026-10-25T10:00:00Z",
  usable: true,
  ...over,
});

const session = (role: string) => ({
  user_id: "u",
  tenant_id: "t",
  email: `${role}@acme.in`,
  role,
  may_view_evidence: false,
});

function show(role = "owner") {
  return render(
    <MemoryRouter>
      <Developers
        session={session(role) as never}
        onUnauthenticated={() => {}}
      />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.stubGlobal(
    "matchMedia",
    (query: string) =>
      ({
        matches: false,
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }) as unknown as MediaQueryList,
  );
  m.apiKeys.mockResolvedValue({ keys: [key()], scopes: [] } as never);
  m.apiKeyLimits.mockResolvedValue({
    requests: {
      limit: 600,
      window_seconds: 60,
      scope: "key",
      observed: null,
      note: "no running total",
    },
  } as never);
  m.webhooks.mockResolvedValue({ endpoints: [], events: null } as never);
  m.webhookDeliveries.mockResolvedValue([] as never);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

describe("the API & developers page", () => {
  it("lists a key by its stored prefix and its scopes, never more of the secret", async () => {
    show();
    expect(await screen.findByText("siem-export")).toBeTruthy();
    expect(screen.getByText("dsdlp_sat_7Hq2aB9x…")).toBeTruthy();
    expect(screen.getByText("events:read")).toBeTruthy();
    expect(screen.getByText("incidents:write")).toBeTruthy();
  });

  it("holds the service accounts beside the API keys", async () => {
    show();
    await screen.findByText("siem-export");
    expect(document.getElementById("service-accounts")).toBeTruthy();
    await waitFor(() => expect(m.serviceAccounts).toHaveBeenCalled());
    // The form stacks its fields below sm instead of squeezing four across.
    const grid = screen
      .getByLabelText("Identifier")
      .closest('[data-slot="sa-form-grid"]') as HTMLElement;
    expect(grid.className).toMatch(/(^| )grid-cols-1( |$)/);
    expect(grid.className).toContain("sm:grid-cols-[2fr_2fr_1fr_auto]");
  });

  it("creates a key on Enter and shows the full token once, until Done", async () => {
    m.createAPIKey.mockResolvedValue({
      token: "dsdlp_sat_SECRETVALUE_0123456789",
      key: key({ id: "k2", name: "splunk-pull" }),
    } as never);
    show();
    await screen.findByText("siem-export");
    fireEvent.click(screen.getByRole("button", { name: /Create key/ }));
    const name = screen.getByLabelText("Name");
    fireEvent.change(name, { target: { value: "  splunk-pull " } });
    fireEvent.submit(name.closest("form")!);

    await waitFor(() =>
      expect(m.createAPIKey).toHaveBeenCalledWith({
        name: "splunk-pull",
        scopes: ["events:read", "incidents:read"],
        expires_in_days: 90,
      }),
    );
    expect(await screen.findByText("Key created: splunk-pull")).toBeTruthy();
    // Partly hidden until Reveal (the mockup); Copy copies the whole key.
    expect(screen.queryByText("dsdlp_sat_SECRETVALUE_0123456789")).toBeNull();
    expect(
      screen.getByLabelText("New API key, partly hidden").textContent,
    ).toMatch(/^dsdlp_sat_SE•+6789$/);
    expect(screen.getByRole("button", { name: /Copy/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Reveal" }));
    expect(screen.getByText("dsdlp_sat_SECRETVALUE_0123456789")).toBeTruthy();
    // Done waits for "I've stored this key somewhere safe".
    const done = screen.getByRole("button", {
      name: "Done",
    }) as HTMLButtonElement;
    expect(done.disabled).toBe(true);
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: "I've stored this key somewhere safe",
      }),
    );
    expect(done.disabled).toBe(false);
    fireEvent.click(done);
    expect(screen.queryByText("dsdlp_sat_SECRETVALUE_0123456789")).toBeNull();
  });

  it("gives an auditor a read-only page: no Create key form, no key list request", async () => {
    show("auditor");
    expect(await screen.findByText(/Read-only for your role/)).toBeTruthy();
    const create = screen.getByRole("button", {
      name: /Create key/,
    }) as HTMLButtonElement;
    expect(create.disabled).toBe(true);
    fireEvent.click(create);
    expect(screen.queryByLabelText("Name")).toBeNull();
    expect(m.apiKeys).not.toHaveBeenCalled();
  });

  it("says an Admin-level key waits for a second person, and shows no token", async () => {
    const msg =
      "A key with these scopes acts as an Admin, and creating that Admin-level account needs another member of this workspace to approve it. Nothing was created. Once they approve it in Change approvals, create the key again to get its token.";
    m.createAPIKey.mockResolvedValue({
      approval_id: "a-1",
      status: "pending",
      message: msg,
    } as never);
    show();
    await screen.findByText("siem-export");
    fireEvent.click(screen.getByRole("button", { name: /Create key/ }));
    const name = screen.getByLabelText("Name");
    fireEvent.change(name, { target: { value: "okta-scim" } });
    fireEvent.submit(name.closest("form")!);
    expect(await screen.findByText(msg)).toBeTruthy();
    expect(screen.queryByText(/Key created/)).toBeNull();
  });

  it("names who created a key, and lays keys out as cards on a phone", async () => {
    m.apiKeys.mockResolvedValue({
      keys: [key({ created_by: "u-9" })],
      scopes: [],
    } as never);
    m.members.mockResolvedValue([
      { id: "u-9", email: "anita.m@acme.in", role: "admin" },
    ] as never);
    const { container } = show();
    expect(await screen.findByText("anita.m")).toBeTruthy();
    const th = Array.from(container.querySelectorAll("th")).map(
      (t) => t.textContent,
    );
    expect(th).toContain("Created by");
    expect(container.querySelector("table")!.className).toContain(
      "table-cards",
    );
    expect(container.querySelector('td[data-label="Expires"]')).not.toBeNull();
  });

  it("offers a key that never expires to an owner only", async () => {
    show("admin");
    await screen.findByText("siem-export");
    fireEvent.click(screen.getByRole("button", { name: /Create key/ }));
    fireEvent.keyDown(screen.getByLabelText("Expires"), { key: "ArrowDown" });
    const never = screen.getByRole("option", { name: "Never (owners only)" });
    expect(never.getAttribute("aria-disabled")).toBe("true");
  });

  it("revokes only after the second, confirming click", async () => {
    m.revokeAPIKey.mockResolvedValue(undefined as never);
    show();
    await screen.findByText("siem-export");
    fireEvent.click(screen.getByRole("button", { name: /Revoke/ }));
    expect(m.revokeAPIKey).not.toHaveBeenCalled();
    expect(screen.getByText("Scripts using it fail at once.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(m.revokeAPIKey).toHaveBeenCalledWith("k1"));
    expect(
      await screen.findByText("Revoked siem-export. Written to the audit log."),
    ).toBeTruthy();
  });

  it("drops the Just created chip from a key revoked in the same visit", async () => {
    const fresh = key({ id: "k2", name: "splunk-pull" });
    m.createAPIKey.mockResolvedValue({
      token: "dsdlp_sat_SECRETVALUE",
      key: fresh,
    } as never);
    m.revokeAPIKey.mockResolvedValue(undefined as never);
    show();
    await screen.findByText("siem-export");
    m.apiKeys.mockResolvedValue({ keys: [key(), fresh], scopes: [] } as never);
    fireEvent.click(screen.getByRole("button", { name: /Create key/ }));
    const name = screen.getByLabelText("Name");
    fireEvent.change(name, { target: { value: "splunk-pull" } });
    fireEvent.submit(name.closest("form")!);
    await screen.findByText("Key created: splunk-pull");
    // The token panel is still open: the new row carries the chip.
    const row = (
      await screen.findByText("splunk-pull", { selector: "td *" })
    ).closest("tr")!;
    expect(within(row).getByText("Just created")).toBeTruthy();

    m.apiKeys.mockResolvedValue({
      keys: [
        key(),
        { ...fresh, revoked_at: "2026-11-28T00:00:00Z", usable: false },
      ],
      scopes: [],
    } as never);
    fireEvent.click(within(row).getByRole("button", { name: /Revoke/ }));
    fireEvent.click(within(row).getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(m.revokeAPIKey).toHaveBeenCalledWith("k2"));
    await waitFor(() =>
      expect(
        screen.getByText("splunk-pull", { selector: "td *" }).closest("tr")!
          .textContent,
      ).toContain("revoked"),
    );
    const after = screen
      .getByText("splunk-pull", { selector: "td *" })
      .closest("tr")!;
    expect(within(after).queryByText("Just created")).toBeNull();
    expect(after.getAttribute("data-new")).toBeNull();
  });

  it("keeps a revoked key listed, with no Revoke button", async () => {
    m.apiKeys.mockResolvedValue({
      keys: [key({ revoked_at: "2026-11-01T00:00:00Z", usable: false })],
      scopes: [],
    } as never);
    show();
    expect(await screen.findByText("· revoked")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Revoke/ })).toBeNull();
  });

  it("tells an analyst who manages webhooks, without asking the server for them", async () => {
    show("analyst");
    expect(
      await screen.findByText(
        "Webhook endpoints are managed by owners and admins.",
      ),
    ).toBeTruthy();
    expect(m.webhooks).not.toHaveBeenCalled();
  });

  it("adds an endpoint, shows its secret once and sends a test", async () => {
    m.createWebhook.mockResolvedValue({
      endpoint: {
        id: "w1",
        url: "https://hooks.acme.in/dss",
        events: [],
        enabled: true,
        failing: false,
        created_at: "",
      },
      secret: "whsec_ONCE",
    } as never);
    m.testWebhook.mockResolvedValue({ ok: true, status: 200 } as never);
    show();
    fireEvent.click(await screen.findByRole("button", { name: /Add webhook/ }));
    const url = screen.getByLabelText("URL");
    fireEvent.change(url, { target: { value: "https://hooks.acme.in/dss" } });
    fireEvent.submit(url.closest("form")!);
    await waitFor(() =>
      expect(m.createWebhook).toHaveBeenCalledWith(
        "https://hooks.acme.in/dss",
        ["incident.created", "incident.resolved"],
      ),
    );
    expect(await screen.findByText("whsec_ONCE")).toBeTruthy();
    expect(
      await screen.findByText("Endpoint added. Test delivery returned 200."),
    ).toBeTruthy();
    expect(m.testWebhook).toHaveBeenCalledWith("w1");
  });

  it("says when a failing delivery is next retried, on the endpoint and in Recent deliveries", async () => {
    const next = new Date(Date.now() + 4 * 60_000).toISOString();
    m.webhooks.mockResolvedValue({
      endpoints: [
        {
          id: "w1",
          url: "https://hooks.acme.in/dss",
          events: ["incident.created"],
          enabled: true,
          failing: true,
          created_at: "",
        },
      ],
      events: null,
    } as never);
    m.webhookDeliveries.mockResolvedValue([
      {
        id: "d1",
        endpoint_id: "w1",
        host: "hooks.acme.in",
        event: "incident.created",
        state: "retrying",
        attempt: 3,
        max_attempts: 5,
        status: 502,
        next_attempt_at: next,
        created_at: new Date().toISOString(),
      },
    ] as never);
    const { container } = show();
    expect(
      await screen.findByText(/Retrying, attempt 3 of 5 · next in 4m/),
    ).toBeTruthy();
    expect(screen.getByText("next try in 4m")).toBeTruthy();
    const deliveries = container.querySelector(
      'section[aria-labelledby="deliveries-title"] table',
    )!;
    expect(deliveries.className).toContain("table-cards");
    expect(screen.getByRole("button", { name: "Deliveries" })).toBeTruthy();
  });

  it("shows the request limit, and no invented call count", async () => {
    show();
    const card = (await screen.findByText("Limits")).closest("section")!;
    expect(await within(card).findByText("600 requests")).toBeTruthy();
    expect(within(card).getByText(/live count not kept/)).toBeTruthy();
  });
});
