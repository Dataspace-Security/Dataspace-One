// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    // destinationsApi goes through request.
    request: vi.fn(),
    api: { exportPolicies: vi.fn() },
  };
});

import { api, request } from "../lib/api";
import { Destinations } from "./Destinations";

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const m = {
  request: request as unknown as ReturnType<typeof vi.fn>,
  exportPolicies: api.exportPolicies as unknown as ReturnType<typeof vi.fn>,
};

const admin = {
  user_id: "u",
  tenant_id: "t",
  email: "admin@acme.in",
  role: "admin",
  may_view_evidence: false,
};

const webmail = {
  slug: "personal-webmail",
  name: "Personal webmail",
  domains: ["mail.google.com", "*.yahoo.com"],
  kind: "",
  account_kind: "personal",
  created_at: "",
  updated_at: "",
};

beforeEach(() => {
  m.request.mockImplementation((path: string, init?: RequestInit) => {
    if (path === "/api/v1/destination-groups" && !init?.method)
      return Promise.resolve({ groups: [webmail] });
    if (path.startsWith("/api/v1/destination-groups/stats"))
      return Promise.resolve({
        range: "7d",
        since: "",
        risky_events: 13,
        corporate_events: 0,
        groups: [
          {
            slug: "personal-webmail",
            account_kind: "personal",
            events: 13,
            hosts: [
              {
                pattern: "mail.google.com",
                matched_by: "domain",
                note: "",
                events: 9,
              },
              {
                pattern: "*.yahoo.com",
                matched_by: "subdomains",
                note: "",
                events: 4,
              },
            ],
          },
        ],
      });
    if (path.startsWith("/api/v1/destination-groups/test"))
      return Promise.resolve({
        url: "https://mail.google.com/",
        host: "mail.google.com",
        groups: [
          {
            slug: "personal-webmail",
            name: "Personal webmail",
            matched: true,
            by_pattern: ["mail.google.com"],
          },
        ],
      });
    return Promise.resolve({});
  });
  m.exportPolicies.mockResolvedValue({
    kind: "dssone.policies",
    policies: [
      {
        name: "Customer lists to webmail",
        enabled: true,
        document: {
          match: { all: [{ destination: { groups: ["personal-webmail"] } }] },
        },
      },
      {
        name: "Unrelated",
        enabled: true,
        document: { match: { channel: ["usb"] } },
      },
    ],
  });
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function open(role = "admin") {
  render(
    <MemoryRouter>
      <Destinations
        session={{ ...admin, role } as never}
        onUnauthenticated={() => {}}
      />
    </MemoryRouter>,
  );
}

const puts = () =>
  m.request.mock.calls
    .filter(([, init]) => (init as RequestInit | undefined)?.method === "PUT")
    .map(([, init]) => JSON.parse(String((init as RequestInit).body)));

describe("Destinations", () => {
  it("shows each list as a card with its hosts and the policies that name it", async () => {
    open();
    const card = await screen.findByRole("region", {
      name: "Personal webmail",
    });
    expect(within(card).getByText("mail.google.com")).toBeTruthy();
    expect(within(card).getByText("*.yahoo.com")).toBeTruthy();
    expect(
      within(card).getByText("yahoo.com and every subdomain"),
    ).toBeTruthy();
    // Only the policy whose match names the list is counted.
    expect(await within(card).findByText("1 policy")).toBeTruthy();
  });

  it("shows events per host and the risky total from the server", async () => {
    open();
    const card = await screen.findByRole("region", {
      name: "Personal webmail",
    });
    const link = await within(card).findByRole("link", { name: "9" });
    expect(link.getAttribute("href")).toBe(
      "/events?to=mail.google.com&range=7d",
    );
    expect(within(card).getByText("4")).toBeTruthy();
    expect(within(card).getByText(/13 events in 7 days/)).toBeTruthy();
    expect(screen.getByText("risky events · 7 d")).toBeTruthy();
  });

  it("adds a destination by saving the whole list with the new host appended", async () => {
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    fireEvent.click(
      screen.getByRole("button", { name: "Add a website to Personal webmail" }),
    );
    fireEvent.change(await screen.findByLabelText("Host"), {
      target: { value: "https://outlook.live.com/mail\nmail.google.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    await waitFor(() => expect(puts()).toHaveLength(1));
    expect(puts()[0]).toEqual({
      slug: "personal-webmail",
      name: "Personal webmail",
      domains: ["mail.google.com", "*.yahoo.com", "outlook.live.com"],
      kind: "",
      account_kind: "personal",
    });
    expect(
      await screen.findByText(
        'Saved "Personal webmail". Policies that name it pick up the change at the next publish.',
      ),
    ).toBeTruthy();
  });

  it("removes a host only after a confirmation", async () => {
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    await act(async () => {
      fireEvent.pointerDown(
        screen.getByRole("button", { name: "Actions for *.yahoo.com" }),
        { button: 0 },
      );
    });
    fireEvent.click(await screen.findByRole("menuitem", { name: /Remove/ }));
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toContain(
      "Remove *.yahoo.com from Personal webmail?",
    );
    expect(puts()).toHaveLength(0);
    fireEvent.click(within(dialog).getByRole("button", { name: /Remove/ }));
    await waitFor(() => expect(puts()).toHaveLength(1));
    expect(puts()[0].domains).toEqual(["mail.google.com"]);
  });

  it("says truthfully which host goes and that the rest stay, naming the enabled policies", async () => {
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    await screen.findByText("1 policy");
    await act(async () => {
      fireEvent.pointerDown(
        screen.getByRole("button", { name: "Actions for *.yahoo.com" }),
        { button: 0 },
      );
    });
    fireEvent.click(await screen.findByRole("menuitem", { name: /Remove/ }));
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toContain(
      "1 policy names this list (1 enabled); from the next publish it stops matching *.yahoo.com, and the list's other websites stay as they are.",
    );
  });

  it("refuses to remove a list's last website (delete the list instead)", async () => {
    m.request.mockImplementation((path: string, init?: RequestInit) => {
      if (path === "/api/v1/destination-groups" && !init?.method)
        return Promise.resolve({
          groups: [{ ...webmail, domains: ["mail.google.com"] }],
        });
      return Promise.resolve({});
    });
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    await act(async () => {
      fireEvent.pointerDown(
        screen.getByRole("button", { name: "Actions for mail.google.com" }),
        { button: 0 },
      );
    });
    const item = await screen.findByRole("menuitem", { name: /Last website/ });
    expect(item.getAttribute("aria-disabled")).toBe("true");
    expect(item.getAttribute("title")).toBe(
      "A list needs at least one website; delete the list instead.",
    );
    fireEvent.click(item);
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(puts()).toHaveLength(0);
  });

  it("names the enabled policies in the delete confirm, then deletes", async () => {
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    await screen.findByText("1 policy");
    await act(async () => {
      fireEvent.pointerDown(
        screen.getByRole("button", { name: "Actions for Personal webmail" }),
        { button: 0 },
      );
    });
    fireEvent.click(
      await screen.findByRole("menuitem", { name: /Delete list/ }),
    );
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toContain("Customer lists to webmail");
    fireEvent.click(
      within(dialog).getByRole("button", { name: /Delete Personal webmail/ }),
    );
    await waitFor(() =>
      expect(m.request).toHaveBeenCalledWith(
        "/api/v1/destination-groups/personal-webmail",
        { method: "DELETE" },
      ),
    );
  });

  it("tests an address with Enter and says which lists catch it", async () => {
    open();
    const input = await screen.findByLabelText("Address to test");
    fireEvent.change(input, { target: { value: "https://mail.google.com/" } });
    fireEvent.submit(input.closest("form")!);
    expect((await screen.findByRole("status")).textContent).toBe(
      "mail.google.com is in Personal webmail (by mail.google.com).",
    );
  });

  it("gives a read-only role no way to change a list", async () => {
    open("analyst");
    await screen.findByRole("region", { name: "Personal webmail" });
    expect(screen.queryByRole("button", { name: /New list/ })).toBeNull();
    expect(
      screen.queryByRole("button", { name: /Add destination/ }),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Actions for Personal webmail" }),
    ).toBeNull();
    expect(screen.queryByText("Suggested lists")).toBeNull();
  });

  it("moves a host to another list: added there first, then taken out here", async () => {
    const genai = {
      ...webmail,
      slug: "genai",
      name: "GenAI services",
      domains: ["chatgpt.com"],
      account_kind: "mixed",
    };
    m.request.mockImplementation((path: string, init?: RequestInit) => {
      if (path === "/api/v1/destination-groups" && !init?.method)
        return Promise.resolve({ groups: [webmail, genai] });
      return Promise.resolve({});
    });
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    await act(async () => {
      fireEvent.pointerDown(
        screen.getByRole("button", { name: "Actions for *.yahoo.com" }),
        { button: 0 },
      );
    });
    fireEvent.click(
      await screen.findByRole("menuitem", { name: /Move to another list/ }),
    );
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByLabelText("Move to")).toBeTruthy();
    expect(puts()).toHaveLength(0);
    fireEvent.click(within(dialog).getByRole("button", { name: /Move host/ }));
    await waitFor(() => expect(puts()).toHaveLength(2));
    expect(puts().map((p) => [p.slug, p.domains])).toEqual([
      ["genai", ["chatgpt.com", "*.yahoo.com"]],
      ["personal-webmail", ["mail.google.com"]],
    ]);
    expect(
      await screen.findByText(
        /Moved \*\.yahoo\.com from "Personal webmail" to "GenAI services"/,
      ),
    ).toBeTruthy();
  });

  it("offers no move while there is only one list", async () => {
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    await act(async () => {
      fireEvent.pointerDown(
        screen.getByRole("button", { name: "Actions for *.yahoo.com" }),
        { button: 0 },
      );
    });
    await screen.findByRole("menuitem", { name: /Remove/ });
    expect(
      screen.queryByRole("menuitem", { name: /Move to another list/ }),
    ).toBeNull();
  });
});
