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

import { ApiError, api, request } from "../lib/api";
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
  created_at: "2026-11-01T10:00:00Z",
  updated_at: "2026-11-02T10:00:00.123456Z",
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

const posts = () =>
  m.request.mock.calls
    .filter(([, init]) => (init as RequestInit | undefined)?.method === "POST")
    .map(([, init]) => JSON.parse(String((init as RequestInit).body)));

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
      expected_updated_at: "2026-11-02T10:00:00.123456Z",
    });
    expect(m.request.mock.calls.find(([, i]) => i?.method === "PUT")?.[0]).toBe(
      "/api/v1/destination-groups/personal-webmail",
    );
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

  it("says in the empty state why Add destination is off with no lists", async () => {
    const base = m.request.getMockImplementation()! as (
      path: string,
      init?: RequestInit,
    ) => Promise<unknown>;
    m.request.mockImplementation((path: string, init?: RequestInit) =>
      path === "/api/v1/destination-groups" && !init?.method
        ? Promise.resolve({ groups: [] })
        : base(path, init),
    );
    open();
    expect(await screen.findByText("No lists yet.")).toBeTruthy();
    expect(
      screen.getByText(/Add destination turns on once a list exists/),
    ).toBeTruthy();
    expect(
      (
        screen.getByRole("button", {
          name: /Add destination/,
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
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

  it("labels every text field of the New list dialog with a <label>", async () => {
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    fireEvent.click(screen.getAllByRole("button", { name: /New list/ })[0]!);
    const dialog = await screen.findByRole("dialog");
    const fields = Array.from(
      dialog.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
        'input:not([type="checkbox"]):not([type="radio"]):not([type="hidden"]), textarea',
      ),
    );
    expect(fields.length).toBeGreaterThanOrEqual(3);
    for (const f of fields) {
      const text = Array.from(f.labels ?? [])
        .map((l) => l.textContent?.trim())
        .join(" ");
      expect(text, f.id).not.toBe("");
    }
  });

  it("refuses a new list whose name is taken, and offers to open the saved one (DS-1)", async () => {
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    fireEvent.click(screen.getAllByRole("button", { name: /New list/ })[0]!);
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Name"), {
      target: { value: "personal WEBMAIL" },
    });
    fireEvent.change(within(dialog).getByLabelText("Websites"), {
      target: { value: "x.example.com" },
    });
    expect(within(dialog).getByRole("alert").textContent).toContain(
      'A list named "Personal webmail" already exists; open it instead.',
    );
    const save = within(dialog).getByRole("button", { name: "Save list" });
    expect((save as HTMLButtonElement).disabled).toBe(true);
    fireEvent.submit(save.closest("form")!);
    expect(posts()).toHaveLength(0);
    expect(puts()).toHaveLength(0);
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Open Personal webmail" }),
    );
    expect(
      await screen.findByRole("heading", { name: "Edit Personal webmail" }),
    ).toBeTruthy();
    expect(
      (screen.getByLabelText("Websites") as HTMLTextAreaElement).value,
    ).toBe("mail.google.com\n*.yahoo.com");
  });

  it("creates a new list with POST and shows the server's 409 when it races another create", async () => {
    m.request.mockImplementation((path: string, init?: RequestInit) => {
      if (path === "/api/v1/destination-groups" && !init?.method)
        return Promise.resolve({ groups: [webmail] });
      if (path === "/api/v1/destination-groups" && init?.method === "POST")
        return Promise.reject(
          new ApiError(
            409,
            'A list named "Vendors" already exists; open it instead.',
            "destination_group_exists",
            {
              existing: { ...webmail, slug: "vendors", name: "Vendors" },
            },
          ),
        );
      return Promise.resolve({});
    });
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    fireEvent.click(screen.getAllByRole("button", { name: /New list/ })[0]!);
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Name"), {
      target: { value: "Vendors" },
    });
    fireEvent.change(within(dialog).getByLabelText("Websites"), {
      target: { value: "vendor.example.com" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save list" }));
    await waitFor(() => expect(posts()).toHaveLength(1));
    expect(posts()[0]).toEqual({
      slug: "vendors",
      name: "Vendors",
      domains: ["vendor.example.com"],
      kind: "",
      account_kind: "mixed",
    });
    expect(
      await within(dialog).findByText(
        /A list named "Vendors" already exists; open it instead\./,
      ),
    ).toBeTruthy();
    expect(
      within(dialog).getByRole("button", { name: "Open Vendors" }),
    ).toBeTruthy();
  });

  it("adds a suggested list with a create, and hides a suggestion whose name is taken", async () => {
    m.request.mockImplementation((path: string, init?: RequestInit) => {
      if (path === "/api/v1/destination-groups" && !init?.method)
        return Promise.resolve({
          groups: [{ ...webmail, slug: "my-genai", name: "GenAI services" }],
        });
      return Promise.resolve({});
    });
    open();
    await screen.findByRole("region", { name: "GenAI services" });
    expect(
      screen.queryByRole("button", { name: "Add GenAI services" }),
    ).toBeNull();
    fireEvent.click(
      screen.getByRole("button", { name: "Add Personal webmail" }),
    );
    await waitFor(() => expect(posts()).toHaveLength(1));
    expect(posts()[0].slug).toBe("personal-webmail");
    expect(puts()).toHaveLength(0);
  });

  it("refuses what is not a host instead of splitting it into words (DS-2)", async () => {
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    fireEvent.click(
      screen.getByRole("button", { name: "Add a website to Personal webmail" }),
    );
    fireEvent.change(await screen.findByLabelText("Host"), {
      target: { value: "not a host!!" },
    });
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByRole("alert").textContent).toBe(
      '"not a host!!" has a space in it; enter one host per line.',
    );
    expect(within(dialog).getByText(/0 to add/)).toBeTruthy();
    const add = within(dialog).getByRole("button", { name: "Add" });
    expect((add as HTMLButtonElement).disabled).toBe(true);
    fireEvent.submit(add.closest("form")!);
    expect(puts()).toHaveLength(0);
  });

  it("closes the form and reloads when someone else saved the list first (DS-2)", async () => {
    let lists = 0;
    m.request.mockImplementation((path: string, init?: RequestInit) => {
      if (path === "/api/v1/destination-groups" && !init?.method) {
        lists++;
        return Promise.resolve({ groups: [webmail] });
      }
      if (init?.method === "PUT")
        return Promise.reject(
          new ApiError(
            409,
            'Someone else changed "Personal webmail" after you opened it. Nothing was saved; the list has been reloaded, so make your change again.',
            "destination_group_stale",
            { current: webmail },
          ),
        );
      return Promise.resolve({});
    });
    open();
    await screen.findByRole("region", { name: "Personal webmail" });
    fireEvent.click(
      screen.getByRole("button", { name: "Add a website to Personal webmail" }),
    );
    fireEvent.change(await screen.findByLabelText("Host"), {
      target: { value: "outlook.live.com" },
    });
    const before = lists;
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(
      await screen.findByText(/Someone else changed "Personal webmail"/),
    ).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() => expect(lists).toBeGreaterThan(before));
  });
});
