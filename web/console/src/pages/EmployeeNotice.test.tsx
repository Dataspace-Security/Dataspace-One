// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";

/*
 * The employee notice after the restyle: the same three fields, the same
 * save, the same public link, and read-only for every role but owner and
 * admin.
 */

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: { notice: vi.fn(), setNotice: vi.fn() },
  };
});

import { api } from "../lib/api";
import { EmployeeNotice } from "./EmployeeNotice";

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const m = api as unknown as {
  notice: ReturnType<typeof vi.fn>;
  setNotice: ReturnType<typeof vi.fn>;
};

const notice = {
  published: false,
  contact_email: "",
  extra_text: "",
  updated_at: "2026-11-20T10:00:00Z",
  updated_by_email: "owner@alpha.example",
  url: "https://dss.example/notice/alpha",
  slug: "alpha",
};

function session(role: string) {
  return {
    user_id: "u-1",
    tenant_id: "t-1",
    email: `${role}@alpha.example`,
    role,
    may_view_evidence: false,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
  } as any;
}

beforeEach(() => {
  m.notice.mockResolvedValue(notice);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("employee notice", () => {
  it("links to the public notice and says who changed it last", async () => {
    render(
      <EmployeeNotice
        session={session("owner")}
        onUnauthenticated={() => {}}
      />,
    );
    const open = await screen.findByRole("link", { name: "Open the notice" });
    expect(open.getAttribute("href")).toBe(notice.url);
    expect(open.getAttribute("target")).toBe("_blank");
    expect(open.getAttribute("rel")).toBe("noopener noreferrer");
    expect(screen.getByRole("link", { name: notice.url })).toBeTruthy();
    expect(screen.getByText(/by owner@alpha\.example/)).toBeTruthy();
    expect(screen.getByText("Not published")).toBeTruthy();
  });

  it("saves the three fields, trimming the contact", async () => {
    m.setNotice.mockResolvedValue({ ...notice, published: true });
    render(
      <EmployeeNotice
        session={session("admin")}
        onUnauthenticated={() => {}}
      />,
    );
    const save = (await screen.findByRole("button", {
      name: "Save",
    })) as HTMLButtonElement;
    expect(save.disabled).toBe(true);

    fireEvent.click(screen.getByRole("switch"));
    const contact = screen.getByLabelText(
      "Contact email for questions about your data",
    );
    fireEvent.change(contact, { target: { value: "privacy" } });
    expect(screen.getByText("That is not an email address.")).toBeTruthy();
    expect(save.disabled).toBe(true);
    expect(contact.getAttribute("aria-invalid")).toBe("true");
    // A domain with no dot is not an address either.
    fireEvent.change(contact, { target: { value: "a@b" } });
    expect(screen.getByText("That is not an email address.")).toBeTruthy();
    expect(contact.getAttribute("aria-invalid")).toBe("true");
    expect(save.disabled).toBe(true);

    fireEvent.change(contact, { target: { value: " privacy@alpha.example " } });
    expect(contact.getAttribute("aria-invalid")).toBeNull();
    fireEvent.change(
      screen.getByLabelText("A short paragraph of your own (optional)"),
      {
        target: { value: "Ask the DPO." },
      },
    );
    expect(screen.getByText(/12 of 1000 characters/)).toBeTruthy();
    expect(save.disabled).toBe(false);
    await act(async () => {
      fireEvent.click(save);
    });
    expect(m.setNotice).toHaveBeenCalledWith({
      published: true,
      contact_email: "privacy@alpha.example",
      extra_text: "Ask the DPO.",
    });
    expect(
      await screen.findByText(
        "Saved. The notice is public; the extension links to it after the next policy publish.",
      ),
    ).toBeTruthy();
  });

  it("is read-only for an analyst", async () => {
    render(
      <EmployeeNotice
        session={session("analyst")}
        onUnauthenticated={() => {}}
      />,
    );
    const sw = (await screen.findByRole("switch")) as HTMLInputElement;
    expect(sw.disabled).toBe(true);
    expect(
      (
        screen.getByLabelText(
          "Contact email for questions about your data",
        ) as HTMLInputElement
      ).disabled,
    ).toBe(true);
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });

  it("shows the server's error with a retry", async () => {
    m.notice.mockRejectedValueOnce(new Error("notice store down"));
    render(
      <EmployeeNotice
        session={session("owner")}
        onUnauthenticated={() => {}}
      />,
    );
    expect(await screen.findByText("notice store down")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Retry" })).toBeTruthy();
  });
});
