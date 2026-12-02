// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

/*
 * Vendor support access in the console: the owner grants it (for a chosen
 * time, with a reason) and revokes it, every other role reads it, and the
 * owner is told once that it is now off until they grant it.
 */

vi.mock("../lib/supportAccess", async () => {
  const actual = await vi.importActual<typeof import("../lib/supportAccess")>(
    "../lib/supportAccess",
  );
  return {
    ...actual,
    supportAccessApi: {
      get: vi.fn(),
      grant: vi.fn(),
      revoke: vi.fn(),
      dismissNotice: vi.fn(),
    },
  };
});

import {
  SUPPORT_DISMISS_HINT,
  SUPPORT_GRANT_HINT,
  SUPPORT_NOTICE,
  SUPPORT_OWNER_ONLY_HINT,
  SUPPORT_REVOKE_HINT,
  supportAccessApi,
  type SupportAccessState,
} from "../lib/supportAccess";
import { SupportAccessCard } from "./SupportAccess";

// Radix measures an open tooltip; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const off = (notice = false): SupportAccessState => ({
  active: false,
  support_access: {
    granted_at: null,
    expires_at: null,
    reason: "",
    notice_pending: notice,
  },
});

const on: SupportAccessState = {
  active: true,
  support_access: {
    granted_at: "2026-11-26T10:00:00Z",
    granted_by_email: "owner@alpha.example",
    expires_at: "2026-11-27T10:00:00Z",
    reason: "ticket 4471: policy publish fails",
    notice_pending: false,
  },
};

function renderAs(role: string) {
  return render(
    <SupportAccessCard
      isOwner={role === "owner"}
      onUnauthenticated={() => {}}
    />,
  );
}

async function card() {
  return within(
    await screen.findByRole("region", { name: "Vendor support access" }),
  );
}

async function hintFor(el: HTMLElement, text: string) {
  await act(async () => {
    fireEvent.focus(el);
  });
  expect((await screen.findAllByText(text)).length).toBeGreaterThan(0);
}

describe("the vendor support access card", () => {
  it("lets the owner grant access for a chosen time, with a reason", async () => {
    vi.mocked(supportAccessApi.get)
      .mockResolvedValueOnce(off())
      .mockResolvedValue(on);
    vi.mocked(supportAccessApi.grant).mockResolvedValue(on);
    renderAs("owner");

    const c = await card();
    expect(await c.findByText("Off")).toBeTruthy();
    expect(c.queryByRole("button", { name: "Revoke" })).toBeNull();

    const open = c.getByRole("button", { name: "Grant…" });
    await hintFor(open, SUPPORT_GRANT_HINT);
    fireEvent.click(open);
    const dialog = await screen.findByRole("dialog");
    const submit = within(dialog).getByRole("button", { name: "Grant access" });
    const reason = within(dialog).getByLabelText("Reason");

    // Too short: refused.
    fireEvent.change(reason, { target: { value: "help" } });
    fireEvent.blur(reason);
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    expect(within(dialog).getByText(/at least 10 characters/)).toBeTruthy();
    fireEvent.submit(submit.closest("form")!);
    expect(supportAccessApi.grant).not.toHaveBeenCalled();

    fireEvent.click(within(dialog).getByRole("button", { name: "3 days" }));
    fireEvent.change(reason, {
      target: { value: "  ticket 4471: policy publish fails " },
    });
    await act(async () => {
      fireEvent.click(submit);
    });
    expect(supportAccessApi.grant).toHaveBeenCalledWith(
      "3d",
      "ticket 4471: policy publish fails",
    );

    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() =>
      expect(c.getByTestId("support-access-status").textContent).toMatch(
        /^On until .+, granted by owner@alpha\.example$/,
      ),
    );
    expect(c.getByText("ticket 4471: policy publish fails")).toBeTruthy();
    expect(c.getByRole("button", { name: "Revoke" })).toBeTruthy();
  });

  it("lets the owner revoke a live grant", async () => {
    vi.mocked(supportAccessApi.get)
      .mockResolvedValueOnce(on)
      .mockResolvedValue(off());
    vi.mocked(supportAccessApi.revoke).mockResolvedValue(off());
    renderAs("owner");

    const c = await card();
    const revoke = await c.findByRole("button", { name: "Revoke" });
    await hintFor(revoke, SUPPORT_REVOKE_HINT);
    await act(async () => {
      fireEvent.click(revoke);
    });
    expect(supportAccessApi.revoke).toHaveBeenCalledTimes(1);
    expect(await c.findByText("Off")).toBeTruthy();
    expect(c.queryByRole("button", { name: "Revoke" })).toBeNull();
    expect(
      c.getByText(/any support session in this workspace has ended/),
    ).toBeTruthy();
  });

  it("tells the owner support access is now off, until dismissed", async () => {
    vi.mocked(supportAccessApi.get)
      .mockResolvedValueOnce(off(true))
      .mockResolvedValue(off(false));
    vi.mocked(supportAccessApi.dismissNotice).mockResolvedValue(off(false));
    renderAs("owner");

    const c = await card();
    expect(await c.findByText(SUPPORT_NOTICE)).toBeTruthy();
    const dismiss = c.getByRole("button", { name: "Dismiss" });
    await hintFor(dismiss, SUPPORT_DISMISS_HINT);
    await act(async () => {
      fireEvent.click(dismiss);
    });
    expect(supportAccessApi.dismissNotice).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(c.queryByText(SUPPORT_NOTICE)).toBeNull());
    expect(c.getByText("Off")).toBeTruthy();
  });

  for (const role of ["admin", "auditor"]) {
    it(`shows an ${role} the grant read-only`, async () => {
      // The upgrade notice is the owner's; another role is not shown it.
      vi.mocked(supportAccessApi.get).mockResolvedValue({
        ...on,
        support_access: { ...on.support_access, notice_pending: true },
      });
      renderAs(role);

      const c = await card();
      await waitFor(() =>
        expect(c.getByTestId("support-access-status").textContent).toContain(
          "owner@alpha.example",
        ),
      );
      expect(c.queryByRole("button", { name: "Grant…" })).toBeNull();
      expect(c.queryByRole("button", { name: "Revoke" })).toBeNull();
      expect(c.queryByText(SUPPORT_NOTICE)).toBeNull();
      await hintFor(
        c.getByText("Only an owner can change this."),
        SUPPORT_OWNER_ONLY_HINT,
      );
    });
  }
});
