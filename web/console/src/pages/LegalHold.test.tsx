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
import { MemoryRouter } from "react-router-dom";

/*
 * The tenant legal hold in the console: the owner places it (with a reason)
 * and releases it (behind a confirm), every other role reads it, and while
 * it is on, Retention and Incidents both say so.
 */

const held = {
  held_at: "2026-11-03T10:00:00Z",
  held_by: "u-owner",
  held_by_email: "owner@alpha.example",
  reason: "regulator request, docket 2291",
};

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  const known: Record<string, unknown> = {
    legalHold: vi.fn(),
    setLegalHold: vi.fn(),
    releaseLegalHold: vi.fn(),
    retention: vi.fn(async () => ({
      retention: {
        event_days: 90,
        evidence_days: 30,
        incident_days: 365,
        is_default: true,
      },
      classes: [],
      not_swept: [],
    })),
    changeSettings: vi.fn(async () => ({ settings: {} })),
  };
  // Incidents reads a good deal more than the hold; none of it is what is
  // tested here, so anything else stays loading.
  const api = new Proxy(known, {
    get: (target, prop: string) =>
      prop in target ? target[prop] : () => new Promise(() => {}),
  });
  return { ...actual, api };
});

import { api } from "../lib/api";
import {
  LEGAL_HOLD_BANNER,
  LEGAL_HOLD_OWNER_ONLY_HINT,
} from "../lib/legalHold";
import { RetentionSettings } from "./RetentionSettings";
import { Incidents } from "./Incidents";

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

function renderRetention(role: string) {
  return render(
    <MemoryRouter>
      <RetentionSettings session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

async function card() {
  return within(await screen.findByRole("region", { name: "Legal hold" }));
}

describe("the legal hold card", () => {
  it("lets the owner place a hold, with a reason required", async () => {
    vi.mocked(api.legalHold)
      .mockResolvedValueOnce(null)
      .mockResolvedValue(held);
    vi.mocked(api.setLegalHold).mockResolvedValue(held);
    renderRetention("owner");

    const c = await card();
    expect(await c.findByText("Off")).toBeTruthy();
    expect(screen.queryByText(LEGAL_HOLD_BANNER)).toBeNull();

    fireEvent.click(c.getByRole("button", { name: "Place hold…" }));
    const dialog = await screen.findByRole("dialog");
    const submit = within(dialog).getByRole("button", { name: "Place hold" });
    const reason = within(dialog).getByLabelText("Reason for the hold");

    // Blank, then whitespace only: still refused.
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(reason, { target: { value: "   \n " } });
    fireEvent.blur(reason);
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    expect(
      within(dialog).getByText("Say why the hold is being placed."),
    ).toBeTruthy();
    fireEvent.submit(submit.closest("form")!);
    expect(api.setLegalHold).not.toHaveBeenCalled();

    fireEvent.change(reason, {
      target: { value: "  regulator request, docket 2291 " },
    });
    expect((submit as HTMLButtonElement).disabled).toBe(false);
    await act(async () => {
      fireEvent.click(submit);
    });
    expect(api.setLegalHold).toHaveBeenCalledWith(
      "regulator request, docket 2291",
    );

    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const status = await c.findByTestId("legal-hold-status");
    expect(status.textContent).toMatch(/^On since .+ by owner@alpha\.example$/);
    expect(c.getByText("regulator request, docket 2291")).toBeTruthy();
    expect(await screen.findByText(LEGAL_HOLD_BANNER)).toBeTruthy();
  });

  it("lets the owner release the hold only through the confirm dialog", async () => {
    vi.mocked(api.legalHold)
      .mockResolvedValueOnce(held)
      .mockResolvedValue(null);
    vi.mocked(api.releaseLegalHold).mockResolvedValue({ released: true });
    renderRetention("owner");

    const c = await card();
    fireEvent.click(await c.findByRole("button", { name: "Release hold…" }));
    const confirm = await screen.findByRole("alertdialog");
    expect(
      within(confirm).getByText(/resumes on its normal schedule/),
    ).toBeTruthy();
    expect(api.releaseLegalHold).not.toHaveBeenCalled();

    // Cancelling releases nothing.
    fireEvent.click(within(confirm).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(api.releaseLegalHold).not.toHaveBeenCalled();

    fireEvent.click(c.getByRole("button", { name: "Release hold…" }));
    const again = await screen.findByRole("alertdialog");
    await act(async () => {
      fireEvent.click(
        within(again).getByRole("button", { name: "Release hold" }),
      );
    });
    expect(api.releaseLegalHold).toHaveBeenCalledTimes(1);
    expect(await c.findByText("Off")).toBeTruthy();
    await waitFor(() =>
      expect(screen.queryByText(LEGAL_HOLD_BANNER)).toBeNull(),
    );
  });

  for (const role of ["admin", "auditor"]) {
    it(`shows an ${role} the hold read-only`, async () => {
      vi.mocked(api.legalHold).mockResolvedValue(held);
      renderRetention(role);

      const c = await card();
      const status = await c.findByTestId("legal-hold-status");
      expect(status.textContent).toContain("owner@alpha.example");
      expect(c.getByText("regulator request, docket 2291")).toBeTruthy();
      expect(c.queryByRole("button", { name: "Place hold…" })).toBeNull();
      expect(c.queryByRole("button", { name: "Release hold…" })).toBeNull();

      const note = c.getByText("Only an owner can change this.");
      await act(async () => {
        fireEvent.focus(note);
      });
      expect(
        (await screen.findAllByText(LEGAL_HOLD_OWNER_ONLY_HINT)).length,
      ).toBeGreaterThan(0);
    });
  }
});

describe("the legal hold banner", () => {
  it("shows on Retention and Incidents while a hold is on", async () => {
    vi.mocked(api.legalHold).mockResolvedValue(held);
    renderRetention("analyst");
    expect(await screen.findByText(LEGAL_HOLD_BANNER)).toBeTruthy();
    cleanup();

    render(
      <MemoryRouter>
        <Incidents session={session("analyst")} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(await screen.findByText(LEGAL_HOLD_BANNER)).toBeTruthy();
  });

  it("is absent from both when no hold is on", async () => {
    vi.mocked(api.legalHold).mockResolvedValue(null);
    renderRetention("owner");
    expect(await (await card()).findByText("Off")).toBeTruthy();
    expect(screen.queryByText(LEGAL_HOLD_BANNER)).toBeNull();
    cleanup();

    render(
      <MemoryRouter>
        <Incidents session={session("analyst")} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await waitFor(() => expect(api.legalHold).toHaveBeenCalledTimes(2));
    await act(async () => {});
    expect(screen.queryByText(LEGAL_HOLD_BANNER)).toBeNull();
  });
});
