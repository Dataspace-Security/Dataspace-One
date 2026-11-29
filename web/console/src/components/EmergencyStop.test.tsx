// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: { enforcement: vi.fn(), setEnforcement: vi.fn() },
  };
});

import { api } from "../lib/api";
import {
  EmergencyStopMenu,
  EmergencyStopNotices,
  ENGAGE_HINT,
  SENT_FOR_APPROVAL,
  useEmergencyStop,
} from "./EmergencyStop";

beforeEach(() => {
  // Radix measures open popovers; jsdom has no ResizeObserver.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

/** What the Overview hero renders: its ⋯ menu and the notices with the
 *  confirm, on one shared state (O2, round 4: no separate card). */
function Hero({ isAdmin }: { isAdmin: boolean }) {
  const control = useEmergencyStop({ onUnauthenticated: () => {} });
  return (
    <section id="emergency" aria-label="Overview hero">
      <EmergencyStopMenu isAdmin={isAdmin} control={control} />
      <EmergencyStopNotices isAdmin={isAdmin} control={control} />
    </section>
  );
}

function renderHero(isAdmin = true) {
  return render(
    <MemoryRouter>
      <Hero isAdmin={isAdmin} />
    </MemoryRouter>,
  );
}

async function openMenu() {
  await act(async () => {
    fireEvent.pointerDown(
      await screen.findByRole("button", { name: "More actions" }),
      { button: 0 },
    );
  });
}

async function openConfirm() {
  await openMenu();
  const engage = await screen.findByRole("menuitem", {
    name: "Engage emergency stop…",
  });
  await act(async () => {
    fireEvent.click(engage);
  });
  return screen.findByRole("alertdialog");
}

describe("the emergency stop in the Overview hero", () => {
  it("shows the state in the ⋯ menu to every role, the switch to admins only", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    renderHero(false);
    await vi.waitFor(() => expect(api.enforcement).toHaveBeenCalled());
    await openMenu();
    const menu = await screen.findByRole("menu");
    expect(menu.textContent).toContain(
      "Not engaged. Owners and admins engage it; everyone sees the state.",
    );
    expect(
      screen.queryByRole("menuitem", { name: "Engage emergency stop…" }),
    ).toBeNull();
  });

  it("says it is engaged, with the reason, without opening anything", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({
      disabled: true,
      reason: "bad bundle",
    });
    renderHero(false);
    const line = await screen.findByText(
      "Emergency stop engaged: nothing is being blocked.",
    );
    const status = line.closest("[role=status]") as HTMLElement;
    expect(status.textContent).toContain("bad bundle");
    expect(status.textContent).toContain("An owner or admin can release it here.");
  });

  it("confirms on Enter in the reason", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    vi.mocked(api.setEnforcement).mockResolvedValue({ disabled: true });
    renderHero();
    await openConfirm();
    const reason = screen.getByLabelText("Reason");
    fireEvent.change(reason, { target: { value: "bad bundle" } });
    await act(async () => {
      fireEvent.submit(reason.closest("form")!);
    });
    expect(api.setEnforcement).toHaveBeenCalledWith(true, "bad bundle");
    // The confirm closed; the result is said in the hero, in green.
    expect(
      await screen.findByText(/Emergency stop engaged\. Agents stop blocking/),
    ).toBeTruthy();
  });

  it("does not engage without a reason", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    renderHero();
    await openConfirm();
    await act(async () => {
      fireEvent.submit(screen.getByLabelText("Reason").closest("form")!);
    });
    expect(api.setEnforcement).not.toHaveBeenCalled();
  });

  it("shows a refusal inside the confirm, which stays open", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    vi.mocked(api.setEnforcement).mockRejectedValue(
      new Error("step-up required"),
    );
    renderHero();
    const dialog = await openConfirm();
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "x" },
    });
    await act(async () => {
      fireEvent.submit(screen.getByLabelText("Reason").closest("form")!);
    });
    expect(screen.getByRole("alertdialog")).toBe(dialog);
    expect(dialog.textContent).toContain("step-up required");
  });

  it("shows 'sent for approval' inside the confirm, amber, never green", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    vi.mocked(api.setEnforcement).mockResolvedValue({
      disabled: false,
      approval_id: "ap-1",
    } as Awaited<ReturnType<typeof api.setEnforcement>>);
    renderHero();
    const dialog = await openConfirm();
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "x" },
    });
    await act(async () => {
      fireEvent.submit(screen.getByLabelText("Reason").closest("form")!);
    });
    expect(dialog.textContent).toContain(SENT_FOR_APPROVAL);
    expect(screen.getByRole("button", { name: "Close" })).toBeTruthy();
    // Closed: the held answer stays in the hero as a warning.
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Close" }));
    });
    const held = await screen.findByText(SENT_FOR_APPROVAL);
    expect(held.closest("[class*=warning]")).toBeTruthy();
  });
});

describe("the hero's ⋯ menu", () => {
  it("offers the engage, with its tooltip, and opens the confirm", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    renderHero();
    await vi.waitFor(() => expect(api.enforcement).toHaveBeenCalledTimes(1));
    await openMenu();
    // A real menu item, inside the menu.
    const inMenu = await screen.findByRole("menuitem", {
      name: "Engage emergency stop…",
    });
    expect(inMenu.closest("[role=menu]")).toBeTruthy();
    await act(async () => {
      fireEvent.focus(inMenu);
    });
    expect((await screen.findAllByText(ENGAGE_HINT)).length).toBeGreaterThan(
      0,
    );
    await act(async () => {
      fireEvent.click(inMenu);
    });
    expect(await screen.findByRole("alertdialog")).toBeTruthy();
    // Choosing it closed the menu: nothing is left open behind the dialog.
    expect(screen.queryByRole("menu")).toBeNull();
    // One read of the switch serves the menu and the confirm.
    expect(api.enforcement).toHaveBeenCalledTimes(1);
  });
});

