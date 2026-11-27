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
  EmergencyStop,
  EmergencyStopMenu,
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

function renderCard(isAdmin = true) {
  return render(
    <MemoryRouter>
      <EmergencyStop isAdmin={isAdmin} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );
}

async function openConfirm() {
  const engage = await screen.findByRole("button", {
    name: "Engage emergency stop…",
  });
  await act(async () => {
    fireEvent.click(engage);
  });
  return screen.findByRole("alertdialog");
}

describe("the emergency stop card", () => {
  it("shows the state without opening anything, to every role", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    renderCard(false);
    const region = await screen.findByRole("region", {
      name: "Emergency stop",
    });
    expect(region.id).toBe("emergency");
    expect(region.textContent).toContain("Not engaged");
    expect(region.textContent).toContain(
      "Engaging it stops all blocking across the fleet within one heartbeat",
    );
    // Reading is for everyone; the switch is for owners and admins.
    expect(
      screen.queryByRole("button", { name: "Engage emergency stop…" }),
    ).toBeNull();
  });

  it("says it is engaged, with the reason, and offers the release", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({
      disabled: true,
      reason: "bad bundle",
    });
    renderCard();
    const region = await screen.findByRole("region", {
      name: "Emergency stop",
    });
    expect(region.textContent).toContain(
      "Emergency stop engaged: nothing is being blocked",
    );
    expect(region.textContent).toContain("bad bundle");
    expect(
      screen.getByRole("button", { name: "Release emergency stop" }),
    ).toBeTruthy();
  });

  it("confirms on Enter in the reason", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    vi.mocked(api.setEnforcement).mockResolvedValue({ disabled: true });
    renderCard();
    await openConfirm();
    const reason = screen.getByLabelText("Reason");
    fireEvent.change(reason, { target: { value: "bad bundle" } });
    await act(async () => {
      fireEvent.submit(reason.closest("form")!);
    });
    expect(api.setEnforcement).toHaveBeenCalledWith(true, "bad bundle");
  });

  it("does not engage without a reason", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    renderCard();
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
    renderCard();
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

  it("shows 'sent for approval' inside the confirm", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    vi.mocked(api.setEnforcement).mockResolvedValue({
      disabled: false,
      approval_id: "ap-1",
    } as Awaited<ReturnType<typeof api.setEnforcement>>);
    renderCard();
    const dialog = await openConfirm();
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "x" },
    });
    await act(async () => {
      fireEvent.submit(screen.getByLabelText("Reason").closest("form")!);
    });
    expect(dialog.textContent).toContain(SENT_FOR_APPROVAL);
    expect(screen.getByRole("button", { name: "Close" })).toBeTruthy();
  });
});

function MenuWithCard() {
  const control = useEmergencyStop({ onUnauthenticated: () => {} });
  return (
    <>
      <EmergencyStopMenu isAdmin control={control} />
      <EmergencyStop
        isAdmin
        onUnauthenticated={() => {}}
        control={control}
      />
    </>
  );
}

describe("the hero's ⋯ menu", () => {
  it("offers the same engage, with its tooltip, and opens the card's confirm", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    render(
      <MemoryRouter>
        <MenuWithCard />
      </MemoryRouter>,
    );
    // One read of the switch serves both.
    await screen.findByRole("region", { name: "Emergency stop" });
    expect(api.enforcement).toHaveBeenCalledTimes(1);
    await act(async () => {
      fireEvent.pointerDown(
        screen.getByRole("button", { name: "More actions" }),
        { button: 0 },
      );
    });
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
  });
});
