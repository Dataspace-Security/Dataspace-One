// @vitest-environment jsdom
// Tab out of a menu closes it and carries on from the trigger, as a native
// menu button does; Esc, the arrow keys and a dialog opened from an item
// behave as Radix has them.
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import * as React from "react";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  menuCollisionPadding,
} from "./dropdown-menu";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogTitle,
} from "./alert-dialog";

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver;

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function Page({ onOpenChange }: { onOpenChange?: (o: boolean) => void }) {
  const [dialog, setDialog] = React.useState(false);
  return (
    <>
      <button type="button">Before</button>
      <DropdownMenu onOpenChange={onOpenChange}>
        <DropdownMenuTrigger asChild>
          <button type="button">Actions</button>
        </DropdownMenuTrigger>
        <DropdownMenuContent>
          <DropdownMenuItem>Edit</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => setDialog(true)}>
            Delete…
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <button type="button">After</button>
      <AlertDialog open={dialog} onOpenChange={setDialog}>
        <AlertDialogContent>
          <AlertDialogTitle>Delete it?</AlertDialogTitle>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

const trigger = () => screen.getByRole("button", { name: "Actions" });

/** Opens the menu from the keyboard, focus landing on the first item. */
async function openMenu() {
  trigger().focus();
  fireEvent.keyDown(trigger(), { key: "Enter" });
  await screen.findByRole("menu");
  await waitFor(() => expect(document.activeElement?.textContent).toBe("Edit"));
}

const press = async (key: string, init: KeyboardEventInit = {}) => {
  await act(async () => {
    fireEvent.keyDown(document.activeElement!, { key, ...init });
  });
};

describe("DropdownMenuContent and Tab", () => {
  it("Tab closes the menu and moves on to the control after the trigger", async () => {
    render(<Page />);
    await openMenu();
    await press("Tab");
    await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
    await waitFor(() =>
      expect(document.activeElement).toBe(
        screen.getByRole("button", { name: "After" }),
      ),
    );
  });

  it("Shift+Tab closes it and moves back to the control before the trigger", async () => {
    render(<Page />);
    await openMenu();
    await press("Tab", { shiftKey: true });
    await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
    await waitFor(() =>
      expect(document.activeElement).toBe(
        screen.getByRole("button", { name: "Before" }),
      ),
    );
  });

  it("tells a caller's onOpenChange the menu closed", async () => {
    const seen: boolean[] = [];
    render(<Page onOpenChange={(o) => seen.push(o)} />);
    await openMenu();
    await press("Tab");
    await waitFor(() => expect(seen.at(-1)).toBe(false));
  });

  it("leaves the arrow keys and Esc as they were", async () => {
    render(<Page />);
    await openMenu();
    await press("ArrowDown");
    await waitFor(() =>
      expect(document.activeElement?.textContent).toBe("Delete…"),
    );
    await press("Escape");
    await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(trigger()));
  });

  it("an item that opens a dialog still opens it", async () => {
    render(<Page />);
    await openMenu();
    await press("ArrowDown");
    await waitFor(() =>
      expect(document.activeElement?.textContent).toBe("Delete…"),
    );
    await press("Enter");
    expect(
      await screen.findByRole("alertdialog", { name: "Delete it?" }),
    ).toBeTruthy();
    expect(screen.queryByRole("menu")).toBeNull();
  });
});

describe("menus and the phone's bottom tab bar", () => {
  it("raises the bottom collision padding by the tab bar's height", () => {
    expect(menuCollisionPadding(undefined, 57)).toEqual({
      top: 0,
      right: 0,
      left: 0,
      bottom: 57,
    });
    expect(menuCollisionPadding(8, 57)).toEqual({
      top: 8,
      right: 8,
      left: 8,
      bottom: 65,
    });
    expect(menuCollisionPadding({ left: 8, bottom: 80 }, 57)).toEqual({
      left: 8,
      bottom: 80,
    });
    expect(menuCollisionPadding({ left: 8 }, 57)).toEqual({
      left: 8,
      bottom: 57,
    });
  });

  it("leaves the padding alone where there is no tab bar", () => {
    expect(menuCollisionPadding(undefined, 0)).toBeUndefined();
    expect(menuCollisionPadding(8, 0)).toBe(8);
  });

  it("an open menu has less room above a tab bar at the bottom of the screen", async () => {
    const room = async () => {
      render(<Page />);
      await openMenu();
      const el = document.querySelector<HTMLElement>(
        "[data-radix-popper-content-wrapper]",
      )!;
      const v = el.style.getPropertyValue("--radix-popper-available-height");
      cleanup();
      return Number.parseFloat(v);
    };
    vi.spyOn(window, "innerHeight", "get").mockReturnValue(844);
    const without = await room();
    const bar = document.createElement("nav");
    bar.className = "phone-tabs";
    document.body.appendChild(bar);
    vi.spyOn(bar, "getBoundingClientRect").mockReturnValue({
      top: 787,
      bottom: 844,
      left: 0,
      right: 390,
      width: 390,
      height: 57,
      x: 0,
      y: 787,
      toJSON() {},
    } as DOMRect);
    const withBar = await room();
    bar.remove();
    expect(Number.isNaN(withBar)).toBe(false);
    // jsdom has no layout, so only the direction is pinned here; the
    // browser check measures the menu against the bar itself.
    expect(withBar).toBeLessThan(without);
  });
});
