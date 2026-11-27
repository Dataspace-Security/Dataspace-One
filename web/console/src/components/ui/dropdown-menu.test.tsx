// @vitest-environment jsdom
// Tab out of a menu closes it and carries on from the trigger, as a native
// menu button does; Esc, the arrow keys and a dialog opened from an item
// behave as Radix has them.
import { afterEach, describe, expect, it } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import * as React from "react";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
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

afterEach(cleanup);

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
          <DropdownMenuItem onSelect={() => setDialog(true)}>Delete…</DropdownMenuItem>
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
      expect(document.activeElement).toBe(screen.getByRole("button", { name: "After" })),
    );
  });

  it("Shift+Tab closes it and moves back to the control before the trigger", async () => {
    render(<Page />);
    await openMenu();
    await press("Tab", { shiftKey: true });
    await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
    await waitFor(() =>
      expect(document.activeElement).toBe(screen.getByRole("button", { name: "Before" })),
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
    await waitFor(() => expect(document.activeElement?.textContent).toBe("Delete…"));
    await press("Escape");
    await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(trigger()));
  });

  it("an item that opens a dialog still opens it", async () => {
    render(<Page />);
    await openMenu();
    await press("ArrowDown");
    await waitFor(() => expect(document.activeElement?.textContent).toBe("Delete…"));
    await press("Enter");
    expect(await screen.findByRole("alertdialog", { name: "Delete it?" })).toBeTruthy();
    expect(screen.queryByRole("menu")).toBeNull();
  });
});
