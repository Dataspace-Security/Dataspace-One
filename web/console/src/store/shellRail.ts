import { create } from "zustand";
import { RAIL_STORAGE_KEY } from "../lib/shellLayout";

/**
 * The user's expanded/rail choice for the shell's persistent column, kept
 * as a store rather than component state: the top bar's toggle and the
 * sidebar read it from different places in the tree, and it must survive a
 * navigation that remounts either one. Persisted to localStorage under the
 * key lib/shellLayout.ts names, so a reload remembers the choice; in the
 * 1024–1279 band the stored value is simply ignored (the rail is forced) and
 * comes back into play at ≥1280.
 *
 * Also the off-canvas Sheet's open flag: the Sheet's content is mounted in
 * the Sidebar, but the control that opens it is the toggle in the top bar,
 * a different branch of the tree -- so the flag lives here too. It is not
 * persisted (a reload re-enters the console with the sheet closed) and it
 * resets on every navigation, as the sheet's links are what close it.
 *
 * Storage failures (private window) fall back to the in-memory value alone:
 * the choice still works for the session, it just does not survive a reload.
 */

function readStored(): boolean {
  try {
    return localStorage.getItem(RAIL_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

interface ShellRailState {
  /** true: the user has collapsed to the 72 px rail. */
  rail: boolean;
  /** The top bar's toggle; persists the new value. */
  toggle: () => void;
  setRail: (rail: boolean) => void;
  /** The off-canvas navigation Sheet's open state (below 1280 px). */
  sheetOpen: boolean;
  setSheetOpen: (open: boolean) => void;
}

export const useShellRail = create<ShellRailState>((set, get) => ({
  rail: readStored(),
  toggle: () => get().setRail(!get().rail),
  setRail: (rail) => {
    try {
      localStorage.setItem(RAIL_STORAGE_KEY, rail ? "1" : "0");
    } catch {
      // Best effort; the in-memory store still updates.
    }
    set({ rail });
  },
  sheetOpen: false,
  setSheetOpen: (sheetOpen) => set({ sheetOpen }),
}));
