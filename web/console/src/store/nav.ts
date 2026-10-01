import { create } from "zustand";

/**
 * Which sidebar groups this person has folded or unfolded, by group id.
 *
 * Per-viewer convenience, so it lives in the browser like the theme does
 * and nowhere else. `true` means folded; a missing key means "whatever the
 * group's default is", so a new group added later starts the way its
 * definition says rather than the way an old saved map happens to read.
 * The current page's group opening regardless is decided in lib/nav.ts
 * (isGroupOpen), not here: this store only remembers what was clicked.
 */
const STORAGE_KEY = "dlp-nav-folds";

function readStored(): Record<string, boolean> {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return {};
    const out: Record<string, boolean> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === "boolean") out[k] = v;
    }
    return out;
  } catch {
    return {};
  }
}

interface NavState {
  folded: Record<string, boolean>;
  /** setFolded records an explicit choice for one group. */
  setFolded: (id: string, folded: boolean) => void;
}

export const useNavStore = create<NavState>((set, get) => ({
  folded: readStored(),
  setFolded: (id, folded) => {
    const next = { ...get().folded, [id]: folded };
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      // Best effort; the in-memory store still updates.
    }
    set({ folded: next });
  },
}));
