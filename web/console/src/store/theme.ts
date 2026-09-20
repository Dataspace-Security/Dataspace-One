import { create } from "zustand";

/**
 * Theme preference: light, dark, or the OS's own setting.
 *
 * Only three states because the CSS already only has three to offer --
 * styles.css defines light as the default `:root`, an OS-driven dark block
 * under `@media (prefers-color-scheme: dark)` guarded by `:not([data-theme=
 * "light"])`, and an explicit override under `:root[data-theme="dark"]`.
 * "system" means this store leaves `data-theme` off entirely and lets the
 * media query decide, rather than reading `matchMedia` itself and
 * duplicating a decision the CSS already makes.
 */
export type Theme = "light" | "dark" | "system";

const STORAGE_KEY = "dlp-theme";

/** applyTheme sets or clears the attribute the stylesheet actually reads.
 *  Guarded rather than assumed available: this module's pure state-transition
 *  logic (cycle order, persistence) is unit-tested in a DOM-less environment,
 *  and a store that can only be imported in a browser is a store that can
 *  only be tested by rendering one. */
function applyTheme(theme: Theme) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  if (theme === "system") {
    root.removeAttribute("data-theme");
  } else {
    root.dataset.theme = theme;
  }
}

/** readStored recovers a saved preference. Per-viewer convenience only -- a
 *  private window or blocked storage falls back to "system" quietly, never
 *  breaking the page. */
function readStored(): Theme {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "light" || saved === "dark" || saved === "system") {
      return saved;
    }
  } catch {
    // Storage inaccessible -- system default, no error surfaced.
  }
  return "system";
}

interface ThemeState {
  theme: Theme;
  setTheme: (theme: Theme) => void;
  /** cycle rotates system -> light -> dark -> system, the order the toggle
   *  button steps through on each click. */
  cycle: () => void;
}

const initial = readStored();
applyTheme(initial);

/**
 * Global UI preference, not page state -- the reason this is a Zustand store
 * rather than component state or prop drilling. Every page reads the same
 * value, and the sidebar toggle that changes it lives outside any one page's
 * tree.
 */
export const useThemeStore = create<ThemeState>((set, get) => ({
  theme: initial,
  setTheme: (theme) => {
    applyTheme(theme);
    try {
      localStorage.setItem(STORAGE_KEY, theme);
    } catch {
      // Best effort; the in-memory store still updates.
    }
    set({ theme });
  },
  cycle: () => {
    const order: Theme[] = ["system", "light", "dark"];
    const next = order[(order.indexOf(get().theme) + 1) % order.length]!;
    get().setTheme(next);
  },
}));
