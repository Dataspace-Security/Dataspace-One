import { create } from "zustand";

/**
 * Theme preference: light, dark, or the OS's own setting.
 *
 * "system" is resolved here, not in CSS: the store reads the OS colour
 * scheme with `matchMedia` and writes the resolved "light" or "dark" as
 * `data-theme` on <html>. The attribute is therefore always set to a
 * resolved value, which is what index.css's `dark:` variant keys on --
 * Tailwind's default variant would follow the OS media query directly, so a
 * dark-OS user running the app's light theme would get `dark:` utilities
 * applied anyway. The legacy media-query block in the stylesheets still acts
 * as the no-JS fallback.
 */
export type Theme = "light" | "dark" | "system";

const STORAGE_KEY = "dlp-theme";

/** The preference the document is currently styled with, kept at module
 *  level so the OS-scheme listener knows when it may re-resolve. Undefined
 *  before the first applyTheme, which happens at module load. */
let activePreference: Theme | undefined;

/** OS-scheme changes matter only while the preference is "system"; a light
 *  or dark pin is a deliberate override. Wired up lazily so this module
 *  stays importable in a DOM-less test environment. */
function watchSystemScheme() {
  if (typeof matchMedia !== "function") return;
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
    if (activePreference === "system") applyTheme("system");
  });
}

/** applyTheme resolves the preference and writes `data-theme` to the value
 *  the stylesheets actually read. Guarded rather than assumed available:
 *  this module's pure state-transition logic (cycle order, persistence) is
 *  unit-tested in a DOM-less environment, and a store that can only be
 *  imported in a browser is a store that can only be tested by rendering
 *  one. */
function applyTheme(theme: Theme) {
  if (typeof document === "undefined") return;
  activePreference = theme;
  const root = document.documentElement;
  if (theme === "system") {
    const systemDark =
      typeof matchMedia === "function" &&
      matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = systemDark ? "dark" : "light";
    watchSystemScheme();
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
  setTheme: (theme: Theme) => {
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
