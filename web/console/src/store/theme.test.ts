import { beforeEach, describe, expect, it } from "vitest";
import { useThemeStore } from "./theme";

/**
 * Runs in the same DOM-less "node" test environment as the rest of this
 * console's tests, which has no document and no localStorage either. What is
 * under test here is the state-transition logic -- cycle order and
 * persistence -- not DOM mutation (applyTheme no-ops without a document) or
 * a real browser's storage, which are exercised by hand instead.
 *
 * A hand-rolled stub rather than adding jsdom as a dependency for one file:
 * this console has no other DOM-dependent tests, the same reasoning
 * web/extension's own chrome stub in test/setup.js already applies to a
 * different missing browser API.
 */
class MemoryStorage implements Storage {
  private data = new Map<string, string>();
  get length() {
    return this.data.size;
  }
  getItem(key: string) {
    return this.data.has(key) ? this.data.get(key)! : null;
  }
  setItem(key: string, value: string) {
    this.data.set(key, value);
  }
  removeItem(key: string) {
    this.data.delete(key);
  }
  clear() {
    this.data.clear();
  }
  key(index: number) {
    return Array.from(this.data.keys())[index] ?? null;
  }
}
globalThis.localStorage = new MemoryStorage();

beforeEach(() => {
  localStorage.removeItem("dlp-theme");
  // Reset to a known state between tests; the store is a module-level
  // singleton, so tests would otherwise see whichever theme the previous one
  // left behind.
  useThemeStore.setState({ theme: "system" });
});

describe("cycle", () => {
  it("rotates system -> light -> dark -> system", () => {
    expect(useThemeStore.getState().theme).toBe("system");

    useThemeStore.getState().cycle();
    expect(useThemeStore.getState().theme).toBe("light");

    useThemeStore.getState().cycle();
    expect(useThemeStore.getState().theme).toBe("dark");

    useThemeStore.getState().cycle();
    expect(useThemeStore.getState().theme).toBe("system");
  });

  it("starts the rotation from wherever the theme currently is", () => {
    useThemeStore.setState({ theme: "dark" });
    useThemeStore.getState().cycle();
    expect(useThemeStore.getState().theme).toBe("system");
  });
});

describe("setTheme", () => {
  it("sets the theme directly, not through the cycle order", () => {
    useThemeStore.getState().setTheme("dark");
    expect(useThemeStore.getState().theme).toBe("dark");
  });

  it("persists the choice across a fresh read of storage", async () => {
    useThemeStore.getState().setTheme("dark");

    // A fresh module instance, the way a page reload would get one, proves
    // the choice survived in storage rather than only in memory.
    const { useThemeStore: reloaded } = await freshImport();
    expect(reloaded.getState().theme).toBe("dark");
  });
});

describe("initial state", () => {
  it("falls back to system for a value nothing wrote", async () => {
    localStorage.removeItem("dlp-theme");
    const { useThemeStore: fresh } = await freshImport();
    expect(fresh.getState().theme).toBe("system");
  });

  it("falls back to system for a corrupted stored value", async () => {
    localStorage.setItem("dlp-theme", "not-a-real-theme");
    const { useThemeStore: fresh } = await freshImport();
    expect(fresh.getState().theme).toBe("system");
  });
});

/** freshImport re-imports the module so it re-reads storage at module init,
 *  the way a real page load does -- the singleton store above only reads
 *  storage once, at first import. */
async function freshImport() {
  const { vi } = await import("vitest");
  vi.resetModules();
  return import("./theme");
}
