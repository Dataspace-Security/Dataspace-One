import { beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Same DOM-less setup as store/theme.test.ts, for the same reason: the logic
 * under test is what gets remembered and how a bad saved value is treated,
 * not the browser's storage itself.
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

async function freshStore() {
  // The store reads storage once at import; re-import for each scenario.
  vi.resetModules();
  const mod = await import("./nav");
  return mod.useNavStore;
}

beforeEach(() => {
  localStorage.clear();
});

describe("nav fold store", () => {
  it("starts empty so every group follows its own default", async () => {
    const store = await freshStore();
    expect(store.getState().folded).toEqual({});
  });

  it("remembers a fold and persists it", async () => {
    const store = await freshStore();
    store.getState().setFolded("governance", true);
    expect(store.getState().folded).toEqual({ governance: true });
    expect(JSON.parse(localStorage.getItem("dlp-nav-folds")!)).toEqual({
      governance: true,
    });
    store.getState().setFolded("governance", false);
    expect(store.getState().folded).toEqual({ governance: false });
  });

  it("reads a saved map back and ignores anything that is not a boolean", async () => {
    localStorage.setItem(
      "dlp-nav-folds",
      JSON.stringify({ fleet: true, more: "yes", governance: false }),
    );
    const store = await freshStore();
    expect(store.getState().folded).toEqual({ fleet: true, governance: false });
  });

  it("treats corrupt storage as nothing saved", async () => {
    localStorage.setItem("dlp-nav-folds", "{not json");
    const store = await freshStore();
    expect(store.getState().folded).toEqual({});
  });
});
