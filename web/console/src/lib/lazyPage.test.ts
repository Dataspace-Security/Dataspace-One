import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { isChunkLoadError, lazyPage, RELOADED_KEY } from "./lazyPage";

// React.lazy keeps its loader private; the payload's _result is the loader
// until React first renders it, which is the function these tests call.
type LazyInternals = {
  _payload: { _result: () => Promise<{ default: unknown }> };
};
const loaderOf = (c: unknown) => (c as LazyInternals)._payload._result;

describe("isChunkLoadError", () => {
  it("knows each browser's wording for a missing chunk", () => {
    for (const msg of [
      "Failed to fetch dynamically imported module: https://x/app/assets/A.js",
      "Importing a module script failed.",
      "error loading dynamically imported module",
      "Loading chunk 12 failed.",
    ]) {
      expect(isChunkLoadError(new Error(msg))).toBe(true);
    }
  });

  it("leaves other errors alone", () => {
    expect(isChunkLoadError(new TypeError("x is undefined"))).toBe(false);
  });
});

describe("lazyPage", () => {
  const store = new Map<string, string>();
  const reload = vi.fn();

  beforeEach(() => {
    store.clear();
    reload.mockReset();
    vi.stubGlobal("sessionStorage", {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
      removeItem: (k: string) => void store.delete(k),
    });
    vi.stubGlobal("window", { location: { reload } });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("resolves the named export as the component", async () => {
    const Page = () => null;
    const C = lazyPage(async () => ({ Page }), "Page");
    await expect(loaderOf(C)()).resolves.toEqual({ default: Page });
  });

  it("reloads once when a chunk is gone after a deploy", async () => {
    const C = lazyPage(
      () =>
        Promise.reject(
          new Error("Failed to fetch dynamically imported module: /a.js"),
        ),
      "Page" as never,
    );
    void loaderOf(C)();
    await Promise.resolve();
    await Promise.resolve();
    expect(reload).toHaveBeenCalledTimes(1);
    expect(store.get(RELOADED_KEY)).toBe("1");
  });

  it("throws instead of reloading again when the chunk is still missing", async () => {
    store.set(RELOADED_KEY, "1");
    const C = lazyPage(
      () =>
        Promise.reject(
          new Error("Failed to fetch dynamically imported module: /a.js"),
        ),
      "Page" as never,
    );
    await expect(loaderOf(C)()).rejects.toThrow(/dynamically imported/);
    expect(reload).not.toHaveBeenCalled();
  });

  it("throws other load errors without reloading", async () => {
    const C = lazyPage(
      () => Promise.reject(new SyntaxError("bad module")),
      "Page" as never,
    );
    await expect(loaderOf(C)()).rejects.toThrow("bad module");
    expect(reload).not.toHaveBeenCalled();
  });

  it("clears the reload flag once a chunk loads", async () => {
    store.set(RELOADED_KEY, "1");
    const Page = () => null;
    const C = lazyPage(async () => ({ Page }), "Page");
    await loaderOf(C)();
    expect(store.has(RELOADED_KEY)).toBe(false);
  });
});
