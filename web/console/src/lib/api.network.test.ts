import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, NETWORK_ERROR } from "./api";

afterEach(() => vi.unstubAllGlobals());

describe("a request that never reaches the server", () => {
  it("says so in words a person can act on, not the browser's own text", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValue(new TypeError("Failed to fetch")),
    );
    const err = await api.users().catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).message).toBe(NETWORK_ERROR);
    // Not a 401: a dropped connection must never sign anybody out.
    expect((err as ApiError).isUnauthenticated).toBe(false);
  });

  it("lets a deliberate abort through untouched", async () => {
    const abort = new DOMException("aborted", "AbortError");
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(abort));
    await expect(api.users()).rejects.toBe(abort);
  });
});
