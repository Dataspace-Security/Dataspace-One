// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CatalogueStaleBanner } from "./CatalogueStaleBanner";

function mockStatus(freshness: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn(
      async () =>
        new Response(JSON.stringify({ freshness, imports: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    ),
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("CatalogueStaleBanner", () => {
  it("warns when the feed is stale", async () => {
    mockStatus({
      stale: true,
      reason:
        "the last offline bundle expired on 2026-11-30; import this month's bundle",
    });
    render(<CatalogueStaleBanner />);
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain(
        "The vulnerability feed is out of date.",
      ),
    );
    expect(screen.getByRole("status").textContent).toContain(
      "expired on 2026-11-30",
    );
  });

  it("says nothing when the feed is fresh", async () => {
    mockStatus({ stale: false });
    const { container } = render(<CatalogueStaleBanner />);
    await new Promise((r) => setTimeout(r, 10));
    expect(container.innerHTML).toBe("");
  });
});
