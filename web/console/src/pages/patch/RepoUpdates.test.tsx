// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { patchLiveApi } from "../../lib/patchLive";
import { RepoUpdatesPanel } from "./RepoUpdates";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("RepoUpdatesPanel", () => {
  it("lists what the repositories offer and whether it is imported", async () => {
    vi.spyOn(patchLiveApi, "repoUpdates").mockResolvedValue({
      updates: [
        { package: "openssl", manager: "apt", candidate: "3.0.2-1", installed: "3.0.1-1", devices: 3, hostnames: ["a"], in_catalog: false },
      ],
    });
    render(<RepoUpdatesPanel onUnauthenticated={() => {}} />);
    expect(await screen.findByText("openssl")).toBeTruthy();
    expect(screen.getByText("Not imported")).toBeTruthy();
  });
});
