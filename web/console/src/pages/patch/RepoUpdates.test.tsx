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
        { package: "2026-12 Cumulative Update for Windows 11", manager: "windows_update", candidate: "KB5048667", installed: "", devices: 2, hostnames: ["w"], in_catalog: false },
      ],
    });
    render(<RepoUpdatesPanel onUnauthenticated={() => {}} />);
    expect(await screen.findByText("openssl")).toBeTruthy();
    expect(screen.getByText("Windows Update")).toBeTruthy();
    expect(screen.getByText("KB5048667")).toBeTruthy();
    expect(screen.getAllByText("Not imported").length).toBeGreaterThan(0);
  });
});
