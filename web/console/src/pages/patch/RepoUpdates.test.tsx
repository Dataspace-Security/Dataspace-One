// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  nativeFromRepoUpdate,
  patchLiveApi,
  type RepoUpdate,
} from "../../lib/patchLive";
import { RepoUpdatesPanel } from "./RepoUpdates";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const apt: RepoUpdate = {
  package: "openssl",
  manager: "apt",
  candidate: "3.0.2-1",
  installed: "3.0.1-1",
  devices: 3,
  hostnames: ["a"],
  in_catalog: false,
};
const wu: RepoUpdate = {
  package: "2026-12 Cumulative Update for Windows 11",
  manager: "windows_update",
  candidate: "KB5048667",
  installed: "",
  devices: 2,
  hostnames: ["w"],
  in_catalog: false,
  ref: "0b6f3e52-6c1f-4e8a-9d1b-3f2a5c7e9b10",
};

describe("RepoUpdatesPanel", () => {
  it("lists what the repositories offer and whether it is imported", async () => {
    vi.spyOn(patchLiveApi, "repoUpdates").mockResolvedValue({
      updates: [apt, wu],
    });
    render(<RepoUpdatesPanel onUnauthenticated={() => {}} />);
    expect(await screen.findByText("openssl")).toBeTruthy();
    expect(screen.getByText("Windows Update")).toBeTruthy();
    expect(screen.getByText("KB5048667")).toBeTruthy();
    expect(screen.getAllByText("Not imported").length).toBeGreaterThan(0);
    // Readers bring nothing in.
    expect(screen.queryByRole("button", { name: /Bring in/ })).toBeNull();
  });

  it("brings a WSUS update in as a native package by its update id", async () => {
    vi.spyOn(patchLiveApi, "repoUpdates").mockResolvedValue({
      updates: [apt, wu],
    });
    const create = vi
      .spyOn(patchLiveApi, "createNative")
      .mockResolvedValue({
        package_id: "native-x",
        title: "KB5048667 from Windows Update",
        state: "quarantined",
      });
    render(<RepoUpdatesPanel onUnauthenticated={() => {}} canIntake />);
    fireEvent.click(
      await screen.findByRole("button", {
        name: /Bring in 2026-12 Cumulative Update/,
      }),
    );
    await waitFor(() =>
      expect(create).toHaveBeenCalledWith({
        source: "windows_update",
        name: "0b6f3e52-6c1f-4e8a-9d1b-3f2a5c7e9b10",
        kb: "KB5048667",
        severity: "important",
      }),
    );
    expect(await screen.findByText(/quarantined/)).toBeTruthy();
  });

  it("adds a snap pinned to a revision from the form", async () => {
    vi.spyOn(patchLiveApi, "repoUpdates").mockResolvedValue({ updates: [] });
    const create = vi
      .spyOn(patchLiveApi, "createNative")
      .mockResolvedValue({
        package_id: "native-y",
        title: "snap firefox revision 4650",
        state: "quarantined",
      });
    render(<RepoUpdatesPanel onUnauthenticated={() => {}} canIntake />);
    fireEvent.change(await screen.findByLabelText("Package"), {
      target: { value: "firefox" },
    });
    fireEvent.change(screen.getByLabelText("Revision"), {
      target: { value: "4650" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add native package" }));
    await waitFor(() =>
      expect(create).toHaveBeenCalledWith({
        source: "snap",
        name: "firefox",
        version: "4650",
        severity: "moderate",
      }),
    );
  });
});

describe("nativeFromRepoUpdate", () => {
  it("pins repository upgrades to the offered version", () => {
    expect(nativeFromRepoUpdate(apt)).toEqual({
      source: "apt",
      name: "openssl",
      version: "3.0.2-1",
      severity: "moderate",
    });
  });
  it("needs the update id and a KB for Windows Update", () => {
    expect(nativeFromRepoUpdate({ ...wu, ref: undefined })).toBeUndefined();
    expect(
      nativeFromRepoUpdate({ ...wu, candidate: "0b6f3e52" }),
    ).toBeUndefined();
  });
  it("has nothing for sources the agent cannot install natively", () => {
    expect(nativeFromRepoUpdate({ ...apt, manager: "apk" })).toBeUndefined();
    expect(
      nativeFromRepoUpdate({ ...apt, manager: "softwareupdate" }),
    ).toBeUndefined();
  });
});
