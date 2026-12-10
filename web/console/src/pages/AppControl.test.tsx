// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../lib/api";
import { AppControl } from "./AppControl";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const page = (canEdit = true) =>
  render(
    <MemoryRouter>
      <AppControl canEdit={canEdit} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

describe("AppControl", () => {
  it("lists rules and adds an allow rule by publisher", async () => {
    vi.spyOn(api, "appRules").mockResolvedValue({
      rules: [
        {
          id: "1",
          match: "name",
          value: "anydesk",
          created_at: "2026-12-09T00:00:00Z",
        },
      ],
      max: 500,
    });
    const add = vi.spyOn(api, "addAppRule").mockResolvedValue({
      id: "2",
      match: "publisher",
      value: "Contoso*",
      action: "allow",
      created_at: "2026-12-09T00:00:00Z",
    });
    page();
    expect(await screen.findByText("anydesk")).toBeTruthy();
    expect(screen.getByRole("cell", { name: "Block" })).toBeTruthy();
    fireEvent.keyDown(screen.getByLabelText("Action"), { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "Allow" }));
    fireEvent.keyDown(screen.getByLabelText("Match by"), { key: "ArrowDown" });
    fireEvent.click(screen.getByRole("option", { name: "Publisher (signer)" }));
    fireEvent.change(screen.getByLabelText("Value"), {
      target: { value: "Contoso*" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    await waitFor(() =>
      expect(add).toHaveBeenCalledWith({
        match: "publisher",
        value: "Contoso*",
        note: "",
        action: "allow",
      }),
    );
  });

  it("removes a rule only on the confirming second click", async () => {
    vi.spyOn(api, "appRules").mockResolvedValue({
      rules: [
        {
          id: "1",
          match: "name",
          value: "anydesk",
          created_at: "2026-12-09T00:00:00Z",
        },
      ],
      max: 500,
    });
    const del = vi.spyOn(api, "deleteAppRule").mockResolvedValue(undefined);
    page();
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Remove the block rule for anydesk",
      }),
    );
    expect(del).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm remove" }));
    await waitFor(() => expect(del).toHaveBeenCalledWith("1"));
  });

  it("offers no changes to a non-admin", async () => {
    vi.spyOn(api, "appRules").mockResolvedValue({ rules: [], max: 500 });
    page(false);
    expect(await screen.findByText("No applications listed.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Add" })).toBeNull();
  });

  it("says plainly that Windows and macOS terminate after launch", async () => {
    vi.spyOn(api, "appRules").mockResolvedValue({ rules: [], max: 500 });
    page();
    expect(
      await screen.findByText(/terminated within about a second/),
    ).toBeTruthy();
  });

  it("turns a learned program into an allow rule", async () => {
    vi.spyOn(api, "appRules").mockResolvedValue({ rules: [], max: 500 });
    vi.spyOn(api, "appLearning").mockResolvedValue({
      apps: [
        {
          path: "/opt/tool",
          sha256: "a".repeat(64),
          publisher: "Contoso Ltd",
          devices: 3,
          launches: 9,
          last_seen: "2026-12-09T00:00:00Z",
          covered: false,
        },
        {
          path: "/opt/known",
          devices: 1,
          launches: 1,
          last_seen: "2026-12-09T00:00:00Z",
          covered: true,
        },
      ],
    });
    const add = vi.spyOn(api, "addAppRule").mockResolvedValue({
      id: "3",
      match: "publisher",
      value: "Contoso Ltd",
      created_at: "",
    });
    page();
    fireEvent.click(screen.getByRole("tab", { name: "Learning results" }));
    expect(await screen.findByText("/opt/tool")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Allow publisher" }));
    await waitFor(() =>
      expect(add).toHaveBeenCalledWith({
        match: "publisher",
        value: "Contoso Ltd",
        note: "From learning",
        action: "allow",
      }),
    );
    expect(
      screen.getAllByRole("button", { name: "Allow this file" }),
    ).toHaveLength(1);
  });

  it("shows administrator changes and each device's enforcement method", async () => {
    vi.spyOn(api, "appRules").mockResolvedValue({ rules: [], max: 500 });
    vi.spyOn(api, "localAdmins").mockResolvedValue({
      devices: [
        {
          device_id: "d1",
          hostname: "lab-1",
          os: "windows",
          admins: [{ account: "LAB-1\\bob", group: "Administrators" }],
        },
      ],
      changes: [
        {
          device_id: "d1",
          hostname: "lab-1",
          account: "LAB-1\\bob",
          group: "Administrators",
          change: "added",
          observed_at: "2026-12-09T00:00:00Z",
        },
      ],
    });
    vi.spyOn(api, "appControlStatus").mockResolvedValue({
      devices: [
        {
          device_id: "d1",
          hostname: "lab-1",
          os: "windows",
          method: "terminate_after_launch",
          reported_at: "",
          native: {
            kind: "wdac",
            mode: "audit",
            state: "applied",
            not_expressed: ["sha256 abc"],
          },
        },
        {
          device_id: "d2",
          hostname: "srv-1",
          os: "linux",
          method: "exec_gate",
          reported_at: "",
        },
      ],
    });
    page();
    fireEvent.click(screen.getByRole("tab", { name: "Local administrators" }));
    expect(await screen.findByText("Added")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "Enforcement by device" }));
    expect(
      await screen.findByText("Terminated just after it starts"),
    ).toBeTruthy();
    expect(screen.getByText("Stopped before it runs")).toBeTruthy();
    expect(screen.getByText("WDAC audit: applied")).toBeTruthy();
    expect(screen.getByText("sha256 abc")).toBeTruthy();
  });

  it("authorizes a portable program on one device for a day", async () => {
    vi.spyOn(api, "appRules").mockResolvedValue({ rules: [], max: 500 });
    vi.spyOn(api, "appLaunches").mockResolvedValue({
      launches: [
        {
          device_id: "d1",
          hostname: "lab-1",
          kind: "portable",
          path: "C:\\Users\\a\\Downloads\\putty.exe",
          sha256: "b".repeat(64),
          launches: 1,
          first_seen: "",
          last_seen: "2026-12-09T00:00:00Z",
        },
      ],
    });
    const authorize = vi
      .spyOn(api, "authorizeApp")
      .mockResolvedValue({ id: "g", expires_at: "" });
    vi.spyOn(window, "prompt").mockReturnValue("vendor support");
    page();
    fireEvent.click(
      screen.getByRole("tab", { name: "Privileged and portable" }),
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Allow for a day" }),
    );
    await waitFor(() =>
      expect(authorize).toHaveBeenCalledWith({
        device_id: "d1",
        sha256: "b".repeat(64),
        duration: "1d",
        reason: "vendor support",
      }),
    );
  });

  it("reports unauthorized software, optionally everything not approved", async () => {
    vi.spyOn(api, "appRules").mockResolvedValue({ rules: [], max: 500 });
    const sw = vi.spyOn(api, "unauthorizedSoftware").mockResolvedValue({
      software: [
        {
          device_id: "d1",
          hostname: "lab-1",
          name: "AnyDesk",
          status: "blocked",
          last_seen: "",
        },
      ],
    });
    page();
    fireEvent.click(screen.getByRole("tab", { name: "Unauthorized software" }));
    expect(await screen.findByText("AnyDesk")).toBeTruthy();
    fireEvent.click(screen.getByRole("checkbox"));
    await waitFor(() => expect(sw).toHaveBeenLastCalledWith(true));
  });
});
