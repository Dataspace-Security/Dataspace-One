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
import { api, type PatchPackage } from "../../lib/api";
import { patchLiveApi } from "../../lib/patchLive";
import { DeploymentsPanel } from "./Deploy";
import { inHours, presetOf } from "./ReleasePatch";

/*
 * v2 "Release a patch": what, a preset and a deadline, with every other
 * field under Overrides. The request it sends is the old form's.
 */

// Radix measures its select; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver;

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const session = {
  user_id: "u",
  tenant_id: "t",
  email: "o@example.com",
  role: "owner",
  may_view_evidence: true,
};

const pkg = {
  id: "id",
  package_id: "KB5000001-x64",
  title: "2026-12 Cumulative Update",
  version: "",
  kb: "KB5000001",
  severity: "critical",
  cves: ["CVE-2026-1"],
  state: "approved",
} as unknown as PatchPackage;

function setup() {
  vi.spyOn(api, "patchDeployments").mockResolvedValue({
    deployments: [],
  } as never);
  vi.spyOn(api, "patchPackages").mockResolvedValue({
    packages: [pkg],
  } as never);
  vi.spyOn(patchLiveApi, "patchSettings").mockResolvedValue({} as never);
  vi.spyOn(api, "rolloutStatus").mockResolvedValue({
    rings: [
      { ring: 0, name: "pilot", devices: 20, pinned: 0 },
      { ring: 1, name: "canary", devices: 10, pinned: 0 },
      { ring: 2, name: "early", devices: 94, pinned: 0 },
      { ring: 3, name: "broad", devices: 416, pinned: 0 },
      { ring: 4, name: "general", devices: 331, pinned: 0 },
    ],
  } as never);
  const create = vi
    .spyOn(api, "createPatchDeployment")
    .mockResolvedValue({ deployment_id: "d1", name: "x" } as never);
  render(
    <MemoryRouter>
      <DeploymentsPanel
        session={session as never}
        onUnauthenticated={() => {}}
        deployFor="KB5000001-x64"
      />
    </MemoryRouter>,
  );
  return create;
}

describe("Release a patch", () => {
  it("names presets from the form's fields", () => {
    expect(presetOf("fleet", "standard", false)).toBe("standard");
    expect(presetOf("fleet", "cautious", false)).toBe("cautious");
    expect(presetOf("fleet", "standard", true)).toBe("emergency");
    expect(presetOf("servers", "standard", false)).toBe("servers");
    expect(presetOf("groups", "standard", false)).toBeUndefined();
  });

  it("releases a picked package with the Standard preset and a 7-day deadline", async () => {
    const create = setup();
    await screen.findByRole("form", { name: "Release a patch" });
    // The ring panel shows each ring's devices.
    expect(
      (await screen.findByText("416"))
        .closest("[data-ring]")!
        .getAttribute("data-ring"),
    ).toBe("broad");
    expect(
      screen
        .getByRole("radio", { name: /Standard/ })
        .getAttribute("aria-checked"),
    ).toBe("true");
    await waitFor(() =>
      expect(
        screen
          .getByRole("button", { name: "In 7 days" })
          .getAttribute("aria-pressed"),
      ).toBe("true"),
    );
    fireEvent.click(screen.getByRole("button", { name: "Release to pilot" }));
    await waitFor(() => expect(create).toHaveBeenCalled());
    const body = create.mock.calls[0]![0];
    expect(body).toMatchObject({
      package_id: "KB5000001-x64",
      name: "2026-12 Cumulative Update",
      ring_mode: "fleet",
      speed: "standard",
      emergency: false,
    });
    expect(body.deadline).not.toBe("");
  });

  it("asks for a reason before an Emergency release, and sends it", async () => {
    const create = setup();
    fireEvent.click(await screen.findByRole("radio", { name: /Emergency/ }));
    // Emergency brings the 7-day deadline in to 24 hours.
    await waitFor(() =>
      expect(
        screen
          .getByRole("button", { name: "In 24 hours" })
          .getAttribute("aria-pressed"),
      ).toBe("true"),
    );
    const release = screen.getByRole("button", { name: "Release to pilot" });
    expect((release as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/Emergency justification/), {
      target: { value: "actively exploited" },
    });
    fireEvent.click(release);
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0]![0]).toMatchObject({
      speed: "emergency",
      emergency: true,
      justification: "actively exploited",
    });
  });

  it("says Servers need a maintenance window, and switching away undoes what it set", async () => {
    const create = setup();
    fireEvent.click(await screen.findByRole("radio", { name: /Servers/ }));
    const release = screen.getByRole("button", { name: "Release to servers" });
    expect((release as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByRole("status").textContent).toContain(
      "maintenance window",
    );
    // Back to Standard: the reboot and one-at-a-time settings Servers set
    // are undone, so the request is the plain Standard one.
    fireEvent.click(screen.getByRole("radio", { name: /Standard/ }));
    expect(screen.queryByRole("status")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Release to pilot" }));
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0]![0]).toMatchObject({
      ring_mode: "fleet",
      max_concurrent: 0,
    });
  });

  it("makes a deadline value the date-time field accepts", () => {
    expect(inHours(24, new Date(2026, 11, 12, 10, 5))).toBe("2026-12-13T10:05");
  });
});
