// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      enrollmentTokens: vi.fn(),
      deviceGroups: vi.fn(),
      authMethods: vi.fn(),
      createEnrollmentToken: vi.fn(),
      revokeEnrollmentToken: vi.fn(),
      createDeviceGroup: vi.fn(),
      devices: vi.fn(),
      home: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import type { InstallersManifest } from "../lib/api-p10";
import { Enrollment } from "./Enrollment";

const m = api as unknown as Record<string, ReturnType<typeof vi.fn>>;

const SUMS = [
  "aa  dssone-agent-windows-amd64.exe",
  "bb  dssone-agent-darwin-arm64",
  "cc  dssone-agent-linux-amd64",
  "dd  DataspaceOneAgent-x64.msi",
].join("\n");

const unsigned = { signed: false };
const sha = "0123456789abcdef".repeat(4);

function manifest(signed: boolean): InstallersManifest {
  const gpg = signed
    ? { signed: true, scheme: "gpg", verified_by: "rpm -K" }
    : unsigned;
  return {
    schema: 1,
    version: "0.1.7",
    installers: [
      {
        file: "DataspaceOneAgent-x64.msi",
        kind: "msi",
        os: "windows",
        arch: "amd64",
        version: "0.1.7",
        size: 9_812_000,
        sha256: sha,
        signature: signed
          ? {
              signed: true,
              scheme: "authenticode",
              verified_by: "signtool verify /pa",
            }
          : unsigned,
      },
      {
        file: "dssone-agent_0.1.7-1_amd64.deb",
        kind: "deb",
        os: "linux",
        arch: "amd64",
        version: "0.1.7",
        size: 10_513_714,
        sha256: "f".repeat(64),
        signature: signed
          ? {
              signed: true,
              scheme: "apt-repository",
              verified_by: "gpgv InRelease; Packages SHA256",
            }
          : unsigned,
      },
      {
        file: "dssone-agent-0.1.7-1.x86_64.rpm",
        kind: "rpm",
        os: "linux",
        arch: "amd64",
        version: "0.1.7",
        size: 10_801_655,
        sha256: "e".repeat(64),
        signature: gpg,
      },
    ],
    repositories: [
      {
        kind: "apt",
        files: ["Packages", "Release", ...(signed ? ["InRelease"] : [])],
        ...(signed ? { key: "dssone-archive-keyring.gpg" } : {}),
        signature: signed
          ? { signed: true, scheme: "gpg", verified_by: "gpgv" }
          : unsigned,
      },
    ],
  };
}

function stubFetch(installers: InstallersManifest | undefined) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      if (url.endsWith("installers.json")) {
        return installers
          ? { ok: true, status: 200, json: async () => installers }
          : { ok: false, status: 404 };
      }
      return { ok: true, status: 200, text: async () => SUMS };
    }),
  );
}

function renderPage(url = "/devices/add") {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <Enrollment
        session={
          {
            user_id: "u",
            tenant_id: "t",
            email: "a@acme.in",
            role: "admin",
            may_view_evidence: false,
          } as never
        }
        onUnauthenticated={() => {}}
      />
    </MemoryRouter>,
  );
}

let writeText: ReturnType<typeof vi.fn>;

beforeEach(() => {
  m.enrollmentTokens!.mockResolvedValue([]);
  m.deviceGroups!.mockResolvedValue([]);
  m.authMethods!.mockResolvedValue({ agent_distribution_enabled: true });
  m.devices!.mockResolvedValue([]);
  m.home!.mockResolvedValue({
    counts: { live: 9, offline: 2, protected: 8, quarantined: 1 },
  });
  writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("Add devices: packaged installers (G7)", () => {
  it("an unsigned build is labelled Unsigned in the band, on the OS cards and on each file", async () => {
    stubFetch(manifest(false));
    renderPage();
    const band = await screen.findByTestId("add-devices-stat-band");
    await waitFor(() =>
      expect(within(band).getByText("Unsigned")).toBeTruthy(),
    );
    expect(
      within(band).getByText("3 installers, none signed yet"),
    ).toBeTruthy();
    expect(within(band).queryByText("Signed")).toBeNull();

    const windows = screen.getByRole("radio", { name: /^Windows/ });
    expect(within(windows).getByTestId("trust-chip").textContent).toContain(
      "Unsigned",
    );
    // macOS has no installer here: Not published, never "Notarized".
    const mac = screen.getByRole("radio", { name: /^macOS/ });
    expect(within(mac).getByTestId("trust-chip").textContent).toContain(
      "Not published",
    );
    expect(screen.queryByText("Notarized")).toBeNull();
    expect(screen.queryByText("Signed repo")).toBeNull();
  });

  it("One device shows the system's package with size, version, checksum copy and download", async () => {
    stubFetch(manifest(false));
    renderPage();
    fireEvent.click(await screen.findByRole("radio", { name: /^Windows/ }));
    const line = await screen.findByTestId("package-line");
    expect(within(line).getByText("DataspaceOneAgent-x64.msi")).toBeTruthy();
    expect(line.textContent).toContain("9.8 MB");
    expect(line.textContent).toContain("v0.1.7");
    const dl = within(line).getByRole("link", { name: /Download \.msi/ });
    expect(dl.getAttribute("href")).toBe(
      "/downloads/agent/DataspaceOneAgent-x64.msi",
    );
    fireEvent.click(
      within(line).getByRole("button", {
        name: "Copy SHA-256 of DataspaceOneAgent-x64.msi",
      }),
    );
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(sha));
    // Showing the package mints no code.
    expect(m.createEnrollmentToken).not.toHaveBeenCalled();
  });

  it("Many devices shows the three package cards and every file with its checksum", async () => {
    stubFetch(manifest(false));
    renderPage("/devices/add?mode=fleet");
    const cards = await screen.findByTestId("package-cards");
    const win = cards.querySelector('[data-os="windows"]') as HTMLElement;
    const mac = cards.querySelector('[data-os="macos"]') as HTMLElement;
    const lin = cards.querySelector('[data-os="linux"]') as HTMLElement;
    expect(win.textContent).toContain("DataspaceOneAgent-x64.msi");
    expect(win.textContent).toContain("Intune · ConfigMgr · GPO");
    expect(
      within(win)
        .getByRole("link", { name: "Download DataspaceOneAgent-x64.msi" })
        .getAttribute("href"),
    ).toBe("/downloads/agent/DataspaceOneAgent-x64.msi");
    expect(mac.textContent).toContain("Not published on this server");
    expect(within(mac).queryByRole("link")).toBeNull();
    expect(lin.textContent).toContain(".deb / .rpm");
    const files = screen.getByTestId("installer-files");
    expect(within(files).getAllByRole("row")).toHaveLength(4);
    expect(within(files).getByText(/deb \[trusted=yes\]/)).toBeTruthy();
    // The choice tile names only what exists.
    expect(screen.getByText("MSI for Intune, Jamf, GPO, images")).toBeTruthy();
  });

  it("a verified build says Signed, Signed repo and installers verified", async () => {
    stubFetch(manifest(true));
    renderPage();
    const band = await screen.findByTestId("add-devices-stat-band");
    await waitFor(() =>
      expect(within(band).getByText("installers verified")).toBeTruthy(),
    );
    expect(within(band).getByText("Signed")).toBeTruthy();
    const windows = screen.getByRole("radio", { name: /^Windows/ });
    expect(within(windows).getByTestId("trust-chip").textContent).toContain(
      "Signed",
    );
    const linux = screen.getByRole("radio", { name: /^Linux/ });
    expect(within(linux).getByTestId("trust-chip").textContent).toContain(
      "Signed repo",
    );
  });

  for (const [name, served] of [
    ["an empty manifest", { schema: 1, version: "", installers: [] }],
    ["an older server's 404", undefined],
  ] as const) {
    it(`with ${name} the page says no signed installers are published, and that the download is an unsigned script`, async () => {
      stubFetch(served as InstallersManifest | undefined);
      renderPage();
      const band = await screen.findByTestId("add-devices-stat-band");
      await waitFor(() =>
        expect(
          within(band).getByText("no signed installers published"),
        ).toBeTruthy(),
      );
      expect(within(band).getByText("Unsigned")).toBeTruthy();
      for (const os of [/^macOS/, /^Linux/]) {
        const card = screen.getByRole("radio", { name: os });
        expect(within(card).getByTestId("trust-chip").textContent).toContain(
          "Not published",
        );
      }
      fireEvent.click(screen.getByRole("radio", { name: /^Windows/ }));
      expect(await screen.findByText("Unsigned script")).toBeTruthy();
      expect(screen.queryByTestId("package-line")).toBeNull();
      expect(screen.getByText("Intune, Jamf, GPO, images")).toBeTruthy();
    });
  }

  it("with downloads off, nothing about installers is read or shown", async () => {
    m.authMethods!.mockResolvedValue({ agent_distribution_enabled: false });
    stubFetch(manifest(true));
    renderPage("/devices/add?mode=fleet");
    await screen.findByText("Off");
    expect(screen.queryByTestId("package-cards")).toBeNull();
    expect(screen.queryByTestId("trust-chip")).toBeNull();
    expect(
      (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls.some(([u]) =>
        String(u).endsWith("installers.json"),
      ),
    ).toBe(false);
  });
});
