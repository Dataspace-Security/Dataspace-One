import { describe, expect, it } from "vitest";
import type { Device } from "./api";
import {
  detectOS,
  findJoinedDevice,
  fleetRecipes,
  modeLabel,
  oneDeviceCommand,
  osDisplay,
  NO_MSI_NOTE,
  parseAgentSums,
  previewCommand,
  sumsListMsi,
  tokenStatus,
} from "./agentInstall";

const code =
  "dsone1.aHR0cHM6Ly9kbHAuYmFuay5leGFtcGxlOjg0NDN8ZHNkbHBfZW50X0FCQzEyMw";
const origin = "https://one.example.com";
const token = {
  id: "t",
  token: "dsdlp_ent_ABC",
  label: "x",
  max_uses: 1,
  expires_at: "2030-01-01T00:00:00Z",
  enrolment_code: code,
  installer_url: origin,
};

describe("detectOS", () => {
  it("reads the platform hint first, then the user agent", () => {
    expect(detectOS({ userAgentData: { platform: "macOS" } })).toBe("macos");
    expect(
      detectOS({ userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" }),
    ).toBe("windows");
    expect(detectOS({ userAgent: "Mozilla/5.0 (X11; Linux x86_64)" })).toBe(
      "linux",
    );
    expect(
      detectOS({ userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)" }),
    ).toBe("macos");
  });
  it("does not pick Linux for an Android phone", () => {
    expect(detectOS({ userAgent: "Mozilla/5.0 (Linux; Android 14)" })).toBe(
      "windows",
    );
  });
});

describe("parseAgentSums", () => {
  it("lists the architectures per system and ignores everything else", () => {
    const sums = [
      "aa  dssone-agent-windows-amd64.exe",
      "bb *dssone-agent-windows-arm64.exe",
      "cc  dssone-agentw-windows-amd64.exe",
      "dd  dssone-browser-host-linux-amd64",
      "ee  dssone-agent-linux-amd64",
      "ff  DataspaceOneAgent-x64.msi",
    ].join("\n");
    expect(parseAgentSums(sums)).toEqual({
      windows: ["x64", "arm64"],
      macos: [],
      linux: ["x64"],
    });
  });
});

describe("commands", () => {
  it("previews the real command shape with the code elided", () => {
    expect(previewCommand("windows", false, origin)).toBe(
      `$env:DSSONE_CODE='dsone1.…'; irm ${origin}/install/windows.ps1 | iex`,
    );
    expect(previewCommand("linux", true, origin)).toBe(
      "dssone-agent install dsone1.…",
    );
  });

  it("gives the one-line install, the manual enrol, or the reason there is none", () => {
    expect(oneDeviceCommand(token, "macos")).toEqual({
      kind: "install",
      command: `curl -fsSL ${origin}/install/unix.sh | sudo sh -s -- '${code}'`,
    });
    expect(
      oneDeviceCommand({ ...token, installer_url: undefined }, "linux"),
    ).toEqual({
      kind: "manual",
      command: `dssone-agent install ${code}`,
    });
    expect(
      oneDeviceCommand({ ...token, enrolment_code: undefined }, "linux").kind,
    ).toBe("unavailable");
  });

  it("builds the fleet tabs only when the server hosts the agent", () => {
    const tabs = fleetRecipes(
      {
        ...token,
        extension_update_url: `${origin}/downloads/extension/update.xml`,
      },
      { msiHosted: true },
    );
    expect(tabs.map((t) => t.id)).toEqual([
      "intune",
      "gpo",
      "jamf",
      "linux",
      "image",
    ]);
    expect(tabs[0]!.code).toBe(
      `msiexec /i DataspaceOneAgent-x64.msi TOKEN=${code} EXTENSION_UPDATE_URL=${origin}/downloads/extension/update.xml /quiet`,
    );
    // The extension note belongs to the Windows tabs only.
    expect(tabs.filter((t) => t.extensionNote).map((t) => t.id)).toEqual([
      "intune",
      "gpo",
    ]);
    expect(fleetRecipes({ ...token, installer_url: undefined })).toEqual([]);
  });

  it("never offers the MSI when this server's SHA256SUMS does not list it", () => {
    const tabs = fleetRecipes({
      ...token,
      extension_update_url: `${origin}/downloads/extension/update.xml`,
    });
    expect(tabs.map((t) => t.id)).toEqual([
      "intune",
      "gpo",
      "jamf",
      "linux",
      "image",
    ]);
    for (const t of tabs.slice(0, 2)) {
      expect(t.code).toBe(
        `$env:DSSONE_CODE='${code}'; $env:DSSONE_REQUIRE_SYSTEM='1'; irm ${origin}/install/windows.ps1 | iex`,
      );
      expect(t.note).toBe(NO_MSI_NOTE);
      expect(t.extensionNote).toBeFalsy();
    }
    expect(
      tabs.map((t) => `${t.code} ${t.howTo.join(" ")}`).join(" "),
    ).not.toMatch(/\.msi/);
  });

  it("reads whether the agent list names the MSI", () => {
    expect(
      sumsListMsi(
        "aa  dssone-agent-windows-amd64.exe\nbb  DataspaceOneAgent-x64.msi\n",
      ),
    ).toBe(true);
    expect(sumsListMsi("aa *DataspaceOneAgent-x64.msi")).toBe(true);
    expect(sumsListMsi("aa  dssone-agent-windows-amd64.exe\n")).toBe(false);
    expect(sumsListMsi("")).toBe(false);
  });
});

describe("tokenStatus", () => {
  const base = { uses: 0, max_uses: 50, expires_at: "2030-01-01T00:00:00Z" };
  it("maps each state to its tone", () => {
    expect(tokenStatus({ ...base, usable: true })).toEqual({
      label: "Active",
      tone: "success",
    });
    expect(tokenStatus({ ...base, max_uses: 0, usable: true })).toEqual({
      label: "Unlimited",
      tone: "info",
    });
    expect(tokenStatus({ ...base, uses: 50, usable: false })).toEqual({
      label: "Spent",
      tone: "neutral",
    });
    expect(
      tokenStatus({
        ...base,
        usable: false,
        expires_at: "2020-01-01T00:00:00Z",
      }),
    ).toEqual({ label: "Expired", tone: "neutral" });
    expect(
      tokenStatus({
        ...base,
        usable: false,
        revoked_at: "2026-01-01T00:00:00Z",
      }),
    ).toEqual({ label: "Revoked", tone: "danger" });
  });
});

describe("findJoinedDevice", () => {
  const minted = Date.parse("2026-11-26T10:00:00Z");
  const d = (id: string, enrolled: string, group: string | null = null) =>
    ({ ID: id, EnrolledAt: enrolled, DeviceGroupID: group }) as Device;
  it("takes the newest device in the code's group enrolled since the mint", () => {
    const devices = [
      d("old", "2026-11-20T10:00:00Z"),
      d("other-group", "2026-11-26T10:01:00Z", "g2"),
      d("mine", "2026-11-26T10:00:30Z"),
    ];
    expect(findJoinedDevice(devices, undefined, minted)?.ID).toBe("mine");
    expect(findJoinedDevice(devices, "g2", minted)?.ID).toBe("other-group");
    expect(findJoinedDevice(devices, "g3", minted)).toBeUndefined();
  });
});

describe("osDisplay", () => {
  it("names the release, not the kernel", () => {
    expect(osDisplay("windows", "10.0.22631")).toMatchObject({
      name: "Windows 11",
      tone: "windows",
    });
    expect(osDisplay("windows", "10.0.19045").name).toBe("Windows 10");
    expect(osDisplay("darwin", "23.5.0")).toMatchObject({
      name: "macOS 14",
      detail: "Darwin 23.5.0",
    });
    expect(osDisplay("linux", "6.8.0-151-generic")).toMatchObject({
      name: "Linux",
      detail: "6.8.0-151-generic",
    });
    expect(osDisplay("plan9", "4")).toEqual({ name: "plan9", detail: "4" });
  });
  it("says the mode in words", () => {
    expect(modeLabel("monitor")).toBe("Monitoring");
    expect(modeLabel("enforce")).toBe("Enforcing");
  });
});
