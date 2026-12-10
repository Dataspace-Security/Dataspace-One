import { describe, expect, it, vi } from "vitest";
import {
  agentInstallers,
  installerUrl,
  type AgentInstaller,
  type InstallersManifest,
} from "./api-p10";
import {
  EMPTY_MANIFEST,
  SCRIPT_TRUST,
  fileTrust,
  installerMeta,
  osTrust,
  personalInstallers,
  personalLink,
  primaryInstaller,
  repoLines,
  trustSummary,
} from "./installers";

const unsigned = { signed: false };

function inst(over: Partial<AgentInstaller>): AgentInstaller {
  return {
    file: "DataspaceOneAgent-x64.msi",
    kind: "msi",
    os: "windows",
    arch: "amd64",
    version: "0.1.7",
    size: 10_500_000,
    sha256: "a".repeat(64),
    signature: unsigned,
    ...over,
  };
}

const allUnsigned: InstallersManifest = {
  schema: 1,
  version: "0.1.7",
  installers: [
    inst({}),
    inst({
      file: "DataspaceOneAgent-0.1.7.pkg",
      kind: "pkg",
      os: "macos",
      arch: "universal",
    }),
    inst({
      file: "dssone-agent_0.1.7-1_arm64.deb",
      kind: "deb",
      os: "linux",
      arch: "arm64",
    }),
    inst({
      file: "dssone-agent_0.1.7-1_amd64.deb",
      kind: "deb",
      os: "linux",
      arch: "amd64",
    }),
    inst({
      file: "dssone-agent-0.1.7-1.x86_64.rpm",
      kind: "rpm",
      os: "linux",
      arch: "amd64",
    }),
  ],
  repositories: [
    { kind: "apt", files: ["Packages", "Release"], signature: unsigned },
  ],
};

const allSigned: InstallersManifest = {
  ...allUnsigned,
  installers: allUnsigned.installers.map((i) => ({
    ...i,
    signature:
      i.kind === "msi"
        ? {
            signed: true,
            scheme: "authenticode",
            verified_by: "signtool verify /pa",
          }
        : i.kind === "pkg"
          ? {
              signed: true,
              scheme: "developer-id+notarized",
              notarized: true,
              verified_by: "stapler validate",
            }
          : { signed: true, scheme: "gpg", verified_by: "rpm -K" },
  })),
  repositories: [
    {
      kind: "apt",
      files: ["InRelease"],
      key: "dssone-archive-keyring.gpg",
      signature: { signed: true, scheme: "gpg", verified_by: "gpgv" },
    },
  ],
};

describe("installer trust is only what the manifest says", () => {
  it("an unsigned build says Unsigned everywhere, never Signed", () => {
    for (const os of ["windows", "macos", "linux"] as const) {
      expect(osTrust(allUnsigned, os)?.label).toBe("Unsigned");
      expect(osTrust(allUnsigned, os)?.tone).toBe("warning");
    }
    const s = trustSummary(allUnsigned);
    expect(s.value).toBe("Unsigned");
    expect(s.label).toBe("5 installers, none signed yet");
    expect(s.allSigned).toBe(false);
    expect(fileTrust(allUnsigned.installers[0]!).label).toBe("Unsigned");
  });

  it("a verified build says Signed, Notarized and Signed repo as the mock does", () => {
    expect(osTrust(allSigned, "windows")?.label).toBe("Signed");
    expect(osTrust(allSigned, "windows")?.hint).toContain(
      "signtool verify /pa",
    );
    expect(osTrust(allSigned, "macos")?.label).toBe("Notarized");
    expect(osTrust(allSigned, "linux")?.label).toBe("Signed repo");
    expect(trustSummary(allSigned)).toMatchObject({
      value: "Signed",
      label: "installers verified",
      allSigned: true,
    });
  });

  it("signed but not notarized is Signed, not Notarized", () => {
    const m: InstallersManifest = {
      ...allUnsigned,
      installers: [
        inst({
          file: "DataspaceOneAgent-0.1.7.pkg",
          kind: "pkg",
          os: "macos",
          arch: "universal",
          signature: {
            signed: true,
            scheme: "developer-id",
            verified_by: "pkgutil --check-signature",
          },
        }),
      ],
    };
    expect(osTrust(m, "macos")?.label).toBe("Signed");
  });

  it("a partly signed set is counted, and a system with no installer says Not published", () => {
    const m: InstallersManifest = {
      ...allUnsigned,
      installers: [allSigned.installers[0]!, allUnsigned.installers[1]!],
    };
    expect(trustSummary(m)).toMatchObject({
      value: "1 of 2",
      label: "installers signed",
    });
    expect(osTrust(m, "linux")).toMatchObject({
      label: "Not published",
      tone: "neutral",
    });
    expect(osTrust(m, "linux")?.hint).toContain("not code-signed");
    // Unknown (loading, unreadable) is still no claim at all.
    expect(osTrust(undefined, "windows")).toBeUndefined();
  });

  it("an empty manifest is no signed installers published, never a green state", () => {
    expect(trustSummary(EMPTY_MANIFEST)).toMatchObject({
      value: "Unsigned",
      label: "no signed installers published",
      allSigned: false,
    });
    for (const os of ["windows", "macos", "linux"] as const) {
      expect(osTrust(EMPTY_MANIFEST, os)?.label).toBe("Not published");
    }
    // An MSI served by its old name with no manifest: its signature is
    // unrecorded, so it is not called signed.
    expect(osTrust(EMPTY_MANIFEST, "windows", true)).toMatchObject({
      label: "Unverified",
      tone: "warning",
    });
  });

  it("says who signed, from the manifest's scheme and check", () => {
    expect(osTrust(allSigned, "windows")?.hint).toContain("Authenticode");
    expect(osTrust(allSigned, "macos")?.hint).toContain("notarized by Apple");
    expect(fileTrust(allSigned.installers[4]!).hint).toContain("GPG key");
    expect(fileTrust(allSigned.installers[4]!).hint).toContain("rpm -K");
  });

  it("the One device download is always an unsigned script", () => {
    for (const os of ["windows", "macos", "linux"] as const) {
      expect(SCRIPT_TRUST[os]).toMatchObject({
        label: "Unsigned script",
        tone: "warning",
      });
    }
    expect(SCRIPT_TRUST.windows.hint).toContain("Install-DSS-ONE.cmd");
  });

  it("an unsigned repository with signed packages is not a Signed repo", () => {
    const m: InstallersManifest = {
      ...allSigned,
      repositories: allUnsigned.repositories,
    };
    expect(osTrust(m, "linux")?.label).toBe("Signed");
  });
});

describe("installer details", () => {
  it("meta reads kind, arch, size and version", () => {
    expect(installerMeta(allUnsigned.installers[0]!)).toBe(
      "Windows installer package · x64 · 11 MB · v0.1.7",
    );
  });

  it("the primary installer is the MSI, the pkg, the x64 deb", () => {
    expect(primaryInstaller(allUnsigned, "windows")?.file).toBe(
      "DataspaceOneAgent-x64.msi",
    );
    expect(primaryInstaller(allUnsigned, "macos")?.kind).toBe("pkg");
    expect(primaryInstaller(allUnsigned, "linux")?.file).toBe(
      "dssone-agent_0.1.7-1_amd64.deb",
    );
  });

  it("repository lines turn trust off only when the metadata is unsigned", () => {
    expect(repoLines(allUnsigned, "https://one.example.com")).toEqual([
      {
        kind: "apt",
        signed: false,
        line: "deb [trusted=yes] https://one.example.com/downloads/agent ./",
      },
    ]);
    expect(repoLines(allSigned, "https://one.example.com")[0]!.line).toBe(
      "deb [signed-by=/usr/share/keyrings/dssone-archive-keyring.gpg] https://one.example.com/downloads/agent ./",
    );
  });

  it("download URLs stay under /downloads/agent/", () => {
    expect(installerUrl("dssone-agent_0.1.7-1_amd64.deb")).toBe(
      "/downloads/agent/dssone-agent_0.1.7-1_amd64.deb",
    );
    expect(installerUrl("repodata/repomd.xml")).toBe(
      "/downloads/agent/repodata/repomd.xml",
    );
  });
});

describe("agentInstallers", () => {
  it("reads the manifest without credentials", async () => {
    const f = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => allUnsigned,
    });
    await expect(agentInstallers(f as never)).resolves.toEqual(allUnsigned);
    expect(f).toHaveBeenCalledWith("/downloads/agent/installers.json", {
      credentials: "omit",
    });
  });

  it("a server with no manifest is undefined, not an error", async () => {
    const f = vi.fn().mockResolvedValue({ ok: false, status: 404 });
    await expect(agentInstallers(f as never)).resolves.toBeUndefined();
  });

  it("refuses a failure or a format it can't read", async () => {
    await expect(
      agentInstallers(
        vi.fn().mockResolvedValue({ ok: false, status: 500 }) as never,
      ),
    ).rejects.toThrow("500");
    await expect(
      agentInstallers(
        vi.fn().mockResolvedValue({
          ok: true,
          status: 200,
          json: async () => ({ schema: 2, installers: [] }),
        }) as never,
      ),
    ).rejects.toThrow();
  });
});

describe("personal installers", () => {
  const m = {
    schema: 1,
    version: "0.1.7",
    installers: [
      {
        file: "DataspaceOneAgent-x64.msi",
        kind: "msi",
        os: "windows",
        arch: "amd64",
        version: "",
        size: 1,
        sha256: "a",
        signature: { signed: false },
      },
      {
        file: "DSSOneSetup-x64.exe",
        kind: "exe",
        os: "windows",
        arch: "amd64",
        version: "",
        size: 1,
        sha256: "b",
        signature: { signed: false },
      },
      {
        file: "DataspaceOneAgent-0.1.7.pkg",
        kind: "pkg",
        os: "macos",
        arch: "universal",
        version: "0.1.7",
        size: 1,
        sha256: "c",
        signature: { signed: false },
      },
      {
        file: "DataspaceOneAgent-0.1.7.dmg",
        kind: "dmg",
        os: "macos",
        arch: "universal",
        version: "0.1.7",
        size: 1,
        sha256: "d",
        signature: { signed: false },
      },
      {
        file: "dssone-agent-0.1.7-1.x86_64.rpm",
        kind: "rpm",
        os: "linux",
        arch: "amd64",
        version: "0.1.7",
        size: 1,
        sha256: "e",
        signature: { signed: false },
      },
      {
        file: "dssone-agent_0.1.7-1_amd64.deb",
        kind: "deb",
        os: "linux",
        arch: "amd64",
        version: "0.1.7",
        size: 1,
        sha256: "f",
        signature: { signed: false },
      },
    ],
  } as unknown as InstallersManifest;

  it("picks the double-click file for each system", () => {
    expect(personalInstallers(m, "windows").map((i) => i.file)).toEqual([
      "DSSOneSetup-x64.exe",
    ]);
    expect(personalInstallers(m, "macos").map((i) => i.file)).toEqual([
      "DataspaceOneAgent-0.1.7.dmg",
    ]);
    expect(personalInstallers(m, "linux").map((i) => i.file)).toEqual([
      "dssone-agent_0.1.7-1_amd64.deb",
      "dssone-agent-0.1.7-1.x86_64.rpm",
    ]);
    expect(personalInstallers(undefined, "windows")).toEqual([]);
  });

  it("builds the link that carries the code", () => {
    expect(
      personalLink(
        "https://one.example.com/",
        "dsone1.abc_DEF-1",
        "DSSOneSetup-x64.exe",
      ),
    ).toBe("https://one.example.com/dl/dsone1.abc_DEF-1/DSSOneSetup-x64.exe");
  });
});
