import { describe, expect, it } from "vitest";
import {
  bandOf,
  describeDestination,
  describeMatches,
  deviceFilterLabel,
  estateSummary,
  formatBytes,
  enrolmentUnavailable,
  installCommands,
  oneLineInstallCommands,
  relativeTime,
  shortPath,
  shortText,
  toneOf,
} from "./format";

describe("bandOf", () => {
  it("matches the server's thresholds", () => {
    // These mirror internal/server/risk.BandOf. If they drift, a score and its
    // badge disagree on screen.
    expect(bandOf(0)).toBe("low");
    expect(bandOf(30)).toBe("low");
    expect(bandOf(31)).toBe("medium");
    expect(bandOf(60)).toBe("medium");
    expect(bandOf(61)).toBe("high");
    expect(bandOf(80)).toBe("high");
    expect(bandOf(81)).toBe("critical");
    expect(bandOf(100)).toBe("critical");
  });
});

describe("toneOf", () => {
  it("gives every band a distinct status tone", () => {
    const tones = new Set(
      (["low", "medium", "high", "critical"] as const).map(toneOf),
    );
    expect(tones.size).toBe(4);
  });
});

describe("relativeTime", () => {
  const at = (offsetMs: number) =>
    new Date(Date.now() + offsetMs).toISOString();

  it("describes the past", () => {
    expect(relativeTime(at(-5 * 60_000))).toBe("5m ago");
    expect(relativeTime(at(-3 * 3_600_000))).toBe("3h ago");
    expect(relativeTime(at(-5 * 86_400_000))).toBe("5d ago");
  });

  // The bug this catches: an expiry seven days out rendered as "just now",
  // so every enrollment token looked like it had already lapsed.
  it("describes the future", () => {
    expect(relativeTime(at(7 * 86_400_000))).toBe("in 7d");
    expect(relativeTime(at(2 * 3_600_000))).toBe("in 2h");
    expect(relativeTime(at(90 * 60_000))).toBe("in 2h");
  });

  it("handles missing and malformed input", () => {
    expect(relativeTime(undefined)).toBe("never");
    expect(relativeTime(null)).toBe("never");
    expect(relativeTime("not a date")).toBe("unknown");
  });
});

describe("shortPath", () => {
  it("keeps the filename, which is the part an analyst recognises", () => {
    const path =
      "C:\\Users\\priya\\Documents\\Archive\\2026\\Customer_KYC.xlsx";
    const short = shortPath(path, 24);
    expect(short.endsWith("Customer_KYC.xlsx")).toBe(true);
    expect(short.length).toBeLessThanOrEqual(24);
  });

  it("leaves short paths alone", () => {
    expect(shortPath("notes.txt")).toBe("notes.txt");
    expect(shortPath(undefined)).toBe("");
  });
});

describe("describeMatches", () => {
  it("orders detectors by count", () => {
    expect(
      describeMatches({
        pan: { count: 3, confidence: 0.7 },
        aadhaar: { count: 412, confidence: 0.95 },
      }),
    ).toBe("aadhaar ×412, pan ×3");
  });

  it("is empty when nothing was detected", () => {
    expect(describeMatches({})).toBe("");
    expect(describeMatches(undefined)).toBe("");
  });
});

describe("describeDestination", () => {
  it("names the device a copy went to", () => {
    expect(
      describeDestination({
        destination_kind: "removable",
        destination_vid: "0781",
        destination_pid: "5583",
        destination_detail: "4C530001120207115172",
      }),
    ).toEqual({
      device: "removable · 0781:5583",
      detail: "4C530001120207115172",
    });
  });

  it("shows the vendor of a device that reports no serial", () => {
    // The USB serial descriptor is optional and cheap controllers omit it. For
    // those devices the vendor and product are the whole identity, so dropping
    // them when the serial is missing would leave the analyst with "removable".
    expect(
      describeDestination({
        destination_kind: "removable",
        destination_vid: "0781",
        destination_pid: "5583",
      }),
    ).toEqual({ device: "removable · 0781:5583", detail: "" });
  });

  it("drops a product id that has no vendor", () => {
    // Product ids are assigned by the vendor and are only unique within one, so
    // "5583" on its own identifies nothing. Rendering it beside the kind would
    // read like an identifier an analyst could act on.
    expect(
      describeDestination({
        destination_kind: "removable",
        destination_pid: "5583",
      }),
    ).toEqual({ device: "removable · unidentified", detail: "" });
  });

  it("says so when a removable device gave no identity at all", () => {
    expect(describeDestination({ destination_kind: "removable" })).toEqual({
      device: "removable · unidentified",
      detail: "",
    });
  });

  it("reads a network destination without inventing USB fields", () => {
    expect(
      describeDestination({
        destination_kind: "personal",
        destination_detail: "mail.google.com",
      }),
    ).toEqual({ device: "personal", detail: "mail.google.com" });
  });

  // The detail is the widest thing the column ever holds -- a UNC path or a
  // twenty-digit serial -- and one more wide column pushed the risk score off a
  // laptop screen. It is kept to a width the table can carry.
  it("truncates a long detail rather than widening the column", () => {
    const long = "\\\\fileserver\\finance\\shared\\" + "x".repeat(80);
    const { device, detail } = describeDestination({
      destination_kind: "share",
      destination_detail: long,
    });
    expect(device).toBe("share");
    expect(detail.length).toBeLessThanOrEqual(28);
    // Tail-first: the end of a path is the part that identifies it.
    expect(long.endsWith(detail.slice(1))).toBe(true);
  });

  it("is empty when the event carries no destination", () => {
    expect(describeDestination({})).toEqual({ device: "", detail: "" });
  });
});

describe("deviceFilterLabel", () => {
  it("names a vendor filter", () => {
    expect(deviceFilterLabel({ destination_vid: "0781" })).toBe("vendor 0781");
  });

  it("names a single device by what identifies it", () => {
    expect(deviceFilterLabel({ destination_detail: "4C530001" })).toBe(
      "4C530001",
    );
  });

  // The vendor wins when both are set, because that is what the click sets:
  // clicking a device with a vendor filters by the vendor, and labelling it
  // with the serial would describe a narrower filter than the one running.
  it("describes the filter that is actually applied", () => {
    expect(
      deviceFilterLabel({
        destination_vid: "0781",
        destination_detail: "4C530001",
      }),
    ).toBe("vendor 0781");
  });

  it("is empty when no device filter is set", () => {
    expect(deviceFilterLabel({})).toBe("");
  });
});

describe("formatBytes", () => {
  it("uses decimal units, matching how a spool cap is configured", () => {
    // Binary units would render 1,000,000 as "976.6 KB" and make a spool that
    // is at its 1 MB cap look comfortably under it.
    expect(formatBytes(1_000_000)).toBe("1.0 MB");
    expect(formatBytes(9_400_000)).toBe("9.4 MB");
    expect(formatBytes(812_000)).toBe("812 KB");
  });

  it("drops the decimal once the number is big enough not to need it", () => {
    expect(formatBytes(312_400_000)).toBe("312 MB");
  });

  it("shows small values as bytes", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(999)).toBe("999 B");
  });

  it("refuses to render a nonsense figure as a size", () => {
    expect(formatBytes(-1)).toBe("—");
    expect(formatBytes(Number.NaN)).toBe("—");
  });
});

describe("installCommands", () => {
  const code =
    "dsone1.aHR0cHM6Ly9kbHAuYmFuay5leGFtcGxlOjg0NDN8ZHNkbHBfZW50X0FCQzEyMw";

  // The whole point: one pasted value enrols a machine. The code carries the
  // address with the token, so no command asks for a -server or SERVER, and none
  // has a <placeholder> left for someone to fill in by hand.
  it("puts the one enrolment code into every command, and nothing to fill in", () => {
    const commands = installCommands({ enrolment_code: code });

    expect(commands.length).toBeGreaterThan(0);
    for (const c of commands) {
      expect(c.command).toContain(code);
      expect(c.command).not.toMatch(/-server|SERVER=/);
      expect(c.command).not.toContain("<");
    }
  });

  // install, not enroll: enroll leaves a machine that stops reporting at the
  // next reboot because nothing registered a service.
  it("uses the command that survives a reboot", () => {
    for (const c of installCommands({ enrolment_code: code })) {
      expect(c.command).toMatch(/install|msiexec/);
      expect(c.command).not.toMatch(/\benroll\b/);
    }
  });

  // A command with no address looks right, gets pushed to a fleet, and fails
  // everywhere. With no code there are no commands at all, and no placeholder.
  it("shows no commands, and no placeholder, when the deployment has no agent address", () => {
    expect(installCommands({})).toEqual([]);
    const why = enrolmentUnavailable({});
    expect(why).toBeTruthy();
    expect(why).not.toContain("<");
    expect(why).not.toContain("-agent-url");
    expect(enrolmentUnavailable({ enrolment_code: code })).toBeUndefined();
  });

  // The code goes straight after the command, as a person would type it, and
  // every one runs from Command Prompt or a shell: nothing needs PowerShell.
  it("is a plain command with the code after it, and no PowerShell", () => {
    for (const c of installCommands({ enrolment_code: code })) {
      expect(c.command).not.toMatch(/powershell|pwsh|Invoke-|\.\\|\$env:/i);
    }
    const bare = installCommands({ enrolment_code: code }).filter(
      (c) => !c.command.startsWith("msiexec"),
    );
    expect(bare.length).toBeGreaterThan(0);
    for (const c of bare) {
      expect(c.command).toMatch(new RegExp(`install ${code}( -user)?$`));
    }
  });

  it("covers the MSI as well as the bare binary", () => {
    const platforms = installCommands({ enrolment_code: code }).map(
      (c) => c.platform,
    );
    expect(platforms.some((p) => /windows/i.test(p))).toBe(true);
    expect(platforms.some((p) => /macos|linux/i.test(p))).toBe(true);
    expect(
      installCommands({ enrolment_code: code }).some((c) =>
        c.command.startsWith("msiexec"),
      ),
    ).toBe(true);
  });

  // Machines where nobody can get administrator rights still get a command:
  // the per-user install, labelled as such on every platform.
  it("offers a per-user install for machines without administrator rights", () => {
    const user = installCommands({ enrolment_code: code }).filter((c) =>
      c.command.endsWith(" -user"),
    );
    expect(user.map((c) => c.platform.split(" ")[0])).toEqual([
      "Windows",
      "macOS",
    ]);
    for (const c of user) {
      expect(c.command).not.toMatch(/^sudo /);
      expect(c.platform).toMatch(/this user only/);
    }
  });
});

describe("oneLineInstallCommands", () => {
  const code =
    "dsone1.aHR0cHM6Ly9kbHAuYmFuay5leGFtcGxlOjg0NDN8ZHNkbHBfZW50X0FCQzEyMw";
  const origin = "https://one.example.com";

  it("downloads from the console origin and enrols with the one code", () => {
    const commands = oneLineInstallCommands({
      enrolment_code: code,
      installer_url: origin,
    });
    expect(commands.map((c) => c.platform.split(" ")[0])).toEqual([
      "Windows",
      "macOS",
      "macOS",
      "Windows",
    ]);
    for (const c of commands) {
      expect(c.command).toContain(code);
      expect(c.command).toContain(origin);
      expect(c.command).not.toContain("<");
    }
    expect(commands[0]!.command).toBe(
      `$env:DSSONE_CODE='${code}'; irm ${origin}/install/windows.ps1 | iex`,
    );
    expect(commands[1]!.command).toBe(
      `curl -fsSL ${origin}/install/unix.sh | sudo sh -s -- '${code}'`,
    );
    // Without sudo the same script installs for the user alone.
    expect(commands[2]!.command).toBe(
      `curl -fsSL ${origin}/install/unix.sh | sh -s -- '${code}'`,
    );
    // The MSI comes from the same origin, named as the downloads serve it.
    expect(commands[3]!.command).toBe(
      `irm ${origin}/downloads/agent/DataspaceOneAgent-x64.msi -OutFile DataspaceOneAgent-x64.msi; msiexec /i DataspaceOneAgent-x64.msi TOKEN=${code} /quiet`,
    );
  });

  // A deployment that hosts no agent has nothing for the script to download.
  it("shows none without an installer origin, or without a code", () => {
    expect(oneLineInstallCommands({ enrolment_code: code })).toEqual([]);
    expect(oneLineInstallCommands({ installer_url: origin })).toEqual([]);
    expect(oneLineInstallCommands({})).toEqual([]);
  });

  // Both values are pasted inside quotes into a shell on a fleet.
  it("refuses an origin or a code that could end the quote early", () => {
    for (const bad of [
      "https://one.example.com/app",
      "https://x.com'; rm -rf /; '",
      "javascript:alert(1)",
      "one.example.com",
    ]) {
      expect(
        oneLineInstallCommands({ enrolment_code: code, installer_url: bad }),
      ).toEqual([]);
    }
    expect(
      oneLineInstallCommands({
        enrolment_code: "dsone1.abc'; id; '",
        installer_url: origin,
      }),
    ).toEqual([]);
  });

  it("accepts a trailing slash on the origin", () => {
    const [win] = oneLineInstallCommands({
      enrolment_code: code,
      installer_url: origin + "/",
    });
    expect(win!.command).toContain(`${origin}/install/windows.ps1`);
  });
});

describe("estateSummary", () => {
  it("counts vendors", () => {
    expect(estateSummary(2, false)).toBe("2 vendors");
    expect(estateSummary(1, false)).toBe("1 vendor");
    expect(estateSummary(0, false)).toBe("0 vendors");
  });

  // The decision this function exists for. A fleet with two known vendors and a
  // pile of anonymous sticks must not read as "3 vendors": devices that report
  // no vendor id are not a manufacturer, and rolling them into the count hides
  // the line most worth opening the panel for.
  it("does not count unidentified media as a vendor", () => {
    expect(estateSummary(2, true)).toBe("2 vendors · unidentified media");
  });

  // An estate where nothing identifies itself at all.
  it("reports unidentified media with no vendors at all", () => {
    expect(estateSummary(0, true)).toBe("0 vendors · unidentified media");
  });
});

// A sentence is read from the start. shortPath keeps a path's tail, because
// that is where the file name is; used on a message it hid exactly the words
// that said what was being asked ("…ustomer-master.csv to drive…").
describe("shortText", () => {
  it("leaves short text alone", () => {
    expect(shortText("Approve this upload", 40)).toBe("Approve this upload");
  });
  it("keeps the start and cuts at a word boundary", () => {
    const msg =
      "partner-list.xlsx to drive.google.com — Uploading customer records needs a manager to approve it.";
    const short = shortText(msg, 60);
    expect(short.startsWith("partner-list.xlsx to drive.google.com")).toBe(
      true,
    );
    expect(short.endsWith("…")).toBe(true);
    expect(short.length).toBeLessThanOrEqual(60);
    // Cut where a word ended: no trailing space before the ellipsis, and the
    // next character in the original is a space.
    const kept = short.slice(0, -1);
    expect(kept).toBe(kept.trimEnd());
    expect(msg.startsWith(kept)).toBe(true);
    expect(msg.charAt(kept.length)).toBe(" ");
  });
  it("cuts mid-word only when there is no space to cut at", () => {
    expect(shortText("abcdefghijklmnopqrstuvwxyz", 10)).toBe("abcdefghi…");
  });
  it("treats undefined as empty", () => {
    expect(shortText(undefined, 10)).toBe("");
  });
});
