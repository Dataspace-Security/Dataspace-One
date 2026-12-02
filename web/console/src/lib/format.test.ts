import { describe, expect, it } from "vitest";
import {
  bandOf,
  describeDestination,
  describeMatches,
  deviceFilterLabel,
  estateSummary,
  formatBytes,
  enrolmentUnavailable,
  fleetInstallCommand,
  installCommands,
  installerFiles,
  manualInstallCommand,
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
    ).toBe("Aadhaar ×412, PAN ×3");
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
  const origin = "https://one.example.com";
  const token = { enrolment_code: code, installer_url: origin };

  // One command per system, each doing the whole job: download, verify,
  // install, enrol. Nothing assumes the agent is already on the machine.
  it("is exactly one command each for Windows, macOS and Linux", () => {
    const commands = installCommands(token);
    expect(commands.map((c) => c.platform)).toEqual([
      "Windows (PowerShell)",
      "macOS (Terminal)",
      "Linux",
    ]);
    expect(commands[0]!.command).toBe(
      `$env:DSSONE_CODE='${code}'; irm ${origin}/install/windows.ps1 | iex`,
    );
    expect(commands[1]!.command).toBe(
      `curl -fsSL ${origin}/install/unix.sh | sudo sh -s -- '${code}'`,
    );
    expect(commands[2]!.command).toBe(commands[1]!.command);
  });

  // The whole point: one pasted value enrols a machine. The code carries the
  // address with the token, so no command asks for a -server, and none has a
  // <placeholder> left for someone to fill in by hand.
  it("puts the code and the origin into every command, and nothing to fill in", () => {
    for (const c of installCommands(token)) {
      expect(c.command).toContain(code);
      expect(c.command).toContain(origin);
      expect(c.command).not.toMatch(/-server|SERVER=|\benroll\b|msiexec/);
      expect(c.command).not.toContain("<");
    }
  });

  // A command with no address looks right, gets pushed to a fleet, and fails
  // everywhere. With no code there are no commands at all, and no placeholder.
  it("shows no commands, and no placeholder, when the deployment has no agent address", () => {
    expect(installCommands({})).toEqual([]);
    expect(installerFiles({})).toEqual([]);
    expect(fleetInstallCommand({})).toBeUndefined();
    expect(manualInstallCommand({})).toBeUndefined();
    const why = enrolmentUnavailable({});
    expect(why).toBeTruthy();
    expect(why).not.toContain("<");
    expect(why).not.toContain("-agent-url");
    expect(enrolmentUnavailable({ enrolment_code: code })).toBeUndefined();
  });

  // A deployment that hosts no agent has nothing for a script to download: the
  // agent comes from the release bundle and one command enrols it.
  it("falls back to one enrol command when the deployment hosts no agent", () => {
    expect(installCommands({ enrolment_code: code })).toEqual([]);
    expect(installerFiles({ enrolment_code: code })).toEqual([]);
    expect(fleetInstallCommand({ enrolment_code: code })).toBeUndefined();
    expect(manualInstallCommand({ enrolment_code: code })).toBe(
      `dssone-agent install ${code}`,
    );
    expect(manualInstallCommand(token)).toBeUndefined();
  });

  // Both values are pasted inside quotes into a shell, and written into files.
  it("refuses an origin or a code that could end the quote early", () => {
    for (const bad of [
      "https://one.example.com/app",
      "https://x.com'; rm -rf /; '",
      "javascript:alert(1)",
      "one.example.com",
    ]) {
      expect(
        installCommands({ enrolment_code: code, installer_url: bad }),
      ).toEqual([]);
      expect(
        installerFiles({ enrolment_code: code, installer_url: bad }),
      ).toEqual([]);
    }
    for (const badCode of [
      "dsone1.abc'; id; '",
      "dsone1.a%PATH%",
      "dsone1.a&calc",
    ]) {
      expect(
        installCommands({ enrolment_code: badCode, installer_url: origin }),
      ).toEqual([]);
      expect(
        installerFiles({ enrolment_code: badCode, installer_url: origin }),
      ).toEqual([]);
      expect(
        fleetInstallCommand({ enrolment_code: badCode, installer_url: origin }),
      ).toBeUndefined();
    }
  });

  it("accepts a trailing slash on the origin", () => {
    const [win] = installCommands({
      enrolment_code: code,
      installer_url: origin + "/",
    });
    expect(win!.command).toContain(`${origin}/install/windows.ps1`);
  });

  // The MSI for IT, from the same origin, named as the downloads serve it.
  it("keeps the MSI as the one fleet command", () => {
    expect(fleetInstallCommand(token)).toBe(
      `irm ${origin}/downloads/agent/DataspaceOneAgent-x64.msi -OutFile DataspaceOneAgent-x64.msi; msiexec /i DataspaceOneAgent-x64.msi TOKEN=${code} /quiet`,
    );
  });

  // Where the deployment serves the browser extension, the MSI writes the
  // force-install policy too; a URL on any other origin is not passed on.
  it("passes the extension's update manifest to the MSI when there is one", () => {
    const update = `${origin}/downloads/extension/update.xml`;
    expect(
      fleetInstallCommand({ ...token, extension_update_url: update }),
    ).toBe(
      `irm ${origin}/downloads/agent/DataspaceOneAgent-x64.msi -OutFile DataspaceOneAgent-x64.msi; msiexec /i DataspaceOneAgent-x64.msi TOKEN=${code} EXTENSION_UPDATE_URL=${update} /quiet`,
    );
    expect(
      fleetInstallCommand({
        ...token,
        extension_update_url:
          "https://elsewhere.example/downloads/extension/update.xml",
      }),
    ).not.toContain("EXTENSION_UPDATE_URL");
  });
});

describe("installerFiles", () => {
  const code =
    "dsone1.aHR0cHM6Ly9kbHAuYmFuay5leGFtcGxlOjg0NDN8ZHNkbHBfZW50X0FCQzEyMw";
  const origin = "https://one.example.com";
  const token = { enrolment_code: code, installer_url: origin };

  it("is one file per system, each with the code and the console origin inside", () => {
    const files = installerFiles(token);
    expect(files.map((f) => [f.platform, f.filename, f.inner])).toEqual([
      ["Windows", "Install-DSS-ONE.cmd", undefined],
      // Zipped so the .command keeps its execute bit through the download.
      ["macOS", "Install-DSS-ONE.zip", "Install-DSS-ONE.command"],
      ["Linux", "install-dss-one.sh", undefined],
    ]);
    for (const f of files) {
      expect(f.script).toContain(code);
      expect(f.script).toContain(origin);
      expect(f.howTo).toBeTruthy();
    }
  });

  // A batch file is read by cmd.exe line by line: CRLF, and the code in a
  // quoted set so it reaches PowerShell as $env:DSSONE_CODE.
  it("writes a Windows batch file that asks for admin and runs the PowerShell installer", () => {
    const win = installerFiles(token)[0]!.script;
    expect(win.startsWith("@echo off\r\n")).toBe(true);
    expect(win.replace(/\r\n/g, "")).not.toContain("\n");
    expect(win).toContain(`set "DSSONE_CODE=${code}"`);
    expect(win).toContain("-Verb RunAs");
    // The elevated copy is told so, and goes straight to the install rather
    // than asking again if the admin check misreads.
    expect(win).toContain('if "%~1"=="elevated" goto install');
    expect(win).toContain(`irm '${origin}/install/windows.ps1' | iex`);
    // "Install-DSS-ONE (1).cmd" would close a parenthesised block early.
    expect(win).not.toMatch(/^\s*if [^\r\n]*\($/m);
    expect(win).not.toMatch(/^\s*\)/m);
    expect(win.trimEnd().endsWith("pause")).toBe(true);
  });

  // macOS and Linux: sudo for the whole machine, this user alone without it.
  it("writes a shell script that installs with sudo and falls back to this user", () => {
    for (const f of installerFiles(token).slice(1)) {
      expect(f.script.startsWith("#!/bin/sh\n")).toBe(true);
      expect(f.script).not.toContain("\r");
      expect(f.script).toContain(`code='${code}'`);
      expect(f.script).toContain(`script_url='${origin}/install/unix.sh'`);
      expect(f.script).toContain('sudo sh "$tmp" "$code"');
      expect(f.script).toMatch(/else\n.*\n  sh "\$tmp" "\$code"/);
    }
  });
});

describe("estateSummary", () => {
  it("counts vendors", () => {
    expect(estateSummary(2, false)).toBe("2 vendor IDs");
    expect(estateSummary(1, false)).toBe("1 vendor ID");
    expect(estateSummary(0, false)).toBe("0 vendor IDs");
  });

  // The decision this function exists for. A fleet with two known vendors and a
  // pile of anonymous sticks must not read as "3 vendors": devices that report
  // no vendor id are not a manufacturer, and rolling them into the count hides
  // the line most worth opening the panel for.
  it("does not count unidentified media as a vendor", () => {
    expect(estateSummary(2, true)).toBe(
      "2 vendor IDs · some media without one",
    );
  });

  // An estate where nothing identifies itself at all.
  it("reports unidentified media with no vendors at all", () => {
    expect(estateSummary(0, true)).toBe("no media reported a vendor ID");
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

describe("dayLabel", () => {
  const now = new Date(2026, 10, 28, 15, 0);
  it("writes a day the mockup's way, adding the year only when it differs", async () => {
    const { dayLabel } = await import("./format");
    expect(dayLabel(new Date(2026, 10, 25, 9, 40).toISOString(), { now })).toBe(
      "Wed 25 Nov",
    );
    expect(dayLabel(new Date(2025, 9, 2, 9, 40).toISOString(), { now })).toBe(
      "Thu 2 Oct 2025",
    );
    expect(dayLabel(undefined)).toBe("—");
  });
  it("adds the clock time, and says Today for today", async () => {
    const { dayLabel } = await import("./format");
    expect(
      dayLabel(new Date(2026, 10, 28, 12, 24).toISOString(), {
        now,
        time: true,
      }),
    ).toBe("Today 12:24");
    expect(
      dayLabel(new Date(2026, 9, 2, 9, 40).toISOString(), { now, time: true }),
    ).toBe("Fri 2 Oct 09:40");
  });
});

describe("withViewerTimeZone (export file names, Detect live test D6)", () => {
  it("adds the viewer's zone to the query, keeping the filters", async () => {
    const { withViewerTimeZone } = await import("./format");
    expect(
      withViewerTimeZone("/api/v1/events/export.csv", "Asia/Kolkata"),
    ).toBe("/api/v1/events/export.csv?tz=Asia%2FKolkata");
    expect(withViewerTimeZone("/x.csv?channel=usb", "Asia/Kolkata")).toBe(
      "/x.csv?channel=usb&tz=Asia%2FKolkata",
    );
    expect(withViewerTimeZone("/x.csv", "")).toBe("/x.csv");
  });
});

describe("words for stored codes (I-8 low)", () => {
  it("puts a channel code in a stored risk reason into words", async () => {
    const { riskReasonText } = await import("./format");
    expect(riskReasonText("moved over browser_upload")).toBe(
      "moved over browser upload",
    );
    expect(riskReasonText("moved over usb")).toBe("moved over USB");
    expect(riskReasonText("Moved over ai_prompt")).toBe("Moved over AI prompt");
    expect(riskReasonText("moved over some_new_thing")).toBe(
      "moved over some new thing",
    );
    expect(riskReasonText("moved over browser upload")).toBe(
      "moved over browser upload",
    );
    expect(riskReasonText("Data classified RESTRICTED")).toBe(
      "Data classified RESTRICTED",
    );
  });

  it("names operations and outcomes in words", async () => {
    const { operationLabel, verdictOutcome } = await import("./format");
    expect(operationLabel("file_copy")).toBe("Copied");
    expect(operationLabel("brand_new_op")).toBe("Brand new op");
    expect(verdictOutcome({ verdict: "block", enforced: false })).toBe(
      "Would block",
    );
    expect(verdictOutcome({ verdict: "block", enforced: true })).toBe(
      "Blocked",
    );
    expect(verdictOutcome({ verdict: "some_verdict", enforced: true })).toBe(
      "Some verdict",
    );
    // Fail-open timeout: the operation went through even under a block verdict.
    expect(
      verdictOutcome({
        verdict: "block",
        enforced: false,
        answered_by_timeout: true,
      }),
    ).toBe("Let through (timed out)");
    // An enforced verdict is never timeout-answered.
    expect(
      verdictOutcome({
        verdict: "block",
        enforced: true,
        answered_by_timeout: true,
      }),
    ).toBe("Blocked");
  });
});
