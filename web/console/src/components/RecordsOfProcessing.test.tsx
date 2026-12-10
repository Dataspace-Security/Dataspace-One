// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";

vi.mock("../lib/privacy", () => ({
  privacyApi: { recordsOfProcessing: vi.fn() },
}));

import { privacyApi } from "../lib/privacy";
import { RecordsOfProcessing, evidenceText } from "./RecordsOfProcessing";

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Records of processing", () => {
  it("shows the generated record and offers both exports", async () => {
    vi.mocked(privacyApi.recordsOfProcessing).mockResolvedValue({
      generated_at: "2026-12-09T10:00:00Z",
      workspace: "Alpha",
      purpose: "Preventing the loss of personal and confidential data",
      data_subjects: "Employees and contractors",
      monitoring: {
        channels: ["email", "usb"],
        every_channel: false,
        enabled_policies: 3,
        managed_devices: 40,
        data_categories: [],
      },
      evidence: {
        modes: { hash: 2 },
        ai_transcripts: false,
        evidence_viewers: [],
      },
      retention: {
        event_days: 90,
        evidence_days: 30,
        incident_days: 365,
        lake_days: 365,
        is_default: true,
      },
      identity: {
        pseudonymised: true,
        reveal_needs_two_people: true,
        reveal_window_hours: 24,
        who_can_reveal: ["analyst@alpha.example", "admin@alpha.example"],
        see_names_directly: [],
      },
      exclusions: {
        paths: ["Personal"],
        hosts: ["*.bank.example"],
        windows: [{ days: ["mon"], start: "13:00", end: "14:00" }],
      },
      transparency: { notice_published: true },
    });
    render(<RecordsOfProcessing />);

    expect(await screen.findByText("Email, USB")).toBeTruthy();
    expect(
      screen.getByText(
        "2 policies keep only a fingerprint (hash) of the content",
      ),
    ).toBeTruthy();
    expect(
      screen.getByText("Two different members, shown for 24 hours"),
    ).toBeTruthy();
    expect(
      screen.getByText("Personal, *.bank.example, mon 13:00–14:00"),
    ).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "Export CSV" }).getAttribute("href"),
    ).toBe("/api/v1/privacy/records-of-processing?format=csv");
    expect(
      (screen.getByRole("button", { name: "Export JSON" }) as HTMLButtonElement)
        .disabled,
    ).toBe(false);
  });
});

describe("evidenceText", () => {
  it("words each evidence mode as a sentence, not a raw key", () => {
    expect(evidenceText({ none: 1 })).toBe("1 policy keeps no evidence");
    expect(evidenceText({ none: 1, redacted: 3 })).toBe(
      "1 policy keeps no evidence; 3 policies keep masked match values",
    );
    expect(evidenceText({})).toBe("None");
  });
});
