import { describe, expect, it } from "vitest";
import { countPhrase, incidentSentence, serviceName } from "./incidentSentence";
import type { IncidentSummary } from "./api";

const usb: IncidentSummary = {
  operation: "file_copy",
  object_path: "C:\\Users\\ravi\\kyc-batch-07.xlsx",
  matches: { aadhaar: { count: 412, confidence: 0.9 } },
  destination_kind: "removable",
  destination_detail: "SanDisk Ultra",
  verdict: "block",
  enforced: false,
};

describe("incidentSentence", () => {
  it("says what moved, how much was in it, where it went and how often", () => {
    expect(
      incidentSentence({ channel: "usb", event_count: 6, summary: usb }),
    ).toBe("Copied a file with 412 Aadhaar numbers to a USB drive, 6 times");
  });

  it("names a personal cloud account", () => {
    expect(
      incidentSentence({
        channel: "cloud_sync",
        event_count: 4,
        summary: {
          ...usb,
          matches: { aadhaar: { count: 31, confidence: 1 } },
          destination_kind: "personal",
          destination_detail: "C:\\Users\\sanjay\\Dropbox",
          destination_account: "personal",
        },
      }),
    ).toBe(
      "Copied a file with 31 Aadhaar numbers to personal Dropbox, 4 times",
    );
  });

  it("reads a prompt as a paste, with no file", () => {
    expect(
      incidentSentence({
        channel: "ai_prompt",
        event_count: 1,
        summary: {
          operation: "prompt",
          matches: { pan: { count: 3, confidence: 1 } },
          destination_detail: "chatgpt.com",
          verdict: "warn",
          enforced: false,
        },
      }),
    ).toBe("Pasted 3 PANs into ChatGPT");
  });

  it("takes the detector with the most matches", () => {
    expect(
      incidentSentence({
        channel: "browser_upload",
        event_count: 1,
        summary: {
          ...usb,
          matches: {
            pan: { count: 88, confidence: 1 },
            aadhaar: { count: 12, confidence: 1 },
          },
          destination_detail: "drive.google.com",
        },
      }),
    ).toBe("Uploaded a file with 88 PANs to Google Drive");
  });

  it("falls back to a shorter true sentence without the event detail", () => {
    expect(incidentSentence({ channel: "usb", event_count: 6 })).toBe(
      "6 USB events matched a policy",
    );
    expect(
      incidentSentence({
        channel: "usb",
        event_count: 1,
        summary: { ...usb, matches: {} },
      }),
    ).toBe("Copied a file to a USB drive");
  });
});

describe("helpers", () => {
  it("pluralises known detectors and counts the rest as matches", () => {
    expect(countPhrase("pan", 1)).toBe("1 PAN");
    expect(countPhrase("jwt", 3)).toBe("3 JWT matches");
  });
  it("does not turn a path into a name", () => {
    expect(serviceName("D:\\exports\\q3")).toBe("");
    expect(serviceName("www.example.org")).toBe("example.org");
  });
});
