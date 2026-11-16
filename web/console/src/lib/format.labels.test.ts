import { describe, expect, it } from "vitest";
import { channelLabel, humanize, sentence } from "./format";

describe("channelLabel", () => {
  it("names the channels a person sees", () => {
    expect(channelLabel("browser_upload")).toBe("Browser upload");
    expect(channelLabel("ai_prompt")).toBe("AI prompt");
    expect(channelLabel("file")).toBe("File write");
    expect(channelLabel("usb")).toBe("USB");
  });
  it("makes any id the server adds later readable", () => {
    expect(channelLabel("voice_memo")).toBe("Voice memo");
  });
  it("shows a dash for none", () => {
    expect(channelLabel(undefined)).toBe("—");
    expect(channelLabel("")).toBe("—");
  });
});

describe("humanize", () => {
  it("turns ids into words", () => {
    expect(humanize("secrets_openable")).toBe("Secrets openable");
    expect(humanize("staged_rollout")).toBe("Staged rollout");
    expect(humanize("")).toBe("");
  });
});

describe("sentence", () => {
  it("capitalises and ends with a full stop", () => {
    expect(sentence("no SIEM destination is configured")).toBe(
      "No SIEM destination is configured.",
    );
  });
  it("leaves a finished sentence alone", () => {
    expect(sentence("1 of 2 secrets cannot be decrypted.")).toBe(
      "1 of 2 secrets cannot be decrypted.",
    );
    expect(sentence("Really?")).toBe("Really?");
  });
  it("returns nothing for nothing", () => {
    expect(sentence(undefined)).toBe("");
    expect(sentence("  ")).toBe("");
  });
});

import { describeUserAgent } from "./format";

describe("describeUserAgent", () => {
  it("names the browser and the system", () => {
    expect(
      describeUserAgent(
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
      ),
    ).toBe("Chrome on Linux");
    expect(
      describeUserAgent(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
      ),
    ).toBe("Firefox on Windows");
    expect(
      describeUserAgent(
        "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/130.0 Safari/537.36 Edg/130.0",
      ),
    ).toBe("Edge on Windows");
    expect(
      describeUserAgent(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15",
      ),
    ).toBe("Safari on macOS");
  });
  it("falls back to something short for an unknown client", () => {
    expect(describeUserAgent("curl/8.0")).toBe("curl/8.0");
    expect(describeUserAgent("")).toBe("");
  });
});
