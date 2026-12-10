// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type AVExclusionList } from "../lib/api";
import { AVExclusionsCard } from "./AVExclusionsCard";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const windows: AVExclusionList = {
  os: "windows",
  version: 1,
  sha256: "abcdef0123456789",
  folders: [{ path: "C:\\Program Files\\Dataspace One", why: "programs" }],
  binaries: [
    {
      path: "C:\\Program Files\\Dataspace One\\dssone-agent.exe",
      why: "agent",
    },
  ],
  processes: [{ path: "dssone-agent.exe", why: "agent" }],
  services: [{ path: "DSSOneAgent", why: "service" }],
  vendors: [
    {
      id: "defender",
      name: "Microsoft Defender Antivirus",
      where: "Intune",
      entries: [
        {
          kind: "powershell",
          value:
            "Add-MpPreference -ExclusionPath 'C:\\Program Files\\Dataspace One'",
        },
      ],
    },
    {
      id: "crowdstrike",
      name: "CrowdStrike Falcon",
      where: "Falcon console",
      entries: [
        { kind: "ml_exclusion", value: "\\Program Files\\Dataspace One\\**" },
      ],
    },
  ],
};

describe("AVExclusionsCard", () => {
  it("shows the plain list, then a product's own shape, with downloads", async () => {
    vi.spyOn(api, "avExclusions").mockResolvedValue({
      version: 1,
      lists: [windows],
    });
    render(<AVExclusionsCard />);
    expect(
      await screen.findByText("C:\\Program Files\\Dataspace One"),
    ).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "Download JSON" }).getAttribute("href"),
    ).toBe("/api/v1/agent/av-exclusions/windows.json");
    fireEvent.keyDown(screen.getByLabelText("Security product"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "CrowdStrike Falcon" }));
    expect(
      screen.getByLabelText("CrowdStrike Falcon entries").textContent,
    ).toContain("ml_exclusion\t\\Program Files\\Dataspace One\\**");
    fireEvent.keyDown(screen.getByLabelText("Security product"), {
      key: "ArrowDown",
    });
    fireEvent.click(
      screen.getByRole("option", { name: "Microsoft Defender Antivirus" }),
    );
    expect(
      screen.getByLabelText("Microsoft Defender Antivirus entries").textContent,
    ).toBe(
      "Add-MpPreference -ExclusionPath 'C:\\Program Files\\Dataspace One'",
    );
    expect(
      screen.getByText(/List version 1, content hash abcdef012345/),
    ).toBeTruthy();
  });
});
