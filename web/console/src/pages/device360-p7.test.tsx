// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import {
  HealthCard,
  NOT_REPORTED,
  TamperChip,
  headerFacts,
} from "./device360-p7";
import type { DeviceFacts } from "../lib/api-p7";

afterEach(cleanup);

const reported: DeviceFacts = {
  device_id: "d1",
  reported: true,
  primary_user: "sanjay.b",
  ip_address: "10.20.4.118",
  disk_encryption: "on",
  disk_encryption_method: "BitLocker",
  disk_free_bytes: 212 * 1024 ** 3,
  disk_total_bytes: 476 * 1024 ** 3,
  agent_cpu_percent: 0.4,
  reported_at: "2026-11-27T10:00:00Z",
  tamper: { reported: true, protected: true, detected: false },
};

describe("Health card (GB4)", () => {
  it("shows the agent's figures", () => {
    render(
      <HealthCard
        facts={reported}
        onRetry={() => {}}
        patchLevel={{ label: "2 missing", tone: "warning" }}
      />,
    );
    expect(screen.getByText("Disk encryption · BitLocker")).toBeTruthy();
    expect(screen.getByText("On")).toBeTruthy();
    expect(screen.getByText("2 missing")).toBeTruthy();
    expect(screen.getByText("0.4 %")).toBeTruthy();
    expect(screen.getByText("212 GB free of 476 GB")).toBeTruthy();
  });
  it("says not reported for an older agent, never a value", () => {
    render(
      <HealthCard
        facts={{
          ...reported,
          reported: false,
          disk_total_bytes: 0,
          agent_cpu_percent: undefined,
        }}
        onRetry={() => {}}
      />,
    );
    expect(screen.getAllByText(NOT_REPORTED)).toHaveLength(3);
    expect(screen.queryByText("On")).toBeNull();
    expect(screen.queryByText(/GB/)).toBeNull();
  });
});

describe("header facts", () => {
  it("adds the person and address only when reported", () => {
    expect(headerFacts(reported)).toEqual({
      person: "sanjay.b",
      ip: "10.20.4.118",
    });
    expect(headerFacts({ ...reported, reported: false })).toEqual({});
  });
  it("shows Tamper protected only from the device's own report", () => {
    render(<TamperChip facts={reported} />);
    expect(screen.getByText("Tamper protected")).toBeTruthy();
    cleanup();
    const { container } = render(
      <TamperChip facts={{ ...reported, tamper: undefined }} />,
    );
    expect(container.textContent).toBe("");
  });
});
