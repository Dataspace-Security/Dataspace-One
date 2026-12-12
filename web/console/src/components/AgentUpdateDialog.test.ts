import { describe, expect, it } from "vitest";
import {
  devicesNeedingManualInstall,
  devicesToUpdate,
} from "./AgentUpdateDialog";
import { managedFor, type AgentUpdateStatus } from "../lib/agentUpdate";

// A workspace with no device mid-update once got `"states": null` from the
// server, and the welcome page crashed reading `.filter` of null.
describe("agent update status with null lists", () => {
  const s = { states: null, rings: null } as unknown as AgentUpdateStatus;

  it("counts no manual installs", () => {
    expect(devicesNeedingManualInstall(s)).toBe(0);
    expect(managedFor(s, "0.2.28")).toBe(0);
  });

  it("counts no devices to update", () => {
    expect(devicesToUpdate(s, "0.2.28")).toBe(0);
  });
});
