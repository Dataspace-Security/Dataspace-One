import { describe, expect, it } from "vitest";
import {
  isActive,
  lanes,
  needsAttention,
  releaseKey,
  type FleetRelease,
} from "./fleetReleases";

const rel = (o: Partial<FleetRelease>): FleetRelease => ({
  id: "1",
  type: "policy",
  title: "t",
  scope: "All devices",
  status: "rolling",
  ring: 0,
  ring_name: "Pilot",
  preset: "standard",
  started_at: "",
  ring_since: "",
  ...o,
});

describe("fleet releases", () => {
  const rings = ["Pilot", "Canary", "Early", "Broad", "General"];
  it("gives every ring a lane and puts active releases in theirs", () => {
    const out = lanes(
      [
        rel({ id: "a", ring: 1 }),
        rel({ id: "b", ring: 1, status: "complete" }),
        rel({ id: "c", ring: 4, status: "paused" }),
      ],
      rings,
    );
    expect(out).toHaveLength(5);
    expect(out[1]!.releases.map((r) => r.id)).toEqual(["a"]);
    expect(out[4]!.releases.map((r) => r.id)).toEqual(["c"]);
    expect(out[0]!.releases).toEqual([]);
  });
  it("counts held and paused releases as needing a person", () => {
    expect(
      needsAttention([
        rel({ status: "held" }),
        rel({ status: "paused" }),
        rel({ status: "rolling" }),
        rel({ status: "stopped" }),
      ]),
    ).toBe(2);
  });
  it("keys across types and reads activity", () => {
    expect(releaseKey(rel({ type: "agent", id: "x" }))).toBe("agent:x");
    expect(isActive(rel({ status: "held" }))).toBe(true);
    expect(isActive(rel({ status: "complete" }))).toBe(false);
  });
});
