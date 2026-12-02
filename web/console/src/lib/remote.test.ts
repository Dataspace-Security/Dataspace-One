import { describe, expect, it } from "vitest";
import {
  FrameAssembler,
  FRAME_HEADER,
  forgetToken,
  keepToken,
  keyStaysLocal,
  normalisedPoint,
  requestProblem,
  secondsLeft,
  sessionLength,
  sessionStatus,
  stateLine,
  tokenFor,
  type RemoteSession,
} from "./remote";

function chunk(
  seq: number,
  index: number,
  count: number,
  bytes: number[],
): ArrayBuffer {
  const buf = new ArrayBuffer(FRAME_HEADER + bytes.length);
  const view = new DataView(buf);
  view.setUint32(0, seq);
  view.setUint16(4, index);
  view.setUint16(6, count);
  new Uint8Array(buf, FRAME_HEADER).set(bytes);
  return buf;
}

const base: RemoteSession = {
  id: "s-1",
  device_id: "d-1",
  hostname: "fin-laptop-7",
  technician_email: "asha@bank.example",
  technician_name: "Asha Rao",
  reason: "Outlook will not open",
  ticket: "",
  capabilities_requested: ["view"],
  capabilities_granted: [],
  capabilities_used: [],
  unattended: false,
  state: "requested",
  consent: "pending",
  local_user: "",
  recorded: false,
  requested_at: "2026-11-24T10:00:00Z",
  expires_at: "2026-11-24T12:00:00Z",
  end_reason: "",
  ended_by: "",
};

describe("remote connect", () => {
  it("needs a reason of ten characters, or a ticket", () => {
    expect(requestProblem("", "")).toMatch(/why/);
    expect(requestProblem("help", "")).toMatch(/at least 10/);
    expect(requestProblem("help", "INC-1")).toBeUndefined();
    expect(requestProblem("", "INC-1")).toBeUndefined();
    expect(requestProblem("Printer queue stuck", "")).toBeUndefined();
  });

  it("puts a frame back together from its chunks, and drops a superseded one", () => {
    const a = new FrameAssembler();
    expect(a.push(chunk(1, 1, 2, [3, 4]))).toBeUndefined();
    expect(Array.from(a.push(chunk(1, 0, 2, [1, 2]))!)).toEqual([1, 2, 3, 4]);
    // Frame 2 is overtaken by frame 3 before it completes.
    expect(a.push(chunk(2, 0, 2, [9]))).toBeUndefined();
    expect(Array.from(a.push(chunk(3, 0, 1, [7]))!)).toEqual([7]);
    expect(a.push(chunk(2, 1, 2, [9]))).toBeUndefined();
    // A short or nonsensical message is ignored.
    expect(a.push(new ArrayBuffer(3))).toBeUndefined();
    expect(a.push(chunk(4, 2, 2, [1]))).toBeUndefined();
  });

  it("maps a pointer to 0..1 across the picture, clamped", () => {
    const rect = { left: 100, top: 50, width: 200, height: 100 };
    expect(normalisedPoint(200, 100, rect)).toEqual({ x: 0.5, y: 0.5 });
    expect(normalisedPoint(0, 1000, rect)).toEqual({ x: 0, y: 1 });
  });

  it("keeps the browser's own close and reload keys", () => {
    expect(keyStaysLocal({ code: "KeyW", ctrlKey: true, metaKey: false })).toBe(
      true,
    );
    expect(keyStaysLocal({ code: "KeyA", ctrlKey: true, metaKey: false })).toBe(
      false,
    );
  });

  it("holds the grant token in memory only, per session", () => {
    keepToken("s-9", "tok");
    expect(tokenFor("s-9")).toBe("tok");
    forgetToken("s-9");
    expect(tokenFor("s-9")).toBeUndefined();
  });

  it("counts the minute down and never below zero", () => {
    const now = Date.parse("2026-11-24T10:00:00Z");
    expect(secondsLeft("2026-11-24T10:00:42.300Z", now)).toBe(43);
    expect(secondsLeft("2026-11-24T09:59:00Z", now)).toBe(0);
    expect(secondsLeft(undefined, now)).toBe(0);
  });

  it("says how long a session lasted", () => {
    expect(
      sessionLength({
        ...base,
        started_at: "2026-11-24T10:00:00Z",
        ended_at: "2026-11-24T10:12:05Z",
      }),
    ).toBe("12 min");
    expect(sessionLength(base)).toBe("");
  });

  it("tells the technician where the session stands", () => {
    expect(
      stateLine({ ...base, state: "prompted", local_user: "priya" }),
    ).toMatch(/Asking priya on fin-laptop-7/);
    expect(
      stateLine({ ...base, state: "timed_out", end_reason: "no_answer" }),
    ).toMatch(/counts as no/);
    expect(
      stateLine({
        ...base,
        state: "timed_out",
        end_reason: "device_unreachable",
      }),
    ).toMatch(/offline/);
    expect(stateLine({ ...base, state: "denied" })).toMatch(/said no/);
    expect(
      stateLine({ ...base, state: "ended", end_reason: "user_disconnected" }),
    ).toMatch(/disconnected/);
    expect(
      stateLine({ ...base, unattended: true, consent: "pending" }),
    ).toMatch(/second person/);
  });
});

describe("sessionStatus", () => {
  const base = {
    id: "s",
    device_id: "d",
    hostname: "h",
    technician_email: "",
    technician_name: "",
    reason: "",
    ticket: "",
    capabilities_requested: [],
    capabilities_granted: [],
    capabilities_used: [],
    unattended: false,
    state: "requested",
    consent: "pending",
    local_user: "",
    recorded: false,
    requested_at: "2026-11-28T10:00:00Z",
    expires_at: "2026-11-28T12:00:00Z",
    end_reason: "",
    ended_by: "",
  } as RemoteSession;
  it("tells live, declined, timed out, ended and waiting apart", () => {
    expect(sessionStatus({ ...base, state: "active" }).label).toBe("Live");
    expect(
      sessionStatus({ ...base, state: "denied", ended_at: "x" }).label,
    ).toBe("Declined");
    expect(
      sessionStatus({ ...base, state: "timed_out", ended_at: "x" }).label,
    ).toBe("Timed out");
    expect(
      sessionStatus({ ...base, state: "ended", ended_at: "x" }).label,
    ).toBe("Ended");
    expect(sessionStatus(base).key).toBe("waiting");
  });
});
