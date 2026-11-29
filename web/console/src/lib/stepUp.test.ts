import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, request } from "./api";
import {
  actionLabel,
  factorFresh,
  noteFactorVerified,
  reasonHeaders,
  reasonProblem,
  setStepUpHandler,
  stepUpChallenge,
  type StepUpChallenge,
} from "./stepUp";

const refusal = (body: Record<string, unknown>) =>
  new ApiError(
    403,
    String(body.error ?? "forbidden"),
    body.code as string,
    body,
  );

const stepUpBody = {
  error: "this action needs a fresh second factor and a reason",
  code: "step_up_required",
  factor_fresh: false,
  enrolled: true,
  action: "enforcement.kill_switch",
};

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

afterEach(() => {
  setStepUpHandler(undefined);
  vi.unstubAllGlobals();
});

describe("recognising a step-up refusal", () => {
  it("reads the challenge from the body", () => {
    expect(stepUpChallenge(refusal(stepUpBody))).toEqual({
      error: stepUpBody.error,
      code: "step_up_required",
      factor_fresh: false,
      enrolled: true,
      action: "enforcement.kill_switch",
    });
  });

  it("ignores every other refusal", () => {
    expect(stepUpChallenge(refusal({ code: "mfa_required" }))).toBeUndefined();
    expect(stepUpChallenge(new ApiError(403, "forbidden"))).toBeUndefined();
    expect(
      stepUpChallenge(new ApiError(401, "x", "step_up_required")),
    ).toBeUndefined();
    expect(stepUpChallenge(new Error("x"))).toBeUndefined();
  });

  it("reads a missing enrolled flag as enrolled, and a missing fresh flag as stale", () => {
    const c = stepUpChallenge(refusal({ code: "step_up_required" }))!;
    expect(c.enrolled).toBe(true);
    expect(c.factor_fresh).toBe(false);
  });
});

describe("the reason", () => {
  it("needs ten characters after trimming, and at most 500", () => {
    expect(reasonProblem("   short   ")).toMatch(/at least 10/);
    expect(reasonProblem("  ten chars!  ")).toBeUndefined();
    expect(reasonProblem("x".repeat(500))).toBeUndefined();
    expect(reasonProblem("x".repeat(501))).toMatch(/under 500/);
  });

  it("travels URL-encoded in its header", () => {
    expect(reasonHeaders("  Laptop lost — rotate ✓ \n")).toEqual({
      "X-Step-Up-Reason": encodeURIComponent("Laptop lost — rotate ✓"),
    });
  });

  it("labels the action in words", () => {
    expect(actionLabel("enforcement.kill_switch")).toBe(
      "Enforcement kill switch",
    );
    expect(actionLabel("")).toBe("");
  });

  it("names the newer actions in plain words, not their key", () => {
    expect(actionLabel("signin.google_allowed")).toBe(
      "Change Sign in with Google",
    );
    expect(actionLabel("domain.netbios")).toBe("Map a Windows sign-in domain");
    expect(actionLabel("policy.stage_lower")).toBe(
      "Move a policy to a weaker stage",
    );
  });
});

describe("a fresh factor", () => {
  const challenge: StepUpChallenge = {
    error: "",
    code: "step_up_required",
    factor_fresh: false,
    enrolled: true,
    action: "",
  };
  it("counts until the server's step_up_until", () => {
    const now = Date.parse("2026-11-24T10:00:00Z");
    noteFactorVerified("2026-11-24T10:05:00Z");
    expect(factorFresh(challenge, now)).toBe(true);
    expect(factorFresh(challenge, now + 5 * 60_000)).toBe(false);
    expect(factorFresh({ ...challenge, factor_fresh: true }, now + 1e9)).toBe(
      true,
    );
    noteFactorVerified(undefined); // ignored, not a reset to "fresh forever"
    expect(factorFresh(challenge, now + 5 * 60_000)).toBe(false);
  });
});

describe("request() with the step-up hook", () => {
  it("asks, then retries once with the reason header", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(json(403, stepUpBody))
      .mockResolvedValueOnce(json(200, { ok: true }));
    vi.stubGlobal("fetch", fetch);
    const handler = vi.fn().mockResolvedValue("Laptop stolen at the airport");
    setStepUpHandler(handler);

    await expect(
      request("/api/v1/enforcement", { method: "POST", body: "{}" }),
    ).resolves.toEqual({ ok: true });
    expect(handler).toHaveBeenCalledWith(
      expect.objectContaining({ action: "enforcement.kill_switch" }),
    );
    expect(fetch).toHaveBeenCalledTimes(2);
    const [, retried] = fetch.mock.calls[1]!;
    expect(retried.method).toBe("POST");
    expect(retried.body).toBe("{}");
    expect(retried.headers["X-Step-Up-Reason"]).toBe(
      encodeURIComponent("Laptop stolen at the airport"),
    );
  });

  it("throws the original refusal when the person cancels", async () => {
    const fetch = vi.fn().mockResolvedValue(json(403, stepUpBody));
    vi.stubGlobal("fetch", fetch);
    setStepUpHandler(() => Promise.resolve(null));
    const err = await request("/api/v1/x").catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).code).toBe("step_up_required");
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("never loops: a second refusal on the retry is thrown", async () => {
    const fetch = vi
      .fn()
      .mockImplementation(() => Promise.resolve(json(403, stepUpBody)));
    vi.stubGlobal("fetch", fetch);
    const handler = vi.fn().mockResolvedValue("a good enough reason");
    setStepUpHandler(handler);
    const err = await request("/api/v1/x").catch((e) => e);
    expect((err as ApiError).code).toBe("step_up_required");
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it("leaves other refusals, and a page with no prompt mounted, alone", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(json(403, { error: "no", code: "nope" })),
    );
    const handler = vi.fn();
    setStepUpHandler(handler);
    await expect(request("/api/v1/x")).rejects.toMatchObject({ code: "nope" });
    expect(handler).not.toHaveBeenCalled();

    setStepUpHandler(undefined);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(403, stepUpBody)));
    await expect(request("/api/v1/x")).rejects.toMatchObject({
      code: "step_up_required",
    });
  });

  it("asks one question at a time", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockImplementation((_path: string, init: RequestInit) =>
          Promise.resolve(
            (init.headers as Record<string, string>)["X-Step-Up-Reason"]
              ? json(200, {})
              : json(403, stepUpBody),
          ),
        ),
    );
    let open = 0;
    let most = 0;
    setStepUpHandler(async () => {
      open++;
      most = Math.max(most, open);
      await new Promise((r) => setTimeout(r, 5));
      open--;
      return "one reason for both";
    });
    await Promise.all([request("/api/v1/a"), request("/api/v1/b")]);
    expect(most).toBe(1);
  });
});
