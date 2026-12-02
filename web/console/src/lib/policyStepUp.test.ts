import { afterEach, describe, expect, it, vi } from "vitest";
import { api, policyApi, type PolicyInput } from "./api";
import { setStepUpHandler } from "./stepUp";

/*
 * Weakening a policy that is on asks for step-up on every single-policy
 * path (server: policy_weaken.go). Each control on the Policies page and in
 * the editor reaches the server through request(), so the global step-up
 * prompt asks for the reason and the call is retried once with it -- the
 * control sees success, never a bare 403. One test per control's call.
 */

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

const refusal = (action: string) =>
  json(403, {
    error:
      "Confirm it's you with your authenticator app or passkey, and say why.",
    code: "step_up_required",
    factor_fresh: false,
    enrolled: true,
    action,
  });

const REASON = "Retiring this rule after the audit";

/** A fetch that refuses once with step_up_required, then answers ok. */
function stepUpOnce(action: string, ok: unknown) {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(refusal(action))
    .mockResolvedValueOnce(json(200, ok));
  vi.stubGlobal("fetch", fetch);
  const ask = vi.fn().mockResolvedValue(REASON);
  setStepUpHandler(ask);
  return { fetch, ask };
}

function expectRetriedWithReason(
  fetch: ReturnType<typeof vi.fn>,
  path: string,
  method: string,
) {
  expect(fetch).toHaveBeenCalledTimes(2);
  const [firstPath, first] = fetch.mock.calls[0]!;
  const [retriedPath, retried] = fetch.mock.calls[1]!;
  expect(firstPath).toBe(path);
  expect(retriedPath).toBe(path);
  expect(retried.method).toBe(method);
  expect(retried.body).toBe(first.body);
  expect(retried.headers["X-Step-Up-Reason"]).toBe(encodeURIComponent(REASON));
}

afterEach(() => {
  setStepUpHandler(undefined);
  vi.unstubAllGlobals();
});

describe("weakening a live policy runs the step-up prompt", () => {
  it("the row's on/off switch (POST /policies/{id}/enabled)", async () => {
    const { fetch, ask } = stepUpOnce("policy.disable", { enabled: false });
    await expect(policyApi.setEnabled("p-1", false)).resolves.toEqual({
      enabled: false,
    });
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({ action: "policy.disable" }),
    );
    expectRetriedWithReason(fetch, "/api/v1/policies/p-1/enabled", "POST");
  });

  it("the Stage menu (POST /policies/{id}/stage)", async () => {
    const { fetch, ask } = stepUpOnce("policy.stage_lower", {
      stage: "simulate",
      previous: "enforce",
    });
    await expect(api.setPolicyStage("p-1", "simulate")).resolves.toEqual({
      stage: "simulate",
      previous: "enforce",
    });
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({ action: "policy.stage_lower" }),
    );
    expectRetriedWithReason(fetch, "/api/v1/policies/p-1/stage", "POST");
  });

  it("the editor's save (PUT /policies/{id})", async () => {
    const { fetch, ask } = stepUpOnce("policy.update_weaken", { version: 4 });
    const input: PolicyInput = {
      name: "Aadhaar to cloud storage",
      severity: "high",
      eval_order: 10,
      enabled: true,
      document: {
        match: { channel: ["browser_upload"] },
        action: { verdict: "log" },
      } as PolicyInput["document"],
    };
    await expect(policyApi.update("p-1", input)).resolves.toEqual({
      version: 4,
    });
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({ action: "policy.update_weaken" }),
    );
    expectRetriedWithReason(fetch, "/api/v1/policies/p-1", "PUT");
  });
});
