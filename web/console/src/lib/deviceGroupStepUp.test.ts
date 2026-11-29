import { afterEach, describe, expect, it, vi } from "vitest";
import { fleetApi } from "./api-p7";
import { setStepUpHandler } from "./stepUp";

/*
 * Moving a device to another group changes the bundle it runs, so the
 * server asks for step-up (fleet.go, gaps security M3). The Change group
 * dialog reaches it through request(), so the global step-up prompt asks
 * for the reason and the move is retried once with it.
 */

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

const REASON = "Moving the laptop to the finance team";

afterEach(() => {
  setStepUpHandler(undefined);
  vi.unstubAllGlobals();
});

describe("changing a device's group runs the step-up prompt", () => {
  it("retries PUT /devices/{id}/group with the reason", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(
        json(403, {
          error:
            "Confirm it's you with your authenticator app or passkey, and say why.",
          code: "step_up_required",
          factor_fresh: false,
          enrolled: true,
          action: "device.change_group",
        }),
      )
      .mockResolvedValueOnce(
        json(200, { unchanged: false, to_name: "Finance" }),
      );
    vi.stubGlobal("fetch", fetch);
    const ask = vi.fn().mockResolvedValue(REASON);
    setStepUpHandler(ask);

    await expect(
      fleetApi.setDeviceGroup("d-1", "g-1", "finance move"),
    ).resolves.toEqual({
      unchanged: false,
      to_name: "Finance",
    });
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({ action: "device.change_group" }),
    );
    expect(fetch).toHaveBeenCalledTimes(2);
    const [path, first] = fetch.mock.calls[0]!;
    const [retriedPath, retried] = fetch.mock.calls[1]!;
    expect(path).toBe("/api/v1/devices/d-1/group");
    expect(retriedPath).toBe(path);
    expect(retried.method).toBe("PUT");
    expect(retried.body).toBe(first.body);
    expect(retried.headers["X-Step-Up-Reason"]).toBe(
      encodeURIComponent(REASON),
    );
  });

  it("cancelling the prompt leaves the dialog the refusal to show", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        json(403, {
          error:
            "Confirm it's you with your authenticator app or passkey, and say why.",
          code: "step_up_required",
          factor_fresh: false,
          enrolled: true,
          action: "device.change_group",
        }),
      ),
    );
    setStepUpHandler(vi.fn().mockResolvedValue(null));
    await expect(
      fleetApi.setDeviceGroup("d-1", null, "left finance"),
    ).rejects.toThrow(/Confirm it's you/);
  });
});
