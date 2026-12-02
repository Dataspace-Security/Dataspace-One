// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, INCIDENT_CHANGED_EVENT, isIncidentChanged } from "./api";
import { inboxApi } from "./inbox";

afterEach(() => vi.unstubAllGlobals());

function respond(status: number, body: unknown) {
  return vi.fn().mockResolvedValue({
    status,
    ok: status < 400,
    statusText: "",
    headers: new Headers(),
    text: async () => JSON.stringify(body),
  });
}

function sent(fetch: ReturnType<typeof respond>, call: number): unknown {
  const init = fetch.mock.calls[call]![1] as { body: string };
  return JSON.parse(init.body);
}

describe("incident writes carry what the page last saw (H3)", () => {
  it("sends the expected status and owner", async () => {
    const fetch = respond(200, { status: "waiting" });
    vi.stubGlobal("fetch", fetch);
    await api.setIncidentStatus("i-1", "waiting", { status: "investigating" });
    expect(sent(fetch, 0)).toEqual({
      status: "waiting",
      expected_status: "investigating",
    });
    await api.assignIncident("i-1", "u-2", { assigned_to: null });
    expect(sent(fetch, 1)).toEqual({
      assigned_to: "u-2",
      expected_assigned_to: "",
    });
    await inboxApi.resolve("i-1", "true_positive", undefined, {
      status: "new",
    });
    expect(sent(fetch, 2)).toEqual({
      resolution: "true_positive",
      expected_status: "new",
    });
    // No expectation: nothing extra is sent, the old behaviour.
    await api.setIncidentStatus("i-1", "waiting");
    expect(sent(fetch, 3)).toEqual({ status: "waiting" });
  });

  it("announces a stale refusal so the open incident page reloads", async () => {
    vi.stubGlobal(
      "fetch",
      respond(409, {
        error:
          "This incident changed in another tab or by someone else (it is now resolved).",
        code: "incident_changed",
        current_status: "resolved",
      }),
    );
    const heard = vi.fn();
    window.addEventListener(INCIDENT_CHANGED_EVENT, heard);
    const err = await api
      .setIncidentStatus("i-9", "waiting", { status: "investigating" })
      .catch((e) => e);
    window.removeEventListener(INCIDENT_CHANGED_EVENT, heard);
    expect(isIncidentChanged(err)).toBe(true);
    expect(heard).toHaveBeenCalledTimes(1);
    expect((heard.mock.calls[0]![0] as CustomEvent).detail).toEqual({
      id: "i-9",
    });
  });

  it("does not announce any other refusal", async () => {
    vi.stubGlobal("fetch", respond(404, { error: "not found" }));
    const heard = vi.fn();
    window.addEventListener(INCIDENT_CHANGED_EVENT, heard);
    const err = await api
      .setIncidentStatus("i-9", "waiting", { status: "new" })
      .catch((e) => e);
    window.removeEventListener(INCIDENT_CHANGED_EVENT, heard);
    expect(isIncidentChanged(err)).toBe(false);
    expect(heard).not.toHaveBeenCalled();
  });
});
