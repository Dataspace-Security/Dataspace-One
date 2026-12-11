import { describe, expect, it } from "vitest";
import type { FlowRequest } from "./approvalFlow";
import {
  filterRequests,
  inboxRedirect,
  inboxRedirectFor,
  parseSource,
  parseWho,
  stepName,
  typesIn,
} from "./requestsInbox";

const req = (o: Partial<FlowRequest>): FlowRequest =>
  ({
    id: "1",
    request_type: "patch",
    type_label: "Patch",
    title: "t",
    reason: "",
    requested_at: "",
    status: "pending",
    current_stage: 0,
    source_kind: "native",
    version: 1,
    stages: [
      {
        name: "Security review",
        mode: "any",
        need: 1,
        have: 0,
        state: "current",
        approvers: [],
      },
    ],
    policy_view: { allow_emergency: false },
    waiting_for_you: false,
    overdue: false,
    decide_at: "",
    ...o,
  }) as FlowRequest;

describe("requests inbox", () => {
  const list = [
    req({ id: "a", requested_by: "me" }),
    req({
      id: "b",
      requested_by: "you",
      waiting_for_you: true,
      request_type: "driver",
      type_label: "Driver",
    }),
    req({ id: "c", requested_by: "you", source_kind: "endpoint_request" }),
  ];
  const ids = (l: FlowRequest[]) => l.map((r) => r.id).join("");

  it("filters by whose request it is", () => {
    expect(ids(filterRequests(list, { who: "mine", type: "" }, "me"))).toBe(
      "a",
    );
    expect(ids(filterRequests(list, { who: "for-me", type: "" }, "me"))).toBe(
      "b",
    );
    expect(ids(filterRequests(list, { who: "all", type: "" }, "me"))).toBe(
      "abc",
    );
  });
  it("filters by type and source", () => {
    expect(
      ids(filterRequests(list, { who: "all", type: "driver" }, "me")),
    ).toBe("b");
    expect(
      ids(
        filterRequests(list, { who: "all", type: "", source: "device" }, "me"),
      ),
    ).toBe("c");
    expect(
      filterRequests(
        list,
        { who: "all", type: "", source: "self-service" },
        "me",
      ),
    ).toEqual([]);
  });
  it("lists the types present", () => {
    expect(typesIn(list)).toEqual([
      { value: "patch", label: "Patch" },
      { value: "driver", label: "Driver" },
    ]);
  });
  it("names the step a request is at", () => {
    expect(stepName(req({}))).toBe("Security review");
    expect(stepName(req({ status: "approved" }))).toBe("Done");
    expect(stepName(req({ status: "rejected" }))).toBe("Rejected");
    expect(stepName(req({ stages: [] }))).toBe("Waiting");
  });
  it("parses the query and redirects the four old addresses", () => {
    expect(parseWho("mine")).toBe("mine");
    expect(parseWho("x")).toBe("all");
    expect(parseSource("device")).toBe("device");
    expect(parseSource(null)).toBe("");
    expect(inboxRedirect("/requests")).toBe("/approval-inbox?source=device");
    expect(inboxRedirect("/approvals/")).toBe("/approval-inbox");
    expect(inboxRedirect("/my-requests")).toBe(
      "/approval-inbox?who=mine&status=",
    );
    expect(inboxRedirect("/service-requests")).toBe(
      "/approval-inbox?source=self-service",
    );
    expect(inboxRedirect("/devices")).toBeUndefined();
  });

  it("sends old tabs and ids to the right inbox view", () => {
    // The change and patch tabs are not device requests: no source filter.
    expect(inboxRedirectFor("/requests", "?tab=changes")).toBe(
      "/approval-inbox",
    );
    expect(inboxRedirectFor("/requests", "?tab=patches&id=7")).toBe(
      "/approval-inbox?id=7",
    );
    // The default tab is exception requests filed from devices.
    expect(inboxRedirectFor("/requests", "?id=9")).toBe(
      "/approval-inbox?source=device&id=9",
    );
    expect(inboxRedirectFor("/my-requests", "")).toBe(
      "/approval-inbox?who=mine&status=",
    );
    expect(inboxRedirectFor("/devices", "")).toBeUndefined();
  });
});
