/**
 * The v2 Requests inbox (docs/V2_RELEASE_MODEL_PLAN.md, Phase 4): one page on
 * the existing /approval-inbox API instead of four. Pure helpers for the
 * filters it adds (whose request, what type), the step column, and the
 * redirects that keep old saved links working.
 */
import type { FlowRequest } from "./approvalFlow";

/** Whose requests to show. */
export type Who = "all" | "mine" | "for-me";

export const WHO_LABEL: Record<Who, string> = {
  all: "Everyone's",
  mine: "My requests",
  "for-me": "Waiting for me",
};

export function parseWho(v: string | null): Who {
  return v === "mine" || v === "for-me" ? v : "all";
}

/**
 * Where a request came from, as the old pages split them: "device" is what
 * someone filed from their machine (the Requests page), "self-service" is the
 * portal queue (it has its own list, shown beside the inbox's own). "" is any.
 */
export type Source = "" | "device" | "self-service";

export function parseSource(v: string | null): Source {
  return v === "device" || v === "self-service" ? v : "";
}

/** Keeps the requests matching the who, type and source filters. type ""
 *  is any type. Self-service has no FlowRequest, so it keeps none here. */
export function filterRequests(
  list: FlowRequest[],
  { who, type, source = "" }: { who: Who; type: string; source?: Source },
  userId: string,
): FlowRequest[] {
  return list.filter((r) => {
    if (source === "self-service") return false;
    if (source === "device" && r.source_kind !== "endpoint_request")
      return false;
    if (type && r.request_type !== type) return false;
    if (who === "mine") return r.requested_by === userId;
    if (who === "for-me") return r.waiting_for_you;
    return true;
  });
}

/** The distinct request types in a list, for the type filter, by label. */
export function typesIn(
  list: FlowRequest[],
): { value: string; label: string }[] {
  const seen = new Map<string, string>();
  for (const r of list)
    if (!seen.has(r.request_type)) seen.set(r.request_type, r.type_label);
  return [...seen].map(([value, label]) => ({ value, label }));
}

/** The step a request is at, by name: "Security review", "Done",
 *  "Rejected". A request with no stages reads "Waiting". */
export function stepName(r: FlowRequest): string {
  if (r.status === "approved" || r.status === "emergency_approved")
    return "Done";
  if (r.status === "rejected") return "Rejected";
  if (r.status !== "pending") return "Closed";
  return r.stages[r.current_stage]?.name || "Waiting";
}

/**
 * Where an old page's address lands in the inbox, so saved links keep
 * working (item 16). Undefined for an address that is not one of the four.
 */
export function inboxRedirect(pathname: string): string | undefined {
  switch (pathname.replace(/\/+$/, "")) {
    case "/requests":
      return "/approval-inbox?source=device";
    case "/approvals":
      return "/approval-inbox";
    case "/my-requests":
      return "/approval-inbox?who=mine&status=";
    case "/service-requests":
      return "/approval-inbox?source=self-service";
    case "/change-approvals":
    case "/patches/approvals":
      return "/approval-inbox";
    default:
      return undefined;
  }
}

/**
 * The full redirect for an old address, query included. What was in the query
 * (an id, a filter) is kept. The old Requests page's `?tab=changes` and
 * `?tab=patches` are not "filed from a device", so they land on the whole
 * inbox, not the device-only view, and the tab itself is dropped.
 */
export function inboxRedirectFor(
  pathname: string,
  search: string,
): string | undefined {
  const target = inboxRedirect(pathname);
  if (target === undefined) return undefined;
  const [path = "", query = ""] = target.split("?");
  const merged = new URLSearchParams(query);
  const incoming = new URLSearchParams(search);
  const tab = incoming.get("tab");
  if (tab === "changes" || tab === "patches") merged.delete("source");
  incoming.delete("tab");
  incoming.forEach((v, k) => merged.set(k, v));
  const qs = merged.toString();
  return qs ? `${path}?${qs}` : path;
}
