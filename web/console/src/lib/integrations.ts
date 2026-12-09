import { request } from "./api";

/**
 * Response playbooks and data-at-rest clean-up tasks: the types, the calls,
 * and the plain functions the pages use to describe them. Kept apart from
 * lib/api.ts so the pages that use them read one small file.
 */

export type PlaybookTrigger = "opened" | "escalated";

export type PlaybookStep =
  | { type: "notify"; route_id: string }
  | { type: "ticket"; destination: string }
  | { type: "webhook"; endpoint_id: string }
  | { type: "assign"; user_id: string }
  | { type: "tag"; tag: string };

export type StepType = PlaybookStep["type"];

export interface Playbook {
  id: string;
  name: string;
  enabled: boolean;
  triggers: PlaybookTrigger[];
  min_severity?: string;
  min_risk?: number;
  policy_ids: string[];
  channels: string[];
  steps: PlaybookStep[];
  created_at: string;
  updated_at: string;
  /** Only incidents on devices in these groups (gaps-p9 GC8); empty = any. */
  device_group_ids?: string[];
  /** Only incidents past their SLA (needs the escalated trigger). */
  sla_breached?: boolean;
}

export interface PlaybookInput {
  name: string;
  enabled: boolean;
  triggers: PlaybookTrigger[];
  min_severity?: string;
  min_risk?: number;
  policy_ids?: string[];
  channels?: string[];
  steps: PlaybookStep[];
  device_group_ids?: string[];
  sla_breached?: boolean;
}

export interface StepResult {
  type: string;
  ok: boolean;
  detail: string;
}

export interface PlaybookRun {
  id: string;
  playbook_id: string;
  playbook_name: string;
  incident_id: string;
  trigger: PlaybookTrigger;
  status: "running" | "ok" | "partial" | "failed";
  results: StepResult[];
  started_at: string;
  finished_at?: string;
}

export type CleanupAction = "delete" | "move" | "encrypt";
export type CleanupStatus = "open" | "done" | "dismissed" | "kept";

export interface CleanupTask {
  id: string;
  finding_id?: string;
  device_id: string;
  hostname: string;
  path: string;
  data_types: string[];
  label: string;
  action: CleanupAction;
  status: CleanupStatus;
  owner_ref?: string;
  owner_pseudonymous?: boolean;
  owner_email?: string;
  notified_at?: string;
  notify_error?: string;
  note?: string;
  resolved_at?: string;
  resolved_via?: "owner" | "console" | "rescan";
  resolved_by?: string;
  created_at: string;
  file_present: boolean;
}

/** What the owner's link shows: their own file, nothing else. */
export interface CleanupOwnerView {
  hostname: string;
  path: string;
  data_types: string[];
  action: CleanupAction;
  status: CleanupStatus;
}

export const integrationsApi = {
  playbooks: () =>
    request<{ playbooks: Playbook[] | null }>("/api/v1/playbooks").then(
      (r) => r.playbooks ?? [],
    ),
  createPlaybook: (input: PlaybookInput) =>
    request<Playbook>("/api/v1/playbooks", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  updatePlaybook: (id: string, input: PlaybookInput) =>
    request<Playbook>("/api/v1/playbooks/" + encodeURIComponent(id), {
      method: "PUT",
      body: JSON.stringify(input),
    }),
  deletePlaybook: (id: string) =>
    request<{ deleted: string }>(
      "/api/v1/playbooks/" + encodeURIComponent(id),
      { method: "DELETE" },
    ),
  playbookRuns: (
    params: { playbook_id?: string; incident_id?: string } = {},
  ) => {
    const q = new URLSearchParams();
    if (params.playbook_id) q.set("playbook_id", params.playbook_id);
    if (params.incident_id) q.set("incident_id", params.incident_id);
    const suffix = q.toString() ? "?" + q.toString() : "";
    return request<{ runs: PlaybookRun[] | null }>(
      "/api/v1/playbook-runs" + suffix,
    ).then((r) => r.runs ?? []);
  },

  cleanupTasks: (status?: CleanupStatus) =>
    request<{
      tasks: CleanupTask[] | null;
      counts: Record<CleanupStatus, number>;
    }>("/api/v1/cleanup-tasks" + (status ? "?status=" + status : "")).then(
      (r) => ({ tasks: r.tasks ?? [], counts: r.counts }),
    ),
  createCleanupTasks: (
    findingIds: string[],
    action: CleanupAction,
    notify: boolean,
  ) =>
    request<{
      created: number;
      existing: number;
      notified: number;
      no_owner: number;
      missing: number;
    }>("/api/v1/cleanup-tasks", {
      method: "POST",
      body: JSON.stringify({ finding_ids: findingIds, action, notify }),
    }),
  setCleanupStatus: (id: string, status: CleanupStatus, note?: string) =>
    request<CleanupTask>(
      "/api/v1/cleanup-tasks/" + encodeURIComponent(id) + "/status",
      { method: "POST", body: JSON.stringify({ status, note }) },
    ),
  notifyCleanupOwner: (id: string) =>
    request<{ ok: boolean; error?: string; task?: CleanupTask }>(
      "/api/v1/cleanup-tasks/" + encodeURIComponent(id) + "/notify",
      { method: "POST" },
    ),

  /** The owner's link: no session, the token is the credential. */
  cleanupView: (token: string) =>
    request<CleanupOwnerView>("/api/v1/cleanup/view", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),
  cleanupConfirm: (token: string, note?: string) =>
    request<CleanupOwnerView>("/api/v1/cleanup/confirm", {
      method: "POST",
      body: JSON.stringify({ token, note }),
    }),
  // PRD 39: the owner keeps the file and says why, or asks security to
  // secure it for them.
  cleanupKeep: (token: string, justification: string) =>
    request<CleanupOwnerView>("/api/v1/cleanup/keep", {
      method: "POST",
      body: JSON.stringify({ token, justification }),
    }),
  cleanupAskRemediation: (token: string) =>
    request<CleanupOwnerView>("/api/v1/cleanup/ask-remediation", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),
};

/* --- Plain functions the pages and tests share ---------------------------- */

export const STEP_LABELS: Record<StepType, string> = {
  notify: "Notify a channel",
  ticket: "Open a ticket",
  webhook: "Call a webhook",
  assign: "Assign to",
  tag: "Add a tag",
};

/** Names the pages already have, for describing a step in words. */
export interface StepNames {
  routes?: Record<string, string>;
  endpoints?: Record<string, string>;
  members?: Record<string, string>;
}

/** One step as a sentence: "Notify Slack (#soc)", "Tag usb". */
export function describeStep(
  step: PlaybookStep,
  names: StepNames = {},
): string {
  switch (step.type) {
    case "notify":
      return `Notify ${names.routes?.[step.route_id] ?? "a channel that no longer exists"}`;
    case "ticket":
      return `Open a ticket in ${step.destination}`;
    case "webhook":
      return `Call ${names.endpoints?.[step.endpoint_id] ?? "a webhook that no longer exists"}`;
    case "assign":
      return `Assign to ${names.members?.[step.user_id] ?? "a former member"}`;
    case "tag":
      return `Tag "${step.tag}"`;
  }
}

/** A playbook's conditions as one line. */
export function describeConditions(
  p: {
    triggers: PlaybookTrigger[];
    min_severity?: string;
    min_risk?: number;
    channels?: string[];
    policy_ids?: string[];
    device_group_ids?: string[];
    sla_breached?: boolean;
  },
  groupNames?: Record<string, string>,
): string {
  return describeConditionParts(p, groupNames)
    .map((x) => x.text)
    .join("");
}

/**
 * The same sentence in pieces, with the values that decide a match (the
 * trigger, severity, risk, channels, policy count) marked `key`, so the
 * row can highlight them as the mockup does.
 */
export function describeConditionParts(
  p: {
    triggers: PlaybookTrigger[];
    min_severity?: string;
    min_risk?: number;
    channels?: string[];
    policy_ids?: string[];
    device_group_ids?: string[];
    sla_breached?: boolean;
  },
  groupNames?: Record<string, string>,
): { text: string; key?: boolean }[] {
  const when = p.triggers
    .map((t) => (t === "opened" ? "opens" : "escalates"))
    .join(" or ");
  const out: { text: string; key?: boolean }[] = [
    { text: "When an incident " },
    { text: when || "opens", key: true },
  ];
  if (p.min_severity)
    out.push(
      { text: ", severity " },
      { text: p.min_severity, key: true },
      { text: " or above" },
    );
  if (p.min_risk !== undefined && p.min_risk !== null && p.min_risk > 0)
    out.push(
      { text: ", risk " },
      { text: String(p.min_risk), key: true },
      { text: " or above" },
    );
  if (p.channels && p.channels.length > 0)
    out.push({ text: ", on " }, { text: p.channels.join(", "), key: true });
  if (p.policy_ids && p.policy_ids.length > 0)
    out.push(
      { text: ", from " },
      {
        text: `${p.policy_ids.length} ${p.policy_ids.length === 1 ? "policy" : "policies"}`,
        key: true,
      },
    );
  if (p.device_group_ids && p.device_group_ids.length > 0) {
    const named = p.device_group_ids
      .map((id) => groupNames?.[id])
      .filter(Boolean) as string[];
    out.push(
      { text: ", on " },
      {
        text:
          named.length === p.device_group_ids.length && named.length <= 2
            ? named.join(", ")
            : `${p.device_group_ids.length} device ${p.device_group_ids.length === 1 ? "group" : "groups"}`,
        key: true,
      },
    );
  }
  if (p.sla_breached)
    out.push({ text: ", once it " }, { text: "passes its SLA", key: true });
  return out;
}

const TAG_RE = /^[a-z0-9][a-z0-9 _.:/-]{0,39}$/;

/** The step's problem, or undefined when it is complete. Mirrors
 *  automation.ParseSteps so the form says so before the server does. */
export function stepProblem(step: PlaybookStep): string | undefined {
  switch (step.type) {
    case "notify":
      return step.route_id ? undefined : "Choose the channel to notify.";
    case "ticket":
      return step.destination ? undefined : "Choose the ticketing destination.";
    case "webhook":
      return step.endpoint_id ? undefined : "Choose the webhook to call.";
    case "assign":
      return step.user_id ? undefined : "Choose who to assign it to.";
    case "tag":
      return TAG_RE.test(step.tag)
        ? undefined
        : "A tag is 1-40 lowercase letters, digits, space or _ . : / -";
  }
}

/** An empty step of a type, for the form's "add step". */
export function blankStep(type: StepType): PlaybookStep {
  switch (type) {
    case "notify":
      return { type, route_id: "" };
    case "ticket":
      return { type, destination: "" };
    case "webhook":
      return { type, endpoint_id: "" };
    case "assign":
      return { type, user_id: "" };
    case "tag":
      return { type, tag: "" };
  }
}

export const CLEANUP_ACTIONS: { value: CleanupAction; label: string }[] = [
  { value: "delete", label: "Delete it" },
  { value: "move", label: "Move it to an approved store" },
  { value: "encrypt", label: "Encrypt it" },
];

export function cleanupActionLabel(a: CleanupAction): string {
  return CLEANUP_ACTIONS.find((x) => x.value === a)?.label ?? a;
}

/** How a closed task was closed, in words. */
export function cleanupResolution(t: CleanupTask): string {
  if (t.status === "open") return t.file_present ? "Open" : "Open (file gone)";
  const how =
    t.resolved_via === "owner"
      ? "confirmed by the owner"
      : t.resolved_via === "rescan"
        ? "the file is gone from the latest scan"
        : t.resolved_by
          ? `by ${t.resolved_by}`
          : "from the console";
  return `${t.status === "done" ? "Done" : "Dismissed"}, ${how}`;
}

/** The owner's token from the link's fragment ("#v1.…"), or "" when the
 *  page was opened without one. The fragment never reaches a server. */
export function tokenFromHash(hash: string): string {
  const t = hash.replace(/^#/, "").trim();
  return /^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(t) ? t : "";
}
