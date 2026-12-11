/**
 * Typed client for the control plane.
 *
 * Credentials are the session cookie the server set at sign-in, so nothing here
 * stores or handles a token. `credentials: "same-origin"` is explicit rather
 * than relied upon, because a future change to the default would silently
 * unauthenticate every request.
 */

import {
  announceNavCountsChanged,
  announceSettingsCountsChanged,
  changesNavCounts,
  changesSettingsCounts,
} from "./navCounts";
import type { PendingChange } from "./changeApprovals";

/** Tells the shell's live counts that a successful change may have moved
 *  them: the sidebar's badges and the Settings tab counts. */
function announceCounts(path: string, method: string | undefined): void {
  if (changesNavCounts(path, method)) announceNavCountsChanged();
  if (changesSettingsCounts(path, method)) announceSettingsCountsChanged();
}

/** What a person is told when the request never reached the server. */
export const NETWORK_ERROR =
  "Can't reach the server. Check your connection and try again.";

/** The server answers every patch route 503 with this while the deployment
 *  has no package storage (patch control plane off). */
export const PATCH_NOT_CONFIGURED_RAW = "patch control plane not configured";

/** What a person is told instead. */
export const PATCH_NOT_CONFIGURED =
  "Patch management is not set up on this deployment yet: the server needs package storage before patching can run. The platform operator turns it on; nothing on this page can.";

/** Server phrases written for operators, said as a person would read them. */
export function friendlyServerMessage(raw: string): string {
  return raw === PATCH_NOT_CONFIGURED_RAW ? PATCH_NOT_CONFIGURED : raw;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    /** The server's machine-readable reason, e.g. "step_up_required". */
    readonly code?: string,
    /** The parsed error body, for a caller that needs more than the text. */
    readonly body?: unknown,
    /** The server's Retry-After, in seconds, when it sent one (a 429 or a
     *  503 says how long to wait before asking again). */
    readonly retryAfterSeconds?: number,
  ) {
    super(message);
    this.name = "ApiError";
  }

  /** True when the caller should be sent back to the sign-in page. */
  get isUnauthenticated(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }
}

// bearer is how a console page reaches an endpoint that only a service
// account may reach: the SCIM provisioning resource, whose handlers refuse
// a human session outright (see scimPrincipal). The token is passed per call
// -- never stored -- so a page can show the list and stay out of the way
// when no key is available.
//
// A bearer call must NOT send the ambient session cookie: the server's
// middleware reads the cookie before the Authorization header, and a valid
// session would shadow the key and re-instate the human principal that the
// handler refuses. credentials: "omit" keeps the call on the service
// account branch.
export async function request<T>(
  path: string,
  init: RequestInit = {},
  bearer?: string,
): Promise<T> {
  try {
    const out = await send<T>(path, init, bearer, hookHeaders(bearer));
    announceCounts(path, init.method);
    return out;
  } catch (err) {
    if (bearer || !(err instanceof ApiError)) throw err;
    // The retry goes through send(), not request(), so a request is retried
    // at most once whatever the hooks decide.
    for (const hook of requestHooks) {
      const recovered = hook.recover?.(err, (extra) =>
        send(path, init, bearer, { ...hookHeaders(bearer), ...extra }),
      );
      if (recovered) {
        const out = (await recovered) as T;
        announceCounts(path, init.method);
        return out;
      }
    }
    throw err;
  }
}

/**
 * What the identity modules attach to every session request: lib/idle.ts's
 * background flag, and lib/stepUp.ts's reason and second factor, asked for
 * when the server answers step_up_required and then retried once. A hook's
 * recover returns undefined to let the failure through unchanged.
 */
export interface RequestHook {
  headers?: () => Record<string, string> | undefined;
  recover?: (
    err: ApiError,
    retry: (headers: Record<string, string>) => Promise<unknown>,
  ) => Promise<unknown> | undefined;
}

const requestHooks: RequestHook[] = [];

/** Adds a hook; the returned function removes it. */
export function addRequestHook(hook: RequestHook): () => void {
  requestHooks.push(hook);
  return () => {
    const i = requestHooks.indexOf(hook);
    if (i >= 0) requestHooks.splice(i, 1);
  };
}

function hookHeaders(bearer?: string): Record<string, string> {
  if (bearer) return {};
  return Object.assign({}, ...requestHooks.map((h) => h.headers?.() ?? {}));
}

async function send<T>(
  path: string,
  init: RequestInit,
  bearer: string | undefined,
  extraHeaders: Record<string, string>,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      credentials: bearer ? "omit" : "same-origin",
      headers: {
        Accept: "application/json",
        ...(init.body ? { "Content-Type": "application/json" } : {}),
        ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
        ...extraHeaders,
        ...init.headers,
      },
    });
  } catch (err) {
    // A rejected fetch is the network, not the server: the browser's own text
    // ("Failed to fetch", "Load failed", "NetworkError when attempting...")
    // differs per browser and says nothing a person can act on.
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    throw new ApiError(0, NETWORK_ERROR);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const text = await response.text();
  let body: unknown = undefined;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      // A non-JSON body from a proxy or a crash. Fall through to the status.
    }
  }

  if (!response.ok) {
    // The SCIM resource answers its errors in "detail" (RFC 7643), not
    // "error" -- a refusal the person must read, such as the 403 that says
    // which role the key cannot hand out, would otherwise be hidden behind
    // "403 Forbidden".
    const raw =
      (body as { error?: string; detail?: string } | undefined)?.error ??
      (body as { detail?: string } | undefined)?.detail ??
      `${response.status} ${response.statusText}`;
    const message = friendlyServerMessage(raw);
    const code = (body as { code?: unknown } | undefined)?.code;
    throw new ApiError(
      response.status,
      message,
      typeof code === "string" ? code : undefined,
      body,
      retryAfterSeconds(response.headers?.get?.("Retry-After") ?? null),
    );
  }

  return body as T;
}

/** What a person is told when an incident write was refused because the
 *  incident moved since the page read it (409 incident_changed). */
export const INCIDENT_CHANGED =
  "This incident changed in another tab or by someone else";

/** The event an incident page listens for to reload itself after a write
 *  was refused as stale; detail.id is the incident. */
export const INCIDENT_CHANGED_EVENT = "dss:incident-changed";

/** True for the server's "the incident moved under you" refusal. */
export function isIncidentChanged(err: unknown): boolean {
  return (
    err instanceof ApiError &&
    err.status === 409 &&
    err.code === "incident_changed"
  );
}

/** What the page last saw of an incident, sent with a write so the server
 *  refuses it (409) when someone else changed the incident first. */
export interface IncidentExpectation {
  status?: Incident["status"];
  /** The owner last seen; null means unassigned. Omit to not check. */
  assigned_to?: string | null;
}

function expectationBody(
  expect?: IncidentExpectation,
): Record<string, unknown> {
  if (!expect) return {};
  const out: Record<string, unknown> = {};
  if (expect.status) out.expected_status = expect.status;
  if (expect.assigned_to !== undefined)
    out.expected_assigned_to = expect.assigned_to ?? "";
  return out;
}

/** Sends an incident write; a stale refusal is announced so the open
 *  incident page reloads, then re-thrown for the caller to show. */
export function incidentWrite<T>(
  id: string,
  path: string,
  body: Record<string, unknown>,
  expect?: IncidentExpectation,
): Promise<T> {
  return request<T>(path, {
    method: "POST",
    body: JSON.stringify({ ...body, ...expectationBody(expect) }),
  }).catch((err: unknown) => {
    if (isIncidentChanged(err) && typeof window !== "undefined") {
      window.dispatchEvent(
        new CustomEvent(INCIDENT_CHANGED_EVENT, { detail: { id } }),
      );
    }
    throw err;
  });
}

/** Retry-After as seconds: the delta-seconds form, or an HTTP date turned
 *  into the seconds left until it. Undefined when absent or unreadable. */
export function retryAfterSeconds(
  value: string | null,
  now: number = Date.now(),
): number | undefined {
  if (!value) return undefined;
  const v = value.trim();
  if (/^\d+$/.test(v)) return Number(v);
  const at = Date.parse(v);
  if (Number.isNaN(at)) return undefined;
  return Math.max(0, Math.ceil((at - now) / 1000));
}

/* --- Types: mirror the Go structs ---------------------------------------- */

export interface AuthMethods {
  oidc: boolean;
  /** Which identity provider the tenant's issuer looks like -- a hint for
   *  which branded button and icon to show, nothing more. */
  oidc_provider?: "google" | "microsoft" | "okta" | "generic";
  email_otp: boolean;
  dev_token: boolean;
  tenant?: string;
  /** Whether self-serve workspace creation is offered (the server's
   *  -signup flag; never on the private edition). */
  signup?: boolean;
  /** Whether this deployment serves the agent installer at all
   *  (-agent-dist-dir): the add-devices page offers download commands and
   *  installer files only when it is, and says so when it is not. Absent on
   *  a server older than the flag. */
  agent_distribution_enabled?: boolean;
}

export interface OIDCConfig {
  issuer: string;
  provider?: "google" | "microsoft" | "okta" | "generic";
  client_id: string;
  allowed_domains: string[];
  provision_users: boolean;
  default_role: string;
  secret_set: boolean;
}

export interface SessionInfo {
  user_id: string;
  tenant_id: string;
  email: string;
  role: string;
  may_view_evidence: boolean;
  expires_at?: string;
  /** PRD 45: a partner's staff member working in this workspace. */
  partner?: boolean;
}

/**
 * One of the caller's own active sign-ins -- what sessions_user_idx was
 * built for and nothing read until now. Never another user's: the server
 * scopes this to the caller alone, so there is no id here worth hiding.
 */
export interface SessionListEntry {
  id: string;
  created_at: string;
  expires_at: string;
  last_seen_at: string;
  user_agent?: string;
  ip?: string;
  // The session this request itself authenticated with. Ending it belongs
  // to the existing sign-out control, not the per-row revoke below.
  current: boolean;
}

export type RiskBand = "low" | "medium" | "high" | "critical";

export interface Summary {
  devices: number;
  devices_quarantined: number;
  devices_seen_today: number;
  incidents_open: number;
  incidents_investigating: number;
  incidents_resolved_week: number;
  incidents_overdue: number;
  risk_bands: Record<RiskBand, number>;
  events_day: number;
  events_block_day: number;
  /** Events the endpoint actually carried out today, not merely verdicted. */
  events_enforced_day: number;
  policies_enabled: number;
  bundle_version: number;
}

/** One device's specific protection state, from the server's home.Compute. */
export type DeviceProtectionState =
  | "protected"
  | "offline"
  | "no_policies"
  | "monitoring_only"
  | "os_cannot_block"
  | "emergency_stop"
  | "uninstalled";

/**
 * The fleet's protection picture, computed once on the server so Home and
 * Devices read the same "Protected" (GET /api/v1/home).
 */
export interface Home {
  devices: {
    id: string;
    hostname: string;
    state: DeviceProtectionState;
    reason?: string;
  }[];
  counts: {
    live: number;
    protected: number;
    enforcing: number;
    monitoring: number;
    offline: number;
    /** Offline devices not seen for 60 days (quarantined): a subset of
     *  `offline`, still in the fleet. */
    quarantined: number;
    /** Live devices set to Enforce mode while the emergency stop is off:
     *  the scale on the posture's "Policies enforcing". Absent from older
     *  servers. */
    in_enforce_mode?: number;
    no_policies: number;
    os_cannot_block: number;
    emergency_stop: number;
    /** Removed with the uninstall code; not part of `live`. */
    uninstalled: number;
    /** Every device still in the fleet, online or offline (not
     *  uninstalled), and how many of those are set to Monitor mode. Absent
     *  from a server that predates them. */
    enrolled?: number;
    enrolled_monitor?: number;
  };
  emergency_stop: boolean;
  events_enforced_day: number;
  incidents_open: number;
  incidents_overdue: number;
  incidents_resolved_week: number;
  policies_enabled: number;
  bundle_version: number;
  /** Quiet-failure facts the server already stores. Absent on an older server. */
  pipeline?: {
    dataset_dropped: number;
    verdict_timeouts: number;
    /** P1-3: times a saturated decision engine let an operation through
     *  without deciding it. Absent on an older server. */
    verdict_overloads?: number;
    spool_depth: number;
    spooling_devices: number;
    /** This UTC hour has already refused a batch. The events stayed on the devices. */
    ingest_saturated: boolean;
  };
}

export interface Incident {
  id: string;
  /** The lifecycle of PRD 51 (lib/incidentLifecycle.ts). Assigned is not a
   *  status: it is assigned_to. */
  status:
    | "new"
    | "triaged"
    | "investigating"
    | "waiting"
    | "escalated"
    | "resolved"
    | "closed";
  resolution?: string;
  severity: string;
  risk_score: number;
  channel?: string;
  device_id?: string;
  /** The device's name, so the dialog shows the machine and not a UUID. */
  hostname?: string;
  user_ref?: string;
  policy_id?: string;
  policy_version?: number;
  first_seen: string;
  last_seen: string;
  event_count: number;

  // Who owns the investigation, and separately who closed it. Two facts, two
  // fields: merging them lost the first the moment the second was written.
  assigned_to?: string;
  assigned_email?: string;
  resolved_by?: string;
  resolved_email?: string;
  resolved_at?: string;

  // When this incident's SLA passes and when the escalation sweep noticed --
  // see internal/server/maintenance/escalation.go. Absent means no SLA was
  // ever set (an incident from before this shipped) or the incident has not
  // yet breached.
  sla_due_at?: string;
  escalated_at?: string;

  // Set once, the same "set once, never cleared by ResolveIncident" shape
  // escalated_at already has, the first time the sweep observes this
  // incident's risk score at or above its tenant's own configured
  // risk_ticket_threshold -- see internal/server/maintenance/escalation.go's
  // riskBreached. Absent means the incident has not crossed it (or has no
  // threshold configured).
  risk_threshold_breached_at?: string;
  /** Set once when an event on this incident named a secret-shaped detector. The matched text is not on the incident. */
  secret_ticket_at?: string;

  /** The policy's current name, for the preview (lib/inbox.ts). */
  policy_name?: string;
  /** Free-form labels, sorted. Absent from an older server. */
  tags?: string[];
  /** On a false positive: the detector blamed and why (lib/inbox.ts). */
  fp_detector?: string;
  fp_cause?: string;
  /** When the subject's manager was last emailed about it. */
  manager_escalated_at?: string;
  /** Opened, before the Outlook add-in's mailbox was treated as unverified,
   *  from an add-in event that recorded the claimed mailbox as its user:
   *  user_ref is that claim. Not re-pointed; shown as a flag
   *  (components/UnverifiedMailbox). */
  attributed_unverified_mailbox?: boolean;
  /** How many times a resolved or closed incident has come back, and when it
   *  last did (0451). */
  reopen_count?: number;
  last_reopened_at?: string;
  /** The close: a closed incident keeps its resolution and false-positive
   *  detail. */
  closed_at?: string;
  closed_by?: string;
  /** user_ref is a pseudonym ("User 7F3A2C"), not the recorded user: the
   *  workspace shows pseudonyms until a case is opened. Show it with
   *  displayUser (lib/people.ts). */
  user_pseudonymous?: boolean;
  /** Someone opened or assigned the case, so its user is shown as recorded. */
  identity_revealed?: boolean;
  /** PRD 4/5: the person reached the workspace's repeat-incident threshold.
   *  An indicator for the reviewer (Rule 23), never a verdict. */
  repeat_offender?: boolean;
  repeat_incidents?: number;
  /** Events in this incident the employee reported as a false positive from
   *  the block or warn message. Counts towards tuning. */
  employee_fp_reports?: number;
  /** ServiceNow and Jira records made for this incident, with links. */
  tickets?: IncidentTicket[];
  /** The per-workspace record number, shown as INC-1043 (lib/api-p2.ts). */
  number?: number;
  /** The incident's top event in brief, for the queue's sentence. */
  summary?: IncidentSummary;
}

/** An incident's highest-scoring event in brief (GET /api/v1/incidents). */
export interface IncidentSummary {
  operation: string;
  object_path?: string;
  object_size?: number;
  label?: string;
  matches: Record<string, { count: number; confidence: number }> | null;
  destination_kind?: string;
  destination_detail?: string;
  /** "personal" or "corporate" when the endpoint said; absent otherwise. */
  destination_account?: string;
  verdict: string;
  enforced: boolean;
  /** The enforcement channel let this operation go on a fail-open timeout,
   *  so the verdict is what policy would have done, not what stopped it.
   *  Absent on older events and on every in-time decision. */
  answered_by_timeout?: boolean;
}

/** An employee's "Report as false positive" on the message an event showed
 *  them. The comment is their own words, optional. */
export interface EmployeeReport {
  reported_at: string;
  comment?: string;
}

export interface IncidentNote {
  id: string;
  incident_id: string;
  author_id?: string;
  author_email: string;
  body: string;
  created_at: string;
}

/**
 * One masked match. Never the identifier itself. Under hash-only evidence
 * there is no mask at all: only the count and the hash of the content.
 */
export interface EvidenceItem {
  detector: string;
  redacted?: string;
  count: number;
  content_sha256?: string;
}

/** One status change of an incident (0451). */
export interface IncidentStatusChange {
  id: string;
  from_status: string;
  to_status: string;
  actor_id?: string;
  /** The person's address, a system actor ("SIEM (splunk)"), or "system". */
  actor: string;
  reason?: string;
  reopened?: boolean;
  created_at: string;
}

export interface IncidentStatusHistory {
  status: Incident["status"];
  reopen_count: number;
  /** Where the incident may move from here. */
  allowed: Incident["status"][];
  history: IncidentStatusChange[];
}

/** One event of a user action. */
export interface CorrelatedEvent {
  id: string;
  incident_id?: string;
  occurred_at: string;
  channel: string;
  operation: string;
  object_path?: string;
  verdict: string;
  severity?: string;
}

export interface CorrelatedEvents {
  correlation_id: string;
  events: CorrelatedEvent[];
  total: number;
  truncated: boolean;
  limit: number;
}

export interface EventRow {
  id: string;
  event_id: string;
  device_id: string;
  incident_id?: string;
  occurred_at: string;
  received_at: string;
  channel: string;
  operation: string;
  actor_user?: string;
  /** The sending mailbox the Outlook add-in claimed, which nothing verified.
   *  Never the event's user: shown as a claim (components/UnverifiedMailbox). */
  unverified_mailbox?: string;
  object_path?: string;
  label?: string;
  /** Where it went. `destination_kind` is the risk model's vocabulary --
   *  removable, external, personal, printer, share, internal -- and
   *  `destination_detail` is the hostname, serial or path that goes with it.
   *  The vendor and product ids are four lowercase hex digits and are present
   *  only for removable media; a device that reports no serial has them and
   *  nothing else. Use describeDestination() rather than assembling these. */
  destination_kind?: string;
  destination_detail?: string;
  destination_vid?: string;
  destination_pid?: string;
  matches: Record<string, { count: number; confidence: number }>;
  /** Exact-match hits: "these are our customers", not "this looks like customer
   *  data". Counts only; the matched values never leave the endpoint. */
  datasets?: { dataset: string; records: number; fields: number }[];
  /** Document-fingerprint hits: "this is one of our own known-sensitive
   *  documents", not "this looks like one". Counts and a similarity fraction
   *  only; the document itself never leaves the endpoint. */
  fingerprints?: {
    name: string;
    matched: number;
    total: number;
    similarity: number;
  }[];
  verdict: string;
  enforced: boolean;
  /** The enforcement channel let this operation go on a fail-open decision
   *  budget timeout: Enforced is false and the verdict is what policy would
   *  have done. Absent when the decision was answered in time. */
  answered_by_timeout?: boolean;
  /** Set when an image was over the read cap: "the file was not read". */
  detected_type?: string;
  /** What the file's bytes show it to be, whatever it is called (PRD 37). */
  true_type?: string;
  /** The file's name claims a different type from its content. */
  disguised?: boolean;
  /** A redact_content or sanitize_attachment action actually rewrote the
   *  content that left the endpoint -- not merely that the policy asked for
   *  it. A policy can pair either with block and still have nothing to
   *  redact (no detector match) or no macro part to strip, in which case
   *  these stay false even though verdict names the action. */
  redacted?: boolean;
  sanitized?: boolean;
  /** True only when a Windows print-path plugin confirmed the page watermark.
   *  Absent / false means the page was not stamped. */
  print_stamped?: boolean;
  /** A print job's pages times copies, as the print gate counted them;
   *  absent when it could not. print_virtual: the queue writes a file
   *  (print to PDF or XPS) instead of paper. */
  print_pages?: number;
  print_virtual?: boolean;
  /** The common envelope (PRD 50). correlation_id ties the events of one
   *  user action together; correlated_count is how many share it, this one
   *  included. All absent on events from agents older than the envelope,
   *  except provenance, which those hold as "observed". */
  correlation_id?: string;
  correlated_count?: number;
  severity?: string;
  source_component?: string;
  os?: string;
  os_version?: string;
  provenance?: "observed" | "inferred" | "admin_entered";
  agent_version?: string;
  schema?: number;
  /** A quarantine verdict moved the file into the device's encrypted vault
   *  under this id; quarantine_error says why it could not (still blocked). */
  quarantine_id?: string;
  quarantine_error?: string;
  /** An encrypt verdict left the file at this path (".dssenc"), or could not. */
  encrypted_as?: string;
  encrypt_error?: string;
  risk_score: number;
  /** The arithmetic behind risk_score. A score an analyst cannot interrogate is
   *  a score they learn to ignore. */
  risk_factors?: RiskFactor[];
  /** What the user wrote when a policy demanded a business reason. */
  justification?: string;
  /** They were asked for a reason and refused. A different fact from having
   *  no justification, and frequently the more interesting one. */
  justification_declined?: boolean;
  /** A remote approver granted this exact content on an earlier attempt --
   *  a different fact from justification: nobody at the keyboard argued for
   *  it, someone else with the authority to decide signed off. */
  approved?: boolean;
  /** `label` came from an operator's own sidecar label
   *  (`dssonectl label set`), not from a detector match or a dataset hit --
   *  the fact that answers "why is this Restricted" when the evidence
   *  panel below shows nothing that would explain it on its own. */
  user_applied?: boolean;
  /** actor_user is a pseudonym (lib/people.ts). */
  user_pseudonymous?: boolean;
  /** The employee reported this event as a false positive. */
  employee_fp_report?: EmployeeReport;
  /** The policy that decided the event, when one matched. */
  policy_id?: string;
  /** The device group the event's computer is in now (not necessarily when
   *  the event happened); absent when it is in none. */
  device_group_id?: string;
  /** The file's size in bytes as the endpoint reported it; absent when
   *  unknown (a prompt, a paste). */
  object_size?: number;
  /** "personal" or "corporate": the kind of account the destination was
   *  signed in with, when the endpoint could tell. */
  destination_account?: string;
  /** The version of policy_id that decided the event, when reported. */
  policy_version?: number;
}

/** An offline exception code just issued (POST /devices/{id}/exception-code). */
export interface OfflineExceptionCode {
  code: string;
  grant_id: string;
  policy_id: string;
  policy_name: string;
  duration: string;
  expires_at: string;
}

export interface ApprovalRequest {
  id: string;
  device_id: string;
  dedupe_key: string;
  channel: string;
  actor_user?: string;
  message: string;
  // "approval" for an approve verdict's request, "exception" for a person
  // asking for an exception to the policy that stopped them (lib/exceptions.ts).
  // Absent from an older server, which only had approvals.
  kind?: "approval" | "exception";
  // An exception request's own: the person's reason, the time box asked for
  // ("1h", "1d", "1w"), and the policy it is about (its current name, when it
  // still exists).
  reason?: string;
  duration?: string;
  policy_id?: string;
  policy_name?: string;
  // The host the stopped operation was going to, which an approver may
  // narrow the exception to, and the time box actually granted (never
  // longer than duration).
  destination?: string;
  granted_duration?: string;
  requested_at: string;
  /** "withdrawn": the person who asked took it back (My activity). */
  status: "pending" | "approved" | "denied" | "expired" | "withdrawn";
  decided_at?: string;
  decided_by?: string;
  // Resolved from decided_by the same way Device.RetiredByEmail and
  // Incident's own AssignedEmail/ResolvedEmail already are -- only present
  // on GET /api/v1/approvals/decided; the pending queue's own decided_by is
  // always absent, so there is nothing to resolve there.
  decided_by_email?: string;
  note?: string;
  /** actor_user is a pseudonym (lib/people.ts). */
  user_pseudonymous?: boolean;
  /** The per-workspace record number, shown as REQ-0412 (lib/api-p2.ts). */
  number?: number;
  /** Notes the person who asked added afterwards, oldest first. */
  details?: { id: string; body: string; created_at: string }[];
}

export interface RiskFactor {
  name: string;
  points: number;
  reason: string;
}

export interface Device {
  ID: string;
  TenantID: string;
  /** The group its enrolment token put it in; null for tenant-wide. */
  DeviceGroupID?: string | null;
  MachineID: string;
  Hostname: string;
  OS: string;
  OSVersion: string;
  AgentVersion: string;
  Mode: string;
  BundleVersion: number;
  RolloutRing: number;
  RingPinned: boolean;
  EnrolledAt: string;
  LastSeenAt: string | null;
  /**
   * Whether the browser extension was reporting at the last heartbeat.
   *
   * False on a device that has never said otherwise. The web channel is the one
   * a user can switch off, so this is the difference between "we have browser
   * coverage" as a claim and as something the console can contradict.
   */
  ExtensionOK: boolean;

  /**
   * Set when the machine has been taken out of service: certificates revoked,
   * machine id blocked from enrolling. Kept in the list rather than hidden — a
   * retired device and a device that was never enrolled look identical
   * otherwise, and "did we retire that laptop?" is asked under pressure.
   */
  RetiredAt?: string | null;
  RetirementReason?: string;
  RetiredBy?: string | null;
  /** Resolved from RetiredBy server-side. Empty when RetiredBy is unset. */
  RetiredByEmail?: string;
  /** The uninstall tombstone: when the agent reported it was removed with the
   *  uninstall code. Null for a device still in the fleet. Cleared by a later
   *  heartbeat or a re-enrolment. */
  /** Its place in the tenant structure (PRD 15), null when unassigned. */
  BusinessUnitID?: string | null;
  DepartmentID?: string | null;
  LocationID?: string | null;
  UninstalledAt?: string | null;

  /**
   * Whether the endpoint reported its kernel enforcement shim attached.
   *
   * Only meaningful beside Mode. A monitor-mode agent has no driver and
   * correctly reports false; a device in enforce mode reporting false is one the
   * console would otherwise show as enforcing while it blocks nothing.
   */
  ShimHealthy: boolean;

  /**
   * The detector content pack this endpoint reported running, 0 for the
   * built-in set, and whether it refused one it was handed. Two fields because
   * "no pack was sent" and "the pack would not verify" give the same version
   * and are not the same event.
   */
  ContentVersion: number;
  ContentRejected: boolean;

  /**
   * The spool: undelivered events held on the endpoint's disk, and events it
   * has already thrown away because the spool was full.
   *
   * `SpoolDepth` and `SpoolBytes` are a snapshot and describe a risk — an
   * endpoint that cannot reach the control plane accumulates, and past the cap
   * it starts discarding. `EventsDropped` is not a risk, it is an outcome: that
   * many events are gone and no retry brings them back. It is a running total
   * per device, so it never falls.
   *
   * Critical verdicts are never discarded, so a non-zero count means telemetry
   * went missing rather than enforcement records — the "who copied what" history
   * has a hole in it, not the record of what was blocked.
   */
  SpoolDepth: number;
  SpoolBytes: number;
  EventsDropped: number;

  /** True when this endpoint is not verifying the control plane's certificate.
   *  Its events go to whoever answers, and whoever answers can disable its
   *  enforcement while this console goes on showing it as enforcing. Policy is
   *  unaffected: bundles are verified against the key pinned at enrollment. */
  InsecureTransport: boolean;

  /** True when the agent was installed for one user without administrator
   *  rights (`install -user`): it runs only while that user is signed in, sees
   *  only their files, and they can stop it. */
  UserMode: boolean;
}

export interface EnrollmentToken {
  id: string;
  label: string;
  max_uses: number;
  uses: number;
  expires_at: string;
  revoked_at?: string;
  usable: boolean;
  device_group_id?: string;
  device_group_ids?: string[];
  site?: string;
}

export interface CreatedToken {
  id: string;
  token: string;
  label: string;
  max_uses: number;
  expires_at: string;
  device_group_id?: string;
  device_group_ids?: string[];
  site?: string;
  /** Where endpoints should be pointed. Absent when the deployment has not set
   *  `-agent-url`; the console then shows a placeholder and says why, rather
   *  than printing a command built from a guess. */
  agent_url?: string;
  /** The address and the token as one string: `install -token <code>` is the
   *  whole command. Present only when `agent_url` is, and as secret as the
   *  token it contains. */
  enrolment_code?: string;
  /** The origin that serves the agent installer scripts. Present only when this
   *  deployment hosts the agent, and only beside `enrolment_code`: it is what
   *  lets the console show one line that downloads, verifies and enrols. */
  installer_url?: string;
  /** The browser extension's update manifest on that origin, when it serves
   *  the extension: the MSI's EXTENSION_UPDATE_URL. */
  extension_update_url?: string;
}

/** Which tenant this session belongs to, and what edition it runs. */
export interface Tenant {
  id: string;
  slug: string;
  name: string;
  edition: string;
}

/** One of this tenant's human console accounts. */
export interface User {
  id: string;
  email: string;
  display_name?: string;
  role: string;
  may_view_evidence: boolean;
  disabled: boolean;
  /** PRD 45: a partner user, signed in through its partner. */
  partner?: boolean;
}

/** A machine identity for a script or integration -- never a human, never
 *  signed in by session, OIDC, or email code. See
 *  docs/features/10-identity-access-administration.md. */
export interface ServiceAccount {
  id: string;
  email: string;
  display_name: string;
  role: string;
  disabled: boolean;
}

export interface ServiceAccountToken {
  id: string;
  label: string;
  expires_at: string;
  revoked_at?: string;
  last_used_at?: string;
  usable: boolean;
}

export interface CreatedServiceAccountToken {
  id: string;
  /** Returned here and never again -- the same rule CreatedToken follows. */
  token: string;
  label: string;
  expires_at: string;
}

/* --- SCIM Groups (RFC 7643 §4.2) + this product's extension --------------
 * The extension (`urn:dssone:params:scim:schemas:extension:2.0:Group`) is
 * how an identity provider maps a group to a role. It rides in the same body
 * as the standard fields, under the extension's schema id. */

export const SCIM_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
export const SCIM_GROUP_EXT =
  "urn:dssone:params:scim:schemas:extension:2.0:Group";

/** `role` may be one of these; owner is granted in the console only. */
export type ScimRole = "admin" | "analyst" | "auditor";

export interface ScimGroupExt {
  /** The group's built-in role; "" clears the mapping. owner is refused. */
  role?: ScimRole | "" | null;
  /** A custom role from /api/v1/rbac/roles; "" clears it. */
  rbacRole?: string | null;
  /** Read-only: an Admin mapping the push asked for that waits for a
   *  second person, and its change request. */
  pendingRole?: string;
  pendingApprovalId?: string;
}

/** The note a create or update shows when its Admin mapping was held. */
export function scimGroupHeldNote(
  g: ScimGroup | undefined,
): string | undefined {
  const pending = g?.[SCIM_GROUP_EXT]?.pendingRole;
  if (!pending) return undefined;
  const role = pending.charAt(0).toUpperCase() + pending.slice(1);
  return `The ${role} mapping waits for another member of this workspace to approve it in Change approvals; until then the group keeps its current mapping.`;
}

export interface ScimGroup {
  id: string;
  displayName: string;
  externalId?: string | null;
  /** Member user ids; the $ref the server adds is only for the IdP. */
  members?: { value: string }[];
  [SCIM_GROUP_EXT]?: ScimGroupExt;
  meta?: { resourceType: string; created: string; location: string };
}

export interface ScimGroupList {
  /** RFC 7643's list response key; the server writes "Resources", not the
   * JSON-style lowercase, and the page reads it back. */
  Resources?: ScimGroup[];
  totalResults?: number;
}

/** What the console sends for create or a whole-group replace; the method
 *  below turns it into the RFC 7643 body, including the extension under its
 *  schema id. A `role`/`rbacRole` of "" clears the mapping (the server maps
 *  "" to nil); leaving the field out keeps the server's value. */
export interface ScimGroupInput {
  displayName: string;
  externalId?: string;
  /** User ids from /api/v1/users; the server answers 400 when one is not a
   *  current member of this workspace. */
  memberIds?: string[];
  role?: ScimRole | "" | null;
  rbacRole?: string | null;
}

/** The RFC 7643 body of one group, extension included. */
function scimGroupBody(input: ScimGroupInput): Record<string, unknown> {
  const body: Record<string, unknown> = {
    schemas: [SCIM_GROUP_SCHEMA, SCIM_GROUP_EXT],
    displayName: input.displayName,
  };
  if (input.externalId !== undefined) body.externalId = input.externalId;
  if (input.memberIds !== undefined)
    body.members = input.memberIds.map((value) => ({ value }));
  const ext: ScimGroupExt = {};
  if (input.role !== undefined) ext.role = input.role;
  if (input.rbacRole !== undefined) ext.rbacRole = input.rbacRole;
  if (ext.role !== undefined || ext.rbacRole !== undefined)
    body[SCIM_GROUP_EXT] = ext;
  return body;
}

/** One entry of a PATCH's Operations list. `path` empty means the value is
 *  an attribute object. */
export interface ScimPatchOp {
  op: "add" | "remove" | "replace";
  path?: string;
  value?: unknown;
}

/* --- RBAC: tenant-defined roles (internal/server/rbac) ------------------- */

export interface RbacPermission {
  name: string;
  description: string;
  /** The catalogue's display grouping: "patch", "identity", … */
  group: string;
}

export interface RbacPermissions {
  permissions: RbacPermission[];
  /** built_in: what each of the four built-in roles holds, verbatim from
   * the server, so the page never has to mirror a matrix in Go. */
  built_in: Record<string, string[]>;
}

/** A custom-role change waiting for a second person (M-5): a role given to
 *  a member (user_id) or admin-level permissions added to a role (role_name). */
export interface RbacPendingGrant {
  approval_id: string;
  route: "rbac.user_roles" | "rbac.role_update";
  user_id?: string;
  role_name?: string;
  /** The roles a held assignment adds, when the request recorded them. */
  roles?: string[];
  expires_at: string;
}

export interface RbacRole {
  name: string;
  description: string;
  permissions: string[];
  created_at: string;
  updated_at: string;
  /** Members holding it directly; on the list only. */
  holders?: number;
}

export interface RbacRoleInput {
  name?: string;
  description: string;
  permissions: string[];
}

/** GET/PUT /api/v1/rbac/users/{id}/roles: one member's whole picture. */
export interface RbacUserRoles {
  user_id: string;
  built_in: string;
  /** Custom roles assigned directly to this member. */
  roles: string[];
  /** Custom roles that reach this member through a SCIM group. */
  group_roles: string[];
  /** Built-in role + custom roles (+ an active elevation, when present). */
  effective: string[];
}

/* --- Two-person change approval (Stage 5 FEAT-004) ------------------------ */

export type ChangeAction =
  | "enforcement.disable"
  | "retention.change"
  | "billing.change"
  | "bundle.publish"
  | "agent.secrets.rotate"
  | "patch.expedite"
  /**
   * Queued while the owner's two-person break-glass rule is on
   * (sign-in settings, 0131): the elevation takes effect only when a
   * different, step-up-proven owner or admin approves it.
   */
  | "breakglass.activate"
  /** gaps-p8 (GC6): making someone an Owner or Admin. */
  | "role.grant_admin"
  /** gaps-p8 (GC6): saving or removing a SIEM, ticketing or playbook. */
  | "integration.change"
  /** PRD 1.4: lowering a file's label by hand. */
  | "label.downgrade";

export type ChangeApprovalMode = "direct" | "two_person";

export type ChangeApprovalStatus =
  | "pending"
  | "approved"
  | "denied"
  | "expired"
  | "cancelled"
  | "approved_apply_failed";

export interface ChangeApproval {
  id: string;
  action: ChangeAction;
  /** The parameters of the change, exactly as the request sent them. */
  params: unknown;
  reason: string;
  requested_by: string;
  requested_by_email: string;
  requested_at: string;
  expires_at: string;
  status: ChangeApprovalStatus;
  decided_by_email?: string;
  decided_at?: string;
  decision_note?: string;
  /** For a pending request: whether the caller may approve it, and if not,
   *  why (the server's own rules: not your own request, not a change that
   *  would elevate you, an Owner grant's authority still holding, ...). */
  may_approve?: boolean;
  why_not_approve?: string;
  /** For a pending request: whose authority it applies with once approved.
   *  "requester" for an Owner/Admin grant asked for in the console (the
   *  approver is the second person), "approver" for anything else. */
  applies_with?: "requester" | "approver";
}

/* --- Break-glass elevation grants (Stage 5 FEAT-004) ---------------------- */

export interface BreakGlassGrant {
  id: string;
  user_id: string;
  user_email: string;
  reason: string;
  requested_at: string;
  expires_at: string;
  /** Set once the grant ended (expiry sweep or revocation). */
  revoked_at?: string;
  revoked_by?: string;
  /** "expired" when the sweep ended it, "" while live. */
  end_reason?: string;
  client_ip?: string;
}

/**
 * The answer when the owner's two-person break-glass rule is on: nothing was
 * elevated. The request is a pending change approval
 * ("breakglass.activate"), and it takes effect only when a different,
 * step-up-proven owner or admin approves it in Change approvals.
 */
export interface QueuedBreakGlass {
  queued: true;
  change_approval: Pick<
    ChangeApproval,
    "id" | "status" | "expires_at" | "requested_by_email"
  >;
}

export interface BundleSummary {
  id: string;
  version: number;
  device_group_id?: string;
  policy_count: number;
  compiled_at: string;
  /** The publisher's reason. Absent on bundles published without one. */
  note?: string;
  /** The version whose content this bundle republished (restore/rollback). */
  restored_from?: number;
  /** Email of who published it; absent for a deleted user or an API key. */
  published_by?: string;
}

/** What kind of thing a publish changes. */
export type BundleChangeKind =
  | "policy"
  | "detector"
  | "fingerprint"
  | "dataset"
  | "label"
  | "destination_group"
  /** A built-in detector switched off: "added" when it goes off, "removed"
   *  when it comes back on (bundle/manifest.go KindDetectorOff). */
  | "detector_off";

/**
 * One difference between two bundles (or between the live bundle and what a
 * publish would ship), from internal/server/bundle/manifest.go Change.
 * A policy entering a bundle is "added" or "enabled" (it existed and was
 * turned back on); one leaving is "disabled" or "deleted". A comparison of
 * two published versions says only added/changed/removed.
 */
export interface BundleChange {
  kind: BundleChangeKind;
  id: string;
  name: string;
  change: "added" | "enabled" | "changed" | "disabled" | "deleted" | "removed";
  from_version?: number;
  to_version?: number;
  /** The compiled rule before and after, for a policy. */
  before?: unknown;
  after?: unknown;
  summary?: string;
}

/** A rollout still moving in a scope; a publish there supersedes it. */
export interface RollingInfo {
  rollout_id: string;
  version: number;
  ring: number;
  ring_name: string;
}

/** One distribution scope: all devices, or a device group with its own bundle. */
export interface BundleScope {
  device_group_id?: string;
  name: string;
  live?: BundleSummary;
  /** A group with no bundle of its own: its devices run the tenant-wide one. */
  inherited?: boolean;
  contents_recorded: boolean;
  /** Null when the live bundle's contents could not be read. */
  pending: number | null;
  rolling?: RollingInfo;
}

/** live | changed | unpublished | disabled_pending | disabled | unknown */
export type PolicyLiveState =
  | "live"
  | "changed"
  | "unpublished"
  | "disabled_pending"
  | "disabled"
  | "unknown";

export interface PolicyLiveStatus {
  state: PolicyLiveState;
  live_version?: number;
  /** The policy version the live bundle carries. */
  in_bundle?: number;
}

/** GET /api/v1/bundles/pending */
export interface BundlePending {
  scope: BundleScope;
  scopes: BundleScope[];
  changes: BundleChange[];
  policy_count: number;
  classifier_count: number;
  policies: Record<string, PolicyLiveStatus>;
  can_publish: boolean;
  /** Device groups with a bundle of their own. Their devices run that
   *  bundle, never the tenant-wide one, so a tenant-wide publish does not
   *  reach them. */
  own_bundle_groups: OwnBundleGroup[];
}

export interface OwnBundleGroup {
  device_group_id: string;
  name: string;
  /** The newest version published to this group alone. */
  version: number;
}

/** GET /api/v1/bundles/compare */
export interface BundleComparison {
  from: BundleSummary;
  to: BundleSummary;
  contents_recorded: boolean;
  changes: BundleChange[];
}

/** Scopes an enrollment token, and a bundle publish, to less than the whole
 *  fleet. Membership is decided once, at enrollment: whichever token a
 *  device enrolls with names the group it lands in. */
export interface GroupCondition {
  field: string;
  op: string;
  value: string;
}
export interface GroupRule {
  match: "all" | "any";
  conditions: GroupCondition[];
}
export interface GroupPreview {
  matching: number;
  pinned: number;
  sample: string[];
}
export interface DeviceGroup {
  ID: string;
  TenantID: string;
  Name: string;
  CreatedAt: string;
  /** static, or dynamic (0571): members chosen by the rule. */
  kind?: "static" | "dynamic";
  rule?: GroupRule;
  priority?: number;
  evaluated_at?: string;
  member_count?: number;
  /** The newest bundle published to this group alone. Set, a tenant-wide
   *  publish does not reach the group; absent, it runs the tenant-wide one. */
  own_bundle_version?: number;
}

/** Rings, in the order a bundle travels through them. */
export const RING_INTERNAL = 0;
export const RING_GENERAL = 4;

export interface RingSummary {
  ring: number;
  name: string;
  devices: number;
  pinned: number;
}

export interface RingHealth {
  ring: number;
  devices: number;
  reporting: number;
  on_version: number;
  total_crashes: number;
  crashed_devices: number;
  verdict_timeouts: number;
  max_rss_bytes: number;
  avg_cpu_percent: number;
  /** Devices on this version set to enforce, and how many of those report
   *  their enforcement hook (the kernel shim) attached. */
  enforcing?: number;
  blocking?: number;
  /** Devices on this bundle that reported recently: the count the reporting
   *  floor (2) is judged on. */
  reporting_on_version?: number;
}

export interface RolloutRow {
  id: string;
  bundle_id: string;
  bundle_version: number;
  ring: number;
  ring_name: string;
  /** "stopped": closed as superseded by a newer publish, but no newer
   *  bundle has reached its ring yet, so the rings it reached still run it.
   *  "superseded" only once one has. "paused": a person paused it; it does
   *  not widen, its soak clock is stopped, and Resume continues it from the
   *  same ring (a halt, by contrast, is one-way). */
  status:
    | "rolling"
    | "paused"
    | "complete"
    | "halted"
    | "rolled_back"
    | "superseded"
    | "stopped";
  /** The bundle's scope; absent for the tenant-wide bundle. */
  device_group_id?: string;
  /** The version a Roll back would restore, when there is one. */
  rollback_to?: number;
  halt_reason?: string;
  started_at: string;
  ring_entered_at: string;
  completed_at?: string;
  auto_promote: boolean;
  /** How the rollout was asked to move; absent from servers before speeds. */
  speed?: PublishSpeed;
  /** Seconds each ring soaks; absent means the default half hour. */
  soak_seconds?: number;
  /** Set while the impact gate is holding the rollout for a person. */
  held_at?: string;
  held_reason?: string;
  /** Set while a person has it paused: since when, and why. */
  paused_at?: string;
  pause_reason?: string;
  /** Paused time already spent in the current ring, which its soak does not
   *  count. */
  paused_seconds?: number;
}

/** One measure the policy-impact gate compares with earlier versions. */
export interface ImpactMetric {
  name: string;
  count: number;
  baseline_count: number;
  /** Per device-hour. */
  rate: number;
  baseline_rate: number;
  floor: number;
  tripped: boolean;
}

export interface RolloutImpact {
  checked: boolean;
  skipped?: string;
  hours: number;
  baseline_hours: number;
  metrics?: ImpactMetric[];
}

export interface RolloutAssessment {
  ring: number;
  health: RingHealth;
  promote: boolean;
  reason: string;
  soaked: boolean;
  /** Health passed but the impact gate did not: waiting for a person. */
  hold?: boolean;
  /** A cautious rollout that passed every gate and waits to be widened. */
  awaiting_approval?: boolean;
  /** Soaked, but fewer devices in the ring reported on the bundle than its
   *  reporting floor: it does not widen on its own, and waits for a manual
   *  promote. */
  awaiting_devices?: boolean;
  /** The ring's reporting floor: 2 for the pilot ring; for a later ring 2,
   *  or every device when it has fewer. */
  reporting_needed?: number;
  /** A ring after the pilot with no devices: passed without a soak. */
  skipped?: boolean;
  /** Ready, but the promotion window is closed or a freeze is on. */
  outside_window?: boolean;
  frozen?: boolean;
  window_opens_at?: string;
  soak_ends_at?: string;
  /** The current ring's soak still to serve, in seconds; frozen while the
   *  rollout is paused. Absent from servers before pause and resume. */
  soak_remaining_seconds?: number;
  /** A person paused the rollout: it does not widen, hold or halt on its
   *  own until it is resumed. */
  paused?: boolean;
  impact?: RolloutImpact;
}

export type RollingRollout = RolloutRow & { assessment?: RolloutAssessment };

/** What a promote through every remaining ring did: where the rollout now
 *  stands, the rings it passed, and why it stopped early if it did. */
export interface RingWalk {
  from_ring: number;
  ring: number;
  ring_name: string;
  steps: {
    from_ring: number;
    to_ring: number;
    from_ring_name: string;
    to_ring_name: string;
  }[];
  stopped: boolean;
  stop_reason?: string;
  frozen?: boolean;
}

/** When rollouts may widen on their own. Days is a mask, Monday = bit 0. */
export interface RolloutWindow {
  enabled: boolean;
  start_minute: number;
  end_minute: number;
  days: number;
  timezone: string;
  freeze_until?: string;
  freeze_reason?: string;
  updated_at?: string;
  /** Read-only: whether automatic promotion may happen right now. */
  open_now?: boolean;
  reason?: string;
  opens_at?: string;
}

export interface EnforcementState {
  disabled: boolean;
  disabled_at?: string;
  reason?: string;
}

export interface RolloutStatus {
  active?: RolloutRow;
  assessment?: RolloutAssessment;
  /** Every rollout still moving, newest first, one per scope at most. */
  rolling?: RollingRollout[];
  rings: RingSummary[];
  recent: RolloutRow[] | null;
  enforcement: EnforcementState;
  /** The caller holds rollout.manage (promote and halt). Absent from a
   *  server that predates it. */
  can_promote?: boolean;
}

export interface InventoryRow {
  label: string;
  files: number;
  devices: number;
  total_bytes: number;
  /** Files holding the tenant's own records, not merely something shaped like
   *  them. The column a security officer reads first. */
  exact_matches: number;
}

export interface FindingRow {
  id: string;
  device_id: string;
  hostname?: string;
  path: string;
  size_bytes: number;
  modified_at?: string;
  label: string;
  matches: Record<string, number>;
  datasets: { dataset: string; records: number; fields: number }[];
  /** Document-fingerprint hits: the at-rest counterpart of Event.fingerprints
   *  -- "this is one of our own known-sensitive documents", not "this looks
   *  like one". Counts and a similarity fraction only. */
  fingerprints?: {
    name: string;
    matched: number;
    total: number;
    similarity: number;
  }[];
  truncated: boolean;
  first_seen: string;
  last_seen: string;
  /** label came from an operator's own sidecar label (`dssonectl label set`),
   *  not from a detector match or a dataset hit. */
  user_applied?: boolean;
}

export interface SoftwareRow {
  id: string;
  device_id: string;
  hostname?: string;
  name: string;
  version?: string;
  publisher?: string;
  first_seen: string;
  last_seen: string;
}

export interface DatasetSummary {
  id: string;
  name: string;
  fields: string[];
  records: number;
  size_bytes: number;
  /** Matches need values from one customer's row, not any two values. */
  linked: boolean;
  created_at: string;
  updated_at: string;
}

export interface FingerprintSummary {
  id: string;
  name: string;
  shingles: number;
  size_bytes: number;
  created_at: string;
  updated_at: string;
}

/** A tenant's own classification level, beyond the four built-in ones
 *  (PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED, HIGHLY_RESTRICTED). Only `rank` is meaningful
 *  to the policy evaluator and the label-floor raise-never-lower rule. */
/** An organisation's own detector, from GET /api/v1/detectors/custom. */
export interface CustomDetector {
  /** What policies name: "custom_<slug>". */
  id: string;
  slug: string;
  name: string;
  keywords: string[];
  pattern: string;
  context: string[];
  require_context: boolean;
  label: "" | "CONFIDENTIAL" | "RESTRICTED";
  created_at: string;
  updated_at: string;
  /**
   * Present when live devices reported, in their last heartbeat, that they
   * could not run this detector (usually an agent too old for it). The
   * reason is the most recent reporter's own error.
   */
  rejected?: { devices: number; reason: string; reported_at: string };
}

/**
 * Which content features this deployment ships to devices, read off the same
 * server fields that gate publishing, uploads and the bundle builder.
 */
export interface ContentFeatures {
  key_encryption_key: boolean;
  custom_detectors: boolean;
  datasets: boolean;
  fingerprints: boolean;
}

export interface CustomDetectorInput {
  slug: string;
  name: string;
  keywords: string[];
  pattern: string;
  context: string[];
  require_context: boolean;
  label: string;
  /** A new detector only: a slug in use is refused (409
   *  custom_detector_exists), never replaced. */
  create?: boolean;
  /** The updated_at of the detector opened with Edit: a save after someone
   *  else's is refused (409 custom_detector_stale). */
  expected_updated_at?: string;
}

export interface TenantLabel {
  id: string;
  name: string;
  rank: number;
  created_at: string;
}

/** What an upload produced. Counts, never content. */
export type SIEMKind =
  | "syslog_tcp"
  | "syslog_tls"
  | "webhook"
  | "splunk_hec"
  | "logscale_hec"
  | "sentinel"
  | "elastic"
  | "qradar"
  | "wazuh";

/**
 * A SIEM forwarding destination.
 *
 * Note what is absent: the webhook signing key. The server tags it `json:"-"`,
 * so there is no shape of response that carries it and nothing here to render.
 */
export interface SIEMDestination {
  id: string;
  name: string;
  kind: SIEMKind;
  url: string;
  min_risk: number;
  enabled: boolean;
  /** Non-secret settings a kind needs beyond its URL (Sentinel's directory,
   *  application, rule and stream names). */
  config?: Record<string, string>;
  sent_total: number;
  last_ok_at?: string;
  last_error?: string;
  last_error_at?: string;
  created_at: string;
}

export interface SIEMDestinationInput {
  name: string;
  kind: SIEMKind;
  url: string;
  secret?: string;
  min_risk?: number;
  enabled?: boolean;
  /** QRadar's `tls` is a boolean; every other setting is a string. */
  config?: Record<string, string | boolean>;
}

/**
 * A ticketing webhook destination — a generic signed webhook, not a
 * vendor-specific Jira or ServiceNow client. Same absent-secret shape as
 * SIEMDestination and for the same reason.
 */
export interface TicketingDestination {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  auto_file_ticket: boolean;
  tickets_created: number;
  last_ok_at?: string;
  last_error?: string;
  last_error_at?: string;
  created_at: string;
  /** webhook, or a native client that returns the record's key. */
  kind?: TicketingKind;
  config?: Record<string, string>;
  /** Open a record when an incident opens, at or above both floors. */
  auto_create?: boolean;
  min_severity?: string;
  min_risk?: number;
  /** What a record resolved on the far side does here. */
  on_external_resolve?: "annotate" | "resolve";
  resolve_as?: string;
  last_sync_at?: string;
  last_sync_error?: string;
  /** Close the ticket there when its incident is resolved here (gaps-p9). */
  close_on_resolve?: boolean;
  /** Real names on this destination's tickets despite pseudonyms (gaps-p9). */
  include_real_name?: boolean;
}

export type TicketingKind =
  | "webhook"
  | "servicenow"
  | "jira_cloud"
  | "jira_dc"
  | "freshservice"
  | "zendesk";

/** A ServiceNow or Jira record made for an incident. */
export interface IncidentTicket {
  id: string;
  incident_id: string;
  destination: string;
  kind: TicketingKind;
  external_key?: string;
  external_url?: string;
  state: "pending" | "open" | "failed" | "resolved";
  external_status?: string;
  last_error?: string;
  source: "analyst" | "auto" | "playbook" | "escalation";
  created_at: string;
}

export interface TicketingDestinationInput {
  name: string;
  url: string;
  secret?: string;
  enabled?: boolean;
  auto_file_ticket?: boolean;
  kind?: TicketingKind;
  /** Freshservice's and Zendesk's `group_id` is a number. */
  config?: Record<string, string | number>;
  auto_create?: boolean;
  min_severity?: string;
  min_risk?: number;
  on_external_resolve?: "annotate" | "resolve";
  resolve_as?: string;
}

export interface DatasetUpload {
  name: string;
  fields: string[];
  rows: number;
  indexed: number;
  size_bytes: number;
  skipped: number;
  linked: boolean;
}

/** What a fingerprint upload produced. A count, never the document. */
export interface FingerprintUpload {
  name: string;
  shingles: number;
  size_bytes: number;
  /** The format the text was read from (docx, pdf, ...); absent for text. */
  kind?: string;
  truncated?: boolean;
}

/**
 * A member as the Members page sees it: a User plus when the account was
 * removed, when it was last active, and how this tenant signs in. The
 * extra fields are what GET /api/v1/users gained for that page -- see
 * internal/server/api/users.go.
 */
export interface Member extends User {
  /** Set for an account taken out of the workspace; only present with
   *  ?include_removed=1. The row is kept for the audit log's sake. */
  removed_at?: string;
  /** Newest sessions.last_seen_at for the account; absent if never signed in. */
  last_seen_at?: string;
  /** "sso" when the tenant has an identity provider, "email_code" otherwise. */
  auth?: "sso" | "email_code" | "partner";
  /** An Owner or Admin grant waiting for a second person (M1): asked for on
   *  this page, or filed when SSO, SAML or SCIM would have made them one. */
  pending_role?: PendingRole;
}

/** A role grant waiting in Change approvals (internal/server/api/admin_grants.go). */
export interface PendingRole {
  approval_id: string;
  /** "owner" or "admin"; absent on a request stored before it was recorded. */
  role?: string;
  /** "oidc", "saml" or "scim"; absent when asked for on the Members page. */
  via?: string;
  expires_at: string;
}

/** An open invitation -- see internal/server/api/invitations.go. */
export interface Invitation {
  id: string;
  email: string;
  role: string;
  invited_by: string;
  invited_by_email?: string;
  created_at: string;
  expires_at: string;
  /** Past expires_at; still open, so it can be resent. */
  expired: boolean;
}

/** An Owner or Admin invitation held for a second person's approval. */
export interface PendingInvitation {
  approval_id: string;
  /** Empty for a request filed before the addresses were recorded. */
  emails: string[];
  role?: string;
  expires_at: string;
}

export interface InvitationsCreated {
  invitations: Invitation[];
  /** Addresses that already have an account and were not invited. */
  skipped: string[];
  mail: "sent" | "not configured";
}

export interface PublishResult {
  bundle_id: string;
  version: number;
  policy_count: number;
  compiled_at: string;
  size_bytes: number;
  note?: string;
  restored_from?: number;
  /** The version whose rollout this publish closed early. */
  superseded?: number;
  speed?: PublishSpeed;
}

/** standard: half an hour per ring, widened automatically while the gates
 *  pass. cautious: the same gates, and a person widens every ring.
 *  emergency: no soak and no impact gate; needs a second person. */
export type PublishSpeed = "standard" | "cautious" | "emergency";

/** A publish that is waiting for a second person (202). */
export interface PendingPublish {
  approval_id: string;
  status: "pending";
  action: "bundle.publish";
  expires_at: string;
  /** Absent for a restore waiting for approval. */
  speed?: PublishSpeed;
  message: string;
}

export type PublishOutcome = PublishResult | PendingPublish;

export const isPendingPublish = (r: PublishOutcome): r is PendingPublish =>
  "approval_id" in r;

/** One entry of the Classifiers library (GET /api/v1/classifiers). */
export interface ClassifierEntry {
  kind: "detector" | "custom_detector" | "fingerprint" | "dataset" | "label";
  /** What a policy names. */
  id: string;
  name: string;
  summary?: string;
  built_in?: boolean;
  status: "live" | "changed" | "unpublished" | "not_shipped" | "built_in";
  used_by: { id: string; name: string; enabled: boolean }[];
  /** A built-in detector only: false when the workspace switched it off
   *  (gaps-p6, PUT /api/v1/classifiers/:id). */
  enabled?: boolean;
}

/** Policies as code: GET /policies/export, POST /policies/import. */
export interface PoliciesDocument {
  kind: string;
  exported_at?: string;
  policies: unknown[];
}

export interface PoliciesPlanChange {
  name: string;
  action: "create" | "update" | "unchanged" | "delete";
  fields?: string[];
  error?: string;
}

export interface PoliciesPlan {
  valid: boolean;
  base: string;
  changes: PoliciesPlanChange[] | null;
  summary: Record<string, number>;
  applied?: boolean;
}

/** How far a policy has got from trial to enforcement. */
export type PolicyStage = "simulate" | "notify" | "enforce";

/** What a policy has done on devices since it reached its stage. */
export interface PolicyEvidence {
  policy_id: string;
  stage: PolicyStage;
  changed_at?: string;
  /** When the first bundle after the change was published; absent until then. */
  live_since?: string;
  matched: number;
  devices: number;
  users: number;
  overrides: number;
  declined: number;
  incidents: number;
  last_matched?: string;
}

/** GET /api/v1/signup/availability: whether a workspace address is free,
 *  and one that is when it is not. */
export interface SignupAvailability {
  slug: string;
  available: boolean;
  suggestion?: string;
}

export interface SignupInput {
  name: string;
  email: string;
  org_name: string;
  slug: string;
  region: "ap-south-1" | "eu-central-1" | "us-west-2";
  plan: "starter" | "team" | "enterprise";
  billing_cycle: "monthly" | "yearly";
}

/** POST /api/v1/signup: a sign-up in flight, waiting on its emailed code. */
export interface SignupStarted {
  signup_id: string;
  slug: string;
  expires_at: string;
}

/** One row of the first-run checklist. `done` is derived by the server from
 *  what the tenant has actually done; `detail` is the one-line fact behind
 *  it, shown as-is. Optional steps (enforcement, integrations) are reported
 *  but never hold `complete` back -- monitor mode is the right default. */
export interface OnboardingStep {
  id:
    | "install_agent"
    | "publish_bundle"
    | "first_event"
    | "enforcement_mode"
    | "invite_team"
    | "siem_or_ticketing"
    // gaps-p3: the welcome page's domain and alerts rows.
    | "verify_domain"
    | "alerts_routed";
  done: boolean;
  detail: string;
  optional?: boolean;
}

export interface OnboardingState {
  complete: boolean;
  /** This user's own "not now", never the tenant's. */
  dismissed: boolean;
  dismissed_at?: string;
  mode: "monitor" | "enforce";
  steps: OnboardingStep[];
}

/** The ranges GET /api/v1/usage accepts; anything else is a 400. */
export type UsageDays = 7 | 30 | 90;

export interface UsageDay {
  /** YYYY-MM-DD, UTC. */
  day: string;
  total: number;
  /** block + quarantine verdicts, enforced or not -- the dashboard's rule. */
  would_block: number;
}

/**
 * One row of the quota table. `limit` is null where this server enforces no
 * such limit, and `real` says the same thing the other way round; `peak` is
 * null where nothing records a high-water mark. The page shows a null limit
 * as "no cap", never as a number.
 */
export interface UsageQuota {
  id: string;
  name: string;
  limit: number | null;
  real: boolean;
  peak: number | null;
  unit: string;
  state: "ok" | "near" | "over";
  note?: string;
}

/**
 * What the workspace consumes, from GET /api/v1/usage.
 *
 * Every limit is the server's own constant; every count is a read of the
 * tables the other pages already show one row at a time.
 */
export interface UsageReport {
  days: UsageDays;
  since: string;
  generated_at: string;
  seats: {
    used: number;
    max: number | null;
    left: number | null;
    source?: "licence" | "tenant";
  };
  retention: {
    event_days: number;
    is_default: boolean;
    oldest_event_days: number | null;
    oldest_event_at?: string;
  };
  edm: {
    datasets: number;
    dataset_records: number;
    fingerprints: number;
    fingerprint_shingles: number;
    limit: number | null;
    max_rows_per_dataset: number;
  };
  events_per_day: UsageDay[];
  by_channel: { channel: string; events: number }[];
  api: {
    limit_per_minute: number;
    window_seconds: number;
    peak_per_minute: number | null;
  };
  quotas: UsageQuota[];
  ingest: { throttle_drops_events: boolean; retry_after_seconds: number };
  /**
   * Metered paid-feature charges for the current period, priced by the live
   * price source with the platform kill switch applied: a killed feature
   * yields no line. In paise. See internal/server/api/usage.go.
   */
  metering: {
    lines: {
      product: string;
      feature: string;
      distinct_endpoints: number;
      unit_paise: number;
      amount_paise: number;
    }[];
    total_paise: number;
  };
}

/* --- Endpoints ------------------------------------------------------------ */

/* --- Notifications -------------------------------------------------------- */

export type NotificationTiming = "instant" | "hourly" | "daily";

/** A delivery channel on this deployment. Only email exists today. */
export interface NotificationChannel {
  available: boolean;
  detail?: string;
}

export interface NotificationPreference {
  kind: string;
  label: string;
  note: string;
  email: boolean;
  push: boolean;
  slack_dm: boolean;
  timing: NotificationTiming;
  /** Cannot be turned off, only routed: incidents assigned to you. */
  locked: boolean;
}

export interface NotificationPreferences {
  email: string;
  channels: {
    email: NotificationChannel;
    push: NotificationChannel;
    slack_dm: NotificationChannel;
  };
  preferences: NotificationPreference[];
}

export type NotificationPreferenceInput = Pick<
  NotificationPreference,
  "kind" | "email" | "push" | "slack_dm" | "timing"
>;

/** Minutes since local midnight; from after to is an overnight window. */
export interface QuietHours {
  enabled: boolean;
  from_minute: number;
  to_minute: number;
  timezone: string;
  critical_override: boolean;
}

export interface NotificationRow {
  id: string;
  kind: string;
  title: string;
  body?: string;
  link?: string;
  created_at: string;
  read_at?: string;
}

export interface NotificationFeed {
  notifications: NotificationRow[];
  /** Total unread, regardless of the page size asked for. */
  unread: number;
}

export type NotificationRouteKind =
  "slack" | "teams" | "email" | "webhook" | "pagerduty";

export interface NotificationRoute {
  id: string;
  kind: NotificationRouteKind;
  destination: string;
  events: string[];
  enabled: boolean;
  failing: boolean;
  last_delivery_at?: string;
  last_error?: string;
  last_error_at?: string;
  signed: boolean;
  created_at: string;
}

export interface NotificationRouteInput {
  kind: NotificationRouteKind;
  destination: string;
  events: string[];
  secret?: string;
  routing_key?: string;
}

export interface NotificationDeliveryRow {
  id: string;
  notification_id?: string;
  channel: string;
  status: string;
  attempts: number;
  error?: string;
  sent_at: string;
  delivered_at?: string;
}

/**
 * The account's standing, from GET /api/v1/account (and attached to
 * GET /api/v1/session as `account_state`). The server decides the mode and
 * the permissions; the console's own wording lives in lib/accountState.ts.
 */
export type AccountMode =
  "active" | "trial" | "trial_ended" | "dunning" | "read_only" | "suspended";

export interface AccountBanner {
  tone: "info" | "warn" | "crit";
  text: string;
  action?: string;
  audience: "owner" | "admin" | "all";
}

export interface AccountState {
  mode: AccountMode;
  /** Already narrowed to the caller's role by the server; null when silent. */
  banner: AccountBanner | null;
  write_allowed: boolean;
  enroll_allowed: boolean;
  plan: string;
  trial_ends_at?: string;
  trial_days_left?: number;
  payment_failed_at?: string;
  dunning_step: number;
  read_only_since?: string;
  suspended_at?: string;
  suspended_reason?: "non_payment" | "terms" | "legal_hold";
  data_kept_until?: string;
  /** Present on GET /api/v1/account only. */
  tenant?: string;
  slug?: string;
  /** Which gated features the plan includes (GET /api/v1/account only). */
  features?: Record<PlanFeature, boolean>;
  /** Most days of events the plan keeps, 0 for no cap. */
  retention_cap_days?: number;
  /**
   * The per-product effective feature set the tenant holds (GET
   * /api/v1/account only): the product key ("dlp" | "patcher") to each
   * feature's on/off state, with the platform kill switch applied. A product
   * key present here is one the tenant purchased; its features are the ones
   * it is entitled to. The console's source of truth for product/feature
   * gating -- see lib/nav.ts. The plan-based `features` above is kept beside
   * it for backward compatibility.
   */
  products?: Record<string, Record<string, boolean>>;
}

/** A feature some plans include and others do not (billing.AllFeatures). */
export type PlanFeature = "ai_prompt" | "edm" | "siem" | "ticketing" | "sso";

// Declaration merging: the fields the account-lifecycle work adds to two
// existing responses, without editing their declarations above.
export interface SessionInfo {
  account_state?: AccountState;
  /** Issued through the SSO recovery code; lasts 60 minutes. */
  break_glass?: boolean;
}

export interface AuthMethods {
  /** Set while a break-glass owner has opened email codes to everyone. */
  otp_fallback_until?: string;
  local_auth?: boolean;
}

export interface ServerInfoResponse {
  version: string;
  commit: string;
  mode: string;
  keys?: Array<{ name: string; label: string; scope?: string }>;
  storage: { backend: string; bucket?: string };
  intake: { mode: string; batch_max: number };
  settings: {
    instance_name: string;
    console_name: string;
    hsts_enabled: boolean;
    hsts_max_age: number;
    mfa_required: string;
    egress_lock_enabled: boolean;
    fail_closed_blocking: boolean;
    backup_retention: number;
  };
}

/* --- Patch distribution: mirrors internal/server/patch (json tags) -------- */

export interface PatchVendorSignature {
  /** valid | invalid | unsigned | unverified. Set by intake, never by the bundle. */
  status: string;
  signer: string;
  checked_at: string;
}

export interface PatchApproval {
  by: string;
  reason: string;
  at: string;
}

export interface PatchPackage {
  id: string;
  package_id: string;
  bundle_id: string;
  title: string;
  vendor: string;
  kind: string;
  version: string;
  kb: string;
  severity: string;
  release_date: string;
  file_name: string;
  size: number;
  sha256: string;
  vendor_signature: PatchVendorSignature;
  /** quarantined | approved | rejected | revoked | purged */
  state: string;
  state_reason: string;
  state_by: string;
  state_at: string;
  created_at: string;
  approvals: PatchApproval[];
  approvals_required: number;
  rollback_unsupported: string;
  /** CVE ids the signed manifest names (schema 2 bundles). */
  cves?: string[];
  /** none | may | always | unknown: does installing it restart the machine. */
  reboot?: string;
  /** How the package is undone, and what that does not undo. */
  recovery?: PatchRecovery;
  /** True when the signed bundle declared the recovery; false when the
   * server described what the agent can do (older, schema 1 bundles). */
  recovery_declared?: boolean;
}

/** A package's declared way back (PRD Rule 6: never assume rollback). */
export interface PatchRecovery {
  /** uninstall | reinstall_previous | vendor | reimage | none | unknown */
  method: string;
  limitations?: string;
}

export interface PatchRing {
  name: string;
  groups: string[];
}

/** The body of POST /api/v1/patch/deployments (patchsvc.NewDeployment). */
export interface PatchNewDeployment {
  package_id: string;
  name: string;
  rings: PatchRing[];
  max_failure_pct: number;
  max_retries: number;
  /** HH:MM UTC; both or neither. */
  window_start: string;
  window_end: string;
  emergency: boolean;
  justification: string;
  /** RFC 3339, "" = none. */
  deadline: string;
  max_concurrent: number;
  /** never | in_window | at_deadline */
  reboot_policy: string;
  ignore_windows: boolean;
  /** install | rollback */
  operation: string;
  auto_advance: boolean;
  keep_apps_open: boolean;
  admin_only: boolean;
  bandwidth_kbps: number;
  defer_step_minutes: number;
  /** groups (the rings above) | fleet (pilot .. general; rings filled in). */
  ring_mode?: string;
  /** standard | cautious | emergency; sets the soak and success gate. */
  speed?: string;
  soak_minutes?: number;
  min_success_pct?: number;
  auto_ring_limit?: number;
  health_checks?: Array<{
    type: "service_running" | "tcp_listening";
    name: string;
  }>;
  prerequisite_deployment_id?: string;
  /** Devices download the package while the deployment waits for approval
   *  (nothing installs before approval). Omitted: the tenant default (on). */
  pre_download?: boolean;
}

/** The one workspace halt for new patch installs. halted is false when there is no row. */
export interface PatchInstallHalt {
  halted: boolean;
  halted_at?: string;
  halted_by?: string;
  reason?: string;
}

export interface PatchDeployment extends PatchNewDeployment {
  id: string;
  deployment_id: string;
  state: string;
  current_ring: number;
  state_reason: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  /** Target count per state, including the two-phase states. */
  counts: Record<string, number>;
  approvals: PatchApproval[];
  approvals_required: number;
  rejected_by: string;
  rejected_at: string;
  activated_at: string;
  /** How the package on this deployment is found, installed, checked and recovered. */
  methods?: {
    discovery: string;
    deploy: string;
    verify: string;
    recovery: string;
    /** none | may | always | unknown */
    reboot?: string;
  };
  /** Set when the package's restart need and the reboot policy do not fit. */
  reboot_warning?: string;
  scope_endpoints: number;
  scope_excluded: number;
  policy_rev: number;
  ring_entered_at?: string;
  /** manual | rule | expedite */
  source?: string;
  /** Empty when rollback is supported; otherwise the reason it is not. */
  rollback_unsupported: string;
  /** The promoter's reading of the current ring (gated deployments). */
  promotion?: { ring_name: string; reason: string; promote: boolean };
  /** While waiting for approval: devices that have downloaded the package
   *  already, out of those that may. */
  prestage_downloaded?: number;
  prestage_total?: number;
}

/** One device's download of a deployment's package before approval. */
export interface PatchPrestage {
  deployment_id: string;
  deployment_name: string;
  deployment_state: string;
  package_id: string;
  endpoint_id: string;
  hostname: string;
  /** pending | downloading | downloaded | failed | converted | discarded */
  state: string;
  detail: string;
  bytes_done: number;
  bytes_total: number;
  /** The device has been sent its download-only authorisation. */
  sent: boolean;
  updated_at: string;
}

export interface PatchTarget {
  deployment_id: string;
  deployment_state: string;
  package_id: string;
  endpoint_id: string;
  hostname: string;
  ring: number;
  /** pending | assigned | downloading | staged | installing | installed |
   *  failed | deferred | pending_reboot, plus legacy values. */
  state: string;
  attempts: number;
  detail: string;
  exit_code: number;
  updated_at: string;
  assigned_at: string;
  staged_at: string;
  deferred_until: string;
  defer_count: number;
  /** user | deadline | admin | window | "" */
  trigger: string;
  trigger_by: string;
  bytes_done: number;
  bytes_total: number;
  deadline: string;
  overdue: boolean;
}

export interface PatchInstallScope {
  all?: boolean;
  ring?: number;
  endpoint_ids?: string[];
  ignore_window?: boolean;
}

export interface PatchInstallResult {
  trigger_id: string;
  requested: number;
  ignore_window: boolean;
  endpoints: string[];
}

export interface PatchNeededPackage {
  package_id: string;
  title: string;
  vendor: string;
  version: string;
  kb: string;
  severity: string;
  kind: string;
  /** Why the endpoint needs it; says so when the gap cannot be confirmed. */
  reason?: string;
  superseded_by?: string;
  importable?: string;
  import_reason?: string;
}

export interface PatchNeededEndpoint {
  endpoint_id: string;
  hostname: string;
  os: string;
  os_version: string;
  build: number;
  arch: string;
  groups: string[];
  site: string;
  agent_version: string;
  /** When it last reported its software inventory; empty if it never has. */
  inventory_at: string;
  packages: PatchNeededPackage[];
}

export interface PatchNeeded {
  /** Live endpoints missing at least one approved patch, sorted by hostname. */
  needed: PatchNeededEndpoint[];
  /** Every approved package, most severe first. */
  approved_packages: PatchNeededPackage[];
  /** Live endpoints; a retired one is out of patch scope. */
  total_endpoints: number;
  /** How many of them are missing at least one approved patch. */
  total_needed: number;
  total_approved: number;
  /** Live endpoints that have never reported an inventory. */
  inventory_unreported: number;
}

export const api = {
  authMethods: (tenant?: string) =>
    request<AuthMethods>(
      `/api/v1/auth/methods${tenant ? `?tenant=${encodeURIComponent(tenant)}` : ""}`,
    ),

  localLogin: (email: string, password: string) =>
    request<SessionInfo>("/api/v1/auth/local/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),

  changeMyPassword: (currentPassword: string, newPassword: string) =>
    request<{ updated: boolean }>("/api/v1/me/password", {
      method: "POST",
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
      }),
    }),

  createLocalUser: (body: {
    email: string;
    display_name?: string;
    role?: string;
    password: string;
  }) =>
    request<{ id: string; email: string; role: string }>(
      "/api/v1/admin/users/local",
      { method: "POST", body: JSON.stringify(body) },
    ),

  unlockLocalUser: (userId: string) =>
    request<{ unlocked: boolean }>(
      `/api/v1/admin/users/${encodeURIComponent(userId)}/unlock`,
      { method: "POST", body: "{}" },
    ),

  serverInfo: () => request<ServerInfoResponse>("/api/v1/admin/server"),

  updateServerSettings: (body: {
    instance_name?: string;
    console_name?: string;
    hsts_enabled?: boolean;
    hsts_max_age?: number;
    mfa_required?: string;
    egress_lock_enabled?: boolean;
    fail_closed_blocking?: boolean;
    backup_retention?: number;
  }) =>
    request<{ ok: string }>("/api/v1/admin/server", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  signIn: (token: string) =>
    request<SessionInfo>("/api/v1/session", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),

  session: () => request<SessionInfo>("/api/v1/session"),

  signOut: () => request<void>("/api/v1/session", { method: "DELETE" }),

  /** Every session belonging to the caller, most recently created first. */
  sessions: () =>
    request<{ sessions: SessionListEntry[] | null }>("/api/v1/sessions").then(
      (r) => r.sessions ?? [],
    ),

  /** Ends one of the caller's own *other* sessions. The current one has its
   *  own path -- signOut above -- and the server refuses to take this one. */
  revokeSession: (id: string) =>
    request<{ revoked: boolean }>(`/api/v1/sessions/${id}`, {
      method: "DELETE",
    }),

  /** Ends every session of the caller's except the one making the request
   *  ("sign out all other sessions"); the count ended comes back. */
  revokeOtherSessions: () =>
    request<{ revoked: boolean; sessions_ended: number }>(
      "/api/v1/sessions/revoke-others",
      { method: "POST" },
    ),

  /** Emails a one-time sign-in code, if the address has an account. The
   *  response never says which -- see the Go handler's own comment. */
  requestOTP: (tenant: string, email: string) =>
    request<{ sent: true }>("/api/v1/auth/otp/request", {
      method: "POST",
      body: JSON.stringify({ tenant, email }),
    }),

  verifyOTP: (tenant: string, email: string, code: string) =>
    request<SessionInfo>("/api/v1/auth/otp/verify", {
      method: "POST",
      body: JSON.stringify({ tenant, email, code }),
    }),

  oidcConfig: () => request<OIDCConfig>("/api/v1/auth/oidc/config"),

  putOIDCConfig: (cfg: {
    issuer: string;
    client_id: string;
    client_secret: string;
    allowed_domains: string[];
    provision_users: boolean;
    default_role: string;
  }) =>
    request<{ configured: true }>("/api/v1/auth/oidc/config", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),

  /** Remove the workspace's OIDC identity provider: owner-only, step-up,
   *  audited, as removing SAML is. */
  deleteOIDCConfig: () =>
    request<{ removed: boolean }>("/api/v1/auth/oidc/config", {
      method: "DELETE",
    }),

  summary: () => request<Summary>("/api/v1/summary"),
  home: () => request<Home>("/api/v1/home"),

  license: () => request<LicenseState>("/api/v1/license"),

  content: () => request<ContentState>("/api/v1/content"),

  enforcementCapability: () =>
    request<EnforcementCapability>("/api/v1/enforcement/capability"),

  incidents: (status?: string) =>
    request<{ incidents: Incident[] | null }>(
      `/api/v1/incidents${status ? `?status=${encodeURIComponent(status)}` : ""}`,
    ).then((r) => r.incidents ?? []),

  policies: () =>
    request<{ policies: Policy[] | null }>("/api/v1/policies").then(
      (r) => r.policies ?? [],
    ),

  /** expect, when given, is what the page last saw; a change since is
   *  refused with 409 incident_changed (see isIncidentChanged). */
  assignIncident: (
    id: string,
    assignedTo: string | null,
    expect?: IncidentExpectation,
  ) =>
    incidentWrite<{ assigned_to: string | null }>(
      id,
      `/api/v1/incidents/${id}/assign`,
      { assigned_to: assignedTo },
      expect,
    ),

  /** Moves an incident along its lifecycle. Any status but resolved, which
   *  needs a resolution (resolveIncident). A move the server's transition
   *  table refuses is a 409 with code invalid_transition. */
  setIncidentStatus: (
    id: string,
    status: Exclude<Incident["status"], "resolved">,
    expect?: IncidentExpectation,
    reason?: string,
  ) =>
    incidentWrite<{ status: string }>(
      id,
      `/api/v1/incidents/${id}/status`,
      reason ? { status, reason } : { status },
      expect,
    ),

  /** Every status change, who made it and why, and where it may go next
   *  (the server's transition table). */
  incidentStatusHistory: (id: string) =>
    request<IncidentStatusHistory>(`/api/v1/incidents/${id}/status-history`),

  /** The events of one user action (PRD 50 correlation id), oldest first. */
  correlatedEvents: (correlationId: string) =>
    request<CorrelatedEvents>(
      `/api/v1/correlations/${encodeURIComponent(correlationId)}/events`,
    ),

  incidentNotes: (id: string) =>
    request<{ notes: IncidentNote[] | null }>(
      `/api/v1/incidents/${id}/notes`,
    ).then((r) => r.notes ?? []),

  addIncidentNote: (id: string, body: string) =>
    request<IncidentNote>(`/api/v1/incidents/${id}/notes`, {
      method: "POST",
      body: JSON.stringify({ body }),
    }),

  /**
   * Masked match evidence for one event.
   *
   * Gated on a grant beyond the role, and every call — including the refusals —
   * is recorded in the tenant's audit log. The console does not pre-fetch it:
   * an analyst who never opens the panel leaves no entry, which is what makes
   * the entries that do exist worth reading.
   */
  eventEvidence: (eventID: string) =>
    request<EvidenceItem[]>(`/api/v1/events/${eventID}/evidence`),

  resolveIncident: (
    id: string,
    resolution: string,
    expect?: IncidentExpectation,
  ) =>
    incidentWrite<{ status: string }>(
      id,
      `/api/v1/incidents/${id}/resolve`,
      { resolution },
      expect,
    ),

  /**
   * The queue of remote-approval requests waiting on a decision -- the
   * browser/AI-prompt channel's `approve` verdict. See docs/POLICY_MODEL.md
   * for why this covers that one channel and nothing else.
   */
  approvals: () =>
    request<{ approvals: ApprovalRequest[] | null }>("/api/v1/approvals").then(
      (r) => r.approvals ?? [],
    ),

  /**
   * Requests already decided, most recently decided first -- the only place
   * a decision (and the approver's own note justifying it) can be read back
   * once it leaves the pending queue above.
   */
  decidedApprovals: () =>
    request<{ approvals: ApprovalRequest[] | null }>(
      "/api/v1/approvals/decided",
    ).then((r) => r.approvals ?? []),

  /**
   * Decides one request. For an exception request, approving also grants
   * the exception: `duration` may shorten the time box asked for (never
   * lengthen it) and `narrow` limits it to the destination asked about
   * (the server's default).
   */
  decideApproval: (
    id: string,
    approve: boolean,
    note?: string,
    grant?: { duration?: string; narrow?: boolean },
  ) =>
    request<{ id: string; status: string }>(`/api/v1/approvals/${id}/decide`, {
      method: "POST",
      body: JSON.stringify({ approve, note, ...grant }),
    }),

  /**
   * Issues an offline one-time exception code for a device that cannot
   * reach the server. Audited; the code is in this response and nowhere
   * else.
   */
  deviceExceptionCode: (
    deviceId: string,
    body: { policy_id: string; duration: string; reason: string },
  ) =>
    request<OfflineExceptionCode>(
      `/api/v1/devices/${deviceId}/exception-code`,
      { method: "POST", body: JSON.stringify(body) },
    ),

  /**
   * Lists events.
   *
   * Returns the cursor as well as the rows. Paging is keyset — the caller sends
   * back `next_before`, not an offset — so a page stays correct while agents
   * keep reporting into the top of the list. An absent cursor means this is the
   * last page, which the caller cannot otherwise tell without asking again.
   */
  events: (params: EventQuery = {}) => {
    const query = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== "" && v !== 0) query.set(k, String(v));
    }
    const suffix = query.toString() ? `?${query}` : "";
    return request<{ events: EventRow[] | null; next_before?: string }>(
      `/api/v1/events${suffix}`,
    ).then((r) => ({ events: r.events ?? [], nextBefore: r.next_before }));
  },

  /**
   * The signed-in user's own history: exactly what /api/v1/events would
   * return with actor set to their own email, except the server -- not this
   * call -- is what pins that, so there is no `actor` parameter to pass
   * here at all.
   */
  myEvents: (before?: string) => {
    const suffix = before ? `?before=${encodeURIComponent(before)}` : "";
    return request<{ events: EventRow[] | null; next_before?: string }>(
      `/api/v1/me/events${suffix}`,
    ).then((r) => ({ events: r.events ?? [], nextBefore: r.next_before }));
  },

  /**
   * The signed-in user's own console actions, from the tenant's audit log.
   *
   * The fleet-wide audit log (auditLog) is an auditor function -- it records
   * who viewed match evidence and who was refused it, so an analyst cannot
   * read colleagues' rows. But a user's own rows are their own history, and
   * this is what lets every role -- an analyst included -- see what they did
   * in this console without /audit access. The server pins the actor to the
   * caller's email, same construction as myEvents: no actor parameter.
   *
   * Paged on seq, the chain position, for the same reason auditLog is.
   */
  myAudit: (params: Omit<AuditQuery, "actor"> = {}) => {
    const query = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== "") query.set(k, String(v));
    }
    const suffix = query.toString() ? `?${query}` : "";
    return request<{ entries: AuditEntry[] | null; next_before?: number }>(
      `/api/v1/me/audit${suffix}`,
    ).then((r) => ({
      entries: r.entries ?? [],
      nextBefore: r.next_before,
    }));
  },

  /**
   * The removable-media estate: which USB vendors are in this tenant's fleet.
   *
   * The event list can already be filtered to a vendor, which answers "show me
   * everything that went to devices from this vendor" — a question you can only
   * ask once you know the vendor is there. This is the one that comes first,
   * and the one somebody about to write a USB rule actually has.
   *
   * No `since`: the default is the whole estate, deliberately. A vendor last
   * seen four months ago is still a vendor this tenant has, and a window would
   * make the list describe recent activity while claiming to describe a fleet.
   */
  removableEstate: () =>
    request<{ vendors: VendorUsage[] | null; unidentified?: AnonymousMedia }>(
      "/api/v1/events/removable",
    ).then((r) => ({
      vendors: r.vendors ?? [],
      unidentified: r.unidentified,
    })),

  /**
   * Where labelled data actually moved -- one label, one channel, one
   * destination kind at a time -- since the given RFC3339 timestamp, or the
   * whole history if omitted.
   */
  dataFlow: (since?: string) => {
    const suffix = since ? `?since=${encodeURIComponent(since)}` : "";
    return request<{ edges: DataFlowEdge[] | null }>(
      `/api/v1/analytics/data-flow${suffix}`,
    ).then((r) => r.edges ?? []);
  },

  /** query narrows by the tenant structure (lib/platformGaps orgQuery). */
  devices: (query?: string) =>
    request<{ devices: Device[] | null }>(
      "/api/v1/devices" + (query ? "?" + query : ""),
    ).then((r) => r.devices ?? []),

  /**
   * One device, plus how many live certificates it currently holds -- the
   * fact worth asking for before retiring it. "0 certificates" means the
   * agent never finished enrolling, which is a different conversation than
   * cutting off a working machine.
   */
  getDevice: (deviceID: string) =>
    request<{ device: Device; live_certificates: number }>(
      `/api/v1/devices/${deviceID}`,
    ),

  /** Check-in history: time, agent version, policy version. Newest first. */
  deviceCheckins: (deviceID: string) =>
    request<{
      checkins:
        | { seen_at: string; agent_version: string; bundle_version: number }[]
        | null;
    }>(`/api/v1/devices/${deviceID}/checkins`).then((r) => r.checkins ?? []),

  deviceMdm: (deviceID: string) =>
    request<{
      connected: boolean;
      line: string;
      kind?: string;
      state?: string;
    }>(`/api/v1/devices/${deviceID}/mdm`),

  // PRD 45: partners (internal/server/api/partners.go).
  partnerSelf: () =>
    request<{ partner: boolean; role: PartnerRole | "" }>("/api/v1/partner"),

  partnerCustomers: () =>
    request<{ customers: PartnerCustomer[] }>("/api/v1/partner/customers"),

  provisionCustomer: (body: { slug: string; name: string }) =>
    request<{ id: string; slug: string; name: string }>(
      "/api/v1/partner/customers",
      {
        method: "POST",
        body: JSON.stringify(body),
      },
    ),

  redeemPartnerCode: (code: string) =>
    request<PartnerLink>("/api/v1/partner/links", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),

  enterCustomer: (id: string) =>
    request<{ tenant_id: string; role: string }>(
      `/api/v1/partner/customers/${encodeURIComponent(id)}/enter`,
      { method: "POST" },
    ),

  partnerStaff: () =>
    request<{ staff: PartnerStaff[] }>("/api/v1/partner/staff"),

  setPartnerStaff: (
    userID: string,
    body: { role: PartnerRole; all_customers: boolean; customers: string[] },
  ) =>
    request<{ role: string }>(
      `/api/v1/partner/staff/${encodeURIComponent(userID)}`,
      {
        method: "PUT",
        body: JSON.stringify(body),
      },
    ),

  removePartnerStaff: (userID: string) =>
    request<{ removed: boolean }>(
      `/api/v1/partner/staff/${encodeURIComponent(userID)}`,
      {
        method: "DELETE",
      },
    ),

  partnerAccess: () =>
    request<{ partners: PartnerLink[] }>("/api/v1/partner-access"),

  createPartnerCode: (maxRole: PartnerMaxRole, hours: number) =>
    request<{ code: string; expires_at: string; max_role: string }>(
      "/api/v1/partner-access/codes",
      { method: "POST", body: JSON.stringify({ max_role: maxRole, hours }) },
    ),

  setPartnerMaxRole: (partnerID: string, maxRole: PartnerMaxRole) =>
    request<{ max_role: string }>(
      `/api/v1/partner-access/${encodeURIComponent(partnerID)}`,
      {
        method: "PUT",
        body: JSON.stringify({ max_role: maxRole }),
      },
    ),

  revokePartner: (partnerID: string) =>
    request<{ revoked: boolean }>(
      `/api/v1/partner-access/${encodeURIComponent(partnerID)}`,
      {
        method: "DELETE",
      },
    ),

  // PRD 45 templates: a partner's side, then the customer's.
  partnerTemplates: () =>
    request<{ templates: PartnerTemplate[] }>("/api/v1/partner/templates"),

  createPartnerTemplate: (body: {
    name: string;
    description: string;
    kind?: "policies" | "playbooks";
  }) =>
    request<PartnerTemplate>("/api/v1/partner/templates", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  publishTemplateVersion: (
    id: string,
    body: { document: unknown; overridable: TemplateField[]; notes: string },
  ) =>
    request<{ version: number }>(
      `/api/v1/partner/templates/${encodeURIComponent(id)}/versions`,
      {
        method: "POST",
        body: JSON.stringify(body),
      },
    ),

  archivePartnerTemplate: (id: string) =>
    request<{ archived: boolean }>(
      `/api/v1/partner/templates/${encodeURIComponent(id)}`,
      {
        method: "DELETE",
      },
    ),

  offeredTemplates: () =>
    request<{ templates: PartnerTemplate[] }>("/api/v1/partner-templates"),

  offeredTemplateVersion: (id: string, version = 0) =>
    request<{ version: TemplateVersion; adoption: TemplateAdoption | null }>(
      `/api/v1/partner-templates/${encodeURIComponent(id)}${version ? `?version=${version}` : ""}`,
    ),

  adoptTemplate: (
    id: string,
    mode: "plan" | "apply",
    body: {
      version: number;
      overrides?: Record<string, Record<string, unknown>>;
    },
  ) =>
    request<TemplateAdoptResult>(
      `/api/v1/partner-templates/${encodeURIComponent(id)}/adopt?mode=${mode}`,
      { method: "POST", body: JSON.stringify(body) },
    ),

  stopFollowingTemplate: (id: string) =>
    request<{ following: boolean }>(
      `/api/v1/partner-templates/${encodeURIComponent(id)}/adoption`,
      { method: "DELETE" },
    ),

  // PRD 45 branding and metering.
  partnerBranding: () => request<PartnerBranding>("/api/v1/partner/branding"),

  savePartnerBranding: (body: {
    display_name: string;
    support_email: string;
    support_url: string;
    support_phone: string;
  }) =>
    request<PartnerBranding>("/api/v1/partner/branding", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  uploadPartnerLogo: (file: Blob) =>
    request<{ has_logo: boolean }>("/api/v1/partner/branding/logo", {
      method: "PUT",
      body: file,
      headers: { "Content-Type": file.type || "application/octet-stream" },
    }),

  removePartnerLogo: () =>
    request<{ has_logo: boolean }>("/api/v1/partner/branding/logo", {
      method: "DELETE",
    }),

  managedBy: () =>
    request<{ partners: PartnerBranding[] }>("/api/v1/managed-by"),

  partnerUsage: (month: string) =>
    request<{ month: string; customers: PartnerUsageMonth[] }>(
      `/api/v1/partner/usage?month=${encodeURIComponent(month)}`,
    ),

  customerUsage: (partnerID: string, month: string) =>
    request<{ month: string; usage: PartnerUsageMonth[] }>(
      `/api/v1/partner-access/usage?partner=${encodeURIComponent(partnerID)}&month=${encodeURIComponent(month)}`,
    ),

  // PRD 33 discovery sources (Entra, Azure, AWS, GCP, LDAP) and network observers.
  discoverySources: () =>
    request<{ sources: DiscoverySourceRow[] }>("/api/v1/discovery/sources"),
  putDiscoverySource: (
    kind: DiscoveryKind,
    config: Record<string, unknown>,
    secret: string,
  ) =>
    request<unknown>(`/api/v1/discovery/sources/${kind}`, {
      method: "PUT",
      body: JSON.stringify({ config, secret }),
    }),
  readDiscoverySource: (kind: DiscoveryKind) =>
    request<{
      read: number;
      new_without_agent: number;
      groups?: number;
      memberships?: number;
      group_error?: string;
    }>(`/api/v1/discovery/sources/${kind}/read`, { method: "POST" }),
  deleteDiscoverySource: (kind: DiscoveryKind) =>
    request<void>(`/api/v1/discovery/sources/${kind}`, { method: "DELETE" }),
  networkObservers: () =>
    request<{ observers: { device_id: string; hostname: string }[] }>(
      "/api/v1/discovery/network-observers",
    ),
  networkScanners: () =>
    request<NetworkScanners>("/api/v1/discovery/network-scanners"),
  avExclusions: () =>
    request<{ version: number; lists: AVExclusionList[] }>(
      "/api/v1/agent/av-exclusions",
    ),
  setNetworkScanner: (deviceID: string, on: boolean) =>
    request<{ network_scanner: boolean }>(
      `/api/v1/devices/${encodeURIComponent(deviceID)}/network-scanner`,
      { method: "PUT", body: JSON.stringify({ on }) },
    ),
  setNetworkObserver: (deviceID: string, on: boolean) =>
    request<{ network_observer: boolean }>(
      `/api/v1/devices/${encodeURIComponent(deviceID)}/network-observer`,
      {
        method: "PUT",
        body: JSON.stringify({ on }),
      },
    ),

  // Install the agent over SSH (self-hosted servers started with -agent-push).
  agentPushProbe: (host: string, port: number) =>
    request<{ host_key_sha256: string; key_type: string }>(
      "/api/v1/devices/push/probe",
      {
        method: "POST",
        body: JSON.stringify({ host, port }),
      },
    ),
  agentPush: (body: {
    host: string;
    port: number;
    username: string;
    password?: string;
    private_key?: string;
    passphrase?: string;
    host_key_sha256: string;
    reason: string;
    os?: "linux" | "windows";
  }) =>
    request<{ exit_code: number; output: string }>("/api/v1/devices/push", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  // Encrypt verdict: workspace file keys and an owner's recovery.
  fileKeys: () =>
    request<{
      keys: {
        id: string;
        created_at: string;
        created_by?: string;
        current: boolean;
      }[];
    }>("/api/v1/file-keys"),
  rotateFileKey: () =>
    request<{ id: string }>("/api/v1/file-keys/rotate", { method: "POST" }),

  // Customer organisations (0421): several workspaces grouped.
  organization: () => request<OrganizationView>("/api/v1/organization"),
  createOrganization: (name: string) =>
    request<Organization>("/api/v1/organization", {
      method: "POST",
      body: JSON.stringify({ name }),
    }),
  renameOrganization: (name: string) =>
    request<Organization>("/api/v1/organization", {
      method: "PUT",
      body: JSON.stringify({ name }),
    }),
  attachWorkspace: (slug: string) =>
    request<{ attached: string }>("/api/v1/organization/workspaces", {
      method: "POST",
      body: JSON.stringify({ slug }),
    }),
  detachWorkspace: (slug: string) =>
    request<void>(
      `/api/v1/organization/workspaces/${encodeURIComponent(slug)}`,
      { method: "DELETE" },
    ),

  // App control (0420): applications stopped or recorded when they start.
  appRules: () =>
    request<{ rules: AppRule[]; max: number }>("/api/v1/app-control/rules"),
  addAppRule: (rule: {
    match: AppRuleMatch;
    value: string;
    note: string;
    action?: AppRuleAction;
  }) =>
    request<AppRule>("/api/v1/app-control/rules", {
      method: "POST",
      body: JSON.stringify(rule),
    }),
  deleteAppRule: (id: string) =>
    request<void>(`/api/v1/app-control/rules/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  // App control, second step (0570): learning, launches, administrators,
  // enforcement per device, unauthorized software, authorizations.
  appLearning: () =>
    request<{ apps: LearnedApp[] }>("/api/v1/app-control/learning"),
  appLaunches: (kind: "privileged" | "portable") =>
    request<{ launches: AppLaunch[] }>(
      `/api/v1/app-control/launches?kind=${kind}`,
    ),
  localAdmins: () =>
    request<{ devices: DeviceAdmins[]; changes: AdminChange[] }>(
      "/api/v1/app-control/local-admins",
    ),
  appControlStatus: () =>
    request<{ devices: AppControlDeviceStatus[] }>(
      "/api/v1/app-control/status",
    ),
  unauthorizedSoftware: (approvedOnly: boolean) =>
    request<{ software: UnauthorizedSoftware[] }>(
      `/api/v1/app-control/unauthorized-software${approvedOnly ? "?approved_only=true" : ""}`,
    ),
  authorizeApp: (body: {
    device_id: string;
    rule_id?: string;
    sha256?: string;
    duration: "1h" | "1d" | "1w";
    reason: string;
  }) =>
    request<{ id: string; expires_at: string }>(
      "/api/v1/app-control/authorizations",
      {
        method: "POST",
        body: JSON.stringify(body),
      },
    ),

  // Percentage rollout (0415).
  ringSizes: () =>
    request<{
      sizes: { canary_pct: number; early_pct: number; broad_pct: number };
      defaults: { canary_pct: number; early_pct: number; broad_pct: number };
    }>("/api/v1/rollout/ring-sizes"),
  setRingSizes: (sizes: {
    canary_pct: number;
    early_pct: number;
    broad_pct: number;
  }) =>
    request<{ devices_moved: number }>("/api/v1/rollout/ring-sizes", {
      method: "PUT",
      body: JSON.stringify(sizes),
    }),

  // Dead-letter store (0414): events the control plane refused.
  deadLetters: (reason = "") =>
    request<{
      dead_letters: DeadLetter[];
      by_reason: Record<string, number>;
      retention_days: number;
    }>(
      "/api/v1/dead-letters" +
        (reason ? `?reason=${encodeURIComponent(reason)}` : ""),
    ),
  deadLetter: (id: string) =>
    request<DeadLetter>(`/api/v1/dead-letters/${encodeURIComponent(id)}`),
  replayDeadLetter: (id: string) =>
    request<{ outcome: string; reason?: string }>(
      `/api/v1/dead-letters/${encodeURIComponent(id)}/replay`,
      {
        method: "POST",
      },
    ),
  deleteDeadLetter: (id: string) =>
    request<{ deleted: boolean }>(
      `/api/v1/dead-letters/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),

  // PRD 33: unmanaged device discovery and coverage.
  discoveryEstate: () => request<EstateSummary>("/api/v1/discovery/estate"),

  discoveredAssets: (
    opts: { unmanaged?: boolean; source?: string; state?: string } = {},
  ) => {
    const q = new URLSearchParams();
    if (opts.unmanaged) q.set("unmanaged", "1");
    if (opts.source) q.set("source", opts.source);
    if (opts.state) q.set("state", opts.state);
    const qs = q.toString();
    return request<{ assets: DiscoveredAsset[] }>(
      "/api/v1/discovery/assets" + (qs ? "?" + qs : ""),
    );
  },

  importDHCP: (body: Blob | string, replace: boolean) =>
    request<{
      imported: number;
      skipped: number;
      new_without_agent: number;
      format: string;
    }>("/api/v1/discovery/import/dhcp" + (replace ? "?replace=1" : ""), {
      method: "POST",
      body,
      headers: { "Content-Type": "text/plain" },
    }),

  importDiscovery: (csv: string, replace: boolean) =>
    request<{ imported: number; skipped: number; new_without_agent: number }>(
      "/api/v1/discovery/import" + (replace ? "?replace=1" : ""),
      { method: "POST", body: csv, headers: { "Content-Type": "text/csv" } },
    ),

  setDiscoveredState: (id: string, state: DiscoveredState, reason = "") =>
    request<{ updated: number }>(
      `/api/v1/discovery/assets/${encodeURIComponent(id)}/state`,
      { method: "POST", body: JSON.stringify({ state, reason }) },
    ),

  mdmConnection: () =>
    request<{
      connected: boolean;
      line?: string;
      connection?: {
        kind: string;
        base_url: string;
        connected_at: string;
        last_read_at?: string;
        last_error?: string;
        read_count: number;
      };
    }>("/api/v1/mdm"),

  saveMdm: (body: { kind: string; base_url: string; token: string }) =>
    request<{ connected: boolean }>("/api/v1/mdm", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  disconnectMdm: () =>
    request<{ connected: boolean }>("/api/v1/mdm", { method: "DELETE" }),

  readMdm: () =>
    request<{ read: number; matched: number }>("/api/v1/mdm/read", {
      method: "POST",
    }),

  imageSource: () =>
    request<{
      connected: boolean;
      names: string[];
      connection?: {
        kind: string;
        base_url: string;
        connected_at: string;
        last_read_at?: string;
        last_error?: string;
        read_count: number;
      };
    }>("/api/v1/images"),

  saveImageSource: (body: { kind: string; base_url: string; token: string }) =>
    request<{ connected: boolean }>("/api/v1/images", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  readImages: () =>
    request<{ read: number }>("/api/v1/images/read", { method: "POST" }),

  cloudSource: () =>
    request<{
      connected: boolean;
      names: string[];
      connection?: {
        kind: string;
        base_url: string;
        connected_at: string;
        last_read_at?: string;
        last_error?: string;
        read_count: number;
      };
    }>("/api/v1/cloud"),

  saveCloudSource: (body: { kind: string; base_url: string; token: string }) =>
    request<{ connected: boolean }>("/api/v1/cloud", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  readCloud: () =>
    request<{ read: number }>("/api/v1/cloud/read", { method: "POST" }),

  hrSource: () =>
    request<{
      connected: boolean;
      emails: string[];
      connection?: {
        base_url: string;
        connected_at: string;
        last_read_at?: string;
        last_error?: string;
        read_count: number;
      };
    }>("/api/v1/hr"),

  saveHRSource: (body: { base_url: string; token: string }) =>
    request<{ connected: boolean }>("/api/v1/hr", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  readHR: () =>
    request<{ read: number }>("/api/v1/hr/read", { method: "POST" }),

  secretSource: () =>
    request<{
      connected: boolean;
      names: string[];
      connection?: {
        base_url: string;
        connected_at: string;
        last_read_at?: string;
        last_error?: string;
        read_count: number;
      };
    }>("/api/v1/secrets"),

  saveSecretSource: (body: { base_url: string; token: string }) =>
    request<{ connected: boolean }>("/api/v1/secrets", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  readSecrets: () =>
    request<{ read: number }>("/api/v1/secrets/read", { method: "POST" }),

  secretFindings: () =>
    request<{
      liveness: string;
      findings: { detector: string; events: number }[];
    }>("/api/v1/secret-findings"),

  printersSeen: () =>
    request<{
      stamped: boolean;
      printers: { printer: string; jobs: number }[];
    }>("/api/v1/printers-seen"),

  indexedSource: () =>
    request<{
      connected: boolean;
      names: string[];
      connection?: {
        base_url: string;
        connected_at: string;
        last_read_at?: string;
        last_error?: string;
        read_count: number;
      };
    }>("/api/v1/indexed"),

  saveIndexedSource: (body: { base_url: string; token: string }) =>
    request<{ connected: boolean }>("/api/v1/indexed", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  readIndexed: () =>
    request<{ read: number }>("/api/v1/indexed/read", { method: "POST" }),

  aiHostTiers: () =>
    request<{ hosts: { host: string; tier: "enterprise" | "consumer" }[] }>(
      "/api/v1/ai-host-tiers",
    ),

  saveAIHostTiers: (hosts: { host: string; tier: string }[]) =>
    request<{ hosts: { host: string; tier: string }[] } | PendingChange>(
      "/api/v1/ai-host-tiers",
      {
        method: "PUT",
        body: JSON.stringify({ hosts }),
      },
    ),

  readAIHostTiers: (body: { base_url: string; token: string }) =>
    request<
      { read: number; hosts: { host: string; tier: string }[] } | PendingChange
    >("/api/v1/ai-host-tiers/read", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  seenAIHosts: () =>
    request<{ hosts: { host: string; prompts: number }[] }>(
      "/api/v1/ai-hosts-seen",
    ),

  aiGovernance: () =>
    request<{ hosts: { host: string; prompts: number; tier?: string }[] }>(
      "/api/v1/ai-governance",
    ),

  aiTranscript: () => request<{ enabled: boolean }>("/api/v1/ai-transcript"),

  saveAITranscript: (enabled: boolean) =>
    request<{ enabled: boolean }>("/api/v1/ai-transcript", {
      method: "PUT",
      body: JSON.stringify({ enabled }),
    }),

  vectorSource: () =>
    request<{
      connected: boolean;
      names: string[];
      connection?: {
        base_url: string;
        connected_at: string;
        last_read_at?: string;
        last_error?: string;
        read_count: number;
      };
    }>("/api/v1/vectors"),

  saveVectorSource: (body: { base_url: string; token: string }) =>
    request<{ connected: boolean } | PendingChange>("/api/v1/vectors", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  readVectors: () =>
    request<{ read: number }>("/api/v1/vectors/read", { method: "POST" }),

  disconnectVectorSource: () =>
    request<{ connected: false } | PendingChange>("/api/v1/vectors", {
      method: "DELETE",
    }),

  saasSource: () =>
    request<{
      connected: boolean;
      names: string[];
      connection?: {
        base_url: string;
        connected_at: string;
        last_read_at?: string;
        last_error?: string;
        read_count: number;
      };
    }>("/api/v1/saas"),

  saveSaaSSource: (body: { base_url: string; token: string }) =>
    request<{ connected: boolean } | PendingChange>("/api/v1/saas", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  readSaaS: () =>
    request<{ read: number }>("/api/v1/saas/read", { method: "POST" }),

  disconnectSaaSSource: () =>
    request<{ connected: false } | PendingChange>("/api/v1/saas", {
      method: "DELETE",
    }),

  screenSample: (text: string) =>
    request<{
      label: string;
      counts: Record<string, number>;
      match_count: number;
      truncated: boolean;
    }>("/api/v1/screen", { method: "POST", body: JSON.stringify({ text }) }),

  mcpProcesses: () => request<{ names: string[] }>("/api/v1/mcp-processes"),

  saveMCPProcesses: (names: string[]) =>
    request<{ names: string[] }>("/api/v1/mcp-processes", {
      method: "PUT",
      body: JSON.stringify({ names }),
    }),

  vulnCatalogue: () =>
    request<{ source: string; imported_at: string; record_count: number }>(
      "/api/v1/vulnerabilities",
    ),

  vulnFindings: () =>
    request<{
      findings: {
        hostname: string;
        device_id: string;
        product: string;
        version: string;
        cve: string;
        title: string;
        reported_at: string;
        known_exploited?: boolean;
      }[];
      kev_imported: boolean;
    }>("/api/v1/vulnerabilities/findings"),

  importVulnCatalogue: (body: {
    source: string;
    records: { product: string; version: string; cve: string; title: string }[];
  }) =>
    request<{ source: string; imported_at: string; record_count: number }>(
      "/api/v1/vulnerabilities",
      { method: "POST", body: JSON.stringify(body) },
    ),

  quarantinedDevices: () =>
    request<{ devices: Device[] | null }>("/api/v1/devices/quarantined").then(
      (r) => r.devices ?? [],
    ),

  enrollmentTokens: () =>
    request<{ tokens: EnrollmentToken[] | null }>(
      "/api/v1/enrollment-tokens",
    ).then((r) => r.tokens ?? []),

  createEnrollmentToken: (body: {
    label: string;
    max_uses: number;
    expires_in_days: number;
    device_group_id?: string;
    device_group_ids?: string[];
    site?: string;
  }) =>
    request<CreatedToken>("/api/v1/enrollment-tokens", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  revokeEnrollmentToken: (id: string) =>
    request<{ revoked: boolean }>(`/api/v1/enrollment-tokens/${id}`, {
      method: "DELETE",
    }),

  /** This tenant's human console accounts -- never service accounts, which
   *  ListUsers itself excludes. Read-only: there is no create/edit-role
   *  endpoint behind this yet, so the console offers none either. */
  users: () =>
    request<{ users: User[] | null }>("/api/v1/users").then(
      (r) => r.users ?? [],
    ),

  /** Which tenant, and what edition -- the one fact every page implicitly
   *  assumes and none had asked for directly until the Users card needed it
   *  for its own heading. */
  tenant: () => request<Tenant>("/api/v1/tenant"),

  serviceAccounts: () =>
    request<{ service_accounts: ServiceAccount[] | null }>(
      "/api/v1/service-accounts",
    ).then((r) => r.service_accounts ?? []),

  createServiceAccount: (body: {
    email: string;
    display_name?: string;
    role: string;
  }) =>
    request<ServiceAccount>("/api/v1/service-accounts", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  disableServiceAccount: (id: string) =>
    request<{ disabled: boolean }>(`/api/v1/service-accounts/${id}/disable`, {
      method: "POST",
    }),

  serviceAccountTokens: (id: string) =>
    request<{ tokens: ServiceAccountToken[] | null }>(
      `/api/v1/service-accounts/${id}/tokens`,
    ).then((r) => r.tokens ?? []),

  createServiceAccountToken: (
    id: string,
    body: { label: string; expires_in_days: number },
  ) =>
    request<CreatedServiceAccountToken>(
      `/api/v1/service-accounts/${id}/tokens`,
      { method: "POST", body: JSON.stringify(body) },
    ),

  revokeServiceAccountToken: (id: string, tokenId: string) =>
    request<{ revoked: boolean }>(
      `/api/v1/service-accounts/${id}/tokens/${tokenId}`,
      { method: "DELETE" },
    ),

  bundles: () =>
    request<{ bundles: BundleSummary[] | null }>("/api/v1/bundles").then(
      (r) => r.bundles ?? [],
    ),

  /** allowEmpty publishes a bundle with no enabled policies, which the
   *  server refuses without it. Send it only after the admin has ticked that
   *  they understand devices in scope stop enforcing by policy. */
  publishBundle: (
    deviceGroupId?: string,
    note?: string,
    speed: PublishSpeed = "standard",
    allowEmpty = false,
    /** v2: start at the ring the release being replaced had reached. */
    carryRing = false,
  ) =>
    request<PublishOutcome>("/api/v1/bundles/publish", {
      method: "POST",
      body: JSON.stringify({
        ...(deviceGroupId ? { device_group_id: deviceGroupId } : {}),
        ...(note ? { note } : {}),
        speed,
        ...(allowEmpty ? { allow_empty: true } : {}),
        ...(carryRing ? { carry_ring: true } : {}),
      }),
    }),

  /** Every classifier, who uses it, and whether devices have it. */
  classifiers: () =>
    request<{ classifiers: ClassifierEntry[] | null }>(
      "/api/v1/classifiers",
    ).then((r) => r.classifiers ?? []),

  /** Every policy as one policies-as-code document. */
  exportPolicies: () => request<PoliciesDocument>("/api/v1/policies/export"),

  /** What applying a policies document would change, or apply it. */
  importPolicies: (
    doc: PoliciesDocument,
    mode: "plan" | "apply",
    opts: { prune?: boolean; base?: string } = {},
  ) =>
    request<PoliciesPlan>(`/api/v1/policies/import?mode=${mode}`, {
      method: "POST",
      body: JSON.stringify({
        kind: doc.kind,
        policies: doc.policies,
        ...(opts.prune ? { prune: true } : {}),
        ...(opts.base ? { base: opts.base } : {}),
      }),
    }),

  /** Every policy's stage and the evidence gathered since it got there. */
  policyEvidence: () =>
    request<{ policies: PolicyEvidence[] | null }>(
      "/api/v1/policies/evidence",
    ).then((r) => r.policies ?? []),

  /** Move a policy to a stage; it reaches devices with the next publish. */
  setPolicyStage: (id: string, stage: PolicyStage, note?: string) =>
    request<{ stage: PolicyStage; previous: PolicyStage }>(
      `/api/v1/policies/${id}/stage`,
      {
        method: "POST",
        body: JSON.stringify({ stage, ...(note ? { note } : {}) }),
      },
    ),

  /** What is live in each scope and what a publish to one would change. */
  bundlePending: (deviceGroupId?: string) =>
    request<BundlePending>(
      `/api/v1/bundles/pending${deviceGroupId ? `?device_group_id=${encodeURIComponent(deviceGroupId)}` : ""}`,
    ),

  compareBundles: (from: number, to: number) =>
    request<BundleComparison>(`/api/v1/bundles/compare?from=${from}&to=${to}`),

  /** Republish an earlier version's content as a new version. */
  restoreBundle: (version: number, note: string) =>
    request<PublishOutcome>(`/api/v1/bundles/${version}/restore`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),

  /**
   * What an enrollment token or a bundle publish can be scoped to.
   * Membership is decided once, at enrollment -- there is no endpoint that
   * moves an already-enrolled device between groups.
   */
  deviceGroups: () =>
    request<{ groups: DeviceGroup[] | null }>("/api/v1/device-groups").then(
      (r) => r.groups ?? [],
    ),

  createDeviceGroup: (name: string) =>
    request<DeviceGroup>("/api/v1/device-groups", {
      method: "POST",
      body: JSON.stringify({ name }),
    }),

  // Dynamic device groups (0571).
  createDynamicGroup: (name: string, rule: GroupRule, priority: number) =>
    request<DeviceGroup>("/api/v1/device-groups", {
      method: "POST",
      body: JSON.stringify({ name, kind: "dynamic", rule, priority }),
    }),
  updateGroupRule: (id: string, rule: GroupRule, priority: number) =>
    request<{ group: DeviceGroup; devices_moved: number }>(
      `/api/v1/device-groups/${encodeURIComponent(id)}/rule`,
      { method: "PUT", body: JSON.stringify({ rule, priority }) },
    ),
  previewGroupRule: (rule: GroupRule) =>
    request<GroupPreview>("/api/v1/device-groups/preview", {
      method: "POST",
      body: JSON.stringify({ rule }),
    }),
  groupFields: () =>
    request<{ fields: { name: string; label: string }[] }>(
      "/api/v1/device-groups/fields",
    ),
  renameDeviceGroup: (id: string, name: string) =>
    request<{ group: DeviceGroup }>(
      `/api/v1/device-groups/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify({ name }) },
    ),
  deleteDeviceGroup: (id: string) =>
    request<void>(`/api/v1/device-groups/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  evaluateGroups: () =>
    request<{ devices_moved: number }>("/api/v1/device-groups/evaluate", {
      method: "POST",
    }),

  rolloutStatus: () => request<RolloutStatus>("/api/v1/rollouts"),

  rolloutWindow: () => request<RolloutWindow>("/api/v1/rollouts/window"),

  setRolloutWindow: (w: RolloutWindow) =>
    request<RolloutWindow>("/api/v1/rollouts/window", {
      method: "PUT",
      body: JSON.stringify({
        enabled: w.enabled,
        start_minute: w.start_minute,
        end_minute: w.end_minute,
        days: w.days,
        timezone: w.timezone,
        ...(w.freeze_until
          ? { freeze_until: w.freeze_until, freeze_reason: w.freeze_reason }
          : {}),
      }),
    }),

  /** Widen by one ring. reason is the person's, recorded on the audit row.
   *  A 202 (past the pilot ring under the second-person gate) answers with
   *  approval_id and nothing has moved. */
  promoteRollout: (id: string, force = false, reason = "") =>
    request<{
      ring?: number;
      ring_name?: string;
      reason?: string;
      approval_id?: string;
      message?: string;
    }>(`/api/v1/rollouts/${id}/promote`, {
      method: "POST",
      body: JSON.stringify(reason ? { force, reason } : { force }),
    }),

  /** Promote through every remaining ring, after the pilot ring passed. */
  promoteRolloutThroughRings: (id: string, reason = "") =>
    request<RingWalk>(`/api/v1/rollouts/${id}/promote-all`, {
      method: "POST",
      ...(reason ? { body: JSON.stringify({ reason }) } : {}),
    }),

  haltRollout: (id: string, reason: string) =>
    request<{ status: string; reason: string }>(`/api/v1/rollouts/${id}/halt`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),

  /** Pause a rolling rollout: it stops widening and its soak clock stops,
   *  until someone resumes it. The reason is required and audited. */
  pauseRollout: (id: string, reason: string) =>
    request<{
      status: string;
      ring: number;
      ring_name: string;
      reason: string;
    }>(`/api/v1/rollouts/${id}/pause`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),

  /** Resume a paused rollout from the ring it was paused at. A 202 (on the
   *  pilot ring under the second-person gate) answers with approval_id. */
  resumeRollout: (id: string, reason: string) =>
    request<{
      status?: string;
      ring?: number;
      ring_name?: string;
      approval_id?: string;
      message?: string;
    }>(`/api/v1/rollouts/${id}/resume`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),

  /** Close a moving or halted rollout and restore the version before it. */
  rollbackRollout: (id: string, note: string) =>
    request<PublishResult>(`/api/v1/rollouts/${id}/rollback`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),

  patchPackages: (state?: string) =>
    request<{ packages: PatchPackage[] }>(
      `/api/v1/patch/packages${state ? `?state=${encodeURIComponent(state)}` : ""}`,
    ),

  deletePatchPackage: (id: string, reason: string) =>
    request<void>(`/api/v1/patch/packages/${encodeURIComponent(id)}`, {
      method: "DELETE",
      body: JSON.stringify({ reason }),
    }),

  patchPackageAction: (
    id: string,
    action: "approve" | "reject" | "revoke",
    reason: string,
  ) =>
    request<PatchPackage>(
      `/api/v1/patch/packages/${encodeURIComponent(id)}/${action}`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  /** Stop install and repair of a package. uninstall also opens a removal
   *  deployment for approval. */
  blockPatchPackage: (id: string, reason: string, uninstall: boolean) =>
    request<{
      package_id: string;
      blocked: boolean;
      rollback_deployment_id?: string;
      note?: string;
    }>(`/api/v1/patch/packages/${encodeURIComponent(id)}/block`, {
      method: "POST",
      body: JSON.stringify({ reason, uninstall }),
    }),

  unblockPatchPackage: (id: string) =>
    request<{ blocked: boolean }>(
      `/api/v1/patch/packages/${encodeURIComponent(id)}/block`,
      { method: "DELETE" },
    ),

  patchBlocklist: () =>
    request<{ blocked: Array<{ package_id: string; reason: string }> }>(
      "/api/v1/patch/blocklist",
    ),

  patchInstallHalt: () =>
    request<PatchInstallHalt>("/api/v1/patch/install-halt"),

  setPatchInstallHalt: (halt: boolean, reason: string) =>
    request<PatchInstallHalt>("/api/v1/patch/install-halt", {
      method: "POST",
      body: JSON.stringify({ halt, reason }),
    }),

  patchDeployments: () =>
    request<{ deployments: PatchDeployment[] }>("/api/v1/patch/deployments"),

  createPatchDeployment: (body: PatchNewDeployment) =>
    request<PatchDeployment>("/api/v1/patch/deployments", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  patchDeployment: (id: string) =>
    request<{
      deployment: PatchDeployment;
      targets: PatchTarget[];
      prestage?: PatchPrestage[];
    }>(`/api/v1/patch/deployments/${encodeURIComponent(id)}`),

  patchDeploymentAction: (
    id: string,
    action: "pause" | "resume" | "cancel" | "advance" | "approve" | "reject",
    reason: string,
  ) =>
    request<PatchDeployment>(
      `/api/v1/patch/deployments/${encodeURIComponent(id)}/${action}`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  /** Advance through every remaining ring, after the first ring passed. */
  advancePatchDeploymentThroughRings: (id: string) =>
    request<{ deployment: PatchDeployment; walk: RingWalk }>(
      `/api/v1/patch/deployments/${encodeURIComponent(id)}/advance-all`,
      { method: "POST", body: "{}" },
    ),

  installStagedPatch: (id: string, scope: PatchInstallScope, reason: string) =>
    request<PatchInstallResult>(
      `/api/v1/patch/deployments/${encodeURIComponent(id)}/install`,
      { method: "POST", body: JSON.stringify({ scope, reason }) },
    ),

  retryFailedPatch: (id: string) =>
    request<{ retried: number }>(
      `/api/v1/patch/deployments/${encodeURIComponent(id)}/retry-failed`,
      { method: "POST", body: "{}" },
    ),

  patchNeeded: () => request<PatchNeeded>("/api/v1/patch/needed"),

  enforcement: () => request<EnforcementState>("/api/v1/enforcement"),

  /** The emergency stop. Engaging it may need a second approver, in which
   *  case the answer is the pending request (202), not the new state. */
  setEnforcement: (disabled: boolean, reason: string) =>
    request<EnforcementState & { approval_id?: string; message?: string }>(
      "/api/v1/enforcement",
      {
        method: "PUT",
        body: JSON.stringify({ disabled, reason }),
      },
    ),

  pinDeviceRing: (deviceID: string, ring: number) =>
    request<{ ring: number; ring_name: string; pinned: boolean }>(
      `/api/v1/devices/${deviceID}/ring`,
      { method: "PUT", body: JSON.stringify({ ring }) },
    ),

  unpinDeviceRing: (deviceID: string) =>
    request<{ ring: number; ring_name: string; pinned: boolean }>(
      `/api/v1/devices/${deviceID}/ring`,
      { method: "DELETE" },
    ),

  /**
   * Retires a device: revokes its certificates and blocks its machine id from
   * enrolling again. The stolen-laptop control.
   */
  retireDevice: (deviceID: string, reason: string) =>
    request<{ retired: string; certificates_revoked: number }>(
      `/api/v1/devices/${deviceID}/retire`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  /**
   * Asks the agent to remove itself from the machine. The command waits
   * until the device checks in. This does not revoke certificates.
   */
  /** Releases (puts back) or deletes one file in a device's quarantine vault. */
  quarantineAction: (
    deviceID: string,
    quarantineID: string,
    action: "release" | "delete",
    reason: string,
  ) =>
    request<{ command_id: string; status: string }>(
      `/api/v1/devices/${encodeURIComponent(deviceID)}/quarantine/${encodeURIComponent(quarantineID)}/${action}`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  removeAgent: (deviceID: string, reason: string) =>
    request<{ command_id: string; status: string }>(
      `/api/v1/devices/${deviceID}/remove-agent`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  /**
   * Lets a retired machine enroll again. Does not un-revoke anything — the
   * device gets a new certificate by enrolling, and the note says so.
   */
  reinstateDevice: (deviceID: string) =>
    request<{ reinstated: string; note: string }>(
      `/api/v1/devices/${deviceID}/reinstate`,
      { method: "POST" },
    ),

  /**
   * Cuts off the current credential without retiring the machine: the
   * suspected-key-compromise case, where IT will re-enroll it.
   */
  revokeDeviceCertificates: (deviceID: string, reason: string) =>
    request<{ certificates_revoked: number; note: string }>(
      `/api/v1/devices/${deviceID}/revoke-certificates`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  /**
   * Live ad-hoc query: asks one device a bounded, agent-answerable question
   * and waits for its reply. `table` names the fixed fact set to ask for —
   * `device_info` is the one the agent answers today — never arbitrary SQL
   * or a free-text question. A device that is offline comes back "pending"
   * rather than an error: the command stays queued for whenever it next
   * polls.
   */
  queryDevice: (deviceID: string, table: string) =>
    request<{
      command_id: string;
      status: "pending" | "completed" | "error";
      result?: Record<string, unknown>;
      error?: string;
    }>(`/api/v1/devices/${deviceID}/query`, {
      method: "POST",
      body: JSON.stringify({ table }),
    }),

  /**
   * Remote label-floor write: the console-dispatched side of
   * `dssonectl label set`/`clear`, for a file an earlier scan already reported
   * for this device. An empty `label` clears any existing floor instead of
   * setting one. Admin-only, unlike queryDevice — this changes what the
   * device's own decision loop and discovery scanner do with the file
   * afterward. Same async shape: a device that is offline comes back
   * "pending" rather than an error.
   */
  setDeviceLabel: (deviceID: string, path: string, label: string) =>
    request<{
      command_id: string;
      status: "pending" | "completed" | "error";
      result?: { path: string; label?: string; cleared?: boolean };
      error?: string;
    }>(`/api/v1/devices/${deviceID}/label`, {
      method: "POST",
      body: JSON.stringify({ path, label }),
    }),

  inventory: () =>
    request<{ inventory: InventoryRow[] | null }>("/api/v1/inventory").then(
      (r) => r.inventory ?? [],
    ),

  findings: (
    params: { label?: string; device_id?: string; limit?: number } = {},
  ) => {
    const query = new URLSearchParams();
    if (params.label) query.set("label", params.label);
    if (params.device_id) query.set("device_id", params.device_id);
    if (params.limit) query.set("limit", String(params.limit));
    const suffix = query.toString() ? "?" + query.toString() : "";
    return request<{ findings: FindingRow[] | null }>(
      "/api/v1/findings" + suffix,
    ).then((r) => r.findings ?? []);
  },

  discoveryExclusions: () =>
    request<{ patterns: string[] | null }>("/api/v1/discovery/exclusions").then(
      (r) => r.patterns ?? [],
    ),

  saveDiscoveryExclusions: (patterns: string[]) =>
    request<{ patterns: string[] }>("/api/v1/discovery/exclusions", {
      method: "PUT",
      body: JSON.stringify({ patterns }),
    }),

  datasets: () =>
    request<{ datasets: DatasetSummary[] | null }>("/api/v1/datasets").then(
      (r) => r.datasets ?? [],
    ),

  fingerprints: () =>
    request<{ fingerprints: FingerprintSummary[] | null }>(
      "/api/v1/fingerprints",
    ).then((r) => r.fingerprints ?? []),

  software: (
    params: { device_id?: string; name?: string; limit?: number } = {},
  ) => {
    const query = new URLSearchParams();
    if (params.device_id) query.set("device_id", params.device_id);
    if (params.name) query.set("name", params.name);
    if (params.limit) query.set("limit", String(params.limit));
    const suffix = query.toString() ? "?" + query.toString() : "";
    return request<{ software: SoftwareRow[] | null }>(
      "/api/v1/software" + suffix,
    ).then((r) => r.software ?? []);
  },

  /**
   * Streams a CSV to the indexer.
   *
   * The File is passed straight through as the request body rather than read
   * into a string first: the browser should not hold the customer list in
   * memory any longer than the server does, and fetch streams a File without
   * buffering it.
   *
   * `rows=0` lets the server pick a default filter size. A caller who knows the
   * row count can pass it for a tighter index; getting it wrong costs accuracy,
   * not correctness.
   */
  uploadDataset: (name: string, file: File) =>
    request<DatasetUpload>(
      "/api/v1/datasets?name=" + encodeURIComponent(name) + "&rows=0",
      { method: "POST", body: file, headers: { "Content-Type": "text/csv" } },
    ),

  deleteDataset: (name: string) =>
    request<{ deleted: string }>(
      "/api/v1/datasets/" + encodeURIComponent(name),
      { method: "DELETE" },
    ),

  /**
   * Streams a document to the fingerprint builder.
   *
   * The same reasoning uploadDataset's own comment gives: the browser should
   * not hold the document's text any longer than the server does.
   */
  uploadFingerprint: (name: string, file: File) =>
    request<FingerprintUpload>(
      "/api/v1/fingerprints?name=" + encodeURIComponent(name),
      {
        method: "POST",
        body: file,
        // The server reads Word, Excel, PowerPoint, OpenDocument and PDF for
        // their text and everything else as text; the type is informational.
        headers: { "Content-Type": file.type || "application/octet-stream" },
      },
    ),

  deleteFingerprint: (name: string) =>
    request<{ deleted: string }>(
      "/api/v1/fingerprints/" + encodeURIComponent(name),
      { method: "DELETE" },
    ),

  customDetectors: () =>
    request<{ detectors: CustomDetector[] | null }>(
      "/api/v1/detectors/custom",
    ).then((r) => r.detectors ?? []),

  /** The list plus the per-detector device rejections and content-feature state. */
  customDetectorsWithStatus: () =>
    request<{
      detectors: CustomDetector[] | null;
      content_features?: ContentFeatures;
    }>("/api/v1/detectors/custom").then((r) => ({
      detectors: r.detectors ?? [],
      contentFeatures: r.content_features,
    })),

  putCustomDetector: (input: CustomDetectorInput) =>
    request<CustomDetector>("/api/v1/detectors/custom", {
      method: "PUT",
      body: JSON.stringify(input),
    }),

  /** Runs a draft on sample text without saving it. */
  tryCustomDetector: (input: CustomDetectorInput & { sample: string }) =>
    request<{ matches: number; label: string }>(
      "/api/v1/detectors/custom/try",
      { method: "POST", body: JSON.stringify(input) },
    ),

  deleteCustomDetector: (slug: string) =>
    request<{ deleted: string }>(
      `/api/v1/detectors/custom/${encodeURIComponent(slug)}`,
      { method: "DELETE" },
    ),

  labels: () =>
    request<{ labels: TenantLabel[] | null }>("/api/v1/labels").then(
      (r) => r.labels ?? [],
    ),

  putLabel: (name: string, rank: number) =>
    request<TenantLabel>("/api/v1/labels", {
      method: "POST",
      body: JSON.stringify({ name, rank }),
    }),

  deleteLabel: (name: string) =>
    request<{ deleted: string }>("/api/v1/labels/" + encodeURIComponent(name), {
      method: "DELETE",
    }),

  siem: () =>
    request<{ destinations: SIEMDestination[] | null; lag_seconds: number }>(
      "/api/v1/siem",
    ).then((r) => ({
      destinations: r.destinations ?? [],
      lagSeconds: r.lag_seconds,
    })),

  putSIEMDestination: (input: SIEMDestinationInput) =>
    request<SIEMDestination>("/api/v1/siem", {
      method: "PUT",
      body: JSON.stringify(input),
    }),

  deleteSIEMDestination: (name: string) =>
    request<{ deleted: string }>("/api/v1/siem/" + encodeURIComponent(name), {
      method: "DELETE",
    }),

  /**
   * Sends one synthetic event.
   *
   * Resolves with `ok: false` rather than throwing when the collector refuses:
   * the failure text is the point of the button, and an exception would show a
   * generic message instead of the reason.
   */
  testSIEMDestination: (name: string) =>
    request<{ ok: boolean; error?: string }>(
      "/api/v1/siem/" + encodeURIComponent(name) + "/test",
      { method: "POST" },
    ),

  ticketing: () =>
    request<{ destinations: TicketingDestination[] | null }>(
      "/api/v1/ticketing",
    ).then((r) => ({ destinations: r.destinations ?? [] })),

  putTicketingDestination: (input: TicketingDestinationInput) =>
    request<TicketingDestination>("/api/v1/ticketing", {
      method: "PUT",
      body: JSON.stringify(input),
    }),

  /**
   * "Test connection" for a ServiceNow or Jira destination: one read with
   * the stored credential, nothing created. Resolves with ok false and the
   * vendor's reason rather than throwing, as createTicket does.
   */
  testTicketingDestination: (name: string) =>
    request<{ ok: boolean; detail?: string; error?: string }>(
      "/api/v1/ticketing/" + encodeURIComponent(name) + "/test",
      { method: "POST" },
    ),

  deleteTicketingDestination: (name: string) =>
    request<{ deleted: string }>(
      "/api/v1/ticketing/" + encodeURIComponent(name),
      { method: "DELETE" },
    ),

  /**
   * Files one incident as a ticket. Resolves with `ok: false` rather than
   * throwing when the destination refuses, the same reasoning
   * testSIEMDestination's own comment states: the failure text is the
   * point, not a generic exception message.
   */
  createTicket: (incidentId: string, destination?: string) =>
    request<{
      ok: boolean;
      destination?: string;
      error?: string;
      /** A native destination's record: its key and link, and whether it
       *  already existed. */
      external_key?: string;
      external_url?: string;
      existing?: boolean;
    }>("/api/v1/incidents/" + encodeURIComponent(incidentId) + "/ticket", {
      method: "POST",
      body: destination ? JSON.stringify({ destination }) : undefined,
    }),

  compliance: () =>
    request<{
      frameworks: ComplianceFramework[] | null;
      totals: ComplianceSummary;
    }>("/api/v1/compliance").then((r) => ({
      frameworks: r.frameworks ?? [],
      totals: r.totals,
    })),

  complianceGaps: () =>
    request<{ gaps: ComplianceGap[] | null }>("/api/v1/compliance/gaps").then(
      (r) => r.gaps ?? [],
    ),

  complianceHistory: () =>
    request<{ snapshots: ComplianceSnapshotRow[] | null }>(
      "/api/v1/compliance/history?limit=90",
    ).then((r) => r.snapshots ?? []),

  /**
   * One historical day's full per-control detail, the same shape the live
   * page renders -- a stored evaluation, not recomputed, so it can genuinely
   * answer "how were you doing on the 12th" after evidence has since
   * changed. 404s when that date has no recorded snapshot.
   */
  complianceSnapshot: (date: string) =>
    request<ComplianceSnapshotDetail>(`/api/v1/compliance/snapshots/${date}`),

  /**
   * Records today's status. A no-op when today already has one: the archive is
   * append-only, so the response says which happened rather than pretending.
   */
  takeComplianceSnapshot: () =>
    request<{ taken: boolean; note: string }>("/api/v1/compliance/snapshots", {
      method: "POST",
    }),

  /**
   * A data-subject access request. Admin-only on the server, and itself
   * audited there -- see handleDSARExport's own comment for why this is
   * narrower than the audit-log read the auditor role already has.
   */
  dsarExport: (identifier: string) =>
    request<SubjectExport>("/api/v1/dsar/export", {
      method: "POST",
      body: JSON.stringify({ identifier }),
    }),

  /**
   * The harder half of DSAR: irreversibly redacts identifier out of every
   * free-text column that names them. Admin-only and audited, the same as
   * dsarExport -- see handleDSARErase's own comment for why this needs the
   * same role, not a lighter one.
   */
  dsarErase: (identifier: string) =>
    request<SubjectErasure>("/api/v1/dsar/erase", {
      method: "POST",
      body: JSON.stringify({ identifier }),
    }),

  verifyAudit: () =>
    request<{ verified: boolean; rows_checked: number; detail?: string }>(
      "/api/v1/audit/verify",
    ),

  /**
   * The audit log itself.
   *
   * The table has been written since the first migration and read by nothing:
   * entries went in from twenty-seven distinct actions and the only thing that
   * could be asked of them was whether the hash chain was intact. So the
   * product could prove the trail had not been tampered with and could not show
   * it to the person asking — who is, by definition, someone without database
   * credentials.
   *
   * Paged on `seq`, the position in that chain, because two entries can share a
   * millisecond and a timestamp cursor would skip one or repeat it.
   */
  auditLog: (params: AuditQuery = {}) => {
    const query = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== "") query.set(k, String(v));
    }
    const suffix = query.toString() ? `?${query}` : "";
    return request<{ entries: AuditEntry[] | null; next_before?: number }>(
      `/api/v1/audit${suffix}`,
    ).then((r) => ({
      entries: r.entries ?? [],
      nextBefore: r.next_before,
    }));
  },

  /**
   * The action names this tenant's log actually contains.
   *
   * Read from the data rather than a list in the source. An action missing from
   * a hardcoded list is one an auditor cannot search for and will conclude
   * never happened.
   */
  auditActions: () =>
    request<{ actions: string[] | null }>("/api/v1/audit/actions").then(
      (r) => r.actions ?? [],
    ),

  retention: () => request<RetentionResponse>("/api/v1/retention"),

  /**
   * Sends only the fields being changed. The server treats an absent field as
   * "leave it alone", so a form that posts all three would overwrite a window
   * somebody else changed between the read and the save.
   */
  /**
   * `reason` matters only when the tenant requires a second person for
   * retention changes: the server then applies nothing and answers with the
   * queued request (`approval_id`) instead of the saved windows.
   */
  setRetention: (change: Partial<RetentionWindows> & { reason?: string }) =>
    request<
      | { retention: RetentionSettings; clamped: boolean }
      | { approval_id: string; status: string; message?: string }
    >("/api/v1/retention", { method: "PUT", body: JSON.stringify(change) }),

  /** RET-1: what a proposed change would shorten, and roughly how much the
   *  next sweep would delete at the new windows. Stores nothing. */
  retentionImpact: (change: Partial<RetentionWindows>) =>
    request<RetentionImpact>("/api/v1/retention/impact", {
      method: "POST",
      body: JSON.stringify(change),
    }),

  /** The workspace's legal hold, or null when none is in force. Readable by
   *  every role. */
  legalHold: () =>
    request<{ legal_hold: LegalHold | null }>(
      "/api/v1/retention/legal-hold",
    ).then((r) => r.legal_hold),

  /**
   * Places (or, while one is in force, re-dates and re-words) the hold.
   * Owner only and stepped up: the first attempt is refused with
   * step_up_required and the console's step-up prompt retries it.
   */
  setLegalHold: (reason: string) =>
    request<{ legal_hold: LegalHold }>("/api/v1/retention/legal-hold", {
      method: "PUT",
      body: JSON.stringify({ reason }),
    }).then((r) => r.legal_hold),

  /** Lifts the hold. Owner only and stepped up, like placing it. */
  releaseLegalHold: () =>
    request<{ released: boolean }>("/api/v1/retention/legal-hold", {
      method: "DELETE",
    }),

  /* --- Report packs, employee notice ------------------------------------ */

  reportPackFrameworks: () =>
    request<ReportPackFrameworks>("/api/v1/report-packs/frameworks"),
  reportPacks: (limit = 100) =>
    request<{ packs: ReportPack[] | null }>(
      `/api/v1/report-packs?limit=${limit}`,
    ).then((r) => r.packs ?? []),
  generateReportPacks: (body: {
    framework_ids: string[];
    from: string;
    to: string;
    /** gaps-p8 (GC3): "pdf" (the default) or "csv_zip". */
    format?: "pdf" | "csv_zip";
    /** R2 (G-86): the redacted copy — owners, user ids and IP addresses
     *  as stable pseudonyms; off by default. */
    redacted?: boolean;
  }) =>
    request<{ packs: ReportPack[] | null }>("/api/v1/report-packs", {
      method: "POST",
      body: JSON.stringify(body),
    }).then((r) => r.packs ?? []),
  reportSchedules: () =>
    request<{ schedules: ReportSchedule[] | null }>(
      "/api/v1/report-schedules",
    ).then((r) => r.schedules ?? []),
  createReportSchedule: (body: ReportScheduleInput) =>
    request<ReportSchedule>("/api/v1/report-schedules", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateReportSchedule: (
    id: string,
    body: ReportScheduleInput & { enabled: boolean },
  ) =>
    request<ReportSchedule>(
      `/api/v1/report-schedules/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(body) },
    ),
  deleteReportSchedule: (id: string) =>
    request<void>(`/api/v1/report-schedules/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  /** Runs a schedule now (RP-3): its packs for the period that ended
   *  yesterday, delivered as the schedule delivers them; the next run does
   *  not move. delivery_error says why produced packs were not delivered. */
  runReportSchedule: (id: string) =>
    request<{ packs: ReportPack[] | null; delivery_error?: string }>(
      `/api/v1/report-schedules/${encodeURIComponent(id)}/run`,
      { method: "POST" },
    ).then((r) => ({ packs: r.packs ?? [], deliveryError: r.delivery_error })),

  notice: () => request<NoticeSettings>("/api/v1/notice"),
  setNotice: (body: {
    published: boolean;
    contact_email: string;
    extra_text: string;
  }) =>
    request<NoticeSettings>("/api/v1/notice", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  /**
   * What the risk scorer's off-hours factor is evaluated against. Readable
   * by every role, the same as retention: it explains a number on a page
   * an analyst or auditor already reads.
   */
  workingHours: () => request<WorkingHours>("/api/v1/working-hours"),

  setWorkingHours: (change: Partial<WorkingHours>) =>
    request<WorkingHours>("/api/v1/working-hours", {
      method: "PUT",
      body: JSON.stringify(change),
    }),

  /**
   * What the risk scorer's privileged-actor factor is evaluated against.
   * Readable by every role for the same reason working hours is: it
   * explains why an event scored the way it did. An identifier must match
   * the exact form an endpoint reports (visible on Events or My Activity)
   * -- an email, an OS username, or a domain-qualified name are three
   * distinct strings here, not variations of one.
   */
  privilegedUsers: () => request<PrivilegedUsers>("/api/v1/privileged-users"),

  setPrivilegedUsers: (identifiers: string[]) =>
    request<PrivilegedUsers>("/api/v1/privileged-users", {
      method: "PUT",
      body: JSON.stringify({ identifiers }),
    }),

  incidentSLA: () =>
    request<{
      high_hours: number;
      medium_hours: number;
      low_hours: number;
      custom: boolean;
    }>("/api/v1/incident-sla"),

  setIncidentSLA: (body: {
    high_hours: number;
    medium_hours: number;
    low_hours: number;
  }) =>
    request<{
      high_hours: number;
      medium_hours: number;
      low_hours: number;
      custom: boolean;
    }>("/api/v1/incident-sla", { method: "PUT", body: JSON.stringify(body) }),

  /**
   * The risk-score-crossing-a-threshold trigger's own setting -- the SOAR
   * playbooks gap's second trigger, next to SLA breach, for the one action
   * this product already takes (file a ticket). Readable by every role for
   * the same reason working hours is: it explains why an incident got a
   * ticket filed for it.
   */
  riskTicketThreshold: () =>
    request<RiskTicketThreshold>("/api/v1/risk-ticket-threshold"),

  setRiskTicketThreshold: (threshold: number | null) =>
    request<RiskTicketThreshold>("/api/v1/risk-ticket-threshold", {
      method: "PUT",
      body: JSON.stringify({ threshold }),
    }),

  /**
   * Who gets copied on an escalation notice beyond an incident's own
   * assignee -- a manager or an on-call rotation, named directly since it
   * is frequently not a console user at all. Readable by every role for
   * the same reason working hours is: it explains who would be notified.
   */
  escalationContacts: () =>
    request<EscalationContacts>("/api/v1/escalation-contacts"),

  setEscalationContacts: (emails: string[]) =>
    request<EscalationContacts>("/api/v1/escalation-contacts", {
      method: "PUT",
      body: JSON.stringify({ emails }),
    }),

  // GET /api/v1/usage?days=7|30|90 -- consumption, peaks and quotas.
  usage: (days: UsageDays) =>
    request<UsageReport>(`/api/v1/usage?days=${days}`),

  // GET /api/v1/usage/export?days= -- events_per_day as CSV; a plain link,
  // so the browser handles the download and the filename the server sets.
  usageExportURL: (days: UsageDays) => `/api/v1/usage/export?days=${days}`,

  // GET /api/v1/onboarding -- the first-run checklist, derived server-side.
  onboarding: () => request<OnboardingState>("/api/v1/onboarding"),

  // POST /api/v1/onboarding/dismiss -- this user's "not now"; idempotent.
  dismissOnboarding: () =>
    request<{ dismissed: boolean; dismissed_at: string }>(
      "/api/v1/onboarding/dismiss",
      { method: "POST" },
    ),

  // POST /api/v1/onboarding/restore -- undoes this user's "not now": the
  // checklist shows on Overview and the page opens after sign-in again.
  restoreOnboarding: () =>
    request<{ dismissed: boolean }>("/api/v1/onboarding/restore", {
      method: "POST",
    }),

  // GET /api/v1/signup/availability?slug= (unauthenticated; 404 unless sign-up is on)
  signupAvailability: (slug: string) =>
    request<SignupAvailability>(
      `/api/v1/signup/availability?slug=${encodeURIComponent(slug)}`,
    ),

  // POST /api/v1/signup (unauthenticated): records the sign-up and emails its code
  startSignup: (body: SignupInput) =>
    request<SignupStarted>("/api/v1/signup", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  // POST /api/v1/signup/verify (unauthenticated): makes the workspace and signs its owner in
  verifySignup: (signup_id: string, code: string) =>
    request<SessionInfo>("/api/v1/signup/verify", {
      method: "POST",
      body: JSON.stringify({ signup_id, code }),
    }),

  // GET /api/v1/workspaces: every tenant the signed-in email belongs to.
  workspaces: () => request<WorkspaceList>("/api/v1/workspaces"),

  // POST /api/v1/workspaces/{slug}/switch: a new session in that tenant; the
  // old one is revoked, so the caller reloads the app afterwards.
  switchWorkspace: (slug: string) =>
    request<SessionInfo>(
      `/api/v1/workspaces/${encodeURIComponent(slug)}/switch`,
      { method: "POST" },
    ),
  // GET /api/v1/api-keys -- every programmatic credential the tenant holds,
  // with the scope vocabulary the server accepts. Admin-only.
  apiKeys: () => request<APIKeyList>("/api/v1/api-keys"),

  // POST /api/v1/api-keys -- mints a scoped key. The secret comes back here
  // and never again. expires_in_days 0 is "never", owners only.
  createAPIKey: (body: {
    name: string;
    scopes: string[];
    expires_in_days: number;
  }) =>
    request<CreatedAPIKey>("/api/v1/api-keys", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  // DELETE /api/v1/api-keys/{id} -- revokes one key. Scripts using it fail at once.
  revokeAPIKey: (id: string) =>
    request<{ revoked: boolean }>(
      `/api/v1/api-keys/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),

  // GET /api/v1/api-keys/limits -- the throttle every authenticated call is under.
  apiKeyLimits: () => request<APIKeyLimits>("/api/v1/api-keys/limits"),

  // GET /api/v1/search?q=&limit= -- the command palette's lookup, every role.
  search: (q: string, limit = 5) =>
    request<SearchResults>(
      `/api/v1/search?q=${encodeURIComponent(q)}&limit=${limit}`,
    ),

  // GET /api/v1/summary?range=24h|7d|30d — the dashboard over a chosen window.
  summaryRange: (range: SummaryRange) =>
    request<RangedSummary>(`/api/v1/summary?range=${range}`),

  // GET /api/v1/users?include_removed=1 -- the Members page's view of users
  members: (includeRemoved = false) =>
    request<{ users: Member[] | null }>(
      `/api/v1/users${includeRemoved ? "?include_removed=1" : ""}`,
    ).then((r) => r.users ?? []),

  // PATCH /api/v1/users/{id}
  changeRole: (id: string, role: string) =>
    request<{ role: string; changed: boolean }>(`/api/v1/users/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ role }),
    }),

  // POST /api/v1/users/{id}/suspend
  suspendUser: (id: string, reason: string) =>
    request<{ suspended: boolean; sessions_ended?: number }>(
      `/api/v1/users/${id}/suspend`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  // PUT /api/v1/users/{id}/evidence-access
  setEvidenceAccess: (id: string, allowed: boolean, reason: string) =>
    request<{ may_view_evidence: boolean; changed: boolean }>(
      `/api/v1/users/${id}/evidence-access`,
      { method: "PUT", body: JSON.stringify({ allowed, reason }) },
    ),

  // POST /api/v1/users/{id}/reinstate
  reinstateUser: (id: string) =>
    request<{ suspended: boolean }>(`/api/v1/users/${id}/reinstate`, {
      method: "POST",
      body: "{}",
    }),

  // DELETE /api/v1/users/{id}
  removeUser: (id: string, reason: string) =>
    request<{ removed: boolean; sessions_ended: number }>(
      `/api/v1/users/${id}`,
      { method: "DELETE", body: JSON.stringify({ reason }) },
    ),

  // POST /api/v1/users/{id}/sessions/revoke
  revokeUserSessions: (id: string) =>
    request<{ revoked: boolean; sessions_ended: number }>(
      `/api/v1/users/${id}/sessions/revoke`,
      { method: "POST", body: "{}" },
    ),

  // GET /api/v1/invitations
  invitations: () =>
    request<{ invitations: Invitation[] | null }>("/api/v1/invitations").then(
      (r) => r.invitations ?? [],
    ),

  /** The same read with the Owner or Admin invitations still waiting for a
   *  second person, which are not invitations yet. */
  invitationsAndPending: () =>
    request<{
      invitations: Invitation[] | null;
      pending?: PendingInvitation[] | null;
    }>("/api/v1/invitations").then((r) => ({
      invitations: r.invitations ?? [],
      pending: r.pending ?? [],
    })),

  // POST /api/v1/invitations
  createInvitations: (emails: string[], role: string) =>
    request<InvitationsCreated>("/api/v1/invitations", {
      method: "POST",
      body: JSON.stringify({ emails, role }),
    }),

  // POST /api/v1/invitations/{id}/resend
  resendInvitation: (id: string) =>
    request<{ invitation: Invitation; mail: "sent" | "not configured" }>(
      `/api/v1/invitations/${id}/resend`,
      { method: "POST", body: "{}" },
    ),

  // DELETE /api/v1/invitations/{id}
  revokeInvitation: (id: string) =>
    request<{ revoked: boolean }>(`/api/v1/invitations/${id}`, {
      method: "DELETE",
    }),

  // GET /api/v1/billing -- owners, admins and auditors.
  billing: () => request<BillingSummary>("/api/v1/billing"),

  // POST /api/v1/billing/plan -- owner only. Upgrades apply now; downgrades
  // are scheduled for period end; Enterprise answers ContactSales.
  changePlan: (body: { plan: string; cycle: string }) =>
    request<BillingSummary | ContactSales>("/api/v1/billing/plan", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  // POST /api/v1/billing/seats -- admin.
  addSeats: (add: number) =>
    request<BillingSummary>("/api/v1/billing/seats", {
      method: "POST",
      body: JSON.stringify({ add }),
    }),

  // POST /api/v1/billing/cancel -- owner only; the reason is required and
  // written to the audit log.
  cancelSubscription: (reason: string) =>
    request<{ billing: BillingSummary; notified: string }>(
      "/api/v1/billing/cancel",
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  // POST /api/v1/billing/keep -- owner only; undoes a cancellation.
  keepSubscription: () =>
    request<BillingSummary>("/api/v1/billing/keep", { method: "POST" }),

  // PUT /api/v1/billing/details -- admin.
  putBillingDetails: (body: BillingDetails & { payment_method_kind: string }) =>
    request<{ details: BillingDetails; payment_method: BillingPaymentMethod }>(
      "/api/v1/billing/details",
      { method: "PUT", body: JSON.stringify(body) },
    ),

  // GET /api/v1/billing/invoices -- owners, admins and auditors.
  billingInvoices: () =>
    request<{ invoices: BillingInvoice[] | null }>(
      "/api/v1/billing/invoices",
    ).then((r) => r.invoices ?? []),

  // GET /api/v1/billing/summary -- the ledger as a page: who collects, the
  // dunning state, this period's metered lines, and the newest invoices
  // with their line items. Owners, admins and auditors.
  billingSummary: () => request<BillingLedgerPage>("/api/v1/billing/summary"),

  // GET /api/v1/status -- public, no sign-in, no tenant data.
  status: () => request<PlatformStatus>("/api/v1/status"),

  // GET /api/v1/trust -- public, no sign-in: the trust page's static data.
  trust: () => request<TrustPage>("/api/v1/trust"),

  // GET /api/v1/releases -- the embedded release notes, newest first.
  releases: () => request<Releases>("/api/v1/releases"),

  // GET /api/v1/me/releases/seen -- how far this person has read.
  releasesSeen: () => request<ReleasesSeen>("/api/v1/me/releases/seen"),

  // POST /api/v1/me/releases/seen -- "mark all read" up to a version.
  markReleasesSeen: (version: string) =>
    request<ReleasesSeen>("/api/v1/me/releases/seen", {
      method: "POST",
      body: JSON.stringify({ version }),
    }),

  // GET /api/v1/webhooks -- the tenant's endpoints and the subscribable events
  webhooks: () =>
    request<{ endpoints: WebhookEndpoint[] | null; events: string[] | null }>(
      "/api/v1/webhooks",
    ).then((r) => ({ endpoints: r.endpoints ?? [], events: r.events ?? [] })),

  // POST /api/v1/webhooks -- creates an endpoint; the secret comes back once
  createWebhook: (url: string, events: string[]) =>
    request<WebhookSecretResponse>("/api/v1/webhooks", {
      method: "POST",
      body: JSON.stringify({ url, events }),
    }),

  // DELETE /api/v1/webhooks/{id}
  deleteWebhook: (id: string) =>
    request<{ deleted: string }>("/api/v1/webhooks/" + encodeURIComponent(id), {
      method: "DELETE",
    }),

  // POST /api/v1/webhooks/{id}/test -- a synchronous, signed test delivery
  testWebhook: (id: string) =>
    request<WebhookAttemptResponse>(
      "/api/v1/webhooks/" + encodeURIComponent(id) + "/test",
      { method: "POST" },
    ),

  // POST /api/v1/webhooks/{id}/rotate -- new secret once; old one valid 24 h
  rotateWebhookSecret: (id: string) =>
    request<WebhookSecretResponse>(
      "/api/v1/webhooks/" + encodeURIComponent(id) + "/rotate",
      { method: "POST" },
    ),

  // POST /api/v1/webhooks/{id}/pause and /resume
  setWebhookPaused: (id: string, paused: boolean) =>
    request<{ endpoint: WebhookEndpoint }>(
      "/api/v1/webhooks/" +
        encodeURIComponent(id) +
        (paused ? "/pause" : "/resume"),
      { method: "POST" },
    ),

  // GET /api/v1/webhooks/deliveries?limit= -- newest first
  webhookDeliveries: (limit = 50) =>
    request<{ deliveries: WebhookDelivery[] | null }>(
      "/api/v1/webhooks/deliveries?limit=" + limit,
    ).then((r) => r.deliveries ?? []),

  // POST /api/v1/webhooks/deliveries/{id}/retry -- sends a failed notice now
  retryWebhookDelivery: (id: string) =>
    request<WebhookAttemptResponse>(
      "/api/v1/webhooks/deliveries/" + encodeURIComponent(id) + "/retry",
      { method: "POST" },
    ),

  // GET /api/v1/me/notification-preferences
  notificationPreferences: () =>
    request<NotificationPreferences>("/api/v1/me/notification-preferences"),

  // PUT /api/v1/me/notification-preferences -- rows not sent are left as they were
  setNotificationPreferences: (preferences: NotificationPreferenceInput[]) =>
    request<NotificationPreferences>("/api/v1/me/notification-preferences", {
      method: "PUT",
      body: JSON.stringify({ preferences }),
    }),

  // GET /api/v1/me/quiet-hours
  quietHours: () => request<QuietHours>("/api/v1/me/quiet-hours"),

  // PUT /api/v1/me/quiet-hours
  setQuietHours: (hours: QuietHours) =>
    request<QuietHours>("/api/v1/me/quiet-hours", {
      method: "PUT",
      body: JSON.stringify(hours),
    }),

  // POST /api/v1/me/notifications/test -- one email to the caller
  sendTestNotification: () =>
    request<{ sent: boolean; to: string }>("/api/v1/me/notifications/test", {
      method: "POST",
    }),

  // GET /api/v1/me/notifications?unread=1&limit= -- what the bell reads
  notifications: (opts: { unread?: boolean; limit?: number } = {}) => {
    const params = new URLSearchParams();
    if (opts.unread) params.set("unread", "1");
    if (opts.limit) params.set("limit", String(opts.limit));
    const query = params.toString();
    return request<NotificationFeed>(
      `/api/v1/me/notifications${query ? `?${query}` : ""}`,
    );
  },

  // POST /api/v1/me/notifications/read -- ids, or "all"
  // Returns the ids it marked (newer servers), for Mark all read's Undo.
  markNotificationsRead: (ids: string[] | "all") =>
    request<{ marked: number; ids?: string[] }>(
      "/api/v1/me/notifications/read",
      {
        method: "POST",
        body: JSON.stringify(ids === "all" ? { all: true } : { ids }),
      },
    ),

  // POST /api/v1/me/notifications/unread -- this person's own notices back
  // to unread: a row's dot, and the Undo after Mark all read.
  markNotificationsUnread: (ids: string[]) =>
    request<{ marked_unread: number }>("/api/v1/me/notifications/unread", {
      method: "POST",
      body: JSON.stringify({ ids }),
    }),

  // GET /api/v1/notification-routes (admin)
  notificationRoutes: () =>
    request<{ routes: NotificationRoute[] }>("/api/v1/notification-routes"),

  // POST /api/v1/notification-routes (admin)
  updateNotificationRouteEvents: (id: string, events: string[]) =>
    request<NotificationRoute>(
      `/api/v1/notification-routes/${encodeURIComponent(id)}`,
      {
        method: "PUT",
        body: JSON.stringify({ events }),
      },
    ),

  createNotificationRoute: (input: NotificationRouteInput) =>
    request<NotificationRoute>("/api/v1/notification-routes", {
      method: "POST",
      body: JSON.stringify(input),
    }),

  // DELETE /api/v1/notification-routes/{id} (admin, reason audited)
  deleteNotificationRoute: (id: string, reason: string) =>
    request<void>(`/api/v1/notification-routes/${encodeURIComponent(id)}`, {
      method: "DELETE",
      body: JSON.stringify({ reason }),
    }),

  // POST /api/v1/notification-routes/{id}/test (admin)
  testNotificationRoute: (id: string) =>
    request<{ delivered: boolean }>(
      `/api/v1/notification-routes/${encodeURIComponent(id)}/test`,
      { method: "POST" },
    ),

  // POST /api/v1/notification-routes/{id}/pause (admin)
  pauseNotificationRoute: (id: string) =>
    request<NotificationRoute>(
      `/api/v1/notification-routes/${encodeURIComponent(id)}/pause`,
      { method: "POST" },
    ),

  // POST /api/v1/notification-routes/{id}/resume (admin)
  resumeNotificationRoute: (id: string) =>
    request<NotificationRoute>(
      `/api/v1/notification-routes/${encodeURIComponent(id)}/resume`,
      { method: "POST" },
    ),

  // GET /api/v1/notifications/deliveries (admin, G-73)
  notificationDeliveries: (limit = 50) =>
    request<{ deliveries: NotificationDeliveryRow[] }>(
      `/api/v1/notifications/deliveries?limit=${limit}`,
    ).then((r) => r.deliveries ?? []),

  /* --- SCIM groups -----------------------------------------------------
   * The identity provider's view of "who belongs to which role group".
   * Reached with a bearer token rather than the session cookie, because
   * the server refuses a human session here (scimPrincipal: provisioning
   * is a key's job). `detail` is the SCIM error field, not `error`. */

  scimGroups: (bearer: string) =>
    request<ScimGroupList>("/scim/v2/Groups", {}, bearer).then(
      (r) => r.Resources ?? [],
    ),

  /** M-7: the same list, read-only, with the console session (Owners and
   *  Admins): reviewing the mappings needs no SCIM key. */
  scimGroupsView: () =>
    request<ScimGroupList>("/api/v1/scim-groups").then(
      (r) => r.Resources ?? [],
    ),

  scimGroup: (id: string, bearer: string) =>
    request<ScimGroup>(`/scim/v2/Groups/${encodeURIComponent(id)}`, {}, bearer),

  scimCreateGroup: (body: ScimGroupInput, bearer: string) =>
    request<ScimGroup>(
      "/scim/v2/Groups",
      {
        method: "POST",
        body: JSON.stringify(scimGroupBody(body)),
        headers: { "Content-Type": "application/scim+json" },
      },
      bearer,
    ),

  /** add/remove/replace in one body, the forms Okta and Entra send. */
  scimPatchGroup: (id: string, ops: ScimPatchOp[], bearer: string) =>
    request<ScimGroup>(
      `/scim/v2/Groups/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify({ Operations: ops }),
        headers: { "Content-Type": "application/scim+json" },
      },
      bearer,
    ),

  scimDeleteGroup: (id: string, bearer: string) =>
    request<void>(
      `/scim/v2/Groups/${encodeURIComponent(id)}`,
      { method: "DELETE" },
      bearer,
    ),

  /* --- RBAC: tenant-defined roles and their assignments. Reads admit
   * an owner or admin, or rbac.manage; every mutation needs rbac.manage,
   * and a caller may only grant what it holds itself -- the 403 detail
   * below names the exact permission it cannot pass on. */

  rbacPermissions: () => request<RbacPermissions>("/api/v1/rbac/permissions"),

  rbacRoles: () =>
    request<{ roles: RbacRole[] | null }>("/api/v1/rbac/roles").then(
      (r) => r.roles ?? [],
    ),

  /** M-5: the custom-role grants and edits waiting for a second person
   *  (the same read as rbacRoles; empty from an older server). */
  rbacPending: () =>
    request<{ pending?: RbacPendingGrant[] | null }>("/api/v1/rbac/roles").then(
      (r) => r.pending ?? [],
    ),

  rbacCreateRole: (body: RbacRoleInput) =>
    request<RbacRole>("/api/v1/rbac/roles", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  rbacUpdateRole: (name: string, body: RbacRoleInput) =>
    request<RbacRole>(`/api/v1/rbac/roles/${encodeURIComponent(name)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  rbacDeleteRole: (name: string) =>
    request<{ deleted: string }>(
      `/api/v1/rbac/roles/${encodeURIComponent(name)}`,
      { method: "DELETE" },
    ),

  rbacUserRoles: (userId: string) =>
    request<RbacUserRoles>(
      `/api/v1/rbac/users/${encodeURIComponent(userId)}/roles`,
    ),

  /** Replace a member's custom roles. Keeping one already held is never
   * re-checked; a new grant the caller does not fully hold is a 403
   * naming the permission. */
  rbacSetUserRoles: (userId: string, roles: string[]) =>
    request<RbacUserRoles>(
      `/api/v1/rbac/users/${encodeURIComponent(userId)}/roles`,
      { method: "PUT", body: JSON.stringify({ roles }) },
    ),

  /* --- Two-person change approval ------------------------------------
   * A tenant can require a second, different person to confirm three
   * sensitive actions. The list admits deciders, approval administrators
   * and auditors; deciding needs approval.decide, and never the
   * requester. */

  changeApprovals: (status?: ChangeApprovalStatus) => {
    const query = status ? `?status=${encodeURIComponent(status)}` : "";
    return request<{ approvals: ChangeApproval[] | null }>(
      `/api/v1/change-approvals${query}`,
    ).then((r) => r.approvals ?? []);
  },

  changeApprove: (id: string, note?: string) =>
    request<ChangeApproval>(
      `/api/v1/change-approvals/${encodeURIComponent(id)}/approve`,
      { method: "POST", body: JSON.stringify({ note }) },
    ),

  changeDeny: (id: string, note?: string) =>
    request<ChangeApproval>(
      `/api/v1/change-approvals/${encodeURIComponent(id)}/deny`,
      { method: "POST", body: JSON.stringify({ note }) },
    ),

  /** The requester only; the server refuses anyone else. */
  changeCancel: (id: string) =>
    request<ChangeApproval>(
      `/api/v1/change-approvals/${encodeURIComponent(id)}/cancel`,
      { method: "POST" },
    ),

  changeSettings: () =>
    request<{
      settings: Record<string, ChangeApprovalMode>;
      warnings: Record<string, string>;
    }>("/api/v1/change-approvals/settings"),

  /** approval.configure; the server re-answers with the full mode map. */
  changeSetSetting: (action: ChangeAction, mode: ChangeApprovalMode) =>
    request<{ settings: Record<string, ChangeApprovalMode> }>(
      "/api/v1/change-approvals/settings",
      {
        method: "PUT",
        body: JSON.stringify({ action, mode }),
      },
    ),

  /* --- Break-glass elevation: time-boxed, reason-required. -- */

  breakGlass: () =>
    request<{ grants: BreakGlassGrant[] | null }>("/api/v1/break-glass").then(
      (r) => r.grants ?? [],
    ),

  /** The same list, with whether the caller could start emergency access
   *  at all (BG-1): the analyst's built-in permission or a custom role's,
   *  never an auditor. Absent from a server that predates it. */
  breakGlassList: () =>
    request<{ grants: BreakGlassGrant[] | null; may_request?: boolean }>(
      "/api/v1/break-glass",
    ).then((r) => ({ grants: r.grants ?? [], mayRequest: r.may_request })),

  /**
   * Requests a break-glass elevation. With the owner's two-person rule on
   * the answer is the queued approval, not a grant: `queued: true` and a
   * `change_approval` waiting for a second person. The 202 is a success,
   * not an error, so a queued answer must not throw.
   */
  breakGlassRequest: (reason: string, minutes: number) =>
    request<BreakGlassGrant | QueuedBreakGlass>("/api/v1/break-glass", {
      method: "POST",
      body: JSON.stringify({ reason, minutes }),
    }),

  /** The holder, or breakglass.revoke. A 409 means the grant already
   * ended; a 403 that this person may only end their own grant. */
  breakGlassRevoke: (id: string, why?: string) =>
    request<BreakGlassGrant>(
      `/api/v1/break-glass/${encodeURIComponent(id)}/revoke`,
      { method: "POST", body: JSON.stringify(why ? { why } : {}) },
    ),

  // GET /api/v1/account
  account: () => request<AccountState>("/api/v1/account"),

  // POST /api/v1/auth/recovery -- the SSO break-glass sign-in, owners only
  recovery: (tenant: string, email: string, code: string) =>
    request<SessionInfo>("/api/v1/auth/recovery", {
      method: "POST",
      body: JSON.stringify({ tenant, email, code }),
    }),

  // POST /api/v1/auth/oidc/fallback -- break-glass session only
  oidcFallback: () =>
    request<{ otp_fallback_until: string }>("/api/v1/auth/oidc/fallback", {
      method: "POST",
    }),
};

/* --- Policy authoring and simulation -------------------------------------- */

export interface Policy {
  ID: string;
  TenantID: string;
  Name: string;
  Enabled: boolean;
  Severity: string;
  EvalOrder: number;
  CurrentVersion: number;
}

export interface DataCondition {
  detector?: string;
  label?: string;
  min_count?: number;
  min_confidence?: number;
  /** Where the file was downloaded from (Windows Mark-of-the-Web, macOS
   *  kMDItemWhereFroms); "example.com" or "*.example.com". Never matches on
   *  Linux, which records no origin. */
  source_domains?: string[];
}

export interface Condition {
  all?: Condition[];
  any?: Condition[];
  not?: Condition;
  channel?: string[];
  operation?: string[];
  data?: DataCondition;
  // The editor's form carries a control for it (the application selector
  // in its "who and where" panel), and the evaluator matches on it.
  application?: { processes?: string[] };
  destination?: {
    kinds?: string[];
    domains?: string[];
    groups?: string[];
    account?: "personal" | "corporate";
  };
}

export interface PolicyAction {
  verdict: string;
  notify_user?: boolean;
  message?: string;
  create_incident?: boolean;
  capture_evidence?: string;
  redact_content?: boolean;
  sanitize_attachment?: boolean;
  /** The choices a justify prompt offers; absent means free text only. */
  reasons?: string[];
  /** One line the person who is stopped reads: what to do instead. */
  instead?: string;
  /** https URL of the sanctioned AI tool; an ai_prompt block offers
   *  "Use <tool> instead". */
  approved_ai_tool?: string;
  /** The message in other languages, by language tag ("hi"); gaps-p5 GA24. */
  translations?: Record<string, string>;
  /** https link to the organisation's data-handling policy; gaps-p5 GA24. */
  policy_link?: string;
}

export interface PolicyDocument {
  match: Condition;
  action: PolicyAction;
  /** Set on a device-control rule (lib/deviceControl.ts). The server compiles
   *  match and action from it on every save. */
  device_control?: import("./deviceControl").DeviceRule;
}

export interface PolicyDetail extends Policy {
  document: PolicyDocument;
  /** The list's plain line and the source template (gaps-p5). */
  description?: string;
  template_id?: string;
}

export interface PolicyVersion {
  version: number;
  document: PolicyDocument;
  created_at: string;
  // A raw user id, not resolved to an email the way Incident's
  // assigned_email/Device's RetiredByEmail already are -- no join exists for
  // it yet. Left out of the history panel rather than shown as a UUID.
  created_by?: string;
  /** A draft version someone discarded (gaps-p5 GA22). */
  discarded?: boolean;
  /** The author's email, when still known. */
  created_by_email?: string;
}

export interface SimulationSample {
  event_id: string;
  occurred_at: string;
  user?: string;
  channel: string;
  object_path?: string;
  label?: string;
  actual: string;
  simulated: string;
}

export interface SimulationResult {
  evaluated: number;
  available: number;
  since: string;
  matched: number;
  by_verdict: Record<string, number>;
  newly_blocked: number;
  affected_users: number;
  affected_devices: number;
  samples: SimulationSample[] | null;
  /** gaps-p5 GA21: the breakdown (see lib/api-p5.ts SimulationDevice). */
  by_channel?: Record<string, number>;
  devices?: import("./api-p5").SimulationDevice[];
  enforce_matched?: number;
  monitor_matched?: number;
  would_stop?: number;
  only_logged?: number;
  /** What the live version matched in the same window, when asked for. */
  live?: { version: number; matched: number };
}

export interface PolicyInput {
  name: string;
  severity: string;
  eval_order: number;
  enabled: boolean;
  document: PolicyDocument;
  /** The line under the name on the list; omitted leaves it as it is. */
  description?: string;
  /** The catalogue template a new policy came from (create only). */
  template_id?: string;
}

/* --- Policy templates: the gallery's catalogue ---------------------------- */

// The Read API behind the template gallery: one ready-made policy per common
// case, grouped into packs by use case, the DPDP Act 2023 pack first. The
// catalogue is the control plane's own content (internal/server/api's
// policy_templates.go), served by GET /api/v1/policy-templates with a
// country filter, and the console turns a chosen card into the editor's
// EditorState through lib/templates.ts.

export interface PolicyTemplate {
  id: string;
  pack: string;
  title: string;
  sentence: string;
  /** The market the template is written for; the unscoped default is "". */
  country?: string;
  severity: string;
  /** The badge: "log" (record), "warn" or "block". */
  verdict: string;
  name: string;
  message?: string;
  document: PolicyDocument;
  /** Framework ids the template helps with (gaps-p5 GA25). */
  frameworks?: string[];
}

export interface TemplatePack {
  id: string;
  label: string;
  blurb: string;
  country?: string;
  count: number;
  templates: PolicyTemplate[];
}

export interface PolicyTemplates {
  countries: string[];
  count: number;
  packs: TemplatePack[];
  /** The frameworks the kept templates help with (gaps-p5 GA25). */
  frameworks?: import("./api-p5").TemplateFramework[];
}

export const policyApi = {
  get: (id: string) => request<PolicyDetail>(`/api/v1/policies/${id}`),

  create: (body: PolicyInput) =>
    request<Policy>("/api/v1/policies", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  update: (id: string, body: PolicyInput) =>
    request<{ version: number }>(`/api/v1/policies/${id}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  /**
   * Turns one policy on or off without touching its rule.
   *
   * Distinct from `update`, which publishes a new immutable version of the
   * document every time by design. Three reasons this is its own call and not
   * an `update` with the flag flipped:
   *
   * The editor can only represent part of the policy model, so routing a
   * disable through it could publish a rule matching different traffic than the
   * one in force — silently, and usually more of it. The version history becomes unreadable when consecutive versions
   * hold byte-identical documents. And the audit record should say somebody
   * switched a control off, not that they edited one.
   */
  setEnabled: (id: string, enabled: boolean) =>
    request<{ enabled: boolean }>(`/api/v1/policies/${id}/enabled`, {
      method: "POST",
      body: JSON.stringify({ enabled }),
    }),

  remove: (id: string) =>
    request<{ deleted: boolean }>(`/api/v1/policies/${id}`, {
      method: "DELETE",
    }),

  versions: (id: string) =>
    request<{ versions: PolicyVersion[] | null }>(
      `/api/v1/policies/${id}/versions`,
    ).then((r) => r.versions ?? []),

  /** Saves an earlier version's rule as a new version of the same policy
   *  (audited policy.restore, with the reason). Nothing is published. */
  restoreVersion: (id: string, version: number, reason?: string) =>
    request<{ version: number; restored_from: number; replaced: number }>(
      `/api/v1/policies/${id}/versions/${version}/restore`,
      { method: "POST", body: JSON.stringify({ reason: reason ?? "" }) },
    ),

  simulate: (body: {
    name: string;
    severity: string;
    document: PolicyDocument;
    window_days?: number;
    /** Also replay this policy's live version over the same window. */
    policy_id?: string;
  }) =>
    request<SimulationResult>("/api/v1/policies/simulate", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  simulateBundle: () =>
    request<SimulationResult>("/api/v1/bundles/simulate", { method: "POST" }),

  // The template catalogue. The country filter is the "India first" in the
  // product's own words: an empty string keeps the whole catalogue, and a
  // market the catalogue has no pack for answers an empty one.
  templates: (country?: string) =>
    request<PolicyTemplates>(
      `/api/v1/policy-templates${
        country ? `?country=${encodeURIComponent(country)}` : ""
      }`,
    ),
};

/* --- Compliance ----------------------------------------------------------- */

export type ControlStatus = "satisfied" | "gap" | "manual" | "unknown";

export interface ComplianceFinding {
  probe_id: string;
  status: ControlStatus;
  summary: string;
  detail?: Record<string, unknown>;
  measured_at: string;
}

export interface ComplianceControl {
  ref: string;
  title: string;
  requirement: string;
  severity: "critical" | "high" | "medium" | "low";
  note?: string;
  status: ControlStatus;
  /** The evidence, returned for passing controls too: "why do you believe
   *  this" is the question the page exists to answer. */
  findings: ComplianceFinding[];
}

export interface ComplianceSummary {
  total: number;
  satisfied: number;
  gaps: number;
  manual: number;
  unknown: number;
}

export interface ComplianceFramework {
  id: string;
  name: string;
  authority: string;
  controls: ComplianceControl[];
  summary: ComplianceSummary;
}

export interface ComplianceGap {
  probe_id: string;
  summary: string;
  severity: "critical" | "high" | "medium" | "low";
  controls: { framework: string; ref: string; title: string }[];
}

export interface ComplianceSnapshotRow {
  id: string;
  taken_on: string;
  taken_at: string;
  created_by?: string;
  controls_total: number;
  controls_satisfied: number;
  controls_gaps: number;
  controls_manual: number;
  controls_unknown: number;
}

export interface ComplianceSnapshotDetail extends ComplianceSnapshotRow {
  document: {
    frameworks: ComplianceFramework[];
    evaluated_at: string;
  };
}

/* --- Retention ------------------------------------------------------------ */

/** One window in a proposed retention change (POST /api/v1/retention/impact). */
export interface RetentionImpactClass {
  key: "events" | "evidence" | "lake" | "incidents";
  field: keyof RetentionWindows;
  from_days: number;
  to_days: number;
  shortened: boolean;
  /** Rows the next sweep deletes (or, for evidence, clears) at the new
   *  window; null when the server cannot count it (the log lake) or the
   *  window is not getting shorter. */
  rows: number | null;
  /** The count stopped at the server's cap: at least that many. */
  rows_capped?: boolean;
}

export interface RetentionImpact {
  classes: RetentionImpactClass[];
  clamped: boolean;
  plan_cap_days: number;
  /** The scope of a legal hold in force, when there is one. */
  legal_hold?: string;
}

export interface RetentionWindows {
  event_days: number;
  evidence_days: number;
  incident_days: number;
  /** Cold log-lake window. Always sent by the server, but the retention form
   *  does not show it yet: the lake is off by default and the response does not
   *  say whether it is on, so a row for it would mislead on most deployments. */
  lake_days?: number;
}

export interface RetentionSettings extends RetentionWindows {
  updated_at?: string;
  updated_by?: string;
  // Resolved from updated_by the same way Device.RetiredByEmail and
  // Incident's own assigned_email/resolved_email already are -- a raw id
  // answers nothing on its own. Empty, not absent-as-an-error, when the
  // account has since been deleted or no change was ever recorded.
  updated_by_email?: string;
  /** True when nothing has been configured and these are the shipped windows.
   *  Shown as such rather than as numbers somebody appears to have chosen. */
  is_default: boolean;
}

export interface RetentionResponse {
  retention: RetentionSettings;
  /** The most days of history the plan keeps, 0 for no cap. The sweep deletes
   *  at the shorter of this and a configured window, so a longer window takes
   *  no effect. */
  plan_cap_days?: number;
  limits: {
    min_event_days: number;
    min_evidence_days: number;
    min_incident_days: number;
    min_lake_days?: number;
    max_days: number;
  };
  /** Classes the sweep does not touch, with the reason. Sent by the server so
   *  that a page listing three windows cannot be read as listing all the data
   *  this product holds. */
  not_swept: { class: string; reason: string }[];
  /** Every kind of data, with what applies to it. Absent from servers that
   *  predate the retention settings page. */
  classes?: RetentionClass[];
}

/**
 * One kind of data the product keeps, as the retention settings page shows
 * it. `field` is present when the window is editable through PUT
 * /api/v1/retention; null days mean "kept indefinitely" (or, for set_days,
 * "not set by this tenant").
 */
export interface RetentionClass {
  key: string;
  label: string;
  description: string;
  field?: "event_days" | "evidence_days" | "incident_days" | "lake_days";
  set_days: number | null;
  default_days: number | null;
  effective_days: number | null;
  plan_cap_days: number;
  min_days?: number;
  max_days?: number;
  note: string;
}

/** A tenant legal hold (GET/PUT /api/v1/retention/legal-hold). What it
 *  protects is described, once, in lib/legalHold.ts. */
export interface LegalHold {
  held_at: string;
  held_by?: string;
  /** Empty when the holder's account has since been deleted. */
  held_by_email?: string;
  reason: string;
  /** gaps-p8: "workspace" (everything) or "scoped" (only the named people
   *  and devices). Absent from a server that predates scoped holds. */
  scope?: "workspace" | "scoped";
  people?: string[];
  device_ids?: string[];
}

/* --- Report packs --------------------------------------------------------- */

export type ReportCadence = "weekly" | "monthly" | "quarterly";

export interface ReportPackFrameworks {
  frameworks: {
    id: string;
    name: string;
    authority: string;
    /** gaps-p8 (GC3): what a pack generated now lists, control by control. */
    contents?: {
      ref: string;
      title: string;
      status: ControlStatus;
      covered: boolean;
      outside_docs?: number;
    }[];
  }[];
  cadences: ReportCadence[];
  /** Whether the deployment can send email at all. Without it a schedule
   *  can only save its packs for download. */
  mail_configured: boolean;
  /** gaps-p8 (GC3): the pack formats and deliveries the server accepts, and
   *  whether link delivery can work here (a mail relay and a public address). */
  formats?: ("pdf" | "csv_zip")[];
  deliveries?: ("email" | "link" | "download")[];
  link_ready?: boolean;
}

export interface ReportPack {
  id: string;
  framework_id: string;
  framework_name: string;
  period_from: string;
  period_to: string;
  generated_at: string;
  generated_by_email?: string;
  trigger: "on_demand" | "scheduled";
  schedule_id?: string;
  schedule_name?: string;
  summary: ComplianceSummary;
  size_bytes: number;
  /** Hex SHA-256 of the PDF, so a copy received by email can be matched. */
  sha256: string;
  emailed_to: string[] | null;
  email_error?: string;
  /** gaps-p8 (GC3): "pdf" or "csv_zip" (a ZIP of CSV files). */
  format?: "pdf" | "csv_zip";
}

export interface ReportScheduleInput {
  name: string;
  framework_ids: string[];
  cadence: ReportCadence;
  /** "link" (gaps-p8, GC3) emails an expiring download link instead of the file. */
  delivery: "email" | "download" | "link";
  recipients: string[];
  /** gaps-p8 (GC3): "pdf" (the default) or "csv_zip". */
  format?: "pdf" | "csv_zip";
}

export interface ReportSchedule extends ReportScheduleInput {
  id: string;
  enabled: boolean;
  next_run_at: string;
  last_run_at?: string;
  last_error?: string;
  created_at: string;
  created_by_email?: string;
}

/* --- Employee notice ------------------------------------------------------ */

export interface NoticeSettings {
  published: boolean;
  contact_email: string;
  extra_text: string;
  updated_at?: string;
  updated_by_email?: string;
  /** Absolute when the server knows its public address, else a path. */
  url: string;
  slug: string;
}

export interface WorkingHours {
  /** Minutes from midnight, in `timezone`. */
  start_minute: number;
  end_minute: number;
  /** A 7-bit mask, bit 0 Monday through bit 6 Sunday. */
  days: number;
  timezone: string;
}

export interface PrivilegedUsers {
  identifiers: string[];
}

export interface RiskTicketThreshold {
  /** null when the tenant has not opted in. */
  threshold: number | null;
}

export interface EscalationContacts {
  emails: string[];
}

/* --- Event search --------------------------------------------------------- */

/**
 * Query parameters for the event list.
 *
 * Mirrors store.EventFilter. Everything is optional and an empty value is
 * omitted from the query string entirely, so "no filter" and "filter on the
 * empty string" cannot be confused.
 */
/**
 * One USB vendor's footprint in the fleet, or — with an empty `vid` — the
 * removable-media activity that reported no vendor at all.
 *
 * There is no vendor *name*. Mapping 0781 to a manufacturer needs a sourced
 * table, and a guessed one is worse than a hex id: a plausible, wrong
 * manufacturer sitting in the evidence for an incident.
 */
export interface VendorUsage {
  vid: string;
  events: number;
  /** How many of this tenant's machines it was plugged into. The number that
   *  separates one person's work stick from something on every desk in the
   *  branch, which the event count alone cannot. */
  endpoints: number;
  /** Distinct product ids under this vendor — roughly, how many models. Can be
   *  zero: a vendor whose devices all reported an id and no product. */
  products: number;
  last_seen: string;
}

/**
 * Removable-media activity that reported no vendor at all.
 *
 * A separate shape from VendorUsage, because it genuinely has different fields:
 * no vendor id to filter on and no meaningful model count.
 */
export interface AnonymousMedia {
  events: number;
  endpoints: number;
  last_seen: string;
}

/**
 * One (label, channel, destination) edge in the data-flow rollup: how much
 * labelled data moved one way in the requested window.
 */
export interface DataFlowEdge {
  label: string;
  channel: string;
  destination_kind: string;
  events: number;
  /** The subset a policy actually stopped (Event.enforced), not just logged. */
  blocked: number;
  max_risk: number;
  last_seen: string;
}

/** One entry in the tenant's hash-chained audit log. */
export interface AuditEntry {
  /** Position in the chain. What makes an entry citable, and the paging cursor. */
  seq: number;
  occurred_at: string;
  /** Absent on entries written by a scheduled job rather than a person — the
   *  retention sweep is the one that exists today. Inventing an actor there
   *  would put somebody's name against a deletion they did not perform. */
  actor?: string;
  action: string;
  target_type?: string;
  target_id?: string;
  /** Operational detail: names, reasons, counts. Never the data an event was
   *  about. */
  detail?: Record<string, unknown>;
  /** Hex SHA-256. Lets a reader re-derive the chain with nothing but a hash
   *  implementation, which is why the column it covers is stored as text. */
  row_hash: string;
  /* gaps-p8 (GC2) enrichment, present on servers that have it. Entries
   * written before it (hash_version 1) have no role, address or client. */
  prev_hash?: string;
  hash_version?: number;
  actor_role?: string;
  ip?: string;
  user_agent?: string;
  result?: "success" | "denied" | "failed";
  sensitive?: boolean;
  before?: Record<string, unknown>;
  after?: Record<string, unknown>;
}

export interface AuditQuery {
  action?: string;
  actor?: string;
  target_type?: string;
  target_id?: string;
  since?: string;
  until?: string;
  before?: number;
  limit?: number;
}

/**
 * What a legal hold kept from one erasure request, as the server records it
 * (dsar_erasures.withheld): rows per category that the request would
 * otherwise have erased, with reason "legal_hold" and when the hold was set.
 * Never the hold's own reason. Categories are absent on servers that predate
 * them.
 */
export interface ErasureWithheld {
  reason: string;
  hold_since: string;
  note?: string;
  events?: number;
  incidents?: number;
  incident_notes?: number;
  approval_requests?: number;
  exception_grants?: number;
  false_positive_reports?: number;
  adaptive_escalations?: number;
  tamper_reports?: number;
  cleanup_tasks?: number;
  remote_sessions?: number;
  /** gaps-p8: the scope of the hold that kept the rows. */
  hold_scope?: "workspace" | "scoped";
}

/**
 * What EraseSubjectData touched: how many rows in each free-text column
 * named the erased identifier before the call, now redacted. While a legal
 * hold is in force every count is zero and `withheld` says what was kept.
 */
export interface SubjectErasure {
  identifier: string;
  erased: {
    events: number;
    incidents: number;
    incident_notes: number;
    approval_requests: number;
    exception_grants?: number;
    false_positive_reports?: number;
    adaptive_escalations?: number;
    tamper_reports?: number;
    withheld?: ErasureWithheld;
  };
}

/**
 * A data-subject access request's result: everything this tenant's database
 * holds about one person, keyed on their email.
 */
export interface SubjectExport {
  identifier: string;
  generated_at: string;
  /** What this export cannot see, stated up front rather than left implicit. */
  coverage_note: string;
  account?: {
    id: string;
    email: string;
    display_name?: string;
    role: string;
    may_view_evidence: boolean;
    disabled: boolean;
  };
  events: EventRow[];
  incidents: Incident[];
  incident_notes: {
    id: string;
    incident_id: string;
    author_email: string;
    body: string;
    created_at: string;
  }[];
  approval_requests: {
    id: string;
    device_id: string;
    channel: string;
    actor_user?: string;
    message: string;
    requested_at: string;
    status: string;
    decided_at?: string;
    note?: string;
  }[];
  audit_entries: AuditEntry[];
  /** Names every category that hit its page cap -- this export may not be
   *  complete for a subject with a long enough history. */
  truncated?: string[];
  // The categories below are absent from servers that predate them.
  false_positive_reports?: {
    device_id: string;
    event_id: string;
    policy_id?: string;
    comment?: string;
    reported_at: string;
  }[];
  exception_grants?: Record<string, unknown>[];
  adaptive_escalations?: {
    id: string;
    policy_id: string;
    trigger_count: number;
    created_at: string;
    expires_at: string;
    lifted_at?: string;
  }[];
  incident_tags?: { incident_id: string; tag: string; created_at: string }[];
  pseudonym_reveals?: {
    incident_id: string;
    revealed_at: string;
    revealed_by_email?: string;
  }[];
  tamper_reports?: {
    id: string;
    device_id: string;
    hostname: string;
    kind: string;
    detail: string;
    occurred_at: string;
    received_at: string;
  }[];
  /** Outlook add-in checks: a subset of `events`, listed apart. */
  mail_check_events?: EventRow[];
  /** Earlier erasures of this person, recorded beside the audit log. */
  erasures?: {
    erased_at: string;
    counts: Record<string, number>;
    /** Set when a legal hold kept the data from that request. */
    withheld?: ErasureWithheld;
  }[];
  /** A readable account of the export: per-category counts, and the same
   *  as plain text for the person who asked. */
  summary?: {
    categories: {
      key: string;
      label: string;
      count: number;
      truncated: boolean;
    }[];
    text: string;
  };
}

export interface EventQuery {
  incident_id?: string;
  device_id?: string;
  channel?: string;
  verdict?: string;
  /** Exact match on the reported user, not a substring. */
  actor?: string;
  /** Case-insensitive substring of the object path. */
  path?: string;
  /** Where it went. `destination_kind` is from DESTINATION_KINDS;
   *  `destination_vid` is four hex digits, matched case-insensitively;
   *  `destination_detail` is the exact hostname, serial or path. */
  destination_kind?: string;
  destination_vid?: string;
  destination_detail?: string;
  min_risk?: number;
  /** RFC3339. since/until bound the window; before is the paging cursor. */
  since?: string;
  until?: string;
  before?: string;
  limit?: number;
}

/**
 * The channels and verdicts the filter offers.
 *
 * Hard-coded here and asserted against the server's own allowlist by
 * TestTheConsoleFilterOffersOnlyRealChannels, rather than fetched: a dropdown
 * that needs a round trip before it can render is a dropdown that flickers, and
 * a list that silently drifts from what the server accepts is a search that
 * returns nothing and looks like an answer.
 */
export const EVENT_CHANNELS = [
  "ai_prompt",
  "ai_response",
  "app_launch",
  "archive",
  "bluetooth",
  "browser_upload",
  "clipboard",
  "cloud_sync",
  "code_push",
  "email",
  "file",
  "fim",
  "file_transfer",
  "messaging",
  "network_share",
  "print",
  "rdp",
  "removable",
  "screenshot",
  "usb",
] as const;

/**
 * Where an event went. The risk model's vocabulary, hard-coded for the same
 * reason as the channels above and checked against policy.DestinationKinds by
 * TestTheConsoleFilterOffersOnlyRealDestinationKinds.
 */
export const DESTINATION_KINDS = [
  "external",
  "internal",
  "personal",
  "printer",
  "removable",
  "share",
] as const;

export const EVENT_VERDICTS = [
  "allow",
  "approve",
  "block",
  "encrypt",
  "justify",
  "log",
  "quarantine",
  "warn",
] as const;

/**
 * The deployment's entitlement, from GET /api/v1/license.
 *
 * `licensed: false` is the multi-tenant service and every development build --
 * not an error, and not a reason to hide the rest of the console.
 */
/** What the operator says the deployment is (the server's -environment). */
export type DeploymentEnvironment =
  "production" | "staging" | "development" | "local" | "test";

export interface LicenseState {
  licensed: boolean;
  /** The server's -environment, sent with the licence; absent when the
   *  operator did not set one, and then the top bar shows no chip. */
  environment?: DeploymentEnvironment;
  id?: string;
  customer?: string;
  edition?: string;
  deployment: string;
  bound: boolean;
  note?: string;
  not_before?: string;
  expires_at?: string;
  status?: "valid" | "not_yet_valid" | "expired";
  in_grace: boolean;
  grace_ends_at?: string;
  seats_used: number;
  seats_max: number;
  over_seats: boolean;
  clock_behind: boolean;
  effective_at?: string;
}

/**
 * Detection content, from GET /api/v1/content.
 *
 * `distributing` is what the control plane is handing out; `fleet` is what the
 * endpoints report running. They are different facts and the second is the one
 * worth acting on.
 */
export interface ContentState {
  distributing: {
    version: number;
    released?: string;
    notes?: string;
    /** The most confidence each detector can report; a policy minimum above
     *  it can never be met. */
    confidence_ceilings?: Record<string, number>;
  };
  fleet: {
    reporting: number;
    on_version: number;
    behind: number;
    rejected: number;
  };
  /** Hostnames that refused a pack, capped. Present only when rejected > 0. */
  rejecting?: string[];
}

/**
 * Whether the fleet can block, from GET /api/v1/enforcement/capability.
 *
 * Distinct from the kill switch, which says whether the deployment is *willing*
 * to enforce. `silent` is devices set to enforce that report no kernel shim:
 * the console shows them enforcing and they block nothing.
 */
export interface EnforcementCapability {
  in_enforce: number;
  blocking: number;
  silent: number;
  monitoring: number;
  /** Hostnames that cannot block, capped. Present only when silent > 0. */
  not_blocking?: string[];
}

/**
 * One tenant the signed-in person belongs to, from GET /api/v1/workspaces.
 *
 * `role` is the role held *there*, not here. Every count is computed inside
 * that tenant; `seats.max` is null where nothing caps the fleet (the
 * multi-tenant service, every development build).
 */
export interface WorkspaceRow {
  id: string;
  slug: string;
  name: string;
  region: string;
  plan: string;
  role: string;
  seats: { used: number; max: number | null };
  reporting: number;
  open_incidents: number;
  overdue_incidents: number;
  /** Fleet mode: what devices are set to do ("off" = none reporting). */
  enforcement: "enforce" | "monitor" | "off";
  /** The tenant's emergency stop (kill switch) is engaged. */
  emergency_stop?: boolean;
  current: boolean;
  /** Labelled "test data only" (gaps-p9 GC12). */
  test_data?: boolean;
  /** The last activity of your own sessions there (gaps-p9 GC12). */
  last_opened_at?: string | null;
}

export interface WorkspaceList {
  workspaces: WorkspaceRow[];
}

/**
 * One API key, from GET /api/v1/api-keys: a scoped service-account token
 * joined with the account it belongs to. `scopes` is empty for a token
 * minted before scopes existed, which means everything its role allows.
 * `prefix` is the eight characters after dsdlp_sat_, "" for a key from
 * before that was stored. `expires_at` null is a never-expiring key.
 */
export interface APIKey {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  role: string;
  service_account_id: string;
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  created_by: string | null;
  created_at: string;
  usable: boolean;
}

export interface APIKeyList {
  keys: APIKey[];
  /** The vocabulary the server accepts, in display order. */
  scopes: string[];
}

/** POST /api/v1/api-keys. `token` is shown once and never returned again. */
export interface CreatedAPIKey {
  token: string;
  key: APIKey;
}

/**
 * GET /api/v1/api-keys/limits. `observed` is null when the limiter keeps no
 * readable running total, and `note` says so; the page shows the ceiling
 * either way.
 */
export interface APIKeyLimits {
  requests: {
    limit: number;
    window_seconds: number;
    scope: string;
    observed: number | null;
    note?: string;
  };
}

/** One lookup for the command palette, from GET /api/v1/search. Every group
 *  is always present; `exact` means the text named one thing outright and
 *  only its group is filled. */
export interface SearchResults {
  query: string;
  exact: boolean;
  devices: { id: string; hostname: string; user: string; status: string }[];
  users: { id: string; email: string; display_name: string; role: string }[];
  incidents: {
    id: string;
    /** The record number, shown as INC-0006; absent when it has none. */
    number?: number;
    summary: string;
    risk_score: number;
    status: string;
    user: string;
  }[];
  policies: { id: string; name: string; severity: string; enabled: boolean }[];
  datasets: { id: string; name: string; records: number }[];
}

/** The windows the dashboard can be viewed over. */
export type SummaryRange = "24h" | "7d" | "30d";

/**
 * Summary over one window, from GET /api/v1/summary?range=.
 *
 * `events_day` and `events_block_day` keep their names whatever the range
 * and cover the echoed `range`; everything that is not an event count is
 * the same figure the plain summary gives. `events_series` is one count per
 * bucket, oldest first: 24 hourly points over a day, 7 or 30 daily ones.
 */
export interface RangedSummary extends Summary {
  range: SummaryRange;
  incidents_opened: number;
  events_series: number[];
  /** G1: events_series split by channel group (browser, email, usb, cloud,
   *  ai, other); the six add up to events_series bucket for bucket. */
  events_series_by_channel?: Record<string, number[]>;
  /** G1: the same buckets, and their total, over the window before. */
  events_series_prev?: number[];
  events_prev?: number;
  /** G3: median hours from first seen to resolved, over the incidents
   *  resolved in the window (null when none was); the window before; per
   *  bucket. */
  mttr_hours?: number | null;
  mttr_hours_prev?: number | null;
  mttr_series?: (number | null)[];
  incidents_resolved?: number;
}

/* --- Billing -------------------------------------------------------------- */

/** One row of the plan catalogue, from GET /api/v1/billing. Prices are per
 *  device per month in paise; `custom` marks Enterprise, which has none. */
export interface BillingPlan {
  key: string;
  name: string;
  monthly_paise: number;
  yearly_paise: number;
  /** Seat ceiling, 0 for unlimited. */
  max_devices: number;
  custom: boolean;
  features: string[];
  /** The gated features this plan has. */
  includes: PlanFeature[];
  /** Most days of events and evidence kept, 0 for no cap. */
  retention_cap_days: number;
}

export interface BillingInvoice {
  id: string;
  number: string;
  period_start: string;
  period_end: string;
  seats: number;
  amount_paise: number;
  currency: string;
  status: "paid" | "open" | "refunded" | "trial";
  /**
   * The provider's own identifier for the collection: empty on a manual
   * invoice (nothing was collected, so nothing has a number), the dry-run's
   * sequence on a simulated one, and the charge id a real gateway hands back.
   */
  reference: string;
  /** Always null today: nothing generates the document yet. */
  pdf_url: string | null;
  created_at: string;
}

/** One metered paid-feature charge for the current period, from the usage
 *  report's metering block: priced live, kill switch applied. In paise. */
export interface UsageMeteringLine {
  product: string;
  feature: string;
  distinct_endpoints: number;
  unit_paise: number;
  amount_paise: number;
}

/** One line of an invoice: a metered add-on the tenant actually ran, with
 *  what it cost. The "why that number" detail beside an invoice total. */
export interface BillingInvoiceLine {
  product: string;
  feature: string;
  endpoints: number;
  unit_paise: number;
  amount_paise: number;
}

/**
 * The workspace's ledger as a page, from GET /api/v1/billing/summary: who
 * collects, the dunning state the machine answers with beside the record the
 * last provider event wrote, this period's metered lines, and the newest
 * invoices with their line items. Readable by owners, admins and auditors,
 * for the reason the ledger is: what a workspace owes is a governance fact.
 */
export interface BillingLedgerPage {
  /** The provider's name as the console shows it ("manual", "dry-run", ...). */
  provider: string;
  /** The dunning machine's live answer, with the record a webhook last wrote. */
  dunning: {
    /** The machine's answer at now, from the failed-charge clock. */
    state: "current" | "past_due" | "grace" | "service_stopped";
    /** The state the last provider event recorded; may lag `state`. */
    recorded_state: string;
    /** When the failed-charge clock started; null when nothing has failed. */
    payment_failed_at: string | null;
    /** When the recorded state was computed. */
    recorded_at: string | null;
    /** Present only while the clock runs: when service stops. */
    service_stops_at?: string;
  };
  /** This period's metered paid-feature lines, priced live, kill switch applied. */
  metering: {
    lines: UsageMeteringLine[];
    total_paise: number;
  };
  /** The five newest invoices with their line items. */
  invoices: {
    id: string;
    number: string;
    period_start: string;
    period_end: string;
    seats: number;
    amount_paise: number;
    currency: string;
    status: string;
    reference: string;
    created_at: string;
    lines: BillingInvoiceLine[];
  }[];
}

export interface BillingDetails {
  legal_name: string;
  gstin: string;
  invoice_email: string;
  po_number: string;
}

export interface BillingPaymentMethod {
  kind: "card" | "invoice" | "none";
  card_last4: string | null;
  card_expiry: string | null;
  /** "manual" until a payment processor is connected. */
  provider: string;
}

/**
 * The workspace's subscription, from GET /api/v1/billing.
 *
 * There is no payment processor behind this. The ledger is real -- plan,
 * seats, invoices -- and `payment_method.provider` says who collects, which
 * today is nobody automatically.
 */
export interface BillingSummary {
  plan: string;
  /** While `plan` is "trial", the plan the trial is of; null otherwise. */
  trial_of?: string | null;
  cycle: "monthly" | "yearly";
  region: string;
  seats: { used: number; limit: number; left: number; near_cap: boolean };
  pending_plan: string | null;
  period_ends_at: string | null;
  trial_ends_at: string | null;
  cancel_at_period_end: boolean;
  totals: {
    per_seat_paise: number;
    monthly_paise: number;
    period_paise: number;
    currency: string;
    custom: boolean;
  };
  details: BillingDetails;
  payment_method: BillingPaymentMethod;
  plans: BillingPlan[];
  /** The seat invoice the period-end sweep issues next, or null (gaps-p9 GC11). */
  next_invoice?: {
    at: string;
    plan: string;
    cycle: string;
    seats: number;
    period_start: string;
    period_end: string;
    amount_paise: number;
    currency: string;
  } | null;
}

/** POST /api/v1/billing/plan with Enterprise answers this, not a change. */
export interface ContactSales {
  result: "contact_sales";
  message: string;
}

/* --- Status page and release notes --------------------------------------- */

export type StatusLevel = "ok" | "degraded" | "outage";

/** One row of the public status page, from GET /api/v1/status. */
export interface StatusComponent {
  name: string;
  note: string;
  status: StatusLevel;
  /** Share of sampling ticks that answered ok over 90 days; null before the
   *  first tick has been recorded. */
  uptime_90d: number | null;
  /** One cell per day, oldest first, 90 long. "none" is a day with no
   *  samples -- drawn as unknown, never as healthy. */
  history: (StatusLevel | "none")[];
}

export type StatusIncidentState =
  "investigating" | "identified" | "monitoring" | "resolved";

export interface StatusUpdate {
  state: StatusIncidentState;
  text: string;
  created_at: string;
}

/** An operator-written incident. Updates are newest first. */
export interface StatusIncident {
  id: string;
  title: string;
  region: string;
  state: StatusIncidentState;
  created_at: string;
  updated_at: string;
  updates: StatusUpdate[];
}

export interface PlatformStatus {
  overall: StatusLevel;
  updated_at: string;
  /** The deployment's static region label; "" when the operator set none. */
  region: string;
  components: StatusComponent[];
  incidents: StatusIncident[];
}

/* --- Trust page ----------------------------------------------------------- */

/** Fixed vocabulary; the server sets the wording in status_label. */
export type TrustCertStatus =
  "not_started" | "audit_window_not_opened" | "in_progress" | "complete";

export interface TrustAdvisory {
  id: string;
  title: string;
  /** YYYY-MM-DD */
  published: string;
  updated: string;
  severity: "critical" | "high" | "medium" | "low" | "informational";
  cves: string[];
  affected: string;
  fixed_in: string;
  summary: string;
  details: string;
  action_required: string;
  credit: string;
  withdrawn: boolean;
  withdrawn_reason: string;
  /** The advisory's permanent server-rendered address. */
  permalink: string;
}

/** GET /api/v1/trust: operator-maintained data from docs/trust, plus the
 *  deployment's region and the compliance catalogue's counts. */
export interface TrustPage {
  updated_at: string;
  contact: { security_email: string; disclosure_url: string };
  hosting: {
    /** The deployment's -region label; "" when the operator set none. */
    deployment_region: string;
    statement: string;
    details: string[];
    signup_regions: { code: string; name: string; location: string }[];
  };
  compliance: {
    summary: string;
    url: string;
    frameworks: {
      id: string;
      name: string;
      authority: string;
      controls: number;
      checks: number;
      highlight: boolean;
      control_list?: { ref: string; title: string }[];
    }[];
  };
  documents: { id: string; title: string; url: string; note: string }[];
  never_collect: { item: string; detail: string; source: string }[];
  certifications: {
    name: string;
    status: TrustCertStatus;
    status_label: string;
    detail: string;
    as_of: string;
    evidence_url: string;
  }[];
  subprocessors_reviewed: string;
  subprocessors: {
    name: string;
    purpose: string;
    data: string;
    location: string;
    since: string;
    url: string;
  }[];
  /** Newest first. */
  advisories: TrustAdvisory[];
}

export type ReleaseKind = "feature" | "fix" | "security" | "deprecation";

/** One entry of docs/RELEASES.md, from GET /api/v1/releases. */
export interface ReleaseEntry {
  version: string;
  /** YYYY-MM-DD */
  date: string;
  kind: ReleaseKind;
  title: string;
  body: string;
  link?: { path: string; label: string };
}

export interface Releases {
  /** The newest version: what the sidebar's version link prints. */
  current: string;
  releases: ReleaseEntry[];
}

export interface ReleasesSeen {
  /** "" when this person never marked the notes read. */
  last_seen_release: string;
}

/* --- Outbound webhooks (Developers page) ---------------------------------- */

/**
 * One webhook endpoint, from GET /api/v1/webhooks.
 *
 * Note what is absent: the signing secret. The server returns it exactly
 * once, from create and from rotate, in a field of its own (see
 * WebhookSecretResponse); no list or detail shape ever carries it.
 */
export interface WebhookEndpoint {
  id: string;
  url: string;
  events: string[];
  enabled: boolean;
  /** The worker's verdict after three consecutive failures. */
  failing: boolean;
  last_delivery_at?: string;
  last_status?: number;
  /** Set while a rotated-out secret still verifies. */
  previous_valid_until?: string;
  created_by?: string;
  created_at: string;
}

export interface WebhookSecretResponse {
  endpoint: WebhookEndpoint;
  /** Shown once. */
  secret: string;
  previous_valid_until?: string;
}

export type WebhookDeliveryState =
  "queued" | "delivered" | "retrying" | "parked" | "skipped";

/** One line of "Recent deliveries", from GET /api/v1/webhooks/deliveries. */
export interface WebhookDelivery {
  id: string;
  endpoint_id: string;
  host: string;
  event: string;
  state: WebhookDeliveryState;
  attempt: number;
  max_attempts: number;
  status?: number;
  error?: string;
  duration_ms?: number;
  next_attempt_at?: string;
  delivered_at?: string;
  created_at: string;
}

/** The outcome of Send test or Retry now, which deliver synchronously. */
export interface WebhookAttemptResponse {
  ok: boolean;
  status: number;
  error?: string;
  delivery: WebhookDelivery;
}

/* --- PRD 33: discovery (internal/server/discovery, store/discovered.go) --- */

export type DiscoveredState = "new" | "deploy_requested" | "dismissed";

export interface EstateCounts {
  known: number;
  protected: number;
  unhealthy: number;
  no_agent: number;
  deploy_requested: number;
  coverage_percent: number;
  protected_percent: number;
}

export interface EstateSlice extends EstateCounts {
  name: string;
}

export interface EstateSummary {
  total: EstateCounts;
  by_os: EstateSlice[];
  by_department: EstateSlice[];
  by_location: EstateSlice[];
}

export interface DiscoveredAsset {
  id: string;
  source: string;
  source_ref: string;
  hostname: string;
  host_key: string;
  os: string;
  ip_address?: string;
  mac_address?: string;
  department?: string;
  location?: string;
  first_seen_at: string;
  last_seen_at: string;
  state: DiscoveredState;
  state_reason?: string;
  matched_device_id?: string;
}

/* --- PRD 45: partners (store/partners.go) --- */

export type PartnerRole =
  "partner_admin" | "partner_analyst" | "partner_readonly";
export type PartnerMaxRole = "admin" | "analyst" | "auditor";

export interface PartnerLink {
  partner_id: string;
  partner_name: string;
  partner_slug: string;
  customer_id: string;
  customer_name: string;
  customer_slug: string;
  max_role: PartnerMaxRole;
  how: "provisioned" | "code";
  linked_at: string;
  linked_by: string;
  revoked_at?: string;
  revoked_by?: string;
}

export interface PartnerCustomer {
  id: string;
  name: string;
  /** The customer organisation the workspace belongs to, if any. */
  organization?: string;
  slug: string;
  max_role: PartnerMaxRole;
  acts_as: string;
  linked_at: string;
  how: string;
  devices?: number;
  reporting?: number;
  open_incidents?: number;
  overdue_incidents?: number;
  patch_compliance_percent?: number | null;
  patch_endpoints?: number;
  unavailable?: boolean;
}

export interface PartnerStaff {
  user_id: string;
  email: string;
  role: PartnerRole;
  all_customers: boolean;
  customers: string[];
}

/* --- PRD 45 templates (store/templates.go, api/templates.go) --- */

export type TemplateField =
  "enabled" | "severity" | "stage" | "eval_order" | "min_severity" | "min_risk";

export interface PartnerTemplate {
  id: string;
  partner_id: string;
  partner_name?: string;
  kind: string;
  name: string;
  description: string;
  created_at: string;
  latest_version: number;
  overridable: TemplateField[];
  latest_notes?: string;
  adoptions: number;
  adopted_version?: number;
}

export interface TemplatePolicy {
  name: string;
  severity: string;
  eval_order: number;
  enabled: boolean;
  stage?: string;
}

export interface TemplatePlaybook {
  name: string;
  enabled: boolean;
  triggers: string[];
  min_severity?: string;
  min_risk?: number;
  steps: {
    type: string;
    route_kind?: string;
    destination?: string;
    tag?: string;
  }[];
}

export interface TemplateVersion {
  template_id: string;
  kind?: "policies" | "playbooks";
  version: number;
  document: {
    kind: string;
    policies?: TemplatePolicy[];
    playbooks?: TemplatePlaybook[];
  };
  overridable: TemplateField[];
  notes: string;
  published_at: string;
  published_by: string;
}

export interface TemplateAdoption {
  template_id: string;
  version: number;
  overrides: Record<string, Record<string, unknown>>;
  policy_names: string[];
  adopted_at: string;
  adopted_by: string;
}

export interface TemplateAdoptResult {
  version: number;
  overrides: Record<string, Record<string, unknown>>;
  dropped: string[] | null;
  plan: {
    valid: boolean;
    applied?: boolean;
    summary: Record<string, number>;
    changes: {
      name: string;
      action: string;
      fields?: string[];
      error?: string;
      uses?: string[];
    }[];
  };
}

/* --- PRD 45 branding and metering (store/partner_branding.go) --- */

export interface PartnerBranding {
  partner_id: string;
  display_name: string;
  support_email?: string;
  support_url?: string;
  support_phone?: string;
  has_logo: boolean;
  updated_at?: string;
}

export interface PartnerUsageMonth {
  customer_id: string;
  customer_name: string;
  customer_slug: string;
  days_metered: number;
  peak_devices: number;
  average_devices: number;
  device_days: number;
  peak_patch_endpoints: number;
}

/** The current month as YYYY-MM, for the usage pickers. */
export function thisMonth(now = new Date()): string {
  return `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, "0")}`;
}

export interface DeadLetter {
  id: string;
  device_id: string;
  event_id: string;
  reason_code: string;
  message: string;
  raw?: unknown;
  received_at: string;
  replay_count: number;
  last_replay_at?: string;
}

export type AppRuleMatch =
  | "sha256"
  | "path"
  | "name"
  | "publisher"
  | "thumbprint"
  | "team_id"
  | "package";
export type AppRuleAction = "block" | "allow";
export interface LearnedApp {
  path: string;
  sha256?: string;
  publisher?: string;
  team_id?: string;
  package?: string;
  devices: number;
  launches: number;
  last_seen: string;
  covered: boolean;
}
export interface AppLaunch {
  device_id: string;
  hostname: string;
  kind: string;
  path: string;
  sha256?: string;
  user?: string;
  parent?: string;
  launches: number;
  first_seen: string;
  last_seen: string;
}
export interface DeviceAdmins {
  device_id: string;
  hostname: string;
  os: string;
  admins: { account: string; group: string }[] | null;
  reported_at?: string;
}
export interface AdminChange {
  device_id: string;
  hostname: string;
  account: string;
  group: string;
  change: "added" | "removed";
  observed_at: string;
}
export interface AppControlDeviceStatus {
  device_id: string;
  hostname: string;
  os: string;
  method: "exec_gate" | "terminate_after_launch" | "none";
  native?: {
    kind: string;
    mode: string;
    state: string;
    detail?: string;
    not_expressed?: string[];
  };
  detail?: string;
  reported_at: string;
}
export interface UnauthorizedSoftware {
  device_id: string;
  hostname: string;
  name: string;
  version?: string;
  publisher?: string;
  status: "blocked" | "not_approved";
  last_seen: string;
}
export interface AppRule {
  id: string;
  match: AppRuleMatch;
  action?: AppRuleAction;
  value: string;
  note?: string;
  created_at: string;
  created_by?: string;
}

export interface Organization {
  id: string;
  name: string;
  created_at: string;
  created_by?: string;
}
export interface OrganizationView {
  organization: Organization | null;
  can_change: boolean;
  workspaces: {
    id: string;
    slug: string;
    name: string;
    plan: string;
    current: boolean;
    role?: string;
    devices?: number;
    reporting?: number;
    open_incidents?: number;
  }[];
  attachable: { slug: string; name: string }[];
}

export type DiscoveryKind = "entra" | "azure" | "aws" | "gcp" | "ldap" | "sccm";

/** One item of the antivirus/EDR exclusion list (Rule 22). */
export type AVExclusionItem = { path: string; why: string };

/** One operating system's antivirus/EDR exclusions, generic and per product. */
export type AVExclusionList = {
  os: "windows" | "darwin" | "linux";
  version: number;
  folders: AVExclusionItem[];
  binaries: AVExclusionItem[];
  processes: AVExclusionItem[];
  services: AVExclusionItem[];
  drivers?: AVExclusionItem[];
  sha256: string;
  vendors: {
    id: string;
    name: string;
    where: string;
    notes?: string;
    entries: { kind: string; value: string }[];
  }[];
};

/** One run a network scanner reported (PRD 33, 0480). */
export type NetworkScanRun = {
  id: string;
  device_id: string;
  started_at: string;
  finished_at: string;
  received_at: string;
  subnets: string[];
  probed: number;
  found: number;
  new_without_agent: number;
  icmp: boolean;
  error?: string;
};

/** The workspace's active network scanning: the switch, its options and the scanners. */
export type NetworkScanners = {
  enabled: boolean;
  interval_hours: number;
  rate_per_second: number;
  ports: number[];
  max_prefix: number;
  can_designate: boolean;
  scanners: {
    device_id: string;
    hostname: string;
    os: string;
    last_scan?: NetworkScanRun;
  }[];
};
export interface DiscoverySourceRow {
  kind: DiscoveryKind;
  config: Record<string, unknown>;
  connected_at: string;
  last_read_at?: string;
  last_error?: string;
  read_count: number;
}

async function sendForBlob(
  path: string,
  form: FormData,
  extraHeaders: Record<string, string>,
): Promise<{ blob: Blob; name: string }> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: "POST",
      body: form,
      credentials: "same-origin",
      headers: extraHeaders,
    });
  } catch {
    throw new ApiError(0, NETWORK_ERROR);
  }
  if (!response.ok) {
    const text = await response.text();
    let body: unknown;
    try {
      body = text ? JSON.parse(text) : undefined;
    } catch {
      body = undefined;
    }
    const b = body as { error?: string; code?: unknown } | undefined;
    throw new ApiError(
      response.status,
      b?.error ?? `${response.status} ${response.statusText}`,
      typeof b?.code === "string" ? b.code : undefined,
      body,
    );
  }
  const cd = response.headers.get("Content-Disposition") ?? "";
  const m = /filename="?([^";]+)"?/.exec(cd);
  return { blob: await response.blob(), name: m?.[1] ?? "recovered" };
}

/**
 * An owner's recovery of a file the encrypt verdict encrypted (".dssenc"):
 * sent with a reason, answered with the original file. Goes through the same
 * hooks as every request, so a step-up is asked for and the call retried.
 */
export async function recoverEncryptedFile(
  file: Blob,
  reason: string,
): Promise<{ blob: Blob; name: string }> {
  const form = new FormData();
  form.append("reason", reason);
  form.append("file", file, "file.dssenc");
  const path = "/api/v1/encrypted-files/open";
  try {
    return await sendForBlob(path, form, hookHeaders());
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    for (const hook of requestHooks) {
      const recovered = hook.recover?.(err, (extra) =>
        sendForBlob(path, form, { ...hookHeaders(), ...extra }),
      );
      if (recovered) return (await recovered) as { blob: Blob; name: string };
    }
    throw err;
  }
}
