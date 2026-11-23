import { request } from "./api";

/**
 * Risk-adaptive DLP: the watchlist and stricter-on-repeat.
 *
 * Both only ever make enforcement stricter, for a fixed time, and neither
 * collects anything: a watch is configuration about a device group, and a
 * block is opened from events the endpoints already reported (a justify
 * verdict, the reason given, the rule and the user ref). The server decides;
 * the endpoint enforces what it was sent, offline too, until it expires.
 *
 * The rules here mirror the server's (internal/server/api/adaptive.go,
 * internal/server/store/adaptive.go) so the form refuses what the server
 * would refuse, and so the tests can check both sides without rendering.
 */

/* --- Types: mirror the Go structs ---------------------------------------- */

export interface AdaptiveSettings {
  watchlist_enabled: boolean;
  strict_repeat_enabled: boolean;
  strict_repeat_threshold: number;
  updated_at?: string;
  /** The workspace owner: may change the switches. */
  can_configure: boolean;
  /** An admin: may add watches and lift blocks. */
  can_manage: boolean;
}

export type WatchVerdict = "justify" | "block";

export interface WatchRule {
  policy_id: string;
  verdict: WatchVerdict;
}

export interface Watch {
  id: string;
  device_group_id: string;
  group_name: string;
  label: string;
  rules: WatchRule[];
  until: string;
  created_at: string;
  created_by?: string;
  revoked_at?: string;
  revoked_by?: string;
}

export interface Escalation {
  id: string;
  policy_id: string;
  policy_name: string;
  /** The user ref exactly as the endpoint's events carry it. */
  actor_user: string;
  trigger_count: number;
  created_at: string;
  expires_at: string;
  lifted_at?: string;
  lifted_by?: string;
}

export interface RefreshOutcome {
  ok: boolean;
  versions?: number[];
  held?: number;
  error?: string;
}

/* --- Limits: mirror store.MaxStrictRepeatThreshold, store.MaxWatchDays --- */

export const DEFAULT_THRESHOLD = 3;
export const MAX_THRESHOLD = 20;
export const MAX_WATCH_DAYS = 180;
export const MAX_LABEL_LEN = 120;
export const MAX_RULES = 50;

export const WATCH_VERDICTS: readonly { value: WatchVerdict; label: string }[] =
  [
    { value: "justify", label: "Ask for a reason" },
    { value: "block", label: "Block" },
  ];

export const DAY_CHOICES: readonly { days: number; label: string }[] = [
  { days: 7, label: "1 week" },
  { days: 14, label: "2 weeks" },
  { days: 30, label: "30 days" },
  { days: 60, label: "60 days" },
  { days: 90, label: "90 days" },
];

/* --- API ------------------------------------------------------------------ */

export const adaptiveApi = {
  settings: () => request<AdaptiveSettings>("/api/v1/adaptive/settings"),
  saveSettings: (
    patch: Partial<
      Pick<
        AdaptiveSettings,
        | "watchlist_enabled"
        | "strict_repeat_enabled"
        | "strict_repeat_threshold"
      >
    >,
  ) =>
    request<AdaptiveSettings>("/api/v1/adaptive/settings", {
      method: "PUT",
      body: JSON.stringify(patch),
    }),
  watches: () =>
    request<{ watches: Watch[] | null }>("/api/v1/adaptive/watchlist").then(
      (r) => r.watches ?? [],
    ),
  createWatch: (draft: WatchDraft) =>
    request<{ watch: Watch; refresh: RefreshOutcome }>(
      "/api/v1/adaptive/watchlist",
      { method: "POST", body: JSON.stringify(watchRequest(draft)) },
    ),
  revokeWatch: (id: string) =>
    request<{ watch: Watch; refresh: RefreshOutcome }>(
      `/api/v1/adaptive/watchlist/${encodeURIComponent(id)}/revoke`,
      { method: "POST" },
    ),
  escalations: () =>
    request<{ escalations: Escalation[] | null }>(
      "/api/v1/adaptive/escalations",
    ).then((r) => r.escalations ?? []),
  lift: (id: string) =>
    request<{ escalation: Escalation; refresh: RefreshOutcome }>(
      `/api/v1/adaptive/escalations/${encodeURIComponent(id)}/lift`,
      { method: "POST" },
    ),
};

/* --- The watch form ------------------------------------------------------- */

export interface WatchDraft {
  device_group_id: string;
  label: string;
  days: number;
  /** policy id -> the stricter verdict chosen, absent when not chosen. */
  rules: Record<string, WatchVerdict | undefined>;
}

export function emptyDraft(): WatchDraft {
  return { device_group_id: "", label: "", days: 30, rules: {} };
}

/** The chosen rules, in a stable order. */
export function chosenRules(draft: WatchDraft): WatchRule[] {
  return Object.entries(draft.rules)
    .filter((e): e is [string, WatchVerdict] => e[1] !== undefined)
    .map(([policy_id, verdict]) => ({ policy_id, verdict }))
    .sort((a, b) => a.policy_id.localeCompare(b.policy_id));
}

export function watchRequest(draft: WatchDraft) {
  return {
    device_group_id: draft.device_group_id,
    label: draft.label.trim(),
    days: draft.days,
    rules: chosenRules(draft),
  };
}

/**
 * What is wrong with the draft, in the words the form shows, or undefined
 * when the server would accept its shape. Whether each verdict is stricter
 * than the policy's own is the server's to say; it answers 400 naming the
 * policy.
 */
export function draftProblem(draft: WatchDraft): string | undefined {
  if (!draft.device_group_id) return "Choose the device group to watch.";
  if (draft.label.trim().length > MAX_LABEL_LEN)
    return `The label can be at most ${MAX_LABEL_LEN} characters.`;
  if (
    !Number.isInteger(draft.days) ||
    draft.days < 1 ||
    draft.days > MAX_WATCH_DAYS
  )
    return `A watch lasts between 1 and ${MAX_WATCH_DAYS} days.`;
  const rules = chosenRules(draft);
  if (rules.length === 0)
    return "Choose at least one policy to make stricter while the watch lasts.";
  if (rules.length > MAX_RULES)
    return `At most ${MAX_RULES} policies in one watch.`;
  return undefined;
}

export function thresholdProblem(n: number): string | undefined {
  if (!Number.isInteger(n) || n < 1 || n > MAX_THRESHOLD)
    return `Between 1 and ${MAX_THRESHOLD} justified overrides.`;
  return undefined;
}

/* --- State and wording ---------------------------------------------------- */

export type WatchState = "live" | "revoked" | "ended";

export function watchState(w: Watch, now = new Date()): WatchState {
  if (w.revoked_at) return "revoked";
  return new Date(w.until) > now ? "live" : "ended";
}

export type EscalationState = "blocking" | "lifted" | "ended";

export function escalationState(
  e: Escalation,
  now = new Date(),
): EscalationState {
  if (new Date(e.expires_at) > now) return "blocking";
  return e.lifted_at ? "lifted" : "ended";
}

/** Live rows first, then the most recent. */
export function sortWatches(rows: Watch[], now = new Date()): Watch[] {
  return [...rows].sort((a, b) => {
    const la = watchState(a, now) === "live" ? 0 : 1;
    const lb = watchState(b, now) === "live" ? 0 : 1;
    if (la !== lb) return la - lb;
    return b.created_at.localeCompare(a.created_at);
  });
}

export function sortEscalations(
  rows: Escalation[],
  now = new Date(),
): Escalation[] {
  return [...rows].sort((a, b) => {
    const la = escalationState(a, now) === "blocking" ? 0 : 1;
    const lb = escalationState(b, now) === "blocking" ? 0 : 1;
    if (la !== lb) return la - lb;
    return b.created_at.localeCompare(a.created_at);
  });
}

/** "3 days left", "5 hours left", "under an hour left", or "" once ended. */
export function timeLeft(untilIso: string, now = new Date()): string {
  const ms = new Date(untilIso).getTime() - now.getTime();
  if (ms <= 0) return "";
  const hours = ms / 3_600_000;
  if (hours < 1) return "under an hour left";
  if (hours < 48) {
    const h = Math.floor(hours);
    return `${h} hour${h === 1 ? "" : "s"} left`;
  }
  const d = Math.floor(hours / 24);
  return `${d} day${d === 1 ? "" : "s"} left`;
}

export function verdictLabel(v: string): string {
  return WATCH_VERDICTS.find((o) => o.value === v)?.label ?? v;
}

/** "Block: Customer data to USB; Ask for a reason: Source code" */
export function rulesLine(
  rules: WatchRule[],
  policyName: (id: string) => string,
): string {
  return rules
    .map((r) => `${verdictLabel(r.verdict)}: ${policyName(r.policy_id)}`)
    .join("; ");
}

/** What the switch says it does, with the owner's threshold in it. */
export function strictRepeatSummary(threshold: number): string {
  const n =
    threshold === 1
      ? "one justified override"
      : `${threshold} justified overrides`;
  return `When ${n} of the same rule by the same user land within 24 hours, that rule blocks for that user for the next 24 hours.`;
}

/** The refresh outcome as a sentence for the page, or undefined if silent. */
export function refreshNote(r: RefreshOutcome | undefined): string | undefined {
  if (!r) return undefined;
  if (!r.ok)
    return r.error ?? "Saved. Devices will receive it with the next publish.";
  if (r.held && r.held > 0)
    return "Saved. A device group whose rollout is halted keeps its current bundle until the rollout is resumed or rolled back.";
  return undefined;
}
