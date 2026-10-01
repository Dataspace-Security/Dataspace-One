import type { AccountState, RegionStatus } from "./api";

/**
 * Account-state copy, as pure functions of what GET /api/v1/account says.
 *
 * The server already decides the mode, the permissions, and a banner text
 * narrowed to its audience. What lives here is the console's own wording:
 * the full-page gate's title, body and the still-works / read-only / stopped
 * table from the States board, and the degraded-region notice. Kept out of
 * the component so the sentences can be tested without a DOM -- the wording
 * is the whole feature, the same reason licenseNotice is exported.
 */

export type Tone = "warning" | "error";

export interface BannerCopy {
  tone: Tone;
  text: string;
  /** The one action that fixes it. Absent when there is nothing to click. */
  action?: { label: string; to: string };
}

export interface GateRow {
  label: "Still works" | "Read-only" | "Stopped";
  value: string;
  tone: "good" | "warning" | "critical";
}

export interface GateCopy {
  tone: "warning" | "critical";
  title: string;
  body: string;
  rows: GateRow[];
  primary: { label: string; to: string; external?: boolean };
  /** "Export my data instead" -- which export, by mode. */
  secondary: { label: string; to: string };
  /** The suspension footnote from the board, by reason. Suspended only. */
  note?: string;
}

/** The three modes that replace the page rather than decorate it. */
export function isGated(state: AccountState | undefined): boolean {
  return (
    state?.mode === "trial_ended" ||
    state?.mode === "read_only" ||
    state?.mode === "suspended"
  );
}

/**
 * Paths the gate never covers: the way out of every gated state is paying,
 * so /billing stays reachable, and so does sign-in settings for the owner
 * fixing SSO on a break-glass session.
 */
export function gateExempt(pathname: string): boolean {
  return pathname.startsWith("/billing") || pathname.startsWith("/settings");
}

/**
 * The strip at the top of every page. Server text is preferred -- it is
 * already role-narrowed -- and only the action is resolved here, into a
 * console route. Null when the server sent no banner.
 */
export function accountBanner(
  state: AccountState | undefined,
): BannerCopy | null {
  const banner = state?.banner;
  if (!state || !banner) return null;
  const tone: Tone = banner.tone === "crit" ? "error" : "warning";
  const action = banner.action
    ? { label: banner.action, to: actionRoute(banner.action) }
    : undefined;
  return { tone, text: banner.text, action };
}

function actionRoute(action: string): string {
  switch (action) {
    case "Contact support":
      return "mailto:support@dataspace.app";
    default:
      return "/billing";
  }
}

/**
 * A banner is dismissable per day, never per trial. The key changes with
 * the mode and the day, so a dismissed trial countdown comes back tomorrow
 * and a dunning step that got worse comes back at once.
 */
export function bannerDismissKey(
  state: AccountState,
  now = new Date(),
): string {
  const day = now.toISOString().slice(0, 10);
  return `account-banner:${state.mode}:${state.dunning_step}:${day}`;
}

export function accountGate(
  state: AccountState,
  tenantName: string,
  now = new Date(),
): GateCopy | null {
  switch (state.mode) {
    case "trial_ended":
      return {
        tone: "warning",
        title: `Your trial ended on ${day(state.trial_ends_at)}`,
        body:
          "Agents on your devices keep running the last published bundle. " +
          "The console is read-only until a plan is chosen. Nothing has been " +
          `deleted; data is kept until ${day(state.data_kept_until)}.`,
        rows: standardRows(),
        primary: { label: "Choose a plan", to: "/billing" },
        secondary: { label: "Export my data instead", to: "/audit" },
      };
    case "read_only":
      if (state.plan === "cancelled") {
        // A subscription that ran out: the trial-ended gate's shape, with
        // no trial date to print and the same one way out.
        return {
          tone: "warning",
          title: `Your subscription ended on ${day(state.read_only_since)}`,
          body:
            "Agents on your devices keep running the last published bundle. " +
            "The console is read-only until a plan is chosen. Nothing has been " +
            `deleted; data is kept until ${day(state.data_kept_until)}.`,
          rows: standardRows(),
          primary: { label: "Choose a plan", to: "/billing" },
          secondary: { label: "Export my data instead", to: "/audit" },
        };
      }
      return {
        tone: "critical",
        title: `Read-only: payment ${daysSince(state.payment_failed_at, now)} days overdue`,
        body:
          "Agents keep enforcing the last published bundle. The console is " +
          "read-only until the card is updated and the charge goes through; " +
          `the account is suspended on ${day(suspendDay(state.payment_failed_at))} ` +
          "if it does not.",
        rows: standardRows(),
        primary: { label: "Update card", to: "/billing" },
        secondary: { label: "Export my data instead", to: "/audit" },
      };
    case "suspended": {
      const reason = state.suspended_reason ?? "non_payment";
      return {
        tone: "critical",
        title: `${tenantName || "This workspace"} is suspended`,
        body:
          `Suspended by Dataspace on ${day(state.suspended_at)} for ${reasonText(reason)}. ` +
          "Agents keep enforcing the last bundle. Sign-in is limited to owners, " +
          "who can read and export.",
        rows: [
          {
            label: "Still works",
            value: "Agents, enforcement, audit log",
            tone: "good",
          },
          {
            label: "Read-only",
            value: "Everything in the console",
            tone: "warning",
          },
          {
            label: "Stopped",
            value: "Sign-in for everyone but owners",
            tone: "critical",
          },
        ],
        primary: {
          label: "Contact support",
          to: "mailto:support@dataspace.app",
          external: true,
        },
        secondary: { label: "Export everything", to: "/audit" },
        note: suspendNote(reason),
      };
    }
    default:
      return null;
  }
}

function standardRows(): GateRow[] {
  return [
    {
      label: "Still works",
      value: "Agents, enforcement, audit log",
      tone: "good",
    },
    {
      label: "Read-only",
      value: "Policies, rollout, members",
      tone: "warning",
    },
    { label: "Stopped", value: "Enrollment, integrations", tone: "critical" },
  ];
}

export function reasonText(reason: string): string {
  switch (reason) {
    case "terms":
      return "a terms-of-service review";
    case "legal_hold":
      return "a legal hold";
    default:
      return "non-payment";
  }
}

function suspendNote(reason: string): string {
  switch (reason) {
    case "terms":
      return (
        "A named person at Dataspace owns the review and is reachable from " +
        "the support link. Target: a decision within 2 business days."
      );
    case "legal_hold":
      return (
        "Data is frozen, not deleted. Deletion requests queue behind the " +
        "hold. The hold reason is only shared with named owners."
      );
    default:
      return "Lifts automatically within a minute of a successful charge. Nothing to re-enable.";
  }
}

/**
 * The degraded-region strip, from GET /api/v1/status when a deployment has
 * one. Null when the region is healthy, or when the status shape is not one
 * this console recognises -- the endpoint is optional and this must never
 * throw because of it.
 */
export function degradedNotice(
  status: RegionStatus | undefined,
): BannerCopy | null {
  if (!status || typeof status !== "object") return null;
  const degraded =
    status.degraded === true ||
    status.state === "degraded" ||
    status.region_state === "degraded";
  if (!degraded) return null;
  const region = status.region
    ? `${status.region} is degraded.`
    : "This region is degraded.";
  const stale =
    typeof status.replica_lag_seconds === "number" &&
    status.replica_lag_seconds > 0
      ? ` Reads are up to ${Math.ceil(status.replica_lag_seconds / 60)} min stale.`
      : "";
  const queued =
    typeof status.writes_queued === "number" && status.writes_queued > 0
      ? ` ${status.writes_queued.toLocaleString()} writes are queued at the edge and will post in order when writes recover.`
      : " Writes are queued at the edge and will post in order when writes recover.";
  return {
    tone: "warning",
    text: `${region} The console is serving from a read replica.${stale}${queued} Agents keep enforcing from their cached bundle.`,
    action: status.status_url
      ? { label: "Status page", to: status.status_url }
      : undefined,
  };
}

function day(iso?: string): string {
  if (!iso) return "an unknown date";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "an unknown date";
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
}

function daysSince(iso: string | undefined, now: Date): number {
  if (!iso) return 14;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 14;
  return Math.max(14, Math.floor((now.getTime() - d.getTime()) / 86_400_000));
}

function suspendDay(iso?: string): string | undefined {
  if (!iso) return undefined;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return undefined;
  return new Date(d.getTime() + 30 * 86_400_000).toISOString();
}
