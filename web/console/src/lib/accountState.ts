import type { AccountState, PlatformStatus } from "./api";
import { overallLabel } from "./status";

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
      return "mailto:support@dataspacesecurity.com";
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
          to: "mailto:support@dataspacesecurity.com",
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
    // Stored as legal_hold, but it is not the owner-set retention hold: a
    // platform suspension writes no legal_holds row (tenancy/account.go
    // says the same).
    case "legal_hold":
      return "a legal request";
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
        "This workspace is suspended because of a legal request. Only " +
        "owners can sign in, to read and export. A suspension does not " +
        "pause retention: data past its window is still deleted on the " +
        "normal schedule."
      );
    default:
      return "Lifts automatically within a minute of a successful charge. Nothing to re-enable.";
  }
}

/**
 * The degraded-platform strip, from GET /api/v1/status -- the same answer
 * the public status page draws. Null when everything is ok. It names the
 * components that are not, in the status page's words, and never claims
 * more than the server measured: a degraded component is slow or partly
 * failing, an outage one is down, and agents enforce from their cached
 * bundle either way.
 */
export function degradedNotice(
  status: PlatformStatus | undefined,
): BannerCopy | null {
  if (!status || typeof status !== "object") return null;
  if (status.overall !== "degraded" && status.overall !== "outage") {
    return null;
  }
  const affected = (status.components ?? [])
    .filter((c) => c.status !== "ok")
    .map((c) => c.name);
  const which =
    affected.length === 0 ? "" : ` Affected: ${affected.join(", ")}.`;
  return {
    tone: status.overall === "outage" ? "error" : "warning",
    text: `${overallLabel(status.overall, status.region ?? "")}.${which} Some console requests may be slow or fail; agents keep enforcing from their cached bundle.`,
    action: { label: "Status page", to: "/status" },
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
