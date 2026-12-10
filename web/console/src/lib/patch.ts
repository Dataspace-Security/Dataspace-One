import type { PatchTarget } from "./api";

/**
 * Pure helpers for the Patches pages: state labels and tones, deadline and
 * overdue wording, and the rules for when the admin "install staged now"
 * action is meaningful. The server is the authority on every one of these
 * (internal/server/patch); the console only words them.
 */

export type PatchTone = "good" | "warning" | "serious" | "critical" | "info";

/** Target states in the order a healthy install passes through them. */
export const TARGET_STATES: readonly string[] = [
  "pending",
  "assigned",
  "downloading",
  "staged",
  "deferred",
  "installing",
  "pending_reboot",
  "installed",
  "failed",
];

/** The legacy "downloaded" state is an alias of staged, as on the server. */
export function canonicalTargetState(state: string): string {
  return state === "downloaded" ? "staged" : state;
}

const TARGET_LABELS: Record<string, string> = {
  pending: "Pending",
  assigned: "Assigned",
  downloading: "Downloading",
  staged: "Staged",
  deferred: "Deferred",
  installing: "Installing",
  pending_reboot: "Waiting for reboot",
  installed: "Installed",
  verified: "Verified",
  failed: "Failed",
  not_applicable: "Not applicable",
  exception: "Exception",
  lost_after_install: "Lost after install",
  drifted: "Drifted",
  cancelled: "Pulled back",
};

export function targetStateLabel(state: string): string {
  const s = canonicalTargetState(state);
  return TARGET_LABELS[s] ?? (s ? s.replace(/_/g, " ") : "Unknown");
}

export function targetStateTone(state: string): PatchTone {
  switch (canonicalTargetState(state)) {
    case "installed":
    case "verified":
      return "good";
    case "failed":
    case "lost_after_install":
    case "drifted":
      return "critical";
    case "deferred":
    case "pending_reboot":
    case "exception":
      return "warning";
    case "downloading":
    case "staged":
    case "installing":
    case "assigned":
      return "info";
    default:
      return "info";
  }
}

const TRIGGER_LABELS: Record<string, string> = {
  user: "User chose to install",
  deadline: "Deadline reached",
  admin: "Administrator",
  window: "Maintenance window",
};

export function triggerLabel(trigger: string): string {
  return TRIGGER_LABELS[trigger] ?? "";
}

/** "Waiting for approval", "Active" and so on; unknown states pass through. */
export function deploymentStateLabel(state: string): string {
  const labels: Record<string, string> = {
    awaiting_approval: "Awaiting approval",
    pending_approval: "Awaiting approval",
    active: "Active",
    paused: "Paused",
    completed: "Completed",
    cancelled: "Cancelled",
    rejected: "Rejected",
    failed: "Failed",
  };
  return labels[state] ?? (state ? state.replace(/_/g, " ") : "Unknown");
}

export function deploymentStateTone(state: string): PatchTone {
  switch (state) {
    case "completed":
      return "good";
    case "active":
      return "info";
    case "paused":
    case "awaiting_approval":
    case "pending_approval":
      return "warning";
    case "failed":
    case "rejected":
    case "cancelled":
      return "critical";
    default:
      return "info";
  }
}

export function packageStateTone(state: string): PatchTone {
  switch (state) {
    case "approved":
      return "good";
    case "quarantined":
      return "warning";
    case "rejected":
    case "revoked":
    case "purged":
      return "critical";
    default:
      return "info";
  }
}

/** A package's reboot requirement in words. */
export function rebootLabel(reboot: string | undefined): string {
  switch (reboot) {
    case "none":
      return "No restart";
    case "may":
      return "May restart";
    case "always":
      return "Restart required";
    default:
      return "Restart not stated";
  }
}

/**
 * A package's recovery in words (PRD Rule 6: never assume rollback). An
 * undeclared recovery (older bundles) is labelled as the agent's capability,
 * not the vendor's promise.
 */
export function recoveryLabel(
  recovery: { method: string } | undefined,
  declared: boolean | undefined,
): string {
  let text: string;
  switch (recovery?.method) {
    case "uninstall":
      text = "Uninstall";
      break;
    case "reinstall_previous":
      text = "Reinstall the previous version";
      break;
    case "vendor":
      text = "Vendor recovery procedure";
      break;
    case "reimage":
      text = "Reimage only";
      break;
    case "none":
      text = "No way back";
      break;
    default:
      text = "Unknown, nothing assumed";
  }
  return declared ? text : `${text} (not declared by the bundle)`;
}

/** The verified vendor signature, worded without overstating it. */
export function vendorSignatureLabel(sig: {
  status: string;
  signer: string;
}): string {
  switch (sig.status) {
    case "valid":
      return sig.signer ? `Valid, signed by ${sig.signer}` : "Valid";
    case "invalid":
      return sig.signer
        ? `Invalid signature (${sig.signer})`
        : "Invalid signature";
    case "unsigned":
      return "Not signed by the vendor";
    case "unverified":
      return sig.signer
        ? `Not verified (claims ${sig.signer})`
        : "Not verified";
    default:
      return "Not verified";
  }
}

export function vendorSignatureTone(status: string): PatchTone {
  switch (status) {
    case "valid":
      return "good";
    case "invalid":
    case "unsigned":
      return "critical";
    default:
      return "warning";
  }
}

/** Download progress as a whole percent, or undefined when the size is unknown. */
export function downloadPercent(
  done: number,
  total: number,
): number | undefined {
  if (!(total > 0) || !(done >= 0)) return undefined;
  return Math.min(100, Math.floor((done / total) * 100));
}

/**
 * A device's download of a deployment's package before approval, in words:
 * "Downloaded — waiting for approval" once the payload is on the device and
 * matches the signed hash. Nothing installs until the deployment is approved.
 */
export function prestageStateLabel(
  state: string,
  sent: boolean,
  done = 0,
  total = 0,
): string {
  switch (state) {
    case "pending":
      return sent ? "Download starting" : "Waiting for the device";
    case "downloading": {
      const pct = downloadPercent(done, total);
      return pct === undefined ? "Downloading" : `Downloading ${pct}%`;
    }
    case "downloaded":
      return "Downloaded — waiting for approval";
    case "failed":
      return "Download failed";
    case "converted":
      return "Approved — installing from the download";
    case "discarded":
      return "Discarded";
    default:
      return state ? state.replace(/_/g, " ") : "Unknown";
  }
}

export function prestageStateTone(state: string): PatchTone {
  switch (state) {
    case "downloaded":
    case "converted":
      return "good";
    case "failed":
      return "critical";
    case "discarded":
      return "warning";
    default:
      return "info";
  }
}

/**
 * The deadline cell: "No deadline", "in 3d", or "overdue by 2h".
 * `overdue` comes from the server (deadline passed and not installed); the
 * clock here only words how far.
 */
export function deadlineText(
  deadline: string,
  overdue: boolean,
  now: Date = new Date(),
): string {
  if (!deadline) return "No deadline";
  const t = new Date(deadline).getTime();
  if (Number.isNaN(t)) return "Invalid deadline";
  const secs = Math.round((t - now.getTime()) / 1000);
  const span = spanText(Math.abs(secs));
  if (overdue) return secs < 0 ? `Overdue by ${span}` : "Overdue";
  return secs < 0 ? `Passed ${span} ago` : `Due in ${span}`;
}

function spanText(seconds: number): string {
  if (seconds < 90) return "under a minute";
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours}h`;
  return `${Math.round(hours / 24)}d`;
}

/** Targets an administrator can ask to install now: staged or deferred only. */
export function isInstallable(t: Pick<PatchTarget, "state">): boolean {
  const s = canonicalTargetState(t.state);
  return s === "staged" || s === "deferred";
}

export function installableCount(
  targets: ReadonlyArray<Pick<PatchTarget, "state">>,
): number {
  return targets.filter(isInstallable).length;
}

/** Targets past the deadline and not installed. */
export function overdueCount(
  targets: ReadonlyArray<Pick<PatchTarget, "overdue">>,
): number {
  return targets.filter((t) => t.overdue).length;
}

/**
 * Whether the "ignore maintenance window" checkbox is offered: only when the
 * deployment itself allows it (the server ignores the flag otherwise).
 */
export function canIgnoreWindow(d: { ignore_windows: boolean }): boolean {
  return d.ignore_windows;
}

/** "3 staged, 1 failed": the non-zero counts in pipeline order. */
export function countsSummary(
  counts: Record<string, number> | undefined,
): string {
  if (!counts) return "";
  const seen = new Set<string>();
  const parts: string[] = [];
  const add = (state: string) => {
    const n = counts[state];
    if (n && !seen.has(state)) {
      seen.add(state);
      parts.push(`${n} ${targetStateLabel(state).toLowerCase()}`);
    }
  };
  TARGET_STATES.forEach(add);
  Object.keys(counts).sort().forEach(add);
  return parts.join(", ");
}

/**
 * Rings from the form's textarea: one ring per line, "name: group, group".
 * A line without a colon is a ring named after itself, covering the group of
 * the same name. Blank lines are skipped.
 */
export function parseRings(text: string): { name: string; groups: string[] }[] {
  const rings: { name: string; groups: string[] }[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon < 0) {
      rings.push({ name: line, groups: [line] });
      continue;
    }
    const name = line.slice(0, colon).trim();
    const groups = line
      .slice(colon + 1)
      .split(",")
      .map((g) => g.trim())
      .filter(Boolean);
    if (name) rings.push({ name, groups });
  }
  return rings;
}

/** Local datetime-local value ("2026-10-01T09:00") to the RFC 3339 UTC the API wants. */
export function localToRFC3339(value: string): string {
  if (!value) return "";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

export type RolloutAction =
  "pause" | "resume" | "cancel" | "advance" | "advance-all";

/**
 * The rollout controls a deployment offers, in the order they are shown.
 *
 * Mirrors the server's state rules (internal/server/patch DeploymentAction):
 * pause and advance need an active deployment, resume a paused one, and
 * cancel anything not yet finished. The server answers every one of them
 * again; this only keeps the page from offering a button that can only say
 * "can only pause an active deployment". `advance` is the one that takes no
 * reason, and is offered only while there is a later ring to move to;
 * `advance-all` (through every remaining ring) takes none either, and is
 * offered once the first ring has passed and a later ring is left.
 */
export function rolloutActions(d: {
  state: string;
  current_ring: number;
  rings: readonly unknown[];
}): { action: RolloutAction; label: string; needsReason: boolean }[] {
  const out: { action: RolloutAction; label: string; needsReason: boolean }[] =
    [];
  if (d.state === "active") {
    out.push({ action: "pause", label: "Pause", needsReason: true });
    if (d.current_ring < d.rings.length - 1) {
      out.push({
        action: "advance",
        label: "Advance to next ring",
        needsReason: false,
      });
      if (d.current_ring >= 1) {
        out.push({
          action: "advance-all",
          label: "Advance through all remaining rings",
          needsReason: false,
        });
      }
    }
  }
  if (d.state === "paused") {
    out.push({ action: "resume", label: "Resume", needsReason: true });
  }
  if (
    d.state === "active" ||
    d.state === "paused" ||
    d.state === "pending_approval"
  ) {
    out.push({
      action: "cancel",
      label: "Cancel deployment",
      needsReason: true,
    });
  }
  return out;
}

/** Classes a failed or unfinished install is allowed to wear. */
export type FailureClass =
  | "not_applicable"
  | "signature"
  | "hash"
  | "disk"
  | "timeout"
  | "reboot_pending"
  | "verification_mismatch"
  | "retry_exhausted"
  | "reported"
  | "missing";

const FAILURE_CLASS_LABEL: Record<FailureClass, string> = {
  not_applicable: "Not applicable",
  signature: "Signature",
  hash: "Hash",
  disk: "Disk",
  timeout: "Timeout",
  reboot_pending: "Reboot pending",
  verification_mismatch: "Verification mismatch",
  retry_exhausted: "Retry exhausted",
  reported: "Reported",
  missing: "No reason reported",
};

/**
 * The sentence under a device that did not finish cleanly. An empty detail
 * is still a sentence: a blank cell would look like nothing went wrong.
 * rollbackUnsupported is the package field (empty means rollback is possible).
 */
export function targetFailureLine(
  state: string,
  detail: string,
  rollbackUnsupported: string,
): string | undefined {
  const canon = canonicalTargetState(state);
  if (
    canon !== "failed" &&
    canon !== "not_applicable" &&
    canon !== "pending_reboot"
  ) {
    return undefined;
  }
  const text = detail.trim();
  const low = text.toLowerCase();
  let kind: FailureClass = "reported";
  if (canon === "not_applicable" || low.includes("not applicable")) {
    kind = "not_applicable";
  } else if (canon === "pending_reboot") {
    kind = "reboot_pending";
  } else if (low.includes("signature") || low.includes("authenticode")) {
    kind = "signature";
  } else if (
    low.includes("hash") ||
    low.includes("checksum") ||
    low.includes("sha256")
  ) {
    kind = "hash";
  } else if (low.includes("disk") || low.includes("space")) {
    kind = "disk";
  } else if (low.includes("timeout") || low.includes("timed out")) {
    kind = "timeout";
  } else if (low.includes("verif") || low.includes("inventory")) {
    kind = "verification_mismatch";
  } else if (low.includes("retry") || low.includes("attempt")) {
    kind = "retry_exhausted";
  } else if (!text) {
    kind = "missing";
  }
  const reason = text || "The agent did not report a reason.";
  const recovery = rollbackUnsupported
    ? `Recovery: ${rollbackUnsupported}`
    : "Recovery: this package can be rolled back.";
  return `${FAILURE_CLASS_LABEL[kind]}. ${reason} ${recovery}`;
}
