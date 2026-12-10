import type {
  BundleChange,
  BundleChangeKind,
  BundleScope,
  BundleSummary,
  EnforcementState,
  OwnBundleGroup,
  PolicyLiveStatus,
  PublishSpeed,
  RollingInfo,
  WorkspaceRow,
} from "./api";
import { ApiError } from "./api";
import type { BadgeTone } from "./workspaces";
import { speedSentence } from "./stages";

/**
 * The Protection pages' words, as plain functions.
 *
 * Two vocabularies the console used to mix up, kept apart here so every page
 * says the same thing:
 *
 * - **Fleet mode** is what devices are set to do: Enforcing (some device
 *   applies verdicts), Monitoring (devices only record), or No devices
 *   reporting. It comes from the fleet's own capability counts.
 * - **Emergency stop** is the tenant-wide kill switch: Engaged (nothing is
 *   blocked anywhere, whatever the fleet mode) or Not engaged.
 *
 * And one lifecycle for policies and classifiers: an edit is not on any
 * endpoint until it is published, so every policy says whether it is Live,
 * Changed since vN, Not in the live bundle, or Disabled since vN.
 */

export interface Badge {
  label: string;
  tone: BadgeTone;
  title?: string;
}

/* --- Fleet mode and the emergency stop ----------------------------------- */

/** The fleet mode from a workspace row, with the emergency stop first:
 *  an engaged stop outranks whatever the devices are set to. */
export function workspaceProtection(w: WorkspaceRow): Badge {
  if (w.emergency_stop)
    return {
      label: "Emergency stop",
      tone: "critical",
      title: "The emergency stop is engaged: nothing is blocked anywhere.",
    };
  switch (w.enforcement) {
    case "enforce":
      return { label: "Enforcing", tone: "good" };
    case "monitor":
      return { label: "Monitoring", tone: "warning" };
    default:
      return { label: "No devices reporting", tone: "neutral" };
  }
}

export function emergencyStop(state?: EnforcementState): Badge | undefined {
  if (!state) return undefined;
  return state.disabled
    ? {
        label: "Engaged",
        tone: "critical",
        title: "Blocking is off for the whole fleet. Agents keep reporting.",
      }
    : {
        label: "Not engaged",
        // Neutral, not green: "not engaged" is the resting state, not an
        // achievement (theme §4).
        tone: "neutral",
        title: "Devices apply verdicts according to the fleet mode.",
      };
}

/* --- Policy status against the live bundle ------------------------------- */

export function policyStatus(st?: PolicyLiveStatus): Badge {
  if (!st) return { label: "—", tone: "neutral" };
  const v = st.live_version ? `v${st.live_version}` : "";
  switch (st.state) {
    case "live":
      return {
        label: "Live",
        tone: "good",
        title: `The live bundle, ${v}, carries this policy exactly as it is now.`,
      };
    case "changed":
      return {
        label: `Changed since ${v}`,
        tone: "warning",
        title: `${v} carries version ${st.in_bundle ?? "?"} of this policy, so the edits since reach no device until you publish.`,
      };
    case "unpublished":
      return {
        // "Not in the live bundle", not "Not yet published": a policy that
        // was published and then rolled back out is in this state too.
        label: "Not in the live bundle",
        tone: "info",
        title:
          "Enabled, but the live bundle does not carry it, so it reaches no device until you publish.",
      };
    case "disabled_pending":
      return {
        label: `Disabled since ${v}`,
        tone: "warning",
        title: `Turned off after ${v} was published, so devices running ${v} still enforce it until you publish again.`,
      };
    case "disabled":
      return { label: "Disabled", tone: "neutral" };
    default:
      return {
        label: "Unknown",
        tone: "neutral",
        title:
          "The live bundle's contents were not recorded, so this policy cannot be compared with it.",
      };
  }
}

/**
 * What deleting a policy (or a device-control rule, which is one) does on
 * devices, from its state against the live bundle. A policy the live bundle
 * carries keeps being enforced until the next publish; one it does not carry
 * is enforced nowhere, so saying "devices keep enforcing it" would be false.
 * Device groups with a bundle of their own are not covered by the
 * workspace-wide status, so with any of them the sentence stays general.
 */
export function deleteConsequence(
  st: PolicyLiveStatus | undefined,
  ownBundleGroups = 0,
  noun: "policy" | "rule" = "policy",
): string {
  const carried =
    st?.state === "live" ||
    st?.state === "changed" ||
    st?.state === "disabled_pending";
  const notCarried = st?.state === "unpublished" || st?.state === "disabled";
  if (carried)
    return `Devices keep enforcing this ${noun} until the next publish removes it from the live bundle.`;
  if (notCarried && ownBundleGroups === 0)
    return `The live bundle does not carry this ${noun}, so no device is enforcing it; nothing changes on devices.`;
  return `Devices running a bundle that carries this ${noun} keep enforcing it until the next publish.`;
}

/**
 * The sentence for a failed write on the Protect pages. The server's shared
 * rate limit answers "too many requests; try again later" in lower case; a
 * person is told in a full sentence how long to wait and that the form kept
 * their work (L11). Anything else is the server's own message.
 */
export function writeErrorText(err: unknown, fallback: string): string {
  if (err instanceof ApiError && err.status === 429) {
    const s = err.retryAfterSeconds;
    const wait =
      s && s > 0 ? `about ${s} ${s === 1 ? "second" : "seconds"}` : "a moment";
    return `The server is handling too many requests right now. Wait ${wait} and try again; what you entered is still here.`;
  }
  return err instanceof Error && err.message
    ? withoutFieldPrefix(err.message)
    : fallback;
}

/**
 * A server refusal without the document field it names first:
 * "action.verdict: warn shows ..." reads "Warn shows ...". The field path is
 * for an API caller; the form already shows the person which control it is.
 */
export function withoutFieldPrefix(message: string): string {
  const m = /^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+:\s+(\S[\s\S]*)$/.exec(message);
  const rest = m?.[1];
  if (!rest) return message;
  return rest.charAt(0).toUpperCase() + rest.slice(1);
}

/* --- The pending-changes bar --------------------------------------------- */

/** "All devices: v2 · branch-laptops: v1" */
export function scopesLine(scopes: readonly BundleScope[]): string {
  return scopes
    .map(
      (s) =>
        `${s.name}: ${s.live ? `v${s.live.version}` : "nothing published"}`,
    )
    .join(" · ");
}

export function pendingHeadline(scope: BundleScope): string {
  if (scope.pending === null) {
    return `What changed since v${scope.live?.version ?? "?"} is unknown: its contents were not recorded`;
  }
  if (scope.pending === 0) {
    return scope.live ? "Everything is live" : "Nothing to publish yet";
  }
  return `${scope.pending} ${scope.pending === 1 ? "change" : "changes"} not published`;
}

/** The pending chip's tooltip: what its headline means for devices. */
export function pendingHint(scope: BundleScope): string {
  if (scope.pending === null) {
    return "The live bundle's contents were not recorded, so the changes since cannot be listed, and publishing records them.";
  }
  if (scope.pending === 0) {
    return scope.live
      ? "Every saved policy, detector, dataset, label and fingerprint in this scope is already in the published bundle."
      : "Nothing has been published in this scope and nothing is waiting to be.";
  }
  return "Saved edits to policies, detectors, datasets, labels or fingerprints that are in no published bundle yet, so no device has them.";
}

export function canPublish(scope: BundleScope): boolean {
  // Unknown contents: publishing is how they get recorded, so it is allowed.
  return scope.pending === null || scope.pending > 0;
}

export const KIND_LABEL: Record<BundleChangeKind, string> = {
  policy: "Policy",
  detector: "Custom detector",
  fingerprint: "Fingerprint",
  dataset: "Dataset",
  label: "Label",
  destination_group: "Destination list",
  detector_off: "Built-in detector",
};

/** "2 policies, 1 classifier" */
export function changeBreakdown(changes: readonly BundleChange[]): string {
  const policies = changes.filter((c) => c.kind === "policy").length;
  const classifiers = changes.length - policies;
  const parts: string[] = [];
  if (policies > 0)
    parts.push(`${policies} ${policies === 1 ? "policy" : "policies"}`);
  if (classifiers > 0)
    parts.push(
      `${classifiers} ${classifiers === 1 ? "classifier" : "classifiers"}`,
    );
  return parts.join(", ") || "no changes";
}

export function changeLabel(c: BundleChange): Badge {
  // A switched-off built-in is an entry that exists while it is off, so the
  // manifest calls switching off "added" and back on "removed".
  if (c.kind === "detector_off") {
    if (c.change === "added") return { label: "Switched off", tone: "serious" };
    if (c.change === "removed")
      return { label: "Switched back on", tone: "good" };
  }
  switch (c.change) {
    case "added":
      return { label: "Added", tone: "good" };
    case "enabled":
      return { label: "Enabled", tone: "good" };
    case "changed":
      return {
        label:
          c.kind === "policy" && c.from_version && c.to_version
            ? c.from_version === c.to_version
              ? `Changed (v${c.to_version})`
              : `Changed v${c.from_version} → v${c.to_version}`
            : "Changed",
        tone: "warning",
      };
    case "disabled":
      return { label: "Disabled", tone: "serious" };
    case "deleted":
      return { label: "Deleted", tone: "serious" };
    default:
      return { label: "Removed", tone: "serious" };
  }
}

/** The version the next publish will get. Versions count per tenant, across
 *  every scope, so it is one past the newest of any. A guess only in that a
 *  colleague may publish first; the server allocates the real one. */
export function nextVersion(bundles: readonly BundleSummary[]): number {
  return bundles.reduce((max, b) => Math.max(max, b.version), 0) + 1;
}

/** The final confirmation: what pressing Publish will do. */
export function publishSentence(opts: {
  version: number;
  policyCount: number;
  scopeName: string;
  restoredFrom?: number;
  /** How it will spread; without one, the standard sentence. */
  speed?: PublishSpeed;
}): string {
  const what = opts.restoredFrom
    ? `v${opts.version} with v${opts.restoredFrom}'s content`
    : `v${opts.version} with ${opts.policyCount} ${opts.policyCount === 1 ? "policy" : "policies"}`;
  if (opts.speed && opts.speed !== "standard")
    return `Publish ${what} to ${opts.scopeName}. ${speedSentence(opts.speed)}`;
  return `Publish ${what} to ${opts.scopeName}. It starts at the pilot ring, then canary, and widens ring by ring while the fleet stays healthy.`;
}

export function supersedeWarning(
  rolling: RollingInfo | undefined,
  version: number,
): string | undefined {
  if (!rolling) return undefined;
  return `v${rolling.version} is still rolling out, now at the ${rolling.ring_name} ring. Publishing stops that rollout where it is; devices then move to v${version} as it reaches their ring.`;
}

/** The confirm step's warning for a publish carrying no enabled policies. */
export const EMPTY_PUBLISH_WARNING =
  "This publish carries 0 enabled policies: devices in scope will stop enforcing and detecting by policy.";

/** A tenant-wide publish's warning about the groups it will not reach: each
 *  runs a bundle published to it alone, and nothing merges the two. */
export function ownBundleGroupsWarning(
  groups: readonly OwnBundleGroup[] | undefined,
): string | undefined {
  if (!groups || groups.length === 0) return undefined;
  const names = groups.map((g) => g.name).join(", ");
  return groups.length === 1
    ? `1 group has its own bundle and won't get this: ${names}`
    : `${groups.length} groups have their own bundle and won't get this: ${names}`;
}

/** The note on a group that runs a bundle of its own. */
export function ownBundleNote(version: number): string {
  return `Has its own bundle v${version}: tenant-wide publishes don't reach it`;
}

export const OWN_BUNDLE_HINT =
  "This group's devices run the bundle published to this group alone, so to change what they enforce, publish to this group.";

/* --- Rule diff ------------------------------------------------------------ */

/** Keys sorted at every level. A recorded rule comes back from the
 *  database's jsonb with its keys reordered, and today's straight from the
 *  compiler: diffing them unsorted would mark every moved key as a change. */
function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return Object.fromEntries(
      Object.keys(o)
        .sort()
        .map((k) => [k, sortKeys(o[k])]),
    );
  }
  return v;
}

export function ruleText(rule: unknown): string {
  return rule === undefined ? "" : JSON.stringify(sortKeys(rule), null, 2);
}

export interface DiffLine {
  op: " " | "+" | "-";
  text: string;
}

/**
 * A line diff (longest common subsequence) of two texts. Rules are a few
 * dozen lines of pretty JSON, so the quadratic table is nothing.
 */
export function lineDiff(before: string, after: string): DiffLine[] {
  const a = before === "" ? [] : before.split("\n");
  const b = after === "" ? [] : after.split("\n");
  const n = a.length;
  const m = b.length;
  // lcs[i * (m + 1) + j] is the common length of a[i:] and b[j:].
  const width = m + 1;
  const lcs = new Array<number>((n + 1) * width).fill(0);
  const at = (i: number, j: number) => lcs[i * width + j] ?? 0;
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      lcs[i * width + j] =
        a[i] === b[j]
          ? at(i + 1, j + 1) + 1
          : Math.max(at(i + 1, j), at(i, j + 1));
    }
  }
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    const x = a[i] ?? "";
    const y = b[j] ?? "";
    if (x === y) {
      out.push({ op: " ", text: x });
      i++;
      j++;
    } else if (at(i + 1, j) >= at(i, j + 1)) {
      out.push({ op: "-", text: x });
      i++;
    } else {
      out.push({ op: "+", text: y });
      j++;
    }
  }
  for (; i < n; i++) out.push({ op: "-", text: a[i] ?? "" });
  for (; j < m; j++) out.push({ op: "+", text: b[j] ?? "" });
  return out;
}

/** Only the changed lines and `context` lines around each, with a gap
 *  marker between runs, so a one-line verdict change reads as one line. */
export function compactDiff(lines: DiffLine[], context = 2): DiffLine[] {
  const keep = new Array<boolean>(lines.length).fill(false);
  lines.forEach((l, idx) => {
    if (l.op === " ") return;
    for (
      let k = Math.max(0, idx - context);
      k <= Math.min(lines.length - 1, idx + context);
      k++
    )
      keep[k] = true;
  });
  const out: DiffLine[] = [];
  let skipped = false;
  const gap: DiffLine = { op: " ", text: "…" };
  lines.forEach((l, idx) => {
    if (keep[idx]) {
      if (skipped) out.push(gap);
      skipped = false;
      out.push(l);
    } else {
      skipped = true;
    }
  });
  if (skipped && out.length > 0) out.push(gap);
  return out;
}
