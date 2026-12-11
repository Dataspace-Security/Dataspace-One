import type { PolicyStage } from "./api";
import { rungOf } from "./modeLadder";
import { contextSummary } from "./policyContext";
import {
  CHANNEL_LABELS,
  TRUE_TYPE_LABELS,
  detectorLabel,
  type EditorState,
} from "./policyForm";

/**
 * A policy in plain words, read from the editor's form state: what data,
 * where it goes and who it applies to. The editor's summary card and the
 * policy page's one-sentence summary both read these.
 */

const plural = (n: number, one: string, many: string) =>
  `${n} ${n === 1 ? one : many}`;

/** "Aadhaar and PAN · label RESTRICTED", read from the form state. */
export function whatSummary(
  state: EditorState,
  customs: readonly { id: string; name: string }[],
): string {
  const parts: string[] = [];
  const names = state.detectors
    .filter((r) => r.detector)
    .map(
      (r) =>
        customs.find((c) => c.id === r.detector)?.name ??
        detectorLabel(r.detector),
    );
  if (names.length)
    parts.push(names.join(state.detectorMode === "any" ? " or " : " and "));
  if (state.label) parts.push(`label ${state.label}`);
  if (state.dataset) parts.push(`dataset ${state.dataset}`);
  if (state.fingerprint) parts.push(`fingerprint ${state.fingerprint}`);
  if (state.sourceDomains.length)
    parts.push(
      `downloaded from ${plural(state.sourceDomains.length, "site", "sites")}`,
    );
  if (state.trueTypes.length)
    parts.push(
      `really ${state.trueTypes.map((t) => TRUE_TYPE_LABELS[t] ?? t).join(" or ")}`,
    );
  if (state.disguisedOnly) parts.push("disguised files only");
  return parts.length ? parts.join(" · ") : "Any content";
}

/** "Browser upload, Cloud sync · personal accounts". */
export function whereSummary(state: EditorState): string {
  const parts = [
    state.channels.length
      ? state.channels.map((c) => CHANNEL_LABELS[c] ?? c).join(", ")
      : "Every channel",
  ];
  if (state.operations.length)
    parts.push(plural(state.operations.length, "operation", "operations"));
  if (state.destinationAccount)
    parts.push(
      state.destinationAccount === "personal"
        ? "personal accounts"
        : "company accounts",
    );
  const dest =
    state.destinationKinds.length +
    state.destinationDomains.length +
    state.destinationGroups.length +
    state.usbVids.length +
    state.usbPids.length +
    state.serials.length;
  if (dest)
    parts.push(
      `${state.destinationMode === "allow" ? "except" : "only"} ${plural(dest, "destination entry", "destination entries")}`,
    );
  return parts.join(" · ");
}

/** "2 users · Windows" -- or everyone the bundle reaches. */
export function whoSummary(
  state: EditorState,
  names?: Map<string, string>,
): string {
  const parts: string[] = [];
  const named = [...state.directoryGroups, ...state.deviceGroups].map(
    (id) => names?.get(id) ?? "a group",
  );
  if (named.length) parts.push(named.join(", "));
  if (state.users.length)
    parts.push(plural(state.users.length, "user", "users"));
  if (state.deviceIds.length)
    parts.push(plural(state.deviceIds.length, "device", "devices"));
  if (state.deviceOS.length) parts.push(state.deviceOS.join(", "));
  if (state.processes.length)
    parts.push(plural(state.processes.length, "application", "applications"));
  const excluded = state.excludedGroups.length + state.excludedUsers.length;
  if (excluded)
    parts.push(
      `except ${[
        ...state.excludedGroups.map((id) => names?.get(id) ?? "a group"),
        ...(state.excludedUsers.length
          ? [plural(state.excludedUsers.length, "person", "people")]
          : []),
      ].join(", ")}`,
    );
  // When and in what context (PRD 3.2).
  parts.push(...contextSummary(state));
  return parts.length
    ? parts.join(" · ")
    : "Everyone on the devices it is published to";
}

/** "A, B or C". */
function orList(items: readonly string[]): string {
  if (items.length <= 1) return items[0] ?? "";
  return `${items.slice(0, -1).join(", ")} or ${items[items.length - 1]}`;
}

/** What a trial (the Simulate stage) records it would have done. */
const WOULD_HAVE: Record<string, string> = {
  warn: "warned them",
  justify: "asked them for a reason",
  approve: "held it for approval",
  block: "blocked it",
  quarantine: "quarantined the file",
};

/**
 * The policy page's one sentence, in three parts the page highlights:
 * "When someone sends <data> to <channels>, <outcome>." The data part is
 * the editor's own What summary; the outcome reads the verdict and the
 * stage together, the way the mode ladder does.
 */
export function policySentence(
  state: EditorState,
  customs: readonly { id: string; name: string }[],
  stage: PolicyStage,
  enabled: boolean,
): { data: string; channels: string; outcome: string } {
  const what = whatSummary(state, customs);
  const data = what === "Any content" ? "anything" : what;
  const channels = state.channels.length
    ? orList(state.channels.map((c) => CHANNEL_LABELS[c] ?? c))
    : "any channel";
  let outcome: string;
  if (!enabled) {
    outcome = "nothing happens: the policy is off";
  } else {
    switch (rungOf(state.verdict, stage)) {
      case "simulate":
        outcome = `DSS ONE records that it would have ${WOULD_HAVE[state.verdict] ?? "acted"} and lets it through`;
        break;
      case "warn":
        outcome = "they see a warning and can carry on";
        break;
      case "justify":
        outcome =
          state.verdict === "approve"
            ? "it waits for an approver before it goes ahead"
            : "they must give a business reason before it goes ahead";
        break;
      case "block":
        outcome =
          state.verdict === "quarantine"
            ? "it is stopped and the file is quarantined"
            : "it is blocked and they see your message";
        break;
      default:
        outcome = "DSS ONE records it and lets it through";
    }
  }
  return { data, channels, outcome };
}
