import type { RollingRollout, RolloutRow, RolloutStatus } from "./api";
import { awaitingDevicesText } from "./stages";

export interface RolloutLine {
  tone: "good" | "info" | "warning" | "critical" | "neutral";
  label: string;
  text: string;
}

const scopeOf = (r: RolloutRow) =>
  r.device_group_id ? "a device group" : "every device";

/**
 * One line for the Policies page saying where the last publish is: still
 * widening, held for a person, halted, or everywhere. The full story (rings,
 * health, the impact gate) is the Publish & rollout tab; this is so nobody
 * has to leave Policies to know whether what they published has landed.
 */
export function rolloutSummary(
  st: Pick<RolloutStatus, "rolling" | "recent" | "active"> | undefined,
): RolloutLine | undefined {
  if (!st) return undefined;
  const rolling: RollingRollout[] =
    st.rolling ?? (st.active ? [st.active] : []);
  const more =
    rolling.length > 1 ? ` (and ${rolling.length - 1} more rolling)` : "";
  const first = rolling[0];
  if (first) {
    if (first.status === "halted") {
      return {
        tone: "critical",
        label: "Halted",
        text: `v${first.bundle_version} stopped at the ${first.ring_name} ring${first.halt_reason ? `: ${first.halt_reason}` : ""}${more}.`,
      };
    }
    if (first.status === "paused") {
      return {
        tone: "warning",
        label: "Paused",
        text: `v${first.bundle_version} is paused at the ${first.ring_name} ring${first.pause_reason ? `: ${first.pause_reason}` : ""}; it does not widen until someone resumes it${more}.`,
      };
    }
    if (first.held_at) {
      return {
        tone: "warning",
        label: "Held",
        text: `v${first.bundle_version} is waiting at the ${first.ring_name} ring for a decision${first.held_reason ? `: ${first.held_reason}` : ""}${more}.`,
      };
    }
    if (first.assessment?.awaiting_devices) {
      return {
        tone: "warning",
        label: "Waiting",
        text: `v${first.bundle_version}: ${awaitingDevicesText(first.ring_name, first.assessment.reporting_needed)}${more ? ` ${more.trim()}` : ""}`,
      };
    }
    return {
      tone: "info",
      label: "Rolling out",
      text: `v${first.bundle_version} is at the ${first.ring_name} ring on its way to ${scopeOf(first)}${more}.`,
    };
  }
  const last = (st.recent ?? [])[0];
  if (!last) {
    return {
      tone: "neutral",
      label: "Not published",
      text: "Nothing has been published yet, so devices have no policies.",
    };
  }
  if (last.status === "complete") {
    return {
      tone: "good",
      label: "Live",
      text: `v${last.bundle_version} has reached ${scopeOf(last)}.`,
    };
  }
  if (last.status === "halted") {
    return {
      tone: "critical",
      label: "Halted",
      text: `v${last.bundle_version} stopped at the ${last.ring_name} ring${last.halt_reason ? `: ${last.halt_reason}` : ""}.`,
    };
  }
  return {
    tone: "neutral",
    label: last.status === "rolled_back" ? "Rolled back" : "Replaced",
    text: `v${last.bundle_version} was ${last.status === "rolled_back" ? "rolled back" : "replaced by a newer publish"}.`,
  };
}
