import type { ApprovalRequest, EventRow } from "./api";
import { detectorLabel } from "./policyForm";

/**
 * My activity's copy, as plain functions (docs/screens/my-activity.md §4.4):
 * the second-person sentence for each event, what to do next, the outcome
 * badge, and which of the person's own requests an event led to.
 *
 * Rules the copy keeps:
 *  - never judge the person; describe what happened and what helps;
 *  - never name anyone else but the decider of their own request;
 *  - never claim more than the record says. A block that was not enforced
 *    says so ("monitor mode -- not actually stopped"), as before.
 */

export type Tone = "success" | "warning" | "danger" | "neutral";

/** How far back the page looks, matching the server's window. */
export const WINDOW_DAYS = 30;

export function withinWindow(iso: string, now = Date.now()): boolean {
  return now - new Date(iso).getTime() <= WINDOW_DAYS * 86_400_000;
}

/** Plain-language outcome (kept from the page's first version). */
export const OUTCOME_COPY: Record<string, string> = {
  allow: "Allowed",
  log: "Recorded, nothing else happened",
  warn: "You were shown a warning",
  justify: "You were asked for a reason",
  approve: "Approved by someone else before it went through",
  block: "Blocked",
  quarantine: "Quarantined",
  encrypt: "Encrypted before it left",
};

const STOPS = ["block", "quarantine", "encrypt"];

/** The verdict in words, with the monitor-mode honesty. */
export function outcomeFor(event: EventRow): string {
  const copy = OUTCOME_COPY[event.verdict] ?? event.verdict;
  if (!event.enforced && STOPS.includes(event.verdict)) {
    return `${copy} (monitor mode -- not actually stopped)`;
  }
  return copy;
}

/** The event's outcome as a dot colour, beside the words, never instead. */
export function outcomeTone(event: EventRow): Tone {
  if (event.approved) return "success";
  switch (event.verdict) {
    case "warn":
    case "justify":
      return "warning";
    case "block":
    case "quarantine":
      return event.enforced ? "danger" : "neutral";
    default:
      return "neutral";
  }
}

/** Recorded without anything shown to the person: the "logged only" rows
 *  (a log verdict, or an allow nobody had to approve). */
export function isLoggedOnly(event: EventRow): boolean {
  return (
    event.verdict === "log" || (event.verdict === "allow" && !event.approved)
  );
}

/** The person saw something on screen: a warning or a request for a reason. */
export function isWarning(event: EventRow): boolean {
  return event.verdict === "warn" || event.verdict === "justify";
}

/** A detector as a short chip label: "PAN", "Aadhaar", "Payment card". */
export function findingLabel(id: string): string {
  return detectorLabel(id).replace(/ number$/i, "");
}

/** The file's own name from a Windows or POSIX path. */
export function fileName(path: string | undefined): string {
  if (!path) return "";
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

/** Did the operation go ahead? Unknown for a plain warning: the record does
 *  not say whether the person carried on, so the sentence says "started". */
function wentThrough(event: EventRow): boolean {
  if (event.approved) return true;
  if (event.justification_declined) return false;
  if (event.verdict === "justify") return Boolean(event.justification);
  if (STOPS.includes(event.verdict)) return !event.enforced;
  if (event.verdict === "approve" || event.verdict === "warn") return false;
  return true;
}

function destinationWords(event: EventRow): string {
  const d = event.destination_detail?.trim();
  if (event.destination_kind === "personal" && d)
    return `a personal account on ${d}`;
  return d || "";
}

/** "You started uploading customer-master.csv to a personal account on
 *  drive.google.com": what happened, in the second person. */
export function eventSentence(event: EventRow): string {
  const file = fileName(event.object_path);
  const done = wentThrough(event);
  const to = destinationWords(event);
  const toPart = to ? ` to ${to}` : "";
  const thing = file || "a file";
  switch (event.channel) {
    case "browser_upload":
      return `You ${done ? "uploaded" : "started uploading"} ${thing}${toPart}`;
    case "email":
      return `You ${done ? "emailed" : "started emailing"} ${thing}${toPart}`;
    case "ai_prompt": {
      const counted = Object.entries(event.matches ?? {})
        .map(
          ([id, m]) =>
            `${m.count} ${findingLabel(id)}${m.count === 1 ? "" : " numbers"}`,
        )
        .slice(0, 2)
        .join(" and ");
      const what = counted ? `text with ${counted}` : "text";
      return `You pasted ${what} into ${event.destination_detail || "an AI assistant"}`;
    }
    case "ai_response":
      return `An AI assistant's answer to you contained sensitive data${event.destination_detail ? ` on ${event.destination_detail}` : ""}`;
    case "usb":
    case "removable":
      return `You ${done ? "copied" : "started copying"} ${thing} to a USB drive`;
    case "print":
      return `You ${done ? "printed" : "started printing"} ${thing}`;
    case "clipboard":
      return file
        ? `You copied from ${file}`
        : "You copied text to the clipboard";
    case "cloud_sync":
      return `${file || "A file"} was synced${toPart}`;
    case "network_share":
      return `You ${done ? "copied" : "started copying"} ${thing} to a network share`;
    case "screenshot":
      return "You took a screenshot";
    case "bluetooth":
      return `You ${done ? "sent" : "started sending"} ${thing} over Bluetooth`;
    case "messaging":
      return `You ${done ? "sent" : "started sending"} ${thing} through a messaging app`;
    case "rdp":
      return `You ${done ? "moved" : "started moving"} ${thing} through a Remote Desktop session`;
    case "file_transfer":
      return `You ${done ? "sent" : "started sending"} ${thing} with a file-transfer client`;
    default:
      return file ? `${event.operation}: ${file}` : event.operation;
  }
}

/** Advice for next time, by channel. Advice only: it claims nothing about
 *  what any policy would do. */
function adviceFor(event: EventRow): string {
  switch (event.channel) {
    case "browser_upload":
    case "cloud_sync":
      return "upload files like this only to your company's own accounts.";
    case "email":
      return "send files like this only to addresses inside your company or to an approved partner.";
    case "ai_prompt": {
      const kinds = Object.keys(event.matches ?? {}).map(findingLabel);
      return kinds.length
        ? `take the ${kinds.join(" and ")} numbers out before pasting into an AI assistant; they are what this rule looks for.`
        : "take sensitive details out before pasting into an AI assistant.";
    }
    case "usb":
    case "removable":
      return "keep files like this on your company's approved storage.";
    default:
      return "if you're not sure where a file like this may go, ask the security team first.";
  }
}

/** The request the event led to, if one matches: the same device and
 *  channel, filed from minutes before to a day after the event, about the
 *  same file or destination. Only the person's own requests are ever
 *  passed in. */
export function requestForEvent(
  event: EventRow,
  requests: readonly ApprovalRequest[],
): ApprovalRequest | undefined {
  const at = new Date(event.occurred_at).getTime();
  const file = fileName(event.object_path).toLowerCase();
  const dest = (event.destination_detail ?? "").toLowerCase();
  return requests.find((r) => {
    if (r.device_id !== event.device_id || r.channel !== event.channel)
      return false;
    const t = new Date(r.requested_at).getTime();
    if (t < at - 10 * 60_000 || t > at + 86_400_000) return false;
    const text = `${r.message} ${r.destination ?? ""}`.toLowerCase();
    return (
      (file !== "" && text.includes(file)) ||
      (dest !== "" && text.includes(dest))
    );
  });
}

export interface Badge {
  label: string;
  tone: Tone;
}

/** The outcome badge: the request's state when the event led to one, the
 *  person's own answer when they gave or refused a reason, else the verdict. */
export function badgeFor(event: EventRow, request?: ApprovalRequest): Badge {
  if (request) {
    switch (request.status) {
      case "pending":
        return { label: "Waiting for approval", tone: "warning" };
      case "approved":
        return {
          label: request.kind === "exception" ? "Approved" : "Approved once",
          tone: "success",
        };
      case "denied":
        return { label: "Denied", tone: "danger" };
      case "withdrawn":
        return { label: "You withdrew it", tone: "neutral" };
    }
  }
  if (event.approved) return { label: "Approved", tone: "success" };
  if (event.justification_declined)
    return { label: "You cancelled", tone: "neutral" };
  if (event.verdict === "justify" && event.justification)
    return { label: "You gave a reason", tone: "neutral" };
  return { label: outcomeFor(event), tone: outcomeTone(event) };
}

/** Who decided, as the page may name them: the local part of the address. */
export function deciderName(request: ApprovalRequest): string {
  const email = request.decided_by_email ?? "";
  return email ? (email.split("@")[0] ?? email) : "The security team";
}

export interface Todo {
  /** "advice" draws the bulb, "done" the check. */
  kind: "advice" | "done";
  lead?: string;
  text: string;
}

/** What to do next, or what was decided. Nothing when there is nothing
 *  true and useful to say. */
export function todoFor(
  event: EventRow,
  request?: ApprovalRequest,
): Todo | undefined {
  if (request) {
    const note = request.note ? ` "${request.note}"` : "";
    switch (request.status) {
      case "pending":
        return {
          kind: "advice",
          lead: "Nothing to do right now.",
          text: "Your request is with the security team.",
        };
      case "approved":
        return {
          kind: "done",
          text: `${deciderName(request)} approved it${request.kind === "exception" ? "" : " once"}${note ? ":" + note : "."}`,
        };
      case "denied":
        return {
          kind: "advice",
          text: `${deciderName(request)} denied it${note ? ":" + note : "."}`,
        };
      case "withdrawn":
        return {
          kind: "done",
          text: "You withdrew your request. Nothing was sent.",
        };
    }
  }
  if (event.justification)
    return {
      kind: "advice",
      lead: "Your reason:",
      text: `"${event.justification}"`,
    };
  if (event.approved)
    return {
      kind: "done",
      lead: "Approved.",
      text: "Someone with the authority to decide approved this content on an earlier attempt.",
    };
  if (event.justification_declined)
    return { kind: "advice", lead: "Next time:", text: adviceFor(event) };
  if (event.enforced && STOPS.includes(event.verdict))
    return {
      kind: "advice",
      lead: "Nothing was sent.",
      text: `Next time, ${adviceFor(event)}`,
    };
  return undefined;
}

/** The request's subject line: the part of the message before the policy's
 *  own words ("Uploading customer-master.csv to drive.google.com"). */
export function requestTitle(request: ApprovalRequest): string {
  const first = request.message.split(/\s+(?:—|--)\s+/)[0] ?? request.message;
  return first.trim() || request.message;
}

/** Whether the workspace's devices apply a block or only record it, as
 *  GET /me/policies says ("" when it could not tell). */
export type FleetMode = "monitor" | "enforce" | "mixed" | "";

const WOULD: Record<string, string> = {
  block: "Would block",
  quarantine: "Would quarantine",
  encrypt: "Would encrypt",
};

/**
 * Policy mode chip, in the Policies list's words. A block, quarantine or
 * encrypt in a workspace whose devices only monitor reads "Would block ·
 * recorded only" (M2): telling someone "Blocks" while nothing is stopped
 * claims more than happens. `hint` is the chip's one-sentence tooltip.
 */
export function modeLabel(
  mode: string,
  fleet: FleetMode = "",
): { label: string; tone: Tone; hint?: string } {
  if (WOULD[mode] && fleet === "monitor")
    return {
      label: `${WOULD[mode]} · recorded only`,
      tone: "neutral",
      hint: "Devices here only monitor today, so this policy records what it would have stopped and stops nothing yet.",
    };
  if (WOULD[mode] && fleet === "mixed") {
    const base = modeLabel(mode);
    return {
      ...base,
      label: `${base.label} where enforced`,
      hint: "Some devices here only monitor; on those this policy records what it would have stopped instead.",
    };
  }
  switch (mode) {
    case "justify":
      return { label: "Warn & ask a reason", tone: "warning" };
    case "warn":
      return { label: "Warns", tone: "warning" };
    case "approve":
      return { label: "Needs approval", tone: "warning" };
    case "block":
      return { label: "Blocks", tone: "danger" };
    case "quarantine":
      return { label: "Quarantines", tone: "danger" };
    case "encrypt":
      return { label: "Encrypts", tone: "neutral" };
    default:
      return { label: "Logs only", tone: "neutral" };
  }
}
