import type { Incident, IncidentSummary } from "./api";
import { channelLabel, detectorShort } from "./format";

/*
 * The queue's "What happened" sentence (incidents.md §4.6): "Copied a file
 * with 412 Aadhaar numbers to a USB drive, 6 times", "Pasted 3 PANs into
 * ChatGPT". Built only from what the incident's top event recorded -- the
 * channel, the operation, the detector counts, the destination and the
 * account kind -- and its event count. Nothing is inferred about what the file
 * *is* ("a KYC file") because no field says so; when the event detail is
 * missing the sentence falls back to a shorter one that is still true.
 */

/** Singular and plural nouns for the detectors people name in a sentence. */
const NOUNS: Record<string, [string, string]> = {
  aadhaar: ["Aadhaar number", "Aadhaar numbers"],
  pan: ["PAN", "PANs"],
  gstin: ["GSTIN", "GSTINs"],
  ifsc: ["IFSC code", "IFSC codes"],
  payment_card: ["card number", "card numbers"],
  in_bank_account: ["bank account number", "bank account numbers"],
  bank_account: ["bank account number", "bank account numbers"],
  upi_vpa: ["UPI ID", "UPI IDs"],
  in_mobile: ["mobile number", "mobile numbers"],
  email: ["email address", "email addresses"],
  in_passport: ["passport number", "passport numbers"],
  in_voter_id: ["voter ID", "voter IDs"],
  in_driving_licence: ["driving licence number", "driving licence numbers"],
  private_key: ["private key", "private keys"],
  aws_access_key: ["AWS key", "AWS keys"],
  us_ssn: ["US SSN", "US SSNs"],
  iban: ["IBAN", "IBANs"],
};

/** "412 Aadhaar numbers", "1 PAN", "3 JWT matches". */
export function countPhrase(detector: string, n: number): string {
  const noun = NOUNS[detector];
  if (noun) return `${n.toLocaleString()} ${n === 1 ? noun[0] : noun[1]}`;
  return `${n.toLocaleString()} ${detectorShort(detector)} ${n === 1 ? "match" : "matches"}`;
}

/** The detector with the most matches in an event, and its count. */
export function topMatch(
  matches: IncidentSummary["matches"] | undefined,
): { detector: string; count: number } | undefined {
  if (!matches) return undefined;
  let best: { detector: string; count: number } | undefined;
  for (const [detector, m] of Object.entries(matches)) {
    if (!m || !(m.count > 0)) continue;
    if (
      !best ||
      m.count > best.count ||
      (m.count === best.count && detector < best.detector)
    )
      best = { detector, count: m.count };
  }
  return best;
}

/** Known services, by a fragment of their host or folder name. */
const SERVICES: [RegExp, string][] = [
  [/chatgpt\.com|chat\.openai\.com/i, "ChatGPT"],
  [/gemini\.google\.com|bard\.google\.com/i, "Gemini"],
  [/claude\.ai/i, "Claude"],
  [/copilot\.microsoft\.com/i, "Copilot"],
  [/perplexity\.ai/i, "Perplexity"],
  [/drive\.google\.com|google drive/i, "Google Drive"],
  [/dropbox/i, "Dropbox"],
  [/onedrive|sharepoint\.com/i, "OneDrive"],
  [/(^|[\\/.])box(\.com)?([\\/]|$)/i, "Box"],
  [/wetransfer\.com/i, "WeTransfer"],
  [/mail\.google\.com|gmail/i, "Gmail"],
];

/** A destination as a person names it: "Dropbox", "ChatGPT", or the host. */
export function serviceName(detail: string | undefined): string {
  const d = (detail ?? "").trim();
  if (!d) return "";
  for (const [re, name] of SERVICES) if (re.test(d)) return name;
  // A host stays a host; a long path is not a name anyone says aloud.
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(d)) return d.replace(/^www\./i, "");
  return "";
}

/** "personal Dropbox", "Dropbox (company account)", or the name alone. */
function withAccount(name: string, account?: string): string {
  if (account === "personal") return `personal ${name}`;
  if (account === "corporate") return `${name} (company account)`;
  return name;
}

/**
 * The plain sentence for one incident. `i.summary` is its top event in brief
 * (from the server); without it, a shorter sentence from the incident alone.
 */
export function incidentSentence(
  i: Pick<Incident, "channel" | "event_count" | "summary">,
): string {
  const n = i.event_count;
  const times = n > 1 ? `, ${n.toLocaleString()} times` : "";
  const s = i.summary;
  if (!s) {
    const ch = i.channel ? channelLabel(i.channel) : "policy";
    return `${n.toLocaleString()} ${ch} ${n === 1 ? "event" : "events"} matched a policy`;
  }
  const top = topMatch(s.matches);
  const what = top ? countPhrase(top.detector, top.count) : "";
  const file = s.object_path ? "a file" : "";
  // "a file with 412 Aadhaar numbers", "a file", "412 Aadhaar numbers".
  const object = file && what ? `${file} with ${what}` : file || what || "data";
  const service = serviceName(s.destination_detail);
  const channel = i.channel ?? "";

  let sentence: string;
  switch (channel) {
    case "ai_prompt":
      sentence = `Pasted ${what || "text"} into ${service || "an AI assistant"}`;
      break;
    case "ai_response":
      sentence = `Received ${what || "text"} from ${service || "an AI assistant"}`;
      break;
    case "clipboard":
      sentence = `Copied ${what || "data"} to the clipboard`;
      break;
    case "print":
      sentence = `Printed ${object}`;
      break;
    case "email":
      sentence = `Emailed ${object}${service ? ` to ${service}` : ""}`;
      break;
    case "browser_upload":
      sentence = `Uploaded ${object} to ${service ? withAccount(service, s.destination_account) : "a website"}`;
      break;
    case "cloud_sync":
      sentence = `Copied ${object} to ${service ? withAccount(service, s.destination_account) : "a cloud-sync folder"}`;
      break;
    case "usb":
      sentence = `Copied ${object} to a USB drive`;
      break;
    case "removable":
      sentence = `Copied ${object} to removable media`;
      break;
    case "network_share":
      sentence = `Copied ${object} to a network share`;
      break;
    case "screenshot":
      sentence = `Took a screenshot showing ${what || "sensitive data"}`;
      break;
    case "bluetooth":
      sentence = `Sent ${object} over Bluetooth`;
      break;
    case "messaging":
      sentence = `Sent ${object} through a messaging app`;
      break;
    case "rdp":
      sentence = `Moved ${object} through a Remote Desktop session`;
      break;
    case "file_transfer":
      sentence = `Sent ${object} with a file-transfer client`;
      break;
    case "archive":
      sentence = `Put ${object} into an archive`;
      break;
    case "code_push":
      sentence = `Pushed code with ${what || "sensitive data"}`;
      break;
    case "file": {
      const verb =
        {
          create: "Saved",
          modify: "Changed",
          file_copy: "Copied",
          rename: "Renamed",
          delete: "Deleted",
        }[s.operation] ?? "Wrote";
      sentence = `${verb} ${object}`;
      break;
    }
    default:
      sentence = `${channelLabel(channel || "file")}: ${object}`;
  }
  return sentence + times;
}
