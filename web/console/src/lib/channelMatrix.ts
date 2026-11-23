/**
 * The Channels view on Policies: channel × setting, derived from the
 * enabled policies, so an administrator can read "what happens to a USB
 * copy" without opening every rule.
 *
 * A policy lands in a cell by what it does *today*, at its stage:
 *
 * - **Record**: a log or allow verdict, or any policy still in Simulate
 *   (it records what it would do; the drill-down says what it is a trial of).
 * - **Warn**: a warn verdict, or any acting verdict in the Notify stage,
 *   which compiles to a warn.
 * - **Allow trusted**: an acting verdict that names trusted destinations it
 *   leaves alone (the editor's "any destination except these", a `not`
 *   around a destination selector): it acts on everything else.
 * - **Justify**: justify or approve, enforcing.
 * - **Block**: block or quarantine, enforcing.
 *
 * A policy that names no channel can fire on any of them, so it appears in
 * every row, marked as such. The derivation reads only the stored document;
 * what the endpoint can carry out on each system is lib/enforcement.ts's
 * question, shown beside it.
 */
import type { PolicyDocument, PolicyStage } from "./api";
import { acts } from "./modeLadder";
import {
  CHANNEL_LABELS,
  POLICY_CHANNELS,
  conditionCanReachChannel,
} from "./policyForm";

export const SETTINGS = [
  "record",
  "warn",
  "trusted",
  "justify",
  "block",
] as const;

export type Setting = (typeof SETTINGS)[number];

export const SETTING_LABELS: Record<Setting, string> = {
  record: "Record",
  warn: "Warn",
  trusted: "Allow trusted",
  justify: "Justify",
  block: "Block",
};

export const SETTING_HINTS: Record<Setting, string> = {
  record:
    "Records matches; nobody is stopped. Includes every policy still in Simulate.",
  warn: "Warns the person and lets them carry on.",
  trusted:
    "Acts on everything except the trusted destinations the policy lists.",
  justify: "Asks for a business reason before the data goes.",
  block: "Stops the operation where the endpoint can.",
};

/** One policy, as the matrix needs it. The export carries all of this. */
export interface MatrixPolicy {
  id?: string;
  name: string;
  enabled: boolean;
  stage?: PolicyStage;
  document: PolicyDocument;
}

/** A policy in a cell. */
export interface CellEntry {
  id?: string;
  name: string;
  stage: PolicyStage;
  verdict: string;
  /** It names no channel, so it is in this row because it is in every row. */
  anyChannel: boolean;
}

export interface MatrixRow {
  channel: string;
  label: string;
  cells: Record<Setting, CellEntry[]>;
  /** The strictest setting with a policy in it, or undefined for none. */
  strongest?: Setting;
}

type Raw = Record<string, unknown>;

function isObject(v: unknown): v is Raw {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Whether the condition names trusted destinations it leaves alone. */
export function hasTrustedDestinations(c: unknown): boolean {
  if (!isObject(c)) return false;
  if (isObject(c.not) && isObject(c.not.destination)) return true;
  for (const key of ["all", "any"] as const) {
    const list = c[key];
    if (Array.isArray(list) && list.some(hasTrustedDestinations)) return true;
  }
  return false;
}

/** Whether the condition says anything about the channel at all. */
export function namesChannel(c: unknown): boolean {
  if (!isObject(c)) return false;
  if (Array.isArray(c.channel) && c.channel.length > 0) return true;
  for (const key of ["all", "any"] as const) {
    const list = c[key];
    if (Array.isArray(list) && list.some(namesChannel)) return true;
  }
  return false;
}

/** The cell a policy's document and stage put it in. */
export function settingOf(
  document: PolicyDocument,
  stage: PolicyStage,
): Setting {
  const verdict = document.action?.verdict ?? "log";
  if (stage === "simulate" || !acts(verdict)) return "record";
  if (stage === "notify") return "warn";
  if (hasTrustedDestinations(document.match)) return "trusted";
  switch (verdict) {
    case "warn":
      return "warn";
    case "justify":
    case "approve":
      return "justify";
    default:
      return "block";
  }
}

function emptyCells(): Record<Setting, CellEntry[]> {
  return { record: [], warn: [], trusted: [], justify: [], block: [] };
}

/** The matrix: one row per channel, in the editor's channel order. */
export function channelMatrix(policies: readonly MatrixPolicy[]): MatrixRow[] {
  const rows: MatrixRow[] = POLICY_CHANNELS.map((channel) => ({
    channel,
    label: CHANNEL_LABELS[channel] ?? channel,
    cells: emptyCells(),
  }));
  for (const p of policies) {
    if (!p.enabled) continue;
    const stage = p.stage ?? "enforce";
    const match = (p.document?.match ?? {}) as unknown as Raw;
    const setting = settingOf(p.document, stage);
    const anyChannel = !namesChannel(match);
    for (const row of rows) {
      if (!conditionCanReachChannel(match, row.channel)) continue;
      row.cells[setting].push({
        id: p.id,
        name: p.name,
        stage,
        verdict: p.document.action?.verdict ?? "log",
        anyChannel,
      });
    }
  }
  for (const row of rows) {
    for (let i = SETTINGS.length - 1; i >= 0; i--) {
      if (row.cells[SETTINGS[i]!].length > 0) {
        row.strongest = SETTINGS[i];
        break;
      }
    }
  }
  return rows;
}

/**
 * Joins the export (which has names, stages and documents but no ids) to the
 * policy list (which has ids), by name: names are unique within a workspace,
 * which the server enforces on create and update.
 */
export function matrixPolicies(
  exported: readonly unknown[],
  listed: readonly { ID: string; Name: string }[],
): MatrixPolicy[] {
  const ids = new Map(listed.map((p) => [p.Name, p.ID]));
  const out: MatrixPolicy[] = [];
  for (const item of exported) {
    if (!isObject(item) || typeof item.name !== "string") continue;
    if (!isObject(item.document)) continue;
    const stage =
      item.stage === "simulate" || item.stage === "notify"
        ? item.stage
        : "enforce";
    out.push({
      id: ids.get(item.name),
      name: item.name,
      enabled: item.enabled === true,
      stage,
      document: item.document as unknown as PolicyDocument,
    });
  }
  return out;
}
