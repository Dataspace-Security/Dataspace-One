import { request } from "./api";
import type { PendingChange } from "./changeApprovals";

/**
 * The script library (Devices › Scripts): tenant scripts with risk tiers,
 * runs on devices or groups, the dry run of a detect/fix pair, and run
 * history (internal/server/api/scripts.go, internal/server/scripts).
 *
 * The wording and arithmetic the page shows live here as plain functions,
 * so the tests hold them to what the server does without rendering.
 */

/* --- Types: mirror internal/server/store/scripts.go ---------------------- */

export type Shell = "powershell" | "bash" | "zsh";
export type Tier = "read_only" | "change" | "high";
export type ScriptKind = "single" | "detect_fix";
export type RunMode = "run" | "detect_fix" | "dry_run";
export type Outcome =
  | "queued"
  | "ok"
  | "failed"
  | "timed_out"
  | "compliant"
  | "would_fix"
  | "fixed"
  | "fix_failed"
  | "detect_failed"
  | "refused"
  | "skipped"
  | "expired";

export interface ScriptVersion {
  script_id: string;
  version: number;
  shell: Shell;
  tier: Tier;
  body: string;
  fix_body?: string;
  timeout_seconds: number;
  digest: string;
  note?: string;
  created_by_email?: string;
  created_at: string;
}

export interface Script {
  id: string;
  name: string;
  description: string;
  kind: ScriptKind;
  current_version: number;
  template_key?: string;
  created_at: string;
  updated_at: string;
  archived_at?: string;
  current: ScriptVersion;
  last_run_at?: string;
}

export interface ScriptSettings {
  allow_user_installs: boolean;
  output_retention_days: number;
  updated_at?: string;
}

export interface Capability {
  name: string;
  enabled: boolean;
  /** False until the Security controls switch is wired on this server. */
  wired: boolean;
}

export interface Library {
  scripts: Script[];
  rules: string[];
  settings: ScriptSettings;
  capability: Capability;
  can_run: boolean;
  can_sign: boolean;
  is_owner: boolean;
}

export interface Template {
  key: string;
  name: string;
  description: string;
  kind: ScriptKind;
  shell: Shell;
  tier: Tier;
  body: string;
  fix_body?: string;
  timeout_seconds: number;
  platforms: string;
}

export interface Finding {
  part: "body" | "fix";
  line: number;
  match: string;
  why: string;
  tier?: Tier;
}

export interface LintResult {
  prohibited: Finding[];
  floor: Tier;
  raised: Finding[];
}

export interface Draft {
  name: string;
  description: string;
  kind: ScriptKind;
  shell: Shell;
  tier: Tier;
  body: string;
  fix_body: string;
  timeout_seconds: number;
  note: string;
}

export interface ScriptRun {
  id: string;
  script_id: string;
  version: number;
  script_name: string;
  kind: ScriptKind;
  shell: Shell;
  tier: Tier;
  mode: RunMode;
  reason: string;
  target_device_ids: string[] | null;
  target_group_ids: string[] | null;
  /** The rollout rings the run was asked for (gaps-p7); absent from older
   *  servers. */
  target_rings?: number[] | null;
  requested_by_email: string;
  approved_by_email?: string;
  change_approval_id?: string;
  source: string;
  created_at: string;
  expires_at: string;
  counts: Partial<Record<Outcome, number>>;
}

export interface RunSummary {
  run: ScriptRun;
  pending: number;
  compliant: number;
  would_fix: number;
  fixed: number;
  succeeded: number;
  failed: number;
  skipped: number;
  done: boolean;
}

export interface ScriptStep {
  exit_code: number;
  stdout?: string;
  stderr?: string;
  truncated?: boolean;
  timed_out?: boolean;
  duration_ms: number;
  error?: string;
}

export interface ScriptResult {
  run_id: string;
  mode: RunMode;
  script?: ScriptStep;
  detect?: ScriptStep;
  fix?: ScriptStep;
}

export interface RunTarget {
  run_id: string;
  device_id: string;
  hostname: string;
  outcome: Outcome;
  detect_exit?: number;
  exit_code?: number;
  result?: ScriptResult;
  truncated: boolean;
  error?: string;
  duration_ms?: number;
  created_at: string;
  finished_at?: string;
  output_purged_at?: string;
}

export interface RunRequest {
  mode?: RunMode;
  version?: number;
  device_ids: string[];
  group_ids: string[];
  /** Rollout rings, resolved to their live devices when the run starts
   *  (gaps-p7, GB6). */
  rings?: number[];
  reason: string;
}

export type RunResponse =
  | { run: ScriptRun; summary: RunSummary }
  | (PendingChange & { message?: string });

/* --- API ------------------------------------------------------------------ */

const enc = encodeURIComponent;

export const scriptsApi = {
  library: (archived = false) =>
    request<Library>(`/api/v1/scripts${archived ? "?archived=true" : ""}`),
  templates: () =>
    request<{ templates: Template[] }>("/api/v1/scripts/templates").then(
      (r) => r.templates,
    ),
  get: (id: string) =>
    request<{ script: Script; versions: ScriptVersion[]; lint: LintResult }>(
      `/api/v1/scripts/${enc(id)}`,
    ),
  lint: (d: Draft) =>
    request<{ lint: LintResult; ok: boolean; error?: string }>(
      "/api/v1/scripts/lint",
      { method: "POST", body: JSON.stringify(d) },
    ),
  create: (d: Draft) =>
    request<{ script: Script; lint: LintResult }>("/api/v1/scripts", {
      method: "POST",
      body: JSON.stringify(d),
    }),
  addTemplate: (key: string) =>
    request<{ script: Script; lint: LintResult }>("/api/v1/scripts", {
      method: "POST",
      body: JSON.stringify({ template_key: key }),
    }),
  revise: (id: string, base: number, d: Draft) =>
    request<{ script: Script; lint: LintResult }>(
      `/api/v1/scripts/${enc(id)}/versions`,
      { method: "POST", body: JSON.stringify({ ...d, base_version: base }) },
    ),
  archive: (id: string) =>
    request<void>(`/api/v1/scripts/${enc(id)}/archive`, { method: "POST" }),
  /** Undoes an archive; 409 when a live script has taken the name since. */
  restore: (id: string) =>
    request<void>(`/api/v1/scripts/${enc(id)}/restore`, { method: "POST" }),
  /** 201 with the run, or 202 when a second person must approve it. */
  run: (id: string, req: RunRequest) =>
    request<RunResponse>(`/api/v1/scripts/${enc(id)}/runs`, {
      method: "POST",
      body: JSON.stringify(req),
    }),
  runs: (scriptId?: string) =>
    request<{ runs: RunSummary[] }>(
      `/api/v1/script-runs${scriptId ? `?script_id=${enc(scriptId)}` : ""}`,
    ).then((r) => r.runs),
  runDetail: (id: string) =>
    request<{ summary: RunSummary; targets: RunTarget[] }>(
      `/api/v1/script-runs/${enc(id)}`,
    ),
  deviceRuns: (deviceId: string) =>
    request<{ runs: { run: ScriptRun; target?: RunTarget }[] }>(
      `/api/v1/devices/${enc(deviceId)}/script-runs`,
    ).then((r) => r.runs),
  settings: (patch: Partial<ScriptSettings>) =>
    request<ScriptSettings>("/api/v1/scripts/settings", {
      method: "PUT",
      body: JSON.stringify(patch),
    }),
};

/* --- Wording ---------------------------------------------------------------- */

export const TIER_LABEL: Record<Tier, string> = {
  read_only: "Read-only",
  change: "Change",
  high: "High",
};

export const TIER_HELP: Record<Tier, string> = {
  read_only: "Inventory or a check. Changes nothing.",
  change: "Configuration or a service restart.",
  high: "An install, a delete or a network change.",
};

export function tierTone(t: Tier): "good" | "warning" | "critical" {
  return t === "read_only" ? "good" : t === "change" ? "warning" : "critical";
}

/** What it takes to run a script of this tier, in the run form. */
export function runRequirement(t: Tier): string {
  switch (t) {
    case "read_only":
      return "Runs as soon as you give a reason.";
    case "change":
      return "Runs as soon as you give a reason; the reason goes in the audit log.";
    case "high":
      return "Needs a fresh second factor from you and approval by a second person before it runs.";
  }
}

export const SHELL_LABEL: Record<Shell, string> = {
  powershell: "PowerShell",
  bash: "bash",
  zsh: "zsh",
};

export const KIND_LABEL: Record<ScriptKind, string> = {
  single: "Script",
  detect_fix: "Detect and fix",
};

export const MODE_LABEL: Record<RunMode, string> = {
  run: "Run",
  detect_fix: "Detect and fix",
  dry_run: "Dry run",
};

export const OUTCOME_LABEL: Record<Outcome, string> = {
  queued: "Waiting for the device",
  ok: "Succeeded",
  failed: "Failed",
  timed_out: "Timed out",
  compliant: "Compliant",
  would_fix: "Would be fixed",
  fixed: "Fixed",
  fix_failed: "Fix failed",
  detect_failed: "Detect failed",
  refused: "Refused by the device",
  skipped: "Not sent",
  expired: "Expired unanswered",
};

export function outcomeTone(
  o: Outcome,
): "good" | "warning" | "critical" | "neutral" | "info" {
  switch (o) {
    case "ok":
    case "compliant":
    case "fixed":
      return "good";
    case "would_fix":
      return "warning";
    case "queued":
      return "info";
    case "skipped":
    case "expired":
      return "neutral";
    default:
      return "critical";
  }
}

function plural(n: number, one: string, many = one + "s"): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** One line for a run's progress, in the contract's terms. */
export function summaryLine(s: RunSummary): string {
  const parts: string[] = [];
  if (s.run.mode === "dry_run") {
    parts.push(`${plural(s.would_fix, "device")} would be fixed`);
    parts.push(`${s.compliant} compliant`);
  } else if (s.run.mode === "detect_fix") {
    parts.push(`${s.fixed} fixed`);
    parts.push(`${s.compliant} already compliant`);
  } else {
    parts.push(`${s.succeeded} succeeded`);
  }
  if (s.failed) parts.push(`${s.failed} failed`);
  if (s.skipped) parts.push(`${s.skipped} not sent`);
  if (s.pending) parts.push(`${s.pending} waiting`);
  return parts.join(" · ");
}

/** The editor's checks before asking the server, which checks again. */
export function draftProblem(d: Draft): string | undefined {
  if (!d.name.trim()) return "Give the script a name.";
  if (d.name.trim().length > 100) return "Keep the name to 100 characters.";
  if (!d.body.trim())
    return d.kind === "detect_fix"
      ? "Write the detect script."
      : "Write the script.";
  if (d.kind === "detect_fix" && !d.fix_body.trim())
    return "Write the fix script.";
  if (d.timeout_seconds < 5 || d.timeout_seconds > 3600)
    return "The timeout is between 5 seconds and an hour.";
  return undefined;
}

/** The reason a run asks for, checked as the server checks it. */
export function reasonProblem(reason: string): string | undefined {
  const n = [...reason.trim()].length;
  if (n < 10)
    return "Say why, in at least 10 characters; it goes in the audit log.";
  if (n > 500) return "Keep the reason to 500 characters.";
  return undefined;
}

/** A one-line reading of a lint finding. */
export function findingLine(f: Finding, kind: ScriptKind): string {
  const part =
    f.part === "fix" ? "fix" : kind === "detect_fix" ? "detect" : "script";
  return `Line ${f.line} of the ${part} ${f.why} (${f.match}).`;
}

/** Whether a run response is the 202 of a high-tier run. */
export function isPending(r: RunResponse): r is PendingChange {
  return "approval_id" in r;
}

/** Which modes a script offers. */
export function modesFor(kind: ScriptKind): RunMode[] {
  return kind === "detect_fix" ? ["detect_fix", "dry_run"] : ["run"];
}

/** Whether the run button can be offered, and if not, why not. */
export function runBlocked(lib: Library): string | undefined {
  if (!lib.capability.enabled)
    return "Running scripts is switched off for this workspace. An owner can switch on script.run in Settings, Security controls.";
  if (!lib.can_run) return "Running scripts needs the script.run permission.";
  if (!lib.can_sign)
    return "Running scripts needs a key encryption key on this deployment.";
  return undefined;
}

export function blankDraft(kind: ScriptKind = "single"): Draft {
  return {
    name: "",
    description: "",
    kind,
    shell: "powershell",
    tier: "read_only",
    body: "",
    fix_body: "",
    timeout_seconds: 300,
    note: "",
  };
}

export function draftOf(s: Script): Draft {
  return {
    name: s.name,
    description: s.description,
    kind: s.kind,
    shell: s.current.shell,
    tier: s.current.tier,
    body: s.current.body,
    fix_body: s.current.fix_body ?? "",
    timeout_seconds: s.current.timeout_seconds,
    note: "",
  };
}
