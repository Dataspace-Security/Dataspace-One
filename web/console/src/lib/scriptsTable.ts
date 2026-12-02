import type { ChangeApproval } from "./api";
import type { Script, Shell } from "./scripts";

/**
 * The Scripts library's OS column and facets (scripts.html), from what each
 * script already carries: its shell decides where the agent runs it
 * (internal/agent/scriptrun refuses PowerShell off Windows, and bash and zsh
 * on Windows), and its tier decides the approval.
 */

export type ScriptOs = "windows" | "linux" | "macos";

export const SCRIPT_OS_LABEL: Record<ScriptOs, string> = {
  windows: "Windows",
  linux: "Linux",
  macos: "macOS",
};

export function shellOses(shell: Shell): ScriptOs[] {
  return shell === "powershell"
    ? ["windows"]
    : shell === "zsh"
      ? ["macos", "linux"]
      : ["linux", "macos"];
}

export function osWords(shell: Shell): string {
  return shellOses(shell)
    .map((o) => SCRIPT_OS_LABEL[o])
    .join(", ");
}

export type ApprovalKey = "second" | "none";

export function approvalKey(s: Script): ApprovalKey {
  return s.current.tier === "high" ? "second" : "none";
}

export const APPROVAL_LABEL: Record<ApprovalKey, string> = {
  second: "Second approver",
  none: "Not needed",
};

export interface ScriptFilter {
  os: ScriptOs[];
  language: Shell[];
  approval: ApprovalKey[];
}

export function filterScripts(list: Script[], f: ScriptFilter): Script[] {
  return list.filter(
    (s) =>
      (f.os.length === 0 ||
        shellOses(s.current.shell).some((o) => f.os.includes(o))) &&
      (f.language.length === 0 || f.language.includes(s.current.shell)) &&
      (f.approval.length === 0 || f.approval.includes(approvalKey(s))),
  );
}

export function countBy<T, K extends string>(
  list: T[],
  keys: (t: T) => K[],
): Record<K, number> {
  const out = {} as Record<K, number>;
  for (const t of list) for (const k of keys(t)) out[k] = (out[k] ?? 0) + 1;
  return out;
}

/** High-tier script runs waiting for a second person (change approvals). */
export function pendingScriptRuns(
  approvals: ChangeApproval[],
): ChangeApproval[] {
  return approvals.filter(
    (a) => (a.action as string) === "script.run.high" && a.status === "pending",
  );
}

/** Runs shown per page in the history. */
export const HISTORY_PAGE = 10;
