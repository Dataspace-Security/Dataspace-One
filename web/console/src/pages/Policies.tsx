import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ComponentProps,
  type MouseEvent as ReactMouseEvent,
} from "react";
import {
  Link,
  useLocation,
  useNavigate,
  useSearchParams,
  type SetURLSearchParams,
} from "react-router-dom";
import {
  api,
  policyApi,
  isPendingPublish,
  type Policy,
  type PolicyEvidence,
  type PolicyStage,
  type PublishOutcome,
  type BundleSummary,
  type RollingRollout,
  type RolloutRow,
  type SessionInfo,
  type PolicyVersion as SavedVersion,
} from "../lib/api";
import {
  absoluteTime,
  channelLabel,
  fullTime,
  relativeTime,
} from "../lib/format";
import {
  DIFF_SECTIONS,
  diffPolicyDocuments,
  type DiffRow,
} from "../lib/policyDiff";
import { Textarea } from "@/components/ui/textarea";
import {
  canPublish as scopeCanPublish,
  deleteConsequence,
  policyStatus,
} from "../lib/protection";
import { rolloutSummary } from "../lib/rolloutSummary";
import {
  evidenceLine,
  nextStage,
  RING_STAGE_CHIP,
  ringStage,
  rolloutState,
  STAGE_INFO,
  STAGES,
  stageBadge,
} from "../lib/stages";
import { matrixPolicies, type MatrixPolicy } from "../lib/channelMatrix";
import { CHANNEL_LABELS, detectorLabel } from "../lib/policyForm";
import { LADDER, RUNG_INFO, rungOf } from "../lib/modeLadder";
import {
  STATE_INFO,
  goalOf,
  nextState,
  stageOfState,
  stateOf,
} from "../lib/policyState";
import { StateTrack } from "../components/StateTrack";
import { v2Enabled } from "../lib/v2flag";
import { useAsync } from "../lib/useAsync";
import { fleetReleases, isActive, releaseHref } from "../lib/fleetReleases";
import {
  directoryGroups,
  policySummary,
  type DirectoryGroup,
  type PolicySummaryRow,
} from "../lib/api-p5";
import { useMediaQuery } from "../lib/useMediaQuery";
import { StaggerChildVariants, useStaggerContainer } from "../lib/motion";
import { motion } from "motion/react";
import { toast } from "sonner";
import { cn } from "@/lib/utils";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import { Hint } from "@/components/ui/hint";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { InfoTooltip } from "@/components/InfoTooltip";
import { ChannelIcon } from "@/components/ChannelIcon";
import { PageHeader } from "@/components/PageHeader";
import { StatBand } from "@/components/StatBand";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { ErrorState } from "@/components/ErrorState";
import { BlockSkeleton } from "@/components/BlockSkeleton";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { ReleaseCard } from "@/components/ReleaseCard";
import { Switch } from "@/components/ui/switch";
import {
  ArrowRight,
  Ban,
  ChevronRight,
  ChevronsRight,
  Download,
  Hand,
  Info,
  Layers,
  TriangleAlert,
  Eye,
  FileDown,
  FlaskConical,
  MoreHorizontal,
  Pause,
  Play,
  Plus,
  Rocket,
  ScrollText,
  ShieldCheck,
  Table2,
  LayoutTemplate,
  ToggleRight,
  Undo2,
  Upload,
  type LucideIcon,
} from "lucide-react";
import { Loading, Notice, SeverityBadge } from "../components/ui";
import { PolicyChannels } from "./PolicyChannels";
import { downloadPolicies, ImportPoliciesSheet } from "./PolicyCode";
import {
  PolicyEditor,
  emptyEditorState,
  stateFromDetail,
  type EditorState,
} from "./PolicyEditor";
import { PolicyTemplates } from "./PolicyTemplates";
import { PolicyDetail } from "./PolicyDetail";
import { uiStepOf, type UiStep } from "../lib/editorSteps";
import {
  ImpactPreview,
  PublishedVersions,
  ReviewPublishSheet,
  useImpactPreview,
} from "./PolicyPublish";
import {
  nextRingName,
  needsForceOf,
  promoteRollout,
  PromoteDialog,
  PauseResumeDialog,
  PAUSE_HINT,
  RESUME_HINT,
  pauseRollout,
  resumeRollout,
  rollBackRollout,
  rollingOf,
  RollBackDialog,
} from "./Rollout";
import { resultTone } from "../lib/api-p8";
import {
  SCHEDULE_STATE_LABEL,
  contextApi,
  findingsFor,
  type PolicyAnalysis,
} from "../lib/policyContext";

/**
 * Every version a policy has ever saved, newest first. Saving writes a
 * version; publishing does not, so the list cannot say which versions
 * were ever sent to devices. What it can say comes from the pending read:
 * the version the live bundle carries (`in_bundle`) is marked as the one
 * devices run, and every version is otherwise only "saved".
 *
 * GET /api/v1/policies/{id}/versions has returned this since PublishVersion
 * itself shipped -- every create and every update writes an immutable
 * version -- but nothing in the console read it back: the table showed only
 * the current version number, with no way to see what an earlier one said.
 * That is the fact an incident's own record cites ("this fired under policy
 * version 4") and the one worth checking before assuming a past incident
 * matches the rule in force today.
 *
 * A sub-component, not inline state on Policies itself, the same reason
 * Incidents.tsx's IncidentRow owns its own ticket-filing state: the fetch
 * belongs to whichever row is expanded, not to the page.
 */
function PolicyVersionHistory({
  policyId,
  policyName,
  currentVersion,
  inBundle,
  canRestore = false,
  onRestored,
  onUnauthenticated,
}: {
  policyId: string;
  /** For the restore confirm's title. */
  policyName?: string;
  /** The version the policy says now (after a discarded draft, not the
   *  newest saved one). */
  currentVersion?: number;
  /** This policy's version inside the live bundle; absent when it has none
   *  or the pending read has not landed. */
  inBundle?: number;
  /** Owner and admin may restore a version. */
  canRestore?: boolean;
  /** A restore saved a new version: the list re-reads what is pending. */
  onRestored?: () => void;
  onUnauthenticated: () => void;
}) {
  const versions = useAsync(() => policyApi.versions(policyId), [policyId], {
    onUnauthenticated,
  });
  const [restoring, setRestoring] = useState<SavedVersion | undefined>();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();

  if (versions.loading && !versions.data) return <Loading />;
  if (versions.error) return <Notice>{versions.error}</Notice>;

  const rows = versions.data ?? [];
  if (rows.length === 0) {
    return (
      <p className="tile-note">
        No versions saved yet -- this policy was created but never saved with a
        rule.
      </p>
    );
  }
  const current = currentVersion ?? rows[0]!.version;
  const currentDoc = rows.find((v) => v.version === current)?.document;

  const restore = async () => {
    if (!restoring) return;
    setBusy(true);
    setNote(undefined);
    try {
      const res = await policyApi.restoreVersion(
        policyId,
        restoring.version,
        reason.trim() || undefined,
      );
      setNote({
        tone: "success",
        text: `Restored v${res.restored_from}'s rule as v${res.version}. v${res.replaced} stays in this history; nothing reaches a device until you publish.`,
      });
      setRestoring(undefined);
      setReason("");
      versions.reload();
      onRestored?.();
    } catch (err) {
      setRestoring(undefined);
      setNote({
        tone: "error",
        text:
          err instanceof Error
            ? err.message
            : `Could not restore v${restoring.version}`,
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-w-0 flex-col gap-2" data-slot="policy-versions">
      {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}
      <ol className="m-0 flex list-none flex-col gap-2 p-0">
        {rows.map((v, i) => {
          // The previous version is the next older one saved.
          const previous = rows[i + 1];
          const changes = previous
            ? diffPolicyDocuments(previous.document, v.document)
            : [];
          return (
            <li
              key={v.version}
              className="min-w-0 rounded-md border border-border bg-card px-3 py-2.5"
              data-version={v.version}
            >
              <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                <strong className="text-sm font-semibold text-foreground">
                  v{v.version}
                </strong>
                {v.version === current ? (
                  <StatusChip
                    variant="outline"
                    tone="info"
                    title="The rule this policy says now: what the editor opens and the next publish sends."
                  >
                    Current
                  </StatusChip>
                ) : null}
                {v.version === inBundle ? (
                  <StatusChip
                    variant="outline"
                    tone="success"
                    title="The version the live bundle carries: what devices run."
                  >
                    In the live bundle
                  </StatusChip>
                ) : null}
                {/* The Discard draft dialog promises the draft stays here,
                    marked discarded. */}
                {v.discarded ? (
                  <StatusChip variant="outline" tone="neutral">
                    Discarded draft
                  </StatusChip>
                ) : null}
                <span
                  className="text-[12.5px] text-foreground-secondary"
                  title={relativeTime(v.created_at)}
                >
                  Saved {fullTime(v.created_at)} by{" "}
                  {v.created_by_email ? (
                    <span className="font-medium text-foreground">
                      {v.created_by_email}
                    </span>
                  ) : (
                    "an author no longer in this workspace"
                  )}
                </span>
                {canRestore && v.version !== current ? (
                  <span className="ml-auto">
                    <InfoTooltip
                      text={`Saves v${v.version}'s rule as a new version of this policy. The current version stays in this history, and nothing reaches a device until you publish.`}
                    >
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        onClick={() => {
                          setNote(undefined);
                          setReason("");
                          setRestoring(v);
                        }}
                      >
                        Restore this version
                      </Button>
                    </InfoTooltip>
                  </span>
                ) : null}
              </div>
              {previous ? (
                <details className="mt-1.5" open={i === 0}>
                  <summary className="cursor-pointer text-[13px] text-foreground-secondary">
                    {changes.length === 0
                      ? `Same rule as v${previous.version}`
                      : `${changes.length} ${changes.length === 1 ? "change" : "changes"} from v${previous.version}`}
                  </summary>
                  {changes.length ? <VersionDiff rows={changes} /> : null}
                </details>
              ) : (
                <p className="m-0 mt-1 text-[13px] text-foreground-secondary">
                  The first saved version.
                </p>
              )}
              <details className="rule-json mt-1">
                <summary>Show the full rule</summary>
                <pre>{JSON.stringify(v.document, null, 2)}</pre>
              </details>
            </li>
          );
        })}
      </ol>

      <AlertDialog
        open={!!restoring}
        onOpenChange={(open) => {
          if (!open && !busy) setRestoring(undefined);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Restore v{restoring?.version}
              {policyName ? ` of “${policyName}”` : ""}?
            </AlertDialogTitle>
            <AlertDialogDescription>
              v{restoring?.version}&apos;s rule is saved as a new version and
              replaces v{current} as what this policy says
              {restoring && currentDoc
                ? ` (${diffPolicyDocuments(currentDoc, restoring.document).length} fields differ)`
                : ""}
              . Nothing reaches a device until a bundle is published, and v
              {current} stays in this history, so restoring it undoes this. The
              name, severity, order, on/off switch and stage are not changed. A
              restore that weakens the policy asks you to confirm it&apos;s you.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div>
            <label
              htmlFor={`restore-reason-${policyId}`}
              className="mb-1 block text-[13px] font-medium text-foreground"
            >
              Reason (optional, kept in the audit log)
            </label>
            <Textarea
              id={`restore-reason-${policyId}`}
              rows={2}
              maxLength={500}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Why this version is coming back"
            />
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy}
              onClick={(e) => {
                e.preventDefault();
                void restore();
              }}
            >
              {busy ? "Restoring…" : `Restore v${restoring?.version ?? ""}`}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

/** One version's changes from the previous one, by section: Mode,
 *  Conditions, Scope, Actions; a list shows what was added and removed. */
function VersionDiff({ rows }: { rows: DiffRow[] }) {
  return (
    <div className="mt-1.5 max-w-full overflow-x-auto">
      <table className="w-full border-collapse text-[13px]">
        <caption className="sr-only">Changes from the previous version</caption>
        <thead>
          <tr className="text-left text-xs text-muted-foreground">
            <th scope="col" className="py-1 pr-3 font-medium">
              Section
            </th>
            <th scope="col" className="py-1 pr-3 font-medium">
              Field
            </th>
            <th scope="col" className="py-1 pr-3 font-medium">
              Before
            </th>
            <th scope="col" className="py-1 font-medium">
              After
            </th>
          </tr>
        </thead>
        <tbody>
          {DIFF_SECTIONS.flatMap((section) =>
            rows
              .filter((r) => r.section === section)
              .map((r, i) => (
                <tr
                  key={`${section}-${r.field}`}
                  className="border-t border-border/60 align-top"
                  data-section={section}
                >
                  <td className="py-1 pr-3 font-medium text-foreground">
                    {i === 0 ? section : ""}
                  </td>
                  <td className="py-1 pr-3 text-foreground-secondary">
                    {r.field}
                  </td>
                  {r.added || r.removed ? (
                    <td className="py-1" colSpan={2}>
                      {r.added?.length ? (
                        <span className="mr-2 text-tone-success-fg">
                          + {r.added.join(", ")}
                        </span>
                      ) : null}
                      {r.removed?.length ? (
                        <span className="text-tone-danger-fg line-through">
                          − {r.removed.join(", ")}
                        </span>
                      ) : null}
                      {!r.added?.length && !r.removed?.length ? (
                        <span>
                          {r.before} → {r.after}
                        </span>
                      ) : null}
                    </td>
                  ) : (
                    <>
                      <td className="py-1 pr-3 break-words text-foreground-secondary">
                        {r.before ?? (
                          <span className="text-muted-foreground">not set</span>
                        )}
                      </td>
                      <td className="py-1 break-words text-foreground">
                        {r.after ?? (
                          <span className="text-muted-foreground">removed</span>
                        )}
                      </td>
                    </>
                  )}
                </tr>
              )),
          )}
        </tbody>
      </table>
    </div>
  );
}

/** What a /policies address opens: the editor ("new" for /policies/new, the
 *  policy id for /policies/<id>/edit), the policy's own page for
 *  /policies/<id> under v2 -- or, with v2 off, the editor there as before --
 *  and undefined for the list itself. */
export function policyAddressOf(
  pathname: string,
  v2: boolean = v2Enabled(),
): { kind: "editor" | "detail"; id: string } | undefined {
  const m = /^\/policies\/([^/]+)(\/edit)?\/?$/.exec(pathname);
  if (!m) return undefined;
  let id = m[1]!;
  try {
    id = decodeURIComponent(id);
  } catch {
    // Kept as written.
  }
  if (id === "new") return m[2] ? undefined : { kind: "editor", id };
  return { kind: m[2] || !v2 ? "editor" : "detail", id };
}

/** Which editor a /policies address opens, or undefined (see
 *  policyAddressOf). */
export function editorTargetOf(
  pathname: string,
  v2: boolean = v2Enabled(),
): string | undefined {
  const a = policyAddressOf(pathname, v2);
  return a?.kind === "editor" ? a.id : undefined;
}

/** The editor's own address for a policy: /policies/<id>/edit under v2
 *  (/policies/<id> is the policy's page), /policies/<id> with v2 off. */
export function policyEditorPath(id: string, v2: boolean = v2Enabled()) {
  const enc = encodeURIComponent(id);
  return v2 ? `/policies/${enc}/edit` : `/policies/${enc}`;
}

/** The Mode and Status column headers' hints: the three vocabularies on a
 *  row, each in its own words (P-3). */
const MODE_COLUMN_HINT =
  "What a match does to the person: Log, Simulate, Warn, Justify or Block. A device's own Monitor or Enforce mode is a separate setting, shown on Devices.";
const STATUS_COLUMN_HINT =
  "Whether devices run this version (Live, Draft, Not in the live bundle), and its rollout stage: Simulate records, Notify warns, Enforce applies the mode.";

type Editing =
  | { mode: "closed" }
  | { mode: "new" }
  | {
      mode: "edit";
      id: string;
      state: EditorState;
      stage: PolicyStage;
      /** The saved version the editor opened (for "Draft v2"). */
      version?: number;
    };

/** Walks the stored match condition and collects the channel ids it names.
 *  A condition that names no channel fires on every channel (lib/channelMatrix). */
function channelsOf(match: unknown): string[] {
  const found = new Set<string>();
  const visit = (c: unknown) => {
    if (c == null || typeof c !== "object") return;
    const o = c as Record<string, unknown>;
    if (Array.isArray(o.channel)) {
      for (const ch of o.channel)
        if (typeof ch === "string" && ch) found.add(ch);
    }
    if (Array.isArray(o.all)) o.all.forEach(visit);
    if (Array.isArray(o.any)) o.any.forEach(visit);
  };
  visit(match);
  // The sentinel: the condition names channels, just none that match this
  // read (e.g. an older document) -- or it names every channel.
  return found.size > 0 ? [...found] : ["*"];
}

/** The data-type words a row's detectors and labels name, first-come order. */
function dataTypesOf(match: unknown): string[] {
  const out: string[] = [];
  const visit = (c: unknown) => {
    if (c == null || typeof c !== "object") return;
    const o = c as Record<string, unknown>;
    const data = o.data as Record<string, unknown> | undefined;
    if (data) {
      if (typeof data.detector === "string")
        out.push(detectorLabel(data.detector));
      if (typeof data.label === "string") out.push(data.label);
      if (typeof data.dataset === "string") out.push(`dataset ${data.dataset}`);
      if (typeof data.fingerprint === "string")
        out.push(`fingerprint ${data.fingerprint}`);
    }
    if (Array.isArray(o.all)) o.all.forEach(visit);
    if (Array.isArray(o.any)) o.any.forEach(visit);
  };
  visit(match);
  return [...new Set(out)];
}

/** Group names a scope can name: directory groups and device groups. */
export interface ScopeNames {
  directory: Map<string, string>;
  device: Map<string, string>;
}

/** Who the rule names: the subject, device and application clauses. Groups
 *  read by name ("Finance, Sales"); an exclusion ("not") reads "except". */
function appliesTo(match: unknown, names?: ScopeNames): string[] {
  const counts: string[] = [];
  const groupNames = (o: Record<string, unknown>): string[] => {
    const out: string[] = [];
    const subject = o.subject as Record<string, unknown> | undefined;
    if (subject && Array.isArray(subject.groups))
      for (const g of subject.groups)
        out.push(names?.directory.get(String(g)) ?? "a removed group");
    const device = o.device as Record<string, unknown> | undefined;
    if (device && Array.isArray(device.groups))
      for (const g of device.groups)
        out.push(names?.device.get(String(g)) ?? "a removed device group");
    return out;
  };
  const visit = (c: unknown) => {
    if (c == null || typeof c !== "object") return;
    const o = c as Record<string, unknown>;
    if (o.not && typeof o.not === "object") {
      const n = o.not as Record<string, unknown>;
      const excluded = groupNames(n);
      const subject = n.subject as Record<string, unknown> | undefined;
      const people = Array.isArray(subject?.users) ? subject.users.length : 0;
      const parts = [...excluded];
      if (people) parts.push(`${people} ${people === 1 ? "person" : "people"}`);
      if (parts.length) counts.push(`except ${parts.join(", ")}`);
      return;
    }
    const named = groupNames(o);
    if (named.length) counts.push(named.join(", "));
    const subject = o.subject as Record<string, unknown> | undefined;
    if (subject && Array.isArray(subject.users) && subject.users.length)
      counts.push(
        `${subject.users.length} ${
          subject.users.length === 1 ? "person" : "people"
        }`,
      );
    const device = o.device as Record<string, unknown> | undefined;
    const devCount =
      (Array.isArray(device?.ids) ? device.ids.length : 0) +
      (Array.isArray(device?.os) ? device.os.length : 0);
    if (devCount)
      counts.push(`${devCount} device ${devCount === 1 ? "rule" : "rules"}`);
    const app = o.application as Record<string, unknown> | undefined;
    if (app && Array.isArray(app.processes) && app.processes.length)
      counts.push(`${app.processes.length} application`);
    if (Array.isArray(o.all)) o.all.forEach(visit);
    if (Array.isArray(o.any)) o.any.forEach(visit);
  };
  visit(match);
  return counts;
}

/** "All devices", or the scope's parts ("Finance, Sales", "All except
 *  Payments", "2 people · 1 application"). */
export function scopeText(match: unknown, names?: ScopeNames): string {
  const counts = appliesTo(match, names);
  if (counts.length === 0) return "All devices";
  if (counts.every((c) => c.startsWith("except ")))
    return `All ${counts.join(" · ")}`;
  return counts.join(" · ");
}

/** The mode chip a stored verdict + stage reads as: Log (records),
 *  Simulate (the trial stage), Warn, Justify, Block -- the editor's
 *  ladder names (RUNG_INFO), with the ladder's own one-line meaning as the
 *  title. Never "Monitor": that is a device's mode, a separate setting, and
 *  "Monitor" beside an "Enforce" stage read as a contradiction (P-3). */
export function ModeChip({
  verdict,
  stage,
}: {
  verdict: string;
  stage: PolicyStage;
}) {
  // An allow rule (a device-control "allow this device" exception) is not a
  // rung of the ladder: it lets matching activity through, and no stage
  // changes that (policy.ApplyStage leaves a verdict no stronger than log
  // alone). Calling it Log would say it records what it in fact permits.
  if (verdict === "allow")
    return (
      <StatusChip
        variant="tint"
        tone="success"
        title="An exception: matching activity is allowed on every device, whatever the stage."
      >
        <ShieldCheck aria-hidden="true" />
        Allow
      </StatusChip>
    );
  const rung = rungOf(verdict, stage);
  const map: Record<
    string,
    { label: string; tone: "neutral" | "warning" | "danger"; icon: LucideIcon }
  > = {
    log: { label: RUNG_INFO.log.label, tone: "neutral", icon: Eye },
    // The Simulate stage by its own name, as the editor's ladder and the
    // Stage select call it: it records what the verdict would have done.
    simulate: { label: "Simulate", tone: "neutral", icon: FlaskConical },
    warn: { label: "Warn", tone: "warning", icon: TriangleAlert },
    justify: { label: "Justify", tone: "warning", icon: TriangleAlert },
    block: { label: "Block", tone: "danger", icon: Ban },
  };
  const m = map[rung]!;
  const Icon = m.icon;
  return (
    <StatusChip variant="tint" tone={m.tone} title={RUNG_INFO[rung].admin}>
      <Icon aria-hidden="true" />
      {m.label}
    </StatusChip>
  );
}

/** The policy's place in the publish lifecycle, restyled as chips. */
function PolicyStatusBadge({
  status,
  enabled,
}: {
  status: Parameters<typeof policyStatus>[0];
  enabled: boolean;
}) {
  if (!status)
    return enabled ? (
      <StatusChip variant="tint" tone="success">
        enabled
      </StatusChip>
    ) : (
      <StatusChip variant="tint" tone="neutral">
        disabled
      </StatusChip>
    );
  const b = policyStatus(status);
  const chip = (
    <StatusChip
      variant="outline"
      tone={statusToneOf(b.tone)}
      title={b.title}
      tabIndex={b.title ? 0 : undefined}
      // Wraps rather than widen the Status column: "Changed since v12" on
      // two lines keeps the table inside its card at 1440 (Protect L3).
      className={cn(
        "max-w-[104px] whitespace-normal text-left leading-tight",
        b.title && "cursor-help",
      )}
    >
      {b.label}
    </StatusChip>
  );
  return b.title ? <Hint text={b.title}>{chip}</Hint> : chip;
}

/**
 * The publish-lifecycle tags under a row's name (policies.md §4.4): a
 * saved-but-unpublished version reads "Draft vN", a policy the live bundle
 * does not carry reads "Not in live bundle" (true after a rollback too,
 * where "Never published" was not), a turned-off one "Off in next
 * bundle". All from bundlePending, the same read the card list shows; the
 * tooltip names the consequence. A live-or-disabled policy carries no tag.
 */
function PolicyTags({
  policy,
  status,
}: {
  policy: Policy;
  status: Parameters<typeof policyStatus>[0];
}) {
  if (!status || policy.CurrentVersion <= 0) return null;
  let tag: { label: string; tone: "info" | "neutral"; title: string } | null;
  switch (status.state) {
    case "changed":
      tag = {
        label: `Draft v${policy.CurrentVersion}`,
        tone: "info",
        // in_bundle is this policy's own version inside the live bundle
        // (lib/protection's "Changed since" title reads the same field);
        // live_version is the bundle's number, not the policy's.
        title: `Version ${policy.CurrentVersion} of this policy is saved but not published; the live bundle carries version ${
          status.in_bundle ?? "?"
        }, so devices run that until you publish.`,
      };
      break;
    case "unpublished":
      tag = {
        label: "Not in live bundle",
        tone: "neutral",
        title:
          "The live bundle does not carry this policy, so no device runs it; it applies from the next publish.",
      };
      break;
    case "unknown":
      tag = {
        label: "Status unknown",
        tone: "neutral",
        title:
          "The live bundle's contents can't be read, so whether this policy is live is not known.",
      };
      break;
    case "disabled_pending":
      tag = {
        label: "Off in next bundle",
        tone: "neutral",
        title: `Turned off after v${status.live_version ?? "?"} was published, so devices still enforce it until you publish again.`,
      };
      break;
    default:
      tag = null;
  }
  if (!tag) return null;
  return (
    <StatusChip variant="tint" tone={tag.tone} title={tag.title}>
      {tag.label}
    </StatusChip>
  );
}

/** A policy's stage, what it has done there, and -- for someone who may
 *  publish -- the control that moves it on. */
function StageCell({
  evidence,
  canChange,
  onChange,
  compact = false,
}: {
  evidence: PolicyEvidence | undefined;
  canChange: boolean;
  onChange: (stage: PolicyStage) => void;
  /** The table's one-line form: the evidence lives in the title only. */
  compact?: boolean;
}) {
  const stage = evidence?.stage ?? "enforce";
  const badge = stageBadge(stage);
  const line = evidenceLine(evidence);
  return (
    <div title={line ?? undefined}>
      {canChange ? (
        <Select value={stage} onValueChange={(v) => onChange(v as PolicyStage)}>
          <SelectTrigger
            size="sm"
            className={cn(
              "h-7 px-2 text-[13px]",
              compact ? "w-[98px]" : "w-[112px]",
            )}
            aria-label="Stage"
            title={
              line
                ? `${STAGE_INFO[stage].short} ${line}`
                : STAGE_INFO[stage].short
            }
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {STAGES.map((s) => (
              <SelectItem key={s} value={s}>
                {STAGE_INFO[s].label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      ) : (
        <StatusChip
          variant="outline"
          tone={statusToneOf(badge.tone)}
          title={badge.title}
        >
          {badge.label}
        </StatusChip>
      )}
      {/* The evidence for moving it on ("Simulating for 3 d: matched 4
          times on 2 devices…", "Not on devices yet: publish to start."),
          visible under the control as before, on the phone cards too; two
          lines at most, the whole sentence in the title. */}
      {line ? (
        <span
          className={cn(
            "mt-1 max-w-[220px] text-[11.5px] leading-snug text-muted-foreground",
            // In the table it shows where the row has room for a third line
            // (from 1600 px); below that it is the select's title, so the
            // row keeps the mockup's height at 1440.
            compact
              ? "hidden min-[1600px]:line-clamp-1 min-[1600px]:max-w-[170px]"
              : "line-clamp-2 block",
          )}
          title={line}
          data-slot="stage-evidence"
        >
          {line}
        </span>
      ) : null}
    </div>
  );
}

/**
 * The rollout card (policies.md §4.2): where the last publish is, ring by
 * ring, without leaving the page. The ring strip renders every ring the
 * server reports -- never a fixed three -- and an empty ring stays visible
 * as a compact muted tile, so the strip never lies about the ring count.
 *
 * As in the mockup, the card carries the rollout's everyday acts: Promote,
 * Pause or Resume, and Roll back (each confirmed with a reason, in the
 * rollout page's own dialogs), with the same calls, gates and wording as
 * /rollout. Halt, the promotion window, Promote anyway and Promote through
 * every ring stay on the rollout page, which "Open rollout" still opens. With more than
 * one scope rolling the card only links: which rollout to act on is a choice
 * the rollout page lays out.
 */
function PoliciesRolloutCard({
  rollout,
  bundles,
  ownBundleGroups,
  isAdmin,
  onActed,
}: {
  rollout: ReturnType<typeof useAsync<import("../lib/api").RolloutStatus>>;
  /** The published bundles, for "published 27 Nov, 08:05 by samiran". */
  bundles?: BundleSummary[];
  /** Device groups that run a bundle of their own (the publish bar's
   *  "Live" line, folded in here). */
  ownBundleGroups?: {
    device_group_id: string;
    name: string;
    version: number;
  }[];
  isAdmin: boolean;
  /** After a promote or roll back has landed (or failed): reload what moved. */
  onActed: () => void;
}) {
  // The bundle being rolled out and the one before it in its scope, for
  // "N policy changes · published <when> by <who>" (policies.md §4.2).
  const activeVersion = rollout.data?.active?.bundle_version;
  const thisBundle = (bundles ?? []).find((b) => b.version === activeVersion);
  const prevBundle = thisBundle
    ? (bundles ?? [])
        .filter(
          (b) =>
            b.version < thisBundle.version &&
            (b.device_group_id ?? "") === (thisBundle.device_group_id ?? ""),
        )
        .sort((a, b) => b.version - a.version)[0]
    : undefined;
  const compared = useAsync(
    () =>
      thisBundle && prevBundle
        ? api.compareBundles(prevBundle.version, thisBundle.version)
        : Promise.resolve(undefined),
    [thisBundle?.version, prevBundle?.version],
  );
  const [busy, setBusy] = useState<
    "promote" | "rollback" | "pause" | "resume" | undefined
  >();
  const [rollingBack, setRollingBack] = useState<RolloutRow | undefined>();
  // Pause and Resume, each confirmed with a required reason (round 6).
  const [pausing, setPausing] = useState<
    { kind: "pause" | "resume"; row: RolloutRow } | undefined
  >();
  // Promote is confirmed first, as on /rollout (FL-5).
  const [promoting, setPromoting] = useState<RollingRollout | undefined>();
  const [actError, setActError] = useState<string | undefined>();
  const [actNote, setActNote] = useState<string | undefined>();
  const st = rollout.data;
  if (rollout.error && !st)
    return (
      <ErrorState
        what="the rollout"
        onRetry={rollout.reload}
        hint={rollout.error}
      />
    );
  if (!st) return null;

  const active = st.active;
  // Where the last publish is, in one line: halted (with its reason), held
  // for a decision, waiting on devices, "and N more rolling", live, rolled
  // back or replaced, or nothing published yet (lib/rolloutSummary).
  const line = rolloutSummary(st);
  const totalDevices = st.rings.reduce((sum, r) => sum + r.devices, 0);
  const lastComplete = (st.recent ?? []).find((r) => r.status === "complete");
  const version = active ? active.bundle_version : lastComplete?.bundle_version;
  // The active row's health, read back as one rolling row the way the
  // Rollout page synthesises it (a server without per-scope rollouts sends
  // the newest as "active" plus the shared assessment).
  const assessing = active ? st.assessment : undefined;
  const note = active
    ? rolloutState({ ...active, assessment: assessing })
    : undefined;

  // The current ring's meter, when the health read says how many devices are
  // on the new version there (per-device detail beyond that is GA27).
  const healthFraction =
    assessing?.health && assessing.health.devices > 0
      ? assessing.health.on_version / assessing.health.devices
      : undefined;

  // The rollout page's gates, read the same way: one rollout moving, an
  // admin, and the server's rollout.manage (can_promote) for Promote; Roll
  // back needs an earlier version to go back to.
  const rolling = rollingOf(st);
  const single = rolling.length === 1 ? rolling[0] : undefined;
  const canPromote = st.can_promote ?? isAdmin;
  const next = single ? nextRingName(st, single) : undefined;
  const forced = single ? needsForceOf(single) : false;
  const paused = single?.status === "paused";
  const showPromote = isAdmin && canPromote && single && next && !paused;
  // Pause and Resume need rollout.manage, like Promote.
  const showPauseResume = isAdmin && canPromote && single;
  const showRollBack = isAdmin && single && single.rollback_to !== undefined;
  // Rings the bundle has not been offered to yet, by name.
  const later = active
    ? st.rings.filter((r) => r.ring > active.ring).map((r) => r.name)
    : [];

  const act = async (
    what: "promote" | "rollback" | "pause" | "resume",
    fn: () => Promise<string>,
  ) => {
    setBusy(what);
    setActError(undefined);
    setActNote(undefined);
    try {
      setActNote(await fn());
    } catch (err) {
      setActError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(undefined);
      rollout.reload();
      onActed();
    }
  };

  return (
    <>
      {st.enforcement.disabled ? (
        <Notice tone="error">
          Emergency stop is on: nothing is blocked anywhere, whatever these
          policies say. It is a control on the{" "}
          <Link to="/#emergency">Overview</Link>.
        </Notice>
      ) : null}
      <div className="policies-rollout overflow-hidden rounded-lg border border-border bg-card shadow-sm">
        <div
          className={cn(
            "grid gap-x-6 gap-y-5 p-5 [grid-template-areas:'info'_'rings'_'acts']",
            // The mockup's single row (info | rings | actions) from 1280 px,
            // whatever the ring count: five rings compress into the middle
            // column, an empty ring narrower than one with devices.
            "sm:max-[1279.98px]:[grid-template-areas:'info_acts'_'rings_rings'] sm:max-[1279.98px]:[grid-template-columns:minmax(0,1fr)_auto] min-[1280px]:[grid-template-areas:'info_rings_acts'] min-[1280px]:[grid-template-columns:minmax(190px,230px)_minmax(0,1fr)_auto] min-[1280px]:items-center",
          )}
        >
          {/* Info */}
          <div className="min-w-0 [grid-area:info]">
            <h2 className="m-0 flex items-center gap-2 text-[15px] font-semibold text-foreground">
              <Rocket size={16} aria-hidden="true" className="text-link" />
              <Link
                to={v2Enabled() ? "/releases" : "/rollout"}
                className="text-foreground underline-offset-2 hover:text-link hover:underline"
                title="Open the rollout page: rings, gates and history"
              >
                {active
                  ? v2Enabled()
                    ? `Policy release · Policy v${active.bundle_version}`
                    : `Rollout · bundle v${active.bundle_version}`
                  : version
                    ? `Bundle v${version} is live`
                    : "Rollout"}
              </Link>
            </h2>
            {active ? (
              <>
                <p className="mt-1.5 text-[12.5px] leading-relaxed text-foreground-secondary">
                  {compared.data?.contents_recorded ? (
                    <>
                      {compared.data.changes.length}{" "}
                      {compared.data.changes.length === 1
                        ? "policy change"
                        : "policy changes"}
                      {" · "}
                    </>
                  ) : null}
                  published{" "}
                  <span
                    title={absoluteTime(
                      thisBundle?.compiled_at ?? active.started_at,
                    )}
                  >
                    {thisBundle
                      ? new Date(thisBundle.compiled_at).toLocaleString(
                          undefined,
                          {
                            day: "numeric",
                            month: "short",
                            hour: "2-digit",
                            minute: "2-digit",
                          },
                        )
                      : relativeTime(active.started_at)}
                  </span>
                  {thisBundle?.published_by
                    ? ` by ${thisBundle.published_by.split("@")[0]}`
                    : ""}
                  {" · "}in the {active.ring_name} ring since{" "}
                  <span title={absoluteTime(active.ring_entered_at)}>
                    {relativeTime(active.ring_entered_at)}
                  </span>
                </p>
                {later.length > 0 ? (
                  <p className="mt-1 text-[12.5px] leading-relaxed text-foreground-secondary">
                    <span>
                      {joinNames(later).charAt(0).toUpperCase() +
                        joinNames(later).slice(1)}
                    </span>{" "}
                    {later.length === 1 ? "has" : "have"} not been offered{" "}
                    <b className="font-semibold text-foreground">
                      v{active.bundle_version}
                    </b>{" "}
                    yet.
                  </p>
                ) : null}
              </>
            ) : null}
            {ownBundleGroups && ownBundleGroups.length > 0 ? (
              <p className="mt-1 text-[12.5px] leading-relaxed text-foreground-secondary">
                {ownBundleGroups
                  .map((g) => `${g.name} runs its own v${g.version}`)
                  .join(" · ")}
              </p>
            ) : null}
          </div>

          {/* Ring strip: one tile per ring the server reports, joined by
              chevrons; an empty ring is a compact muted tile. */}
          <ol
            className="m-0 flex min-w-0 list-none flex-col items-stretch gap-1 p-0 [grid-area:rings] sm:flex-row sm:flex-nowrap sm:items-center sm:gap-0.5"
            aria-label="Rollout rings"
          >
            {st.rings.map((ring, i) => {
              const empty = ring.devices === 0;
              const reached =
                !active &&
                ((lastComplete &&
                  ring.ring <=
                    (st.recent?.find((r) => r.status === "complete")?.ring ??
                      -1)) ||
                  totalDevices === 0);
              // The rollout page's words for the same data: the ring the
              // bundle is in is checked, rings before it have it, rings
              // after it wait -- an empty ring included (it is passed
              // through, not skipped).
              const stage = ringStage(st, ring.ring);
              // A ring with no devices that the bundle has passed says so,
              // not "Delivered" over a full meter: nothing was delivered to
              // it (L18).
              const passedEmpty = empty && stage === "delivered";
              const { label, tone } = passedEmpty
                ? { label: "Passed through", tone: "neutral" as const }
                : RING_STAGE_CHIP[stage];
              const pausedHere = stage === "paused";
              const current = active ? ring.ring === active.ring : false;
              const meterWidth = empty
                ? 0
                : !active
                  ? reached
                    ? 100
                    : 0
                  : ring.ring < active.ring
                    ? 100
                    : current
                      ? Math.round((healthFraction ?? 0) * 100)
                      : 0;
              return (
                <li key={ring.ring} className="contents">
                  {i > 0 ? (
                    <ChevronRight
                      aria-hidden="true"
                      className="size-3.5 shrink-0 rotate-90 self-center text-muted-foreground sm:rotate-0"
                    />
                  ) : null}
                  <div
                    className={cn(
                      "min-w-0 rounded-[10px] border px-2.5 py-2.5 sm:basis-0",
                      empty
                        ? "border-border bg-transparent text-foreground-secondary sm:flex-[0.8]"
                        : current
                          ? "border-primary bg-[color-mix(in_srgb,var(--primary)_9%,var(--card))] shadow-[0_0_0_1px_var(--primary),0_0_0_5px_color-mix(in_srgb,var(--primary)_12%,transparent)] sm:flex-[1.4]"
                          : "border-border bg-card sm:flex-[1.4]",
                    )}
                  >
                    <div className="flex min-w-0 flex-wrap items-center justify-between gap-x-2 gap-y-1">
                      <span
                        title={ring.name}
                        className={cn(
                          "whitespace-nowrap text-[13.5px] font-semibold capitalize",
                          current ? "text-link" : "",
                          empty ? "text-foreground-secondary" : "",
                        )}
                      >
                        {ring.name}
                      </span>
                      <StatusChip
                        variant="outline"
                        tone={tone}
                        className="shrink-0"
                        title={
                          passedEmpty
                            ? "This ring has no devices, so the rollout moved past it without delivering to anyone."
                            : pausedHere
                              ? "The rollout is paused here: it does not widen, and this ring's soak clock is stopped, until someone resumes it."
                              : undefined
                        }
                      >
                        {label}
                      </StatusChip>
                    </div>
                    <div className="mt-1 truncate text-xs text-foreground-secondary tabular-nums">
                      {ring.devices} {ring.devices === 1 ? "device" : "devices"}
                      {ring.pinned > 0 ? ` · ${ring.pinned} pinned` : null}
                    </div>
                    <div
                      className="mt-2 h-[5px] overflow-hidden rounded-full bg-muted"
                      role="img"
                      aria-label={
                        empty
                          ? `${ring.name}: no devices in this ring`
                          : `${ring.name}: ${meterWidth}% of the ring is on the new version`
                      }
                    >
                      <div
                        className="h-full rounded-full bg-primary"
                        style={{ width: `${meterWidth}%` }}
                      />
                    </div>
                  </div>
                </li>
              );
            })}
          </ol>

          {/* Promote and Roll back, as on /rollout; the rest of the rollout's
              controls are one link away. */}
          <div className="flex shrink-0 flex-col items-stretch gap-2 [grid-area:acts] sm:self-start">
            {showPromote ? (
              <InfoTooltip
                text={
                  forced
                    ? "A gate failed after the soak, so promoting needs the deliberate Promote anyway on the rollout page."
                    : `Moves bundle v${single.bundle_version} from the ${single.ring_name} ring to the ${next} ring now, without waiting for the check to finish.`
                }
              >
                <span className="inline-flex" tabIndex={forced ? 0 : undefined}>
                  <Button
                    className="w-full"
                    onClick={() => setPromoting(single)}
                    disabled={busy !== undefined || forced}
                  >
                    <ChevronsRight aria-hidden="true" />
                    {busy === "promote" ? "Promoting…" : `Promote to ${next}`}
                  </Button>
                </span>
              </InfoTooltip>
            ) : null}
            {showPauseResume ? (
              <InfoTooltip
                text={paused ? RESUME_HINT(single) : PAUSE_HINT(single)}
              >
                <Button
                  variant={paused ? "default" : "secondary"}
                  intent={paused ? undefined : "neutral"}
                  size={paused ? "default" : "sm"}
                  onClick={() =>
                    setPausing({
                      kind: paused ? "resume" : "pause",
                      row: single,
                    })
                  }
                  disabled={busy !== undefined}
                >
                  {paused ? (
                    <Play aria-hidden="true" />
                  ) : (
                    <Pause aria-hidden="true" />
                  )}
                  {paused
                    ? busy === "resume"
                      ? "Resuming…"
                      : `Resume from ${single.ring_name}…`
                    : busy === "pause"
                      ? "Pausing…"
                      : "Pause…"}
                </Button>
              </InfoTooltip>
            ) : null}
            {showRollBack ? (
              <InfoTooltip
                text={`Stops v${single.bundle_version} and publishes v${single.rollback_to}'s content again as a new version, starting at the pilot ring; asks for a reason first.`}
              >
                <Button
                  variant="secondary"
                  intent="undo"
                  size="sm"
                  onClick={() => setRollingBack(single)}
                  disabled={busy !== undefined}
                >
                  <Undo2 aria-hidden="true" />
                  Roll back to v{single.rollback_to}…
                </Button>
              </InfoTooltip>
            ) : null}
            <InfoTooltip text="Rings, gates, history, Halt (a one-way stop) and the promotion window live on the rollout page; opening it changes nothing.">
              <Button
                intent="neutral"
                size={showPromote || showRollBack ? "sm" : "default"}
                asChild
              >
                <Link to={v2Enabled() ? "/releases" : "/rollout"}>
                  {v2Enabled() ? "Open release" : "Open rollout"}
                  <ArrowRight aria-hidden="true" />
                </Link>
              </Button>
            </InfoTooltip>
          </div>
        </div>

        {/* The footer strip: where the publish is, in one line, and what it
            is waiting on. */}
        {line || note ? (
          <div className="flex flex-col gap-1.5 border-t border-border bg-[color-mix(in_srgb,var(--muted)_40%,transparent)] px-5 py-3 text-[13px] leading-relaxed text-foreground-secondary">
            {line ? (
              <div
                className="flex flex-wrap items-center gap-2"
                data-testid="rollout-line"
                data-tone={line.tone}
              >
                <StatusChip variant="outline" tone={statusToneOf(line.tone)}>
                  {line.label}
                </StatusChip>
                <span className="min-w-[220px] flex-1 text-foreground">
                  {line.text}
                </span>
              </div>
            ) : null}
            {note && note.text !== line?.text.replace(/^v\d+: /, "") ? (
              <p className="m-0 flex items-start gap-2">
                <Info
                  size={15}
                  aria-hidden="true"
                  className="mt-0.5 shrink-0 text-muted-foreground"
                />
                <span>{note.text}</span>
              </p>
            ) : null}
          </div>
        ) : null}
      </div>
      {actError ? <Notice>{actError}</Notice> : null}
      {actNote ? <Notice tone={resultTone(actNote)}>{actNote}</Notice> : null}
      <PromoteDialog
        open={
          promoting
            ? { kind: "promote", row: promoting, force: false }
            : undefined
        }
        rings={st.rings}
        busy={busy}
        onClose={() => setPromoting(undefined)}
        onConfirm={(open, reason) => {
          setPromoting(undefined);
          void act("promote", () => promoteRollout(open.row, false, reason));
        }}
      />
      <PauseResumeDialog
        open={pausing}
        busy={busy}
        onClose={() => setPausing(undefined)}
        onConfirm={(open, reason) => {
          setPausing(undefined);
          void act(open.kind, () =>
            open.kind === "pause"
              ? pauseRollout(open.row, reason)
              : resumeRollout(open.row, reason),
          );
        }}
      />
      <RollBackDialog
        row={rollingBack}
        busy={busy}
        onClose={() => setRollingBack(undefined)}
        onRollBack={(row, note) => {
          setRollingBack(undefined);
          void act("rollback", () => rollBackRollout(row, note));
        }}
      />
    </>
  );
}

/** "pilot", "pilot and canary", "early, broad and general". */
function joinNames(names: string[]): string {
  if (names.length <= 1) return names[0] ?? "";
  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/** The current (latest saved) version as a chip, and the button that
 *  shows its history. */
function PolicyVersion({
  policy,
  open,
  onToggle,
  compact = false,
}: {
  policy: Policy;
  open: boolean;
  onToggle: () => void;
  /** The table's form: "· v3" as the link itself, beside the time. */
  compact?: boolean;
}) {
  if (policy.CurrentVersion <= 0) return compact ? null : <>—</>;
  if (compact)
    return (
      <InfoTooltip text="Show every saved version of this policy, and which one the live bundle carries.">
        <button
          type="button"
          className={cn(
            buttonVariants({ variant: "link", size: "sm" }),
            "h-auto p-0 text-[12px] tabular-nums",
          )}
          aria-expanded={open}
          aria-label={`Version history of ${policy.Name}`}
          onClick={onToggle}
        >
          · v{policy.CurrentVersion}
        </button>
      </InfoTooltip>
    );
  // The version is a label (a chip); the history is the link-style button
  // beside it.
  return (
    <span className="inline-flex items-center gap-1">
      <span className="inline-flex h-[22px] items-center rounded-[6px] bg-tone-neutral-bg px-2 text-xs font-medium tabular-nums text-tone-neutral-fg">
        v{policy.CurrentVersion}
      </span>
      <InfoTooltip text="Show every saved version of this policy, and which one the live bundle carries.">
        <button
          type="button"
          className={cn(
            buttonVariants({ variant: "link", size: "sm" }),
            "h-auto p-0 text-xs",
          )}
          aria-expanded={open}
          aria-label={`Version history of ${policy.Name}`}
          onClick={onToggle}
        >
          History
        </button>
      </InfoTooltip>
    </span>
  );
}

/**
 * The rarer row actions behind one ⋯ button (C5). Delete used to be an
 * outline button whose text had 1.1:1 contrast; here it is a menu item in
 * the danger text colour, and the filled red appears only in the confirm.
 */
/** The policy actions as bare menu items, for a menu someone else owns:
 *  the table's row "⋯" (DataTable's RowMenu draws the trigger and the
 *  content, so one click opens these) and the card list's PolicyRowMenu.
 *  Delete only asks; the owner shows DeletePolicyConfirm, which outlives
 *  the closed menu. */
export function PolicyMenuItems({
  onDeleteRequest,
  onEdit,
  onVersion,
  nextStageLabel,
  onNextStage,
  deviceControl = false,
}: {
  onDeleteRequest: () => void;
  /** The editor link; omitted on the card list, where Edit is its own button. */
  onEdit?: () => void;
  /** Toggle the row's version history; omitted where a History button shows it. */
  onVersion?: () => void;
  /** One step up the trial ladder; the label names the target stage, and it
   *  is omitted where the Stage column's own select already offers it. */
  nextStageLabel?: string;
  onNextStage?: () => void;
  /** Device-control rules open in their own page, not the policy editor. */
  deviceControl?: boolean;
}) {
  return (
    <>
      {onEdit ? (
        <DropdownMenuItem onSelect={() => onEdit()}>
          {deviceControl ? "Open in Device control" : "Open in editor"}
        </DropdownMenuItem>
      ) : null}
      {onVersion ? (
        <DropdownMenuItem
          onSelect={() => onVersion()}
          title="Show every saved version of this policy, and which one devices run."
        >
          Version history
        </DropdownMenuItem>
      ) : null}
      {nextStageLabel && onNextStage ? (
        <DropdownMenuItem
          onSelect={() => onNextStage()}
          title="Moves the policy to the next trial stage; it takes effect when you publish."
        >
          Move to {nextStageLabel}
        </DropdownMenuItem>
      ) : null}
      <DropdownMenuItem
        variant="destructive"
        title="Delete this policy; the confirm says whether any device still runs it."
        onSelect={() => onDeleteRequest()}
      >
        Delete…
      </DropdownMenuItem>
    </>
  );
}

/** The delete confirm for one policy. */
export function DeletePolicyConfirm({
  name,
  open,
  onOpenChange,
  onDelete,
  consequence,
}: {
  name: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onDelete: () => void;
  /** What deleting does on devices (lib/protection deleteConsequence);
   *  the general sentence when the caller does not know. */
  consequence?: string;
}) {
  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Delete “{name}”?</AlertDialogTitle>
          <AlertDialogDescription>
            The policy is removed from this list now.{" "}
            {consequence ?? deleteConsequence(undefined)}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={onDelete}>
            Delete policy
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

/** A complete "⋯" menu with its own trigger: the card list's. */
export function PolicyRowMenu({
  name,
  onDelete,
  consequence,
  ...items
}: {
  name: string;
  onDelete: () => void;
  consequence?: string;
} & Omit<ComponentProps<typeof PolicyMenuItems>, "onDeleteRequest">) {
  const [confirming, setConfirming] = useState(false);
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label={`More actions for ${name}`}
            title="More actions for this policy, including Delete."
          >
            <MoreHorizontal aria-hidden="true" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <PolicyMenuItems
            {...items}
            onDeleteRequest={() => setConfirming(true)}
          />
        </DropdownMenuContent>
      </DropdownMenu>
      <DeletePolicyConfirm
        name={name}
        open={confirming}
        onOpenChange={setConfirming}
        onDelete={onDelete}
        consequence={consequence}
      />
    </>
  );
}

/**
 * The On switch for one row (policies.md §4.4). One click either way, no
 * confirm, as the pre-revamp Enable / Disable button. The API call is the
 * row's deliberately-not-via-the-editor setEnabled.
 */
function OnSwitch({
  policy,
  canChange,
  onToggle,
}: {
  policy: Policy;
  canChange: boolean;
  onToggle: (policy: Policy, next: boolean) => void;
}) {
  return (
    <InfoTooltip
      text={
        policy.Enabled
          ? "Turning this off removes the policy from the next bundle; devices keep enforcing it until they receive that bundle."
          : "Turning this on adds the policy to the next bundle, which starts at the pilot ring."
      }
    >
      <Switch
        checked={policy.Enabled}
        disabled={!canChange}
        aria-label={`${policy.Enabled ? "Turn off" : "Turn on"} ${policy.Name}`}
        title={
          canChange
            ? undefined
            : "Changing policies needs an owner or admin role."
        }
        onCheckedChange={(next) => onToggle(policy, next)}
      />
    </InfoTooltip>
  );
}

/* --- List filters, in the URL (policies.md §6) --------------------------- */

/** One facet's applied values, out of the URL's comma-separated param. */
function facetValues(sp: URLSearchParams, key: string): string[] {
  const raw = sp.get(key);
  if (!raw) return [];
  return raw.split(",").filter(Boolean);
}

/** Toggle one value inside a facet's applied set (both directions). */
function toggleFacetValue(values: string[], value: string): string[] {
  return values.includes(value)
    ? values.filter((v) => v !== value)
    : [...values, value];
}

/** Set one URL param from a facet's values; an empty array clears it.
 *  With `all`, clears every named filter param at once (the Reset button). */
function setFacet(
  sp: URLSearchParams,
  setSp: SetURLSearchParams,
  key: string,
  values: string[],
  all?: string[],
) {
  const next = new URLSearchParams(sp);
  if (all) {
    for (const k of all) next.delete(k);
  } else if (values.length) {
    next.set(key, values.join(","));
  } else {
    next.delete(key);
  }
  setSp(next, { replace: true });
}

const FILTER_PARAMS = ["q", "mode", "channel", "type", "status"];

/** The table's opening sort: busiest first. */
const DEFAULT_SORT_ID = "matches";
const DEFAULT_SORT = [{ id: DEFAULT_SORT_ID, desc: true }];

/** The sort in the URL (L13): `?sort=policy` ascending, `?sort=-policy`
 *  descending, `?sort=none` for the reader's "no sort"; absent is the
 *  default. An unknown column falls back to the default. */
export function sortFromParam(
  raw: string | null,
  known: readonly string[],
): { id: string; desc: boolean }[] {
  if (!raw) return DEFAULT_SORT;
  if (raw === "none") return [];
  const desc = raw.startsWith("-");
  const id = desc ? raw.slice(1) : raw;
  return known.includes(id) ? [{ id, desc }] : DEFAULT_SORT;
}

export function sortToParam(
  sorting: readonly { id: string; desc: boolean }[],
): string | null {
  const s = sorting[0];
  if (!s) return "none";
  if (s.id === DEFAULT_SORT_ID && s.desc) return null;
  return `${s.desc ? "-" : ""}${s.id}`;
}

export function Policies({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const policies = useAsync(() => api.policies(), [], { onUnauthenticated });
  // What is live and what is not yet. Refreshed with every change made here,
  // and on a timer for changes made elsewhere (a colleague's publish, a
  // detector saved on its own page).
  const pending = useAsync(() => api.bundlePending(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  const bundles = useAsync(() => api.bundles(), [], { onUnauthenticated });
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  // Each policy's stage and what it has done since it got there.
  const evidence = useAsync(() => api.policyEvidence(), [], {
    refreshMs: 120_000,
    onUnauthenticated,
  });
  // Where the last publish has got to, for the rollout card under the header.
  const rollout = useAsync(() => api.rolloutStatus(), [], {
    onUnauthenticated,
    refreshMs: 30_000,
  });
  // The fleet's protection picture, for the header's device sentence: the
  // same home read the Overview's "protected" figure comes from.
  const home = useAsync(() => api.home(), [], { onUnauthenticated });
  // Every policy's document in one read, the same source the Channels view
  // and the import/export code use -- not one call per row. Re-read when
  // the list or the evidence moves, the way the Channels view re-keys.
  const versionKey =
    (policies.data ?? [])
      .map((p) => `${p.ID}:${p.CurrentVersion}:${p.Enabled}`)
      .join(",") + `|${(evidence.data ?? []).map((e) => e.stage).join(",")}`;
  const exported = useAsync(() => api.exportPolicies(), [versionKey], {
    onUnauthenticated,
  });
  const evidenceFor = new Map<string, PolicyEvidence>(
    (evidence.data ?? []).map((e) => [e.policy_id, e]),
  );
  const summary = useAsync(() => policySummary("7d"), [versionKey], {
    onUnauthenticated,
  });
  const summaryFor = new Map<string, PolicySummaryRow>(
    (summary.data?.policies ?? []).map((r) => [r.id, r]),
  );
  // Directory group names, for a policy scoped to a group (GA23).
  const dirGroups = useAsync(() => directoryGroups(), [], {
    onUnauthenticated,
  });
  // Shadowed and contradictory rules, and schedules (PRD 3.1).
  const analysis = useAsync(() => contextApi.analysis(), [versionKey], {
    onUnauthenticated,
  });
  const scopeNames: ScopeNames = {
    directory: new Map(
      (dirGroups.data ?? []).map((g: DirectoryGroup) => [g.id, g.name]),
    ),
    device: new Map((groups.data ?? []).map((g) => [g.ID, g.Name])),
  };
  // The export joined onto the list by name: each row's channels, data
  // types, verdict and stage without a fetch per row.
  const matrix = useMemo(
    () =>
      new Map<string, MatrixPolicy>(
        matrixPolicies(exported.data?.policies ?? [], policies.data ?? []).map(
          (m) => [m.name, m],
        ),
      ),
    [exported.data, policies.data],
  );
  const impact = useImpactPreview();
  const [editing, setEditing] = useState<Editing>({ mode: "closed" });
  const [draft, setDraft] = useState<EditorState | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [historyFor, setHistoryFor] = useState<string | undefined>();
  const toggleHistory = (id: string) =>
    setHistoryFor((cur) => (cur === id ? undefined : id));
  const location = useLocation();
  const navigate = useNavigate();
  const isAdmin = session.role === "owner" || session.role === "admin";
  // Opening a policy from the list: its read-only page is everyone's under
  // v2; the editor (v2 off) is the owner's and admin's.
  const canOpen = isAdmin || v2Enabled();

  // v2: active policy releases for the release card.
  const releases = useAsync(
    () =>
      v2Enabled()
        ? fleetReleases({ type: ["policy"] })
        : Promise.resolve({ releases: [], presets: [], rings: [] }),
    [versionKey],
    { onUnauthenticated },
  );

  // The editor is a page of its own with its own address (E-1):
  // /policies/new and /policies/<id>, read here from the path so a link
  // deep-links, a reload reopens it and Back leaves it. Opening it from the
  // list pushes that address marked "from the list", so leaving it --
  // "← Policies", Cancel, a save or the browser's Back -- returns to the
  // list as it was (filters and scroll); arriving by link, leaving lands on
  // /policies.
  //
  // v2: /policies/<id> is the policy's own read-only page (PolicyDetail) and
  // the editor moves to /policies/<id>/edit; with v2 off, /policies/<id> is
  // the editor as before.
  const v2 = v2Enabled();
  const address = policyAddressOf(location.pathname, v2);
  const editorTarget = address?.kind === "editor" ? address.id : undefined;
  const detailTarget = address?.kind === "detail" ? address.id : undefined;
  const navState = location.state as {
    fromList?: boolean;
    fromDetail?: boolean;
  } | null;
  const fromList = navState?.fromList === true;
  const fromDetail = navState?.fromDetail === true;
  // Where the list was scrolled when the editor opened, so Back returns
  // the reader to the same place (RV-B-N1).
  const listScroll = useRef(0);
  const mainCol = () =>
    typeof document === "undefined"
      ? null
      : document.querySelector<HTMLElement>(".main-col");
  /** Opens the editor's address from the list. */
  const goToEditor = (target: "new" | string) => {
    listScroll.current = mainCol()?.scrollTop ?? 0;
    navigate(
      target === "new" ? "/policies/new" : policyEditorPath(target, v2),
      { state: { fromList: true } },
    );
  };
  /** Opens a policy from the list: its own page under v2, else the
   *  editor. */
  const openPolicy = (policy: Policy) => {
    if (!v2) {
      void openEdit(policy);
      return;
    }
    setError(undefined);
    listScroll.current = mainCol()?.scrollTop ?? 0;
    navigate(`/policies/${encodeURIComponent(policy.ID)}`, {
      state: { fromList: true },
    });
  };
  const showEditor = (next: { mode: "new" }) => goToEditor(next.mode);
  // Leaving the editor: back to where it was opened from; arriving by link,
  // to the policy's page under v2, else the list.
  const closeEditor = () => {
    if (fromList) navigate(-1);
    else if (v2 && editorTarget && editorTarget !== "new")
      navigate(`/policies/${encodeURIComponent(editorTarget)}`);
    else navigate("/policies");
  };
  const closeDetail = () => {
    if (fromList) navigate(-1);
    else navigate("/policies");
  };
  // The address decides which editor is open; the policy itself is read
  // fresh each time an edit address is reached.
  const openRequest = useRef(0);
  useEffect(() => {
    if (editorTarget === undefined) {
      if (editing.mode !== "closed") setEditing({ mode: "closed" });
      setDraft(undefined);
      return;
    }
    if (editorTarget !== "new") setDraft(undefined);
    if (!isAdmin) {
      setError("Editing policies needs an owner or admin role.");
      navigate("/policies", { replace: true });
      return;
    }
    if (editorTarget === "new") {
      if (editing.mode !== "new") setEditing({ mode: "new" });
      return;
    }
    if (editing.mode === "edit" && editing.id === editorTarget) return;
    void loadEditor(editorTarget);
    // Only when the address names another editor.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [editorTarget, isAdmin]);

  // The editor page starts at its very top, whatever the list was scrolled
  // to, so its tab strip is never under the top bar (RV-B-N1); closing it
  // puts the list back where it was -- or at Published versions, when the
  // address asks for them (RV-B-N2).
  // The policy's own page (v2) is a page of its own the same way.
  const editorOpen = editing.mode !== "closed" || detailTarget !== undefined;
  const editorKey =
    detailTarget !== undefined
      ? `detail:${detailTarget}`
      : editing.mode === "edit"
        ? editing.id
        : editing.mode;
  const wasOpen = useRef(false);
  useLayoutEffect(() => {
    const main = mainCol();
    if (editorOpen) {
      if (main) main.scrollTop = 0;
    } else if (wasOpen.current) {
      if (location.hash === "#versions") {
        document.getElementById("versions")?.scrollIntoView({ block: "start" });
      } else if (main) {
        main.scrollTop = listScroll.current;
      }
    }
    wasOpen.current = editorOpen;
    // location.hash is read at the moment the editor closes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [editorOpen, editorKey]);
  // The table's history opens under the whole table, named for its policy;
  // bring it into view so the click visibly did something.
  useEffect(() => {
    if (!historyFor) return;
    document
      .getElementById("policy-version-history")
      ?.scrollIntoView?.({ block: "nearest", behavior: "smooth" });
  }, [historyFor]);
  // Below 640 px the list is a stack of cards: the table does not fit a
  // phone, and the page must not scroll sideways.
  const narrow = useMediaQuery(POLICY_CARDS_QUERY);
  // Room for the Applies to column (the mockup has it at 1440).
  const wideTable = useMediaQuery("(min-width: 1440px)");
  // Room for a second data-type chip beside the first.
  const roomyTable = useMediaQuery("(min-width: 1800px)");
  // The channel × setting matrix derived from the list. The view switch
  // lives in the header's ⋯ menu, not a tab (policies.md §4.3).
  const [view, setView] = useState<"list" | "channels">("list");
  const [reviewing, setReviewing] = useState(false);
  const [importing, setImporting] = useState(false);
  // The selection the table's header checkbox drives: bulk turn on/off.
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [selectionReset, setSelectionReset] = useState(0);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [published, setPublished] = useState<
    { result: PublishOutcome; scope: string } | undefined
  >();
  const stagger = useStaggerContainer();

  const canPublish = pending.data?.can_publish ?? false;
  // The same rule the publish bar used (lib/protection's canPublish):
  // something is pending, or the live contents are unknown.
  const readyToPublish = !!pending.data && scopeCanPublish(pending.data.scope);

  // Every edit here changes what is pending.
  const changed = () => {
    policies.reload();
    pending.reload();
    evidence.reload();
  };

  // The policy whose Delete was chosen from the table's row menu; the
  // confirm lives here so it outlives the closed menu.
  const [deleting, setDeleting] = useState<Policy | undefined>();
  const onPublished = (result: PublishOutcome, scope: string) => {
    setReviewing(false);
    setPublished({ result, scope });
    impact.clear();
    pending.reload();
    bundles.reload();
    evidence.reload();
    // A publish starts a rollout: the rollout card and the "bundle at the
    // pilot ring" stat read it, so they move with the publish, not on a
    // reload of the page.
    rollout.reload();
  };

  const setStage = async (policy: Policy, stage: PolicyStage) => {
    setError(undefined);
    try {
      await api.setPolicyStage(policy.ID, stage);
      changed();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not change the stage",
      );
    }
  };

  // /bundles now lands on this page's history (App.tsx); scroll there once
  // it has rendered. The ⋯ menu's "Published versions" lands on the same
  // hash, so the scroll effect above is the one place it is honoured.
  const versionsReady = bundles.data !== undefined;
  useEffect(() => {
    if (location.hash === "#versions" && versionsReady) {
      document.getElementById("versions")?.scrollIntoView({ block: "start" });
    }
  }, [location.hash, versionsReady]);

  /** Opens a policy's editor address; the effect above reads it. */
  const openEdit = async (policy: Policy) => {
    setError(undefined);
    goToEditor(policy.ID);
  };

  /** Reads a policy for its editor address and opens the editor on it. */
  const loadEditor = async (id: string) => {
    const request = ++openRequest.current;
    setError(undefined);
    try {
      // The stage, read fresh: the editor's mode ladder reads the verdict
      // and the stage together, and the evidence poll may be minutes old.
      const [detail, stages] = await Promise.all([
        policyApi.get(id),
        api.policyEvidence().catch(() => [] as PolicyEvidence[]),
      ]);
      if (request !== openRequest.current) return;
      // A device-control rule is edited as one: the policy editor would
      // save its own match and drop the rule it was compiled from.
      if (detail.document.device_control) {
        navigate("/device-control", { replace: true });
        return;
      }
      const stage =
        stages.find((e) => e.policy_id === id)?.stage ??
        evidenceFor.get(id)?.stage ??
        "enforce";
      // This used to refuse any policy the form could not round-trip, because
      // the form rebuilt the rule from its own fields and a clause it could
      // not show was a clause it would delete on save. The form now renders
      // every selector the evaluator acts on and carries anything else
      // through untouched, naming it in a notice (lib/policyForm.ts), so
      // opening is always safe.
      setEditing({
        mode: "edit",
        id,
        state: stateFromDetail(detail),
        stage,
        version: detail.CurrentVersion,
      });
    } catch (err) {
      if (request !== openRequest.current) return;
      setError(
        err instanceof Error
          ? `Could not open the policy: ${err.message}`
          : "Could not open the policy",
      );
      navigate("/policies", { replace: true });
    }
  };

  // ?edit=<id> is the older link to "the policy editor" (a tuning
  // suggestion, an incident's preview, old bookmarks): it becomes the
  // editor's own address. The list it was on stays behind it in history,
  // with its own filters, so Back lands there.
  const [search, setSearch] = useSearchParams();
  const editLink = address === undefined ? search.get("edit") : null;
  useEffect(() => {
    if (!editLink) return;
    const next = new URLSearchParams(search);
    next.delete("edit");
    const q = next.toString();
    navigate(
      { pathname: "/policies", search: q ? `?${q}` : "" },
      { replace: true },
    );
    goToEditor(editLink);
    // search is a fresh value every render; the link is handled once.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [editLink]);

  // Deliberately not routed through the editor. Disabling a rule is the
  // thing somebody does while work has stopped across a branch network,
  // and it must not be able to change what the rule matches.
  const setEnabled = async (policy: Policy, enabled: boolean) => {
    setError(undefined);
    try {
      // No toast: as before the revamp, the row's own switch and Status
      // column are the feedback.
      await policyApi.setEnabled(policy.ID, enabled);
      changed();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : `Could not ${enabled ? "enable" : "disable"} the policy`,
      );
    }
  };

  // The selection's bulk switch (policies.md §4.4): one loop over the row's
  // own setEnabled -- the deliberately-not-via-editor path -- and one
  // toast when every row has landed, so a partial failure is not sold as
  // "all on".
  const bulkSetEnabled = async (on: boolean) => {
    // Only rows the reader can see: a selection a later search or facet has
    // hidden is not acted on.
    if (visibleSelected.length === 0) return;
    // A row already in the asked-for state is left alone and not counted:
    // "1 policy added to the next bundle" for one that was already on
    // claimed a change that never happened (L3).
    const targets = visibleSelected.filter((p) => p.Enabled !== on);
    const already = visibleSelected.length - targets.length;
    const alreadyWord = on ? "on" : "off";
    if (targets.length === 0) {
      toast(
        `${already === 1 ? "The selected policy is" : `All ${already} selected policies are`} already ${alreadyWord}; nothing changed.`,
      );
      setSelectedIds([]);
      setSelectionReset((n) => n + 1);
      return;
    }
    setBulkBusy(true);
    setError(undefined);
    try {
      for (const p of targets) {
        await policyApi.setEnabled(p.ID, on);
      }
      toast(
        `${targets.length} ${targets.length === 1 ? "policy" : "policies"} ${
          on ? "added to" : "removed from"
        } the next bundle.${
          already > 0
            ? ` ${already} ${already === 1 ? "was" : "were"} already ${alreadyWord}.`
            : ""
        }`,
      );
      changed();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : `Could not ${on ? "enable" : "disable"} the selection`,
      );
    } finally {
      setBulkBusy(false);
      // Done (or stopped): the selection is cleared, so the next bulk
      // action starts from a fresh choice.
      setSelectedIds([]);
      setSelectionReset((n) => n + 1);
    }
  };

  // One click either way, as the pre-revamp Enable / Disable button: turning
  // a policy off changes nothing on a device until the next publish, so it
  // asks no confirm.
  const toggleEnabled = (policy: Policy, next: boolean) => {
    void setEnabled(policy, next);
  };

  const remove = async (policy: Policy) => {
    setError(undefined);
    try {
      await policyApi.remove(policy.ID);
      changed();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const rows = policies.data ?? [];
  const historyPolicy = historyFor
    ? rows.find((p) => p.ID === historyFor)
    : undefined;
  const enabled = rows.filter((p) => p.Enabled).length;

  // Stat band cell 3: the enabled policies grouped by what the ladder reads
  // them as -- warn-or-block against log-only (policies.md §4.1).
  let warnBlock = 0;
  let logOnly = 0;
  for (const p of rows) {
    if (!p.Enabled) continue;
    const m = matrix.get(p.Name);
    if (!m) continue;
    const rung = rungOf(
      m.document.action?.verdict ?? "log",
      m.stage ?? "enforce",
    );
    if (rung === "warn" || rung === "justify" || rung === "block")
      warnBlock += 1;
    else logOnly += 1;
  }

  // Stat band cell 4: the bundle the rollout is carrying, or the newest
  // live one when nothing is rolling.
  const activeRollout = rollout.data?.active;
  const lastComplete = (rollout.data?.recent ?? []).find(
    (r) => r.status === "complete",
  );
  const bundleVersion = activeRollout
    ? activeRollout.bundle_version
    : (lastComplete?.bundle_version ?? home.data?.bundle_version);

  // The header's device sentence, from the same home read the Overview's
  // "protected" figure uses (policies.md §7). No number is invented while
  // the read is out.
  // Every enrolled device set to Monitor -- online or not -- means nothing
  // is blocked anywhere, whatever the rows' Block chips say (P-2). Counted
  // by setting, not by who checked in today, so an offline fleet does not
  // hide it; the banner says it once, so the header sentence stands down.
  const allMonitor = (() => {
    const counts = home.data?.counts;
    const enrolled = counts?.enrolled ?? 0;
    return enrolled > 0 && counts?.enrolled_monitor === enrolled
      ? enrolled
      : undefined;
  })();
  const deviceSentence = (() => {
    const counts = home.data?.counts;
    if (!counts || counts.live === 0 || allMonitor !== undefined)
      return undefined;
    const tail = "where Block only logs what it would have stopped.";
    if (counts.monitoring === counts.live)
      return counts.live === 1
        ? `The only device is in Monitor mode, ${tail}`
        : counts.live === 2
          ? `Both devices are in Monitor mode, ${tail}`
          : `All ${counts.live} devices are in Monitor mode, ${tail}`;
    return `${counts.monitoring} of ${counts.live} devices ${counts.monitoring === 1 ? "is" : "are"} in Monitor mode, ${tail}`;
  })();

  // The list's filters, in the URL (policies.md §6): ?q=&mode=&channel=
  // &type=&status=, one comma-separated param per facet. They narrow the
  // already-loaded list client-side; every value shown is real, from the
  // same joined read the table itself renders.
  const query = search.get("q") ?? "";
  const modeSel = facetValues(search, "mode");
  const channelSel = facetValues(search, "channel");
  const typeSel = facetValues(search, "type");
  const statusSel = facetValues(search, "status");

  const rungOfPolicy = (p: Policy) => {
    const m = matrix.get(p.Name);
    return rungOf(m?.document.action?.verdict ?? "log", m?.stage ?? "enforce");
  };

  // The facets count the whole list, not the filtered one (a value's count
  // is the "n of 12" behind its checkbox in the menu). The filter runs over
  // at most a few dozen rows, so both are plain loops, not memos.
  const filtered = (() => {
    if (
      !query &&
      !modeSel.length &&
      !channelSel.length &&
      !typeSel.length &&
      !statusSel.length
    )
      return rows;
    const q = query.toLowerCase();
    return rows.filter((p) => {
      // The name or the policy's own description (L13), the two texts the
      // row shows.
      if (
        q &&
        !p.Name.toLowerCase().includes(q) &&
        !(summaryFor.get(p.ID)?.description ?? "").toLowerCase().includes(q)
      )
        return false;
      const m = matrix.get(p.Name);
      const named = m
        ? channelsOf(m.document.match).filter((c) => c !== "*")
        : [];
      if (channelSel.length) {
        // A policy that names no channel fires on every channel, so it
        // survives a channel facet (lib/channelMatrix's own rule).
        if (named.length > 0 && !channelSel.some((c) => named.includes(c)))
          return false;
      }
      if (typeSel.length) {
        const types = m ? dataTypesOf(m.document.match) : [];
        if (!typeSel.some((t) => types.includes(t))) return false;
      }
      if (modeSel.length && !modeSel.includes(rungOfPolicy(p))) return false;
      if (statusSel.length) {
        if (statusSel.includes("on") && p.Enabled) return true;
        if (statusSel.includes("off") && !p.Enabled) return true;
        return false;
      }
      return true;
    });
  })();
  // The table's own copy of the rows, renewed whenever a read its sortable
  // accessors use lands (P-1). The sorted row model caches each row's
  // values against the data array, and with no filter set `filtered` is
  // the stable `rows` array -- so without a new array the Matches 7 d and
  // Mode sorts kept the values read before the summary, export and
  // evidence arrived (every row -1 or Log) and never moved.
  const tableData = useMemo(
    () => filtered.slice(),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [filtered, summary.data, exported.data, evidence.data],
  );
  // The selected rows the reader can see now: what the bulk actions act on
  // and what their count says (the DataTable keeps hidden rows selected).
  const visibleSelected = filtered.filter((p) => selectedIds.includes(p.ID));

  const facetCounts = (() => {
    const modes: Record<string, number> = {};
    const channels: Record<string, number> = {};
    const types: Record<string, number> = {};
    let on = 0;
    let off = 0;
    for (const p of rows) {
      const rung = rungOfPolicy(p);
      modes[rung] = (modes[rung] ?? 0) + 1;
      if (p.Enabled) on += 1;
      else off += 1;
      const m = matrix.get(p.Name);
      if (m) {
        for (const c of channelsOf(m.document.match))
          if (c !== "*") channels[c] = (channels[c] ?? 0) + 1;
        for (const t of dataTypesOf(m.document.match))
          types[t] = (types[t] ?? 0) + 1;
      }
    }
    return { modes, channels, types, on, off };
  })();

  const anyFilter =
    query !== "" ||
    modeSel.length > 0 ||
    channelSel.length > 0 ||
    typeSel.length > 0 ||
    statusSel.length > 0;

  /* The table's columns: the view menu names them through meta.label. */
  const maxMatched = Math.max(
    1,
    ...[...summaryFor.values()].map((r) => r.matches),
  );
  const allColumns = useMemo<LegacyColumnDef<Policy>[]>(
    () => [
      {
        id: "policy",
        meta: { label: "Policy" },
        header: "Policy",
        enableSorting: true,
        accessorFn: (row) =>
          ((row as unknown as Policy).Name ?? "").toLowerCase(),
        cell: ({ row }) => {
          const p = row.original as Policy;
          return (
            <div className="min-w-0">
              {/* The publish tag ("Draft v2", "Never published") sits beside
                  the name where there is room and drops under it where there
                  is not, so it never widens the table past the card. */}
              <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                <button
                  type="button"
                  data-policy-id={p.ID}
                  onClick={() => openPolicy(p)}
                  disabled={!canOpen || editing.mode !== "closed"}
                  className={cn(
                    // Two lines at most rather than an ellipsis mid-name:
                    // the mockup shows every name whole.
                    "line-clamp-2 max-w-[172px] text-left text-sm font-semibold break-words text-foreground min-[1440px]:max-w-[212px] min-[1600px]:max-w-[300px]",
                    canOpen ? "hover:text-link" : "cursor-default",
                  )}
                  title={
                    v2
                      ? `${p.Name} · open the policy`
                      : isAdmin
                        ? `${p.Name} · open in the policy editor`
                        : p.Name
                  }
                >
                  {p.Name}
                </button>
                <PolicyTags policy={p} status={pending.data?.policies[p.ID]} />
                <AnalysisTags id={p.ID} analysis={analysis.data} />
              </div>
              {/* The plain line under the name (policies.md §4.4, GA20):
                  the policy's own description; below 1440 the scope leads
                  it, as the mockup moves Applies to into this line. */}
              {(() => {
                const desc = summaryFor.get(p.ID)?.description ?? "";
                const scope = !wideTable
                  ? scopeText(matrix.get(p.Name)?.document.match, scopeNames)
                  : "";
                const line = [scope, desc].filter(Boolean).join(" · ");
                return line ? (
                  <div
                    className="mt-0.5 max-w-[144px] truncate text-[12.5px] text-muted-foreground min-[1600px]:max-w-[200px] min-[1800px]:max-w-[300px]"
                    title={line}
                    data-slot="policy-description"
                  >
                    {line}
                  </div>
                ) : null;
              })()}
            </div>
          );
        },
      },
      {
        id: "channels",
        meta: { label: "Channels" },
        header: "Channels",
        enableSorting: false,
        cell: ({ row }) => {
          const p = row.original as Policy;
          const m = matrix.get(p.Name);
          return (
            <ChannelsCell channels={m ? channelsOf(m.document.match) : []} />
          );
        },
      },
      {
        id: "types",
        meta: { label: "Data types" },
        header: "Data types",
        enableSorting: false,
        cell: ({ row }) => {
          const p = row.original as Policy;
          const m = matrix.get(p.Name);
          return (
            <TypesCell
              types={m ? dataTypesOf(m.document.match) : []}
              max={roomyTable ? 2 : 1}
            />
          );
        },
      },
      {
        id: "mode",
        // v2: the verdict is the policy's goal; the State column shows
        // where it stands on the way there.
        meta: { label: v2Enabled() ? "Goal" : "Mode" },
        header: () => (
          <span title={MODE_COLUMN_HINT}>{v2Enabled() ? "Goal" : "Mode"}</span>
        ),
        enableSorting: true,
        accessorFn: (row) => {
          const p = row as unknown as Policy;
          const m = matrix.get(p.Name);
          return LADDER.indexOf(
            rungOf(m?.document.action?.verdict ?? "log", m?.stage ?? "enforce"),
          );
        },
        cell: ({ row }) => {
          const p = row.original as Policy;
          const m = matrix.get(p.Name);
          return m ? (
            <ModeChip
              verdict={m.document.action?.verdict ?? "log"}
              stage={m.stage ?? "enforce"}
            />
          ) : (
            <span className="text-muted-foreground">—</span>
          );
        },
      },
      // Applies to has its own column from 1440 px, as in the mockup; below
      // that it leads the policy's second line, as the mockup does.
      ...(wideTable
        ? ([
            {
              id: "applies",
              meta: { label: "Applies to" },
              header: "Applies to",
              enableSorting: false,
              cell: ({ row }) => {
                const p = row.original as Policy;
                const m = matrix.get(p.Name);
                return (
                  <span
                    className="block max-w-[124px] truncate text-[13px] leading-snug text-foreground-secondary"
                    title={scopeText(m?.document.match, scopeNames)}
                  >
                    {scopeText(m?.document.match, scopeNames)}
                  </span>
                );
              },
            },
          ] as LegacyColumnDef<Policy>[])
        : []),
      {
        // Events this policy matched in the last 7 days, on any device
        // mode (GA20), with its meter scaled to the busiest policy. The
        // footer's total is the sum of these, so the two always agree.
        id: "matches",
        meta: { label: "Matches 7 d" },
        header: () => (
          <span
            className="block max-w-[64px] text-right leading-tight"
            title="Events this policy matched in the last 7 days, on any device mode; an event counts once however many identifiers it held."
          >
            Matches 7 d
          </span>
        ),
        enableSorting: true,
        sortDescFirst: true,
        accessorFn: (row) =>
          summaryFor.get((row as unknown as Policy).ID)?.matches ?? -1,
        cell: ({ row }) => {
          const p = row.original as Policy;
          const sm = summaryFor.get(p.ID);
          if (!sm || (!p.Enabled && sm.matches === 0))
            return (
              <span className="block text-right text-xs text-muted-foreground">
                —
              </span>
            );
          return (
            <span className="flex items-center justify-end gap-2">
              <span
                aria-hidden="true"
                className="hidden h-[5px] w-11 overflow-hidden rounded-full bg-muted min-[1800px]:block"
              >
                <span
                  className="block h-full rounded-full bg-primary"
                  style={{
                    width: `${Math.max(4, (sm.matches / maxMatched) * 100)}%`,
                  }}
                />
              </span>
              <b className="min-w-[26px] text-right font-semibold tabular-nums">
                {sm.matches.toLocaleString()}
              </b>
            </span>
          );
        },
      },
      {
        // Who changed the policy last and when (GA20): the newest policy
        // change in the audit log -- an edit, a switch, a stage.
        id: "changed",
        meta: { label: "Last changed" },
        header: "Last changed",
        enableSorting: false,
        cell: ({ row }) => {
          const p = row.original as Policy;
          const sm = summaryFor.get(p.ID);
          const who = sm?.last_changed_by
            ? sm.last_changed_by.split("@")[0]
            : "—";
          // The saved version beside it opens its history under the table,
          // as the old second line's "v1 History" did.
          return (
            <div className="leading-tight">
              <div
                className="max-w-[88px] truncate text-[13px] text-foreground"
                title={
                  sm?.last_changed_at
                    ? `${sm.last_changed_by || "Unknown"} · ${absoluteTime(sm.last_changed_at)}`
                    : undefined
                }
              >
                {who}
              </div>
              <div className="flex flex-wrap items-center gap-x-1 text-[12px] text-muted-foreground">
                {sm?.last_changed_at ? relativeTime(sm.last_changed_at) : null}
                <PolicyVersion
                  policy={p}
                  open={historyFor === p.ID}
                  onToggle={() => toggleHistory(p.ID)}
                  compact
                />
              </div>
            </div>
          );
        },
      },
      ...(v2Enabled()
        ? [
            {
              // v2 release model: the stage by its plain name, as a track
              // that stops at the steps the policy's Goal needs.
              id: "state",
              meta: { label: "State" },
              header: () => (
                <span title="How far this policy has got: Off, Monitoring, Warning or Enforcing. The Goal is what it does once it enforces.">
                  State
                </span>
              ),
              enableSorting: false,
              cell: ({ row }: { row: { original: unknown } }) => {
                const p = row.original as Policy;
                const m = matrix.get(p.Name);
                return (
                  <StateTrack
                    state={stateOf(
                      evidenceFor.get(p.ID)?.stage ?? m?.stage,
                      p.Enabled,
                    )}
                    goal={goalOf(m?.document.action?.verdict)}
                  />
                );
              },
            },
            {
              id: "latest_change",
              meta: { label: "Latest change" },
              header: () => (
                <span title="The latest saved change for this policy.">
                  Latest change
                </span>
              ),
              enableSorting: false,
              cell: ({ row }: { row: { original: unknown } }) => {
                const p = row.original as Policy;
                const sm = summaryFor.get(p.ID);
                const who = sm?.last_changed_by
                  ? sm.last_changed_by.split("@")[0]
                  : "";
                return (
                  <span className="text-[12.5px] text-foreground-secondary">
                    {sm?.last_changed_at
                      ? `${relativeTime(sm.last_changed_at)}${who ? ` · ${who}` : ""}`
                      : "—"}
                  </span>
                );
              },
            },
          ]
        : []),
      {
        // The publish-lifecycle status with its hint: Live, Changed since
        // vN, Not yet published, Disabled since vN, Disabled or Unknown
        // (lib/protection's policyStatus), or the plain enabled flag until
        // the pending read lands.
        id: "status",
        meta: { label: "Status" },
        header: () => <span title={STATUS_COLUMN_HINT}>Status</span>,
        enableSorting: false,
        cell: ({ row }) => {
          const p = row.original as Policy;
          // Two lines in the mockup's "Last changed" slot: where the policy
          // is in the publish lifecycle, and the stage it runs in (the
          // select for someone who may publish).
          // Two short lines, so the row keeps the mockup's height: where the
          // policy is in the publish lifecycle, and the stage (the select
          // for someone who may publish) with its evidence in the title.
          return (
            <div className="flex flex-col items-start gap-1">
              <PolicyStatusBadge
                status={pending.data?.policies[p.ID]}
                enabled={p.Enabled}
              />
              <StageCell
                evidence={evidenceFor.get(p.ID)}
                canChange={canPublish}
                onChange={(stage) => void setStage(p, stage)}
                compact
              />
            </div>
          );
        },
      },
      {
        // Severity: off by default to keep the mockup's columns, one click
        // away in View.
        id: "severity",
        meta: { label: "Severity" },
        header: "Severity",
        enableSorting: false,
        cell: ({ row }) => {
          const p = row.original as Policy;
          return <SeverityBadge severity={p.Severity} />;
        },
      },
      {
        // The evaluation order rules are evaluated in on the device: a
        // narrow trailing column after the mockup's own, headed "#".
        id: "order",
        meta: { label: "Order" },
        header: () => (
          <span
            aria-label="Order"
            title="The order this rule is evaluated in on the device."
          >
            #
          </span>
        ),
        enableSorting: true,
        accessorFn: (row) => (row as unknown as Policy).EvalOrder,
        cell: ({ row }) => (
          <span
            className="tabular-nums text-foreground-secondary"
            title="The order this rule is evaluated in on the device."
          >
            {(row.original as Policy).EvalOrder}
          </span>
        ),
      },

      {
        id: "on",
        meta: { label: "On" },
        header: "On",
        enableSorting: false,
        cell: ({ row }) => {
          const p = row.original as Policy;
          return (
            <OnSwitch policy={p} canChange={isAdmin} onToggle={toggleEnabled} />
          );
        },
      },
    ],
    // openEdit/evidenceFor/canPublish/… are fresh closures every render;
    // rebuilding the column array when their inputs move keeps them honest.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [
      matrix,
      evidenceFor,
      maxMatched,
      wideTable,
      roomyTable,
      canPublish,
      isAdmin,
      editing,
      historyFor,
      pending.data,
      summary.data,
      dirGroups.data,
      groups.data,
    ],
  );
  // The mockup's column order: Policy, Channels, Data types, Goal, Applies
  // to, State, Latest change, Matches 7 d, Last changed, On. Severity,
  // Order and the old Status select sit after them, off by default under
  // View (State replaces the Status column's select).
  const columns = useMemo(() => {
    if (!v2Enabled()) return allColumns;
    const order = [
      "policy",
      "channels",
      "types",
      "mode",
      "applies",
      "state",
      "latest_change",
      "matches",
      "changed",
      "on",
    ];
    const rank = (c: LegacyColumnDef<Policy>) => {
      const i = order.indexOf(c.id ?? "");
      return i === -1 ? order.length : i;
    };
    return [...allColumns].sort((a, b) => rank(a) - rank(b));
  }, [allColumns]);

  // A row click outside any control opens the editor (policies.md §4.4,
  // the mockup's tr.click); on a phone the card does the same. Nobody
  // without the editor's role gets the shortcut. A click on a control in
  // the row -- the name, History, the Stage select, the On switch, the
  // checkbox, the ⋯ menu -- does only its own job, and a click inside a
  // menu or dialog (portalled out of the row) is not a row click.
  const isControl = (el: HTMLElement) =>
    !!el.closest(
      "button, a, input, select, textarea, details, label, [role='switch'], [role='checkbox'], [role='menu'], [role='menuitem'], [role='dialog']",
    );
  const rowClick = (policy: Policy) => (event: ReactMouseEvent) => {
    if (!canOpen || editing.mode !== "closed") return;
    if (isControl(event.target as HTMLElement)) return;
    openPolicy(policy);
  };
  // The table's rows: DataTable draws the <tr>, so the click is caught on
  // the table's wrapper and traced back to the row's policy through the
  // name button's data-policy-id.
  const tableRowClick = (event: ReactMouseEvent) => {
    if (!canOpen || editing.mode !== "closed") return;
    const el = event.target as HTMLElement;
    if (isControl(el)) return;
    const tr = el.closest("tr[data-slot='dt-row']");
    const id = tr
      ?.querySelector<HTMLElement>("[data-policy-id]")
      ?.getAttribute("data-policy-id");
    const policy = id ? rows.find((p) => p.ID === id) : undefined;
    if (policy) openPolicy(policy);
  };

  // The editor page: only the editor, under its "← Policies" link -- no
  // list header, rollout card, publish bar or table around it. Its step
  // rides in the address (?step=) so a reload or a shared link opens the
  // same step.
  // v2: the policy's own page, read-only; Edit opens the editor's address.
  if (detailTarget !== undefined) {
    return (
      <PolicyDetail
        key={detailTarget}
        policyId={detailTarget}
        session={session}
        canEdit={isAdmin}
        back={{ label: "Policies", onBack: closeDetail }}
        onEdit={(policy) => {
          // A device-control rule is edited as one (see loadEditor).
          if (policy.document.device_control) {
            navigate("/device-control");
            return;
          }
          navigate(policyEditorPath(policy.ID, v2), {
            state: { fromList: true, fromDetail: true },
          });
        }}
        onMissing={(message) => {
          setError(message);
          navigate("/policies", { replace: true });
        }}
        onChanged={changed}
        onUnauthenticated={onUnauthenticated}
      />
    );
  }

  if (editorTarget !== undefined || editing.mode !== "closed") {
    // Under v2 an existing policy's editor leads back to the policy's own
    // page, unless it was opened straight from the list.
    const toDetail =
      v2 &&
      editing.mode === "edit" &&
      editorTarget === editing.id &&
      (fromDetail || !fromList);
    const back = toDetail
      ? {
          label: editing.state.name?.trim() || "Policy",
          to: `/policies/${encodeURIComponent(editing.id)}`,
          onBack: closeEditor,
        }
      : {
          label: "Policies",
          to: "/policies",
          onBack: closeEditor,
        };
    const stepProps = {
      initialStep: uiStepOf(search.get("step")),
      onStepChange: (step: UiStep) => {
        const next = new URLSearchParams(search);
        next.set("step", step);
        setSearch(next, { replace: true, state: location.state });
      },
    };
    const onSaved = () => {
      closeEditor();
      changed();
    };
    const ready =
      (editorTarget === "new" && editing.mode === "new") ||
      (editing.mode === "edit" && editing.id === editorTarget);
    return (
      <div className="flex flex-col gap-5">
        <div
          id="policy-editor-anchor"
          className="scroll-mt-40"
          aria-hidden="true"
        />
        {error ? <Notice>{error}</Notice> : null}
        {!ready ? (
          <BlockSkeleton rows={6} label="Loading the policy" />
        ) : editing.mode === "new" && !draft ? (
          <PolicyTemplates
            session={session}
            onUnauthenticated={onUnauthenticated}
            onChoose={setDraft}
          />
        ) : editing.mode === "new" ? (
          <PolicyEditor
            initial={draft ?? emptyEditorState()}
            onSaved={onSaved}
            onCancel={closeEditor}
            back={back}
            {...stepProps}
          />
        ) : editing.mode === "edit" ? (
          <PolicyEditor
            key={editing.id}
            initial={editing.state}
            policyId={editing.id}
            stage={editing.stage}
            version={editing.version}
            onSaved={onSaved}
            onCancel={closeEditor}
            back={back}
            {...stepProps}
          />
        ) : null}
      </div>
    );
  }

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <PageHeader
        title="Policies"
        description={
          <>
            What DSS ONE looks for, where it goes, and what happens.{" "}
            {deviceSentence ?? null}{" "}
            <Link to="/destinations">Destinations</Link> ·{" "}
            {v2Enabled() ? (
              <Link to="/releases">Releases</Link>
            ) : (
              <Link to="/rollout">Rollout</Link>
            )}
          </>
        }
        actions={
          <>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  aria-label="More policy actions"
                  aria-haspopup="menu"
                >
                  <MoreHorizontal aria-hidden="true" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-56">
                <DropdownMenuLabel>More policy actions</DropdownMenuLabel>
                <DropdownMenuItem
                  title="Download every policy as one JSON file, to keep in a repository or edit and import."
                  onSelect={() =>
                    downloadPolicies().catch((err) =>
                      setError(
                        err instanceof Error ? err.message : "Could not export",
                      ),
                    )
                  }
                >
                  <Download aria-hidden="true" />
                  Export policies
                </DropdownMenuItem>
                {canPublish ? (
                  <DropdownMenuItem onSelect={() => setImporting(true)}>
                    <Upload aria-hidden="true" />
                    Import…
                  </DropdownMenuItem>
                ) : null}
                {rows.length > 0 ? (
                  <DropdownMenuItem
                    onSelect={() =>
                      setView(view === "list" ? "channels" : "list")
                    }
                  >
                    {view === "list" ? (
                      <>
                        <Table2 aria-hidden="true" />
                        Channels view
                      </>
                    ) : (
                      <>
                        <FileDown aria-hidden="true" />
                        List view
                      </>
                    )}
                  </DropdownMenuItem>
                ) : null}
                {canPublish ? (
                  <DropdownMenuItem
                    title={PREVIEW_HINT}
                    disabled={
                      impact.busy || (pending.data?.policy_count ?? 0) === 0
                    }
                    onSelect={() => impact.run()}
                  >
                    <Eye aria-hidden="true" />
                    {impact.busy
                      ? "Simulating…"
                      : impact.preview
                        ? "Preview effect again"
                        : "Preview effect"}
                  </DropdownMenuItem>
                ) : null}
                {canPublish ? (
                  <DropdownMenuItem
                    disabled={!readyToPublish}
                    title={
                      readyToPublish
                        ? "See exactly what this publish changes, then publish it."
                        : "Nothing to publish: every change is already live."
                    }
                    onSelect={() => setReviewing(true)}
                  >
                    <Rocket aria-hidden="true" />
                    Review &amp; publish
                  </DropdownMenuItem>
                ) : null}
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  onSelect={() => {
                    if (v2Enabled()) {
                      const polRel = releases.data?.releases.find(
                        (r) => r.type === "policy",
                      );
                      navigate(
                        polRel
                          ? releaseHref({ type: polRel.type, id: polRel.id })
                          : "/releases",
                      );
                    } else {
                      navigate(
                        location.pathname + location.search + "#versions",
                      );
                    }
                  }}
                >
                  <ScrollText aria-hidden="true" />
                  Published versions
                </DropdownMenuItem>
                {narrow && isAdmin && editing.mode === "closed" ? (
                  <DropdownMenuItem asChild>
                    <Link to="/policy-templates">
                      <LayoutTemplate aria-hidden="true" />
                      Templates
                    </Link>
                  </DropdownMenuItem>
                ) : null}
              </DropdownMenuContent>
            </DropdownMenu>
            {/* Draft changes waiting: the publish review is one click from
                the header (the old publish bar's main button). */}
            {canPublish && readyToPublish ? (
              <InfoTooltip text="See exactly what this publish changes, then publish it; it starts at the pilot ring.">
                <Button
                  variant="outline"
                  onClick={() => setReviewing(true)}
                  data-testid="review-publish"
                >
                  <Rocket aria-hidden="true" />
                  Review &amp; publish
                  <span
                    aria-hidden="true"
                    className="ml-0.5 rounded-full bg-[color-mix(in_srgb,var(--tone-warning-dot)_18%,transparent)] px-1.5 text-[11.5px] font-semibold tabular-nums text-foreground"
                  >
                    {pending.data?.changes.length}
                  </span>
                </Button>
              </InfoTooltip>
            ) : null}
            {/* Templates folds into the ⋯ menu on a phone (policies.md §8). */}
            {!narrow && isAdmin && editing.mode === "closed" ? (
              <InfoTooltip text="Start from one of the ready-made policies (Aadhaar, PAN, card numbers, health records and more); nothing is published until you choose to.">
                <Button intent="configure" asChild>
                  <Link to="/policy-templates">
                    <LayoutTemplate aria-hidden="true" />
                    Templates
                  </Link>
                </Button>
              </InfoTooltip>
            ) : null}
            {isAdmin && editing.mode === "closed" ? (
              <Button onClick={() => showEditor({ mode: "new" })}>
                <Plus aria-hidden="true" />
                New policy
              </Button>
            ) : null}
          </>
        }
      />

      <motion.div variants={StaggerChildVariants}>
        <StatBand
          loading={policies.loading && !policies.data}
          cells={[
            {
              key: "policies",
              icon: <ShieldCheck aria-hidden="true" />,
              tileTone: "sky",
              value: rows.length,
              label:
                pending.data && pending.data.changes.length > 0
                  ? `policies · ${pending.data.changes.length} draft change${
                      pending.data.changes.length === 1 ? "" : "s"
                    }`
                  : "policies",
              hint: "Every policy in this workspace; a draft change is a saved edit, switch or detector change that has not reached a device until you publish.",
            },
            {
              key: "enabled",
              icon: <ToggleRight aria-hidden="true" />,
              tileTone: "emerald",
              value: enabled,
              label: `enabled · ${rows.length - enabled} off`,
              hint: "Enabled policies go into the next published bundle; off ones stay out of it.",
            },
            {
              key: "mode",
              icon: <Hand aria-hidden="true" />,
              tileTone: "orange",
              valueLabel: exported.data ? `${warnBlock} / ${logOnly}` : "—",
              label: "warn or block / log only",
              hint: "What the enabled policies do to a match: hold or stop it, or only record it.",
            },
            {
              key: "bundle",
              icon: <Layers aria-hidden="true" />,
              tileTone: "indigo",
              valueLabel: bundleVersion ? `v${bundleVersion}` : "—",
              label: activeRollout
                ? `bundle at the ${activeRollout.ring_name} ring`
                : "live bundle",
              hint: "The bundle the rollout is carrying now, or the newest published one when nothing is rolling.",
            },
          ]}
        />
      </motion.div>

      {error ? <Notice>{error}</Notice> : null}

      {allMonitor !== undefined ? (
        <div data-slot="all-monitor-notice">
          <Notice tone="warning">
            <strong>
              Every device is in Monitor mode, so nothing is blocked yet.
            </strong>{" "}
            {allMonitor === 1
              ? "The only enrolled device is"
              : allMonitor === 2
                ? "Both enrolled devices are"
                : `All ${allMonitor} enrolled devices are`}{" "}
            set to Monitor, online or not: a Block, Warn or Justify policy only
            records what it would have done there until a device runs in
            Enforce. <Link to="/devices">Devices</Link> shows each device&apos;s
            mode.
          </Notice>
        </div>
      ) : null}

      <motion.div variants={StaggerChildVariants}>
        <PoliciesRolloutCard
          rollout={rollout}
          bundles={bundles.data}
          ownBundleGroups={pending.data?.own_bundle_groups}
          isAdmin={isAdmin}
          onActed={() => {
            pending.reload();
            bundles.reload();
          }}
        />
      </motion.div>

      {/* v2: the active policy release card, linked to its detail page. */}
      {v2Enabled() &&
      releases.data?.releases.some(
        (r) => r.type === "policy" && isActive(r),
      ) ? (
        <motion.div variants={StaggerChildVariants} className="mt-4">
          <div className="flex flex-col gap-2">
            {releases.data.releases
              .filter((r) => r.type === "policy" && isActive(r))
              .map((r) => (
                <ReleaseCard key={r.id} release={r} />
              ))}
          </div>
        </motion.div>
      ) : null}

      {/* The publish bar's facts live in the band ("N draft changes"),
          the rollout card (what each scope runs) and the header (Review &
          publish, Preview effect in ⋯); only a read that failed, or a live
          bundle whose contents can't be read, still needs a line here. */}
      {pending.error && !pending.data ? <Notice>{pending.error}</Notice> : null}
      {pending.data && pending.data.scope.pending === null ? (
        <Notice tone="warning">
          The live bundle&apos;s contents can&apos;t be read, so what a publish
          would change is not known. Review &amp; publish lists everything that
          would ship.
        </Notice>
      ) : null}

      {published && isPendingPublish(published.result) ? (
        <Notice tone="warning">
          Sent for approval: this{" "}
          {published.result.speed
            ? `${published.result.speed} publish`
            : "restore"}{" "}
          to <strong>{published.scope}</strong> waits for a second person under{" "}
          <Link to="/change-approvals">Change approvals</Link>. Nothing reaches
          a device until they approve it
          {published.result.speed
            ? ", and it is refused if the policies change before then."
            : "."}
        </Notice>
      ) : published && !isPendingPublish(published.result) ? (
        <Notice tone="success">
          Published <strong>v{published.result.version}</strong>
          {published.result.restored_from
            ? ` (v${published.result.restored_from}'s content)`
            : ""}{" "}
          to <strong>{published.scope}</strong> with{" "}
          {published.result.policy_count}{" "}
          {published.result.policy_count === 1 ? "policy" : "policies"}.{" "}
          {published.result.speed === "cautious"
            ? "It is at the pilot ring now and waits there, as at every ring, for someone to widen it — "
            : published.result.speed === "emergency"
              ? "It moves through the rings without waiting, halting only on unhealthy agents — "
              : "It is at the pilot ring now and widens while the fleet stays healthy — "}
          <Link to="/rollout">follow the rollout</Link>.
          {published.result.superseded
            ? ` v${published.result.superseded}'s rollout stopped where it was.`
            : ""}
        </Notice>
      ) : null}

      {impact.error && !reviewing ? <Notice>{impact.error}</Notice> : null}
      {impact.preview && !reviewing ? (
        <div className="card" style={{ marginBottom: 20 }}>
          <h2 className="card-title">If every enabled policy were in force</h2>
          <ImpactPreview preview={impact.preview} />
        </div>
      ) : null}

      {importing ? (
        <ImportPoliciesSheet
          onClose={() => setImporting(false)}
          onApplied={changed}
        />
      ) : null}

      {reviewing ? (
        <ReviewPublishSheet
          groups={groups.data ?? []}
          bundles={bundles.data ?? []}
          preview={impact.preview}
          previewBusy={impact.busy}
          previewError={impact.error}
          onPreview={impact.run}
          onClose={() => setReviewing(false)}
          onPublished={onPublished}
          onUnauthenticated={onUnauthenticated}
        />
      ) : null}

      {!isAdmin ? (
        <Notice tone="warning">
          Editing policies requires an admin role. What is enabled here decides
          what every endpoint enforces.
        </Notice>
      ) : null}

      <motion.div variants={StaggerChildVariants}>
        {policies.loading && !policies.data ? (
          <BlockSkeleton rows={8} label="Loading policies" />
        ) : policies.error ? (
          <ErrorState
            what="policies"
            onRetry={policies.reload}
            hint={policies.error}
          />
        ) : view === "channels" && rows.length > 0 ? (
          <PolicyChannels
            policies={rows}
            canEdit={isAdmin}
            onOpen={(p) => {
              openPolicy(p);
              window.scrollTo({ top: 0, behavior: "smooth" });
            }}
            onUnauthenticated={onUnauthenticated}
            version={versionKey}
          />
        ) : rows.length === 0 ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <EmptyState
              title="No policies yet"
              hint={
                v2Enabled()
                  ? "Start from a template; it opens switched off in Monitoring, which records what it would do and blocks nothing until you release it."
                  : "Start from a template; it opens switched off in Simulate, which records what it would do and blocks nothing until you move it to Enforce."
              }
              action={
                isAdmin ? (
                  <div className="flex flex-wrap justify-center gap-2">
                    <Button intent="configure" asChild>
                      <Link to="/policy-templates">
                        <LayoutTemplate aria-hidden="true" />
                        Templates
                      </Link>
                    </Button>
                    <Button onClick={() => showEditor({ mode: "new" })}>
                      <Plus aria-hidden="true" />
                      New policy
                    </Button>
                  </div>
                ) : undefined
              }
            />
          </div>
        ) : (
          <>
            {isAdmin && visibleSelected.length > 0 ? (
              <div
                className="mb-3 flex flex-wrap items-center gap-2"
                role="region"
                aria-label="Bulk policy actions"
              >
                <span
                  aria-live="polite"
                  className="text-[13px] tabular-nums text-foreground-secondary"
                >
                  {visibleSelected.length} of {rows.length} selected
                </span>
                <Button
                  intent="approve"
                  size="sm"
                  onClick={() => void bulkSetEnabled(true)}
                  disabled={bulkBusy}
                >
                  <Play aria-hidden="true" />
                  Turn on
                </Button>
                <Button
                  intent="undo"
                  size="sm"
                  onClick={() => void bulkSetEnabled(false)}
                  disabled={bulkBusy}
                >
                  <Pause aria-hidden="true" />
                  Turn off
                </Button>
              </div>
            ) : null}
            {narrow ? (
              <>
                {/* A phone has no filter bar, but a shared link's filters
                  (?q, ?mode…) still narrow the cards: say so, offer the
                  way back, and say when nothing matches. */}
                {anyFilter ? (
                  <div
                    role="status"
                    className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2 text-[13px] text-foreground-secondary"
                  >
                    <span>
                      {filtered.length === 0
                        ? "No policies match these filters."
                        : `Showing ${filtered.length} of ${rows.length} policies, filtered${query ? ` by “${query}”` : ""}.`}
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() =>
                        setFacet(search, setSearch, "", [], FILTER_PARAMS)
                      }
                    >
                      Clear filters
                    </Button>
                  </div>
                ) : null}
                <ul
                  className="m-0 list-none divide-y divide-border rounded-lg border border-border bg-card p-0 shadow-sm empty:hidden"
                  aria-label="Policies"
                >
                  {filtered.map((policy) => (
                    <li
                      key={policy.ID}
                      className="flex min-w-0 flex-col gap-3 p-4"
                      data-testid="policy-card"
                      onClick={rowClick(policy)}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="break-words font-semibold">
                            {policy.Name}
                          </div>
                          <AnalysisTags
                            id={policy.ID}
                            analysis={analysis.data}
                          />
                          {summaryFor.get(policy.ID)?.description ? (
                            <div className="text-[12.5px] text-muted-foreground">
                              {summaryFor.get(policy.ID)?.description}
                            </div>
                          ) : null}
                          <div className="text-xs text-muted-foreground">
                            Order {policy.EvalOrder}
                          </div>
                          <div className="text-xs text-muted-foreground">
                            {scopeText(
                              matrix.get(policy.Name)?.document.match,
                              scopeNames,
                            )}
                            {summaryFor.get(policy.ID)
                              ? ` · ${summaryFor.get(policy.ID)!.matches} in 7 days`
                              : ""}
                          </div>
                        </div>
                        <PolicyVersion
                          policy={policy}
                          open={historyFor === policy.ID}
                          onToggle={() => toggleHistory(policy.ID)}
                        />
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {matrix.get(policy.Name) ? (
                          <ModeChip
                            verdict={
                              matrix.get(policy.Name)!.document.action
                                ?.verdict ?? "log"
                            }
                            stage={matrix.get(policy.Name)!.stage ?? "enforce"}
                          />
                        ) : null}
                        <SeverityBadge severity={policy.Severity} />
                        <PolicyStatusBadge
                          status={pending.data?.policies[policy.ID]}
                          enabled={policy.Enabled}
                        />
                        <PolicyTags
                          policy={policy}
                          status={pending.data?.policies[policy.ID]}
                        />
                      </div>
                      <StageCell
                        evidence={evidenceFor.get(policy.ID)}
                        canChange={canPublish}
                        onChange={(stage) => setStage(policy, stage)}
                      />
                      {isAdmin ? (
                        <PolicyRowActions
                          policy={policy}
                          onSetEnabled={(on) => setEnabled(policy, on)}
                          onEdit={() => void openEdit(policy)}
                          onDelete={() => void remove(policy)}
                          consequence={deleteConsequence(
                            pending.data?.policies[policy.ID],
                            pending.data?.own_bundle_groups?.length ?? 0,
                          )}
                        />
                      ) : null}
                      {historyFor === policy.ID ? (
                        <div
                          className="-mx-4 -mb-4 min-w-0 overflow-x-auto px-4 py-3"
                          style={{ background: "var(--wash)" }}
                        >
                          <PolicyVersionHistory
                            policyId={policy.ID}
                            policyName={policy.Name}
                            currentVersion={policy.CurrentVersion}
                            inBundle={
                              pending.data?.policies[policy.ID]?.in_bundle
                            }
                            canRestore={isAdmin}
                            onRestored={changed}
                            onUnauthenticated={onUnauthenticated}
                          />
                        </div>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </>
            ) : (
              <>
                {/* eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-static-element-interactions -- the row click is a mouse shortcut; the name button is the keyboard way in. */}
                <div onClick={tableRowClick} className="contents">
                  <DataTable
                    getRowClassName={() =>
                      isAdmin ? "cursor-pointer" : undefined
                    }
                    className="max-[1599.98px]:[&_td]:px-2 max-[1599.98px]:[&_th]:px-2 max-[1439.98px]:[&_td]:px-1.5 max-[1439.98px]:[&_th]:px-1.5"
                    columns={columns}
                    data={tableData}
                    getRowId={(p) => p.ID}
                    search={{
                      value: query,
                      placeholder: "Filter by name or description…",
                      onSearch: (q) => setFacet(search, setSearch, "q", [q]),
                    }}
                    facets={[
                      {
                        id: "mode",
                        label: v2Enabled() ? "Goal" : "Mode",
                        counts: facetCounts.modes,
                        valueLabels: {
                          log: RUNG_INFO.log.label,
                          simulate: v2Enabled()
                            ? STATE_INFO.monitoring.label
                            : "Simulate",
                          warn: "Warn",
                          justify: "Justify",
                          block: "Block",
                        },
                        appliedValues: modeSel,
                        onToggle: (v) =>
                          setFacet(
                            search,
                            setSearch,
                            "mode",
                            toggleFacetValue(modeSel, v),
                          ),
                        onClear: () => setFacet(search, setSearch, "mode", []),
                      },
                      {
                        id: "channel",
                        label: "Channel",
                        counts: facetCounts.channels,
                        valueLabels: Object.fromEntries(
                          Object.entries(facetCounts.channels).map(([c]) => [
                            c,
                            CHANNEL_LABELS[c] ?? c,
                          ]),
                        ),
                        appliedValues: channelSel,
                        onToggle: (v) =>
                          setFacet(
                            search,
                            setSearch,
                            "channel",
                            toggleFacetValue(channelSel, v),
                          ),
                        onClear: () =>
                          setFacet(search, setSearch, "channel", []),
                      },
                      {
                        id: "type",
                        label: "Data type",
                        counts: facetCounts.types,
                        appliedValues: typeSel,
                        onToggle: (v) =>
                          setFacet(
                            search,
                            setSearch,
                            "type",
                            toggleFacetValue(typeSel, v),
                          ),
                        onClear: () => setFacet(search, setSearch, "type", []),
                      },
                      {
                        id: "status",
                        label: "Status",
                        counts: { on: facetCounts.on, off: facetCounts.off },
                        valueLabels: { on: "On", off: "Off" },
                        appliedValues: statusSel,
                        onToggle: (v) =>
                          setFacet(
                            search,
                            setSearch,
                            "status",
                            toggleFacetValue(statusSel, v),
                          ),
                        onClear: () =>
                          setFacet(search, setSearch, "status", []),
                      },
                    ]}
                    onReset={() =>
                      setFacet(search, setSearch, "", [], FILTER_PARAMS)
                    }
                    viewMenu
                    selectable={isAdmin}
                    onSelected={setSelectedIds}
                    selectionResetKey={selectionReset}
                    totalRows={rows.length}
                    rowActions={
                      isAdmin
                        ? (row) => {
                            const p = row as Policy;
                            const m = matrix.get(p.Name);
                            const next = canPublish
                              ? nextStage(
                                  evidenceFor.get(p.ID)?.stage ?? "enforce",
                                )
                              : undefined;
                            const v2Next = v2Enabled()
                              ? nextState(
                                  stateOf(
                                    evidenceFor.get(p.ID)?.stage ?? m?.stage,
                                    p.Enabled,
                                  ),
                                  goalOf(m?.document.action?.verdict),
                                )
                              : undefined;
                            return (
                              <PolicyMenuItems
                                onEdit={() => void openEdit(p)}
                                onVersion={() => toggleHistory(p.ID)}
                                deviceControl={!!m?.document.device_control}
                                nextStageLabel={
                                  v2Enabled()
                                    ? v2Next
                                      ? STATE_INFO[v2Next].label
                                      : undefined
                                    : next
                                      ? STAGE_INFO[next].label
                                      : undefined
                                }
                                onNextStage={() => {
                                  if (!v2Enabled()) {
                                    if (next) void setStage(p, next);
                                    return;
                                  }
                                  // v2: do what the label says. Off moves to
                                  // Monitoring by turning the policy on in
                                  // simulate; the rest map State to stage.
                                  if (!v2Next) return;
                                  if (v2Next === "monitoring" && !p.Enabled) {
                                    void (async () => {
                                      await setStage(p, "simulate");
                                      await setEnabled(p, true);
                                    })();
                                    return;
                                  }
                                  const stage = stageOfState(v2Next);
                                  if (stage) void setStage(p, stage);
                                }}
                                onDeleteRequest={() => setDeleting(p)}
                              />
                            );
                          }
                        : undefined
                    }
                    paginate={false}
                    defaultSorting={sortFromParam(
                      search.get("sort"),
                      columns.map((c) => c.id ?? ""),
                    )}
                    onSortingChange={(s) => {
                      const next = new URLSearchParams(search);
                      const v = sortToParam(s);
                      if (v === null) next.delete("sort");
                      else next.set("sort", v);
                      setSearch(next, { replace: true });
                    }}
                    defaultHiddenColumns={["severity"]}
                    loading={policies.loading && !policies.data}
                    emptyTitle={
                      filtered.length === 0 && anyFilter
                        ? "No policies match these filters."
                        : undefined
                    }
                    emptyHint={
                      filtered.length === 0 && anyFilter
                        ? "Clear the search and facets to see the full list."
                        : undefined
                    }
                    footerText={
                      summary.data ? (
                        <InfoTooltip text="Events the policies matched in the last 7 days, on any device mode: the sum of the Matches 7 d column.">
                          <span
                            className="inline-flex cursor-help"
                            tabIndex={0}
                          >
                            {rows.length}{" "}
                            {rows.length === 1 ? "policy" : "policies"} ·{" "}
                            {summary.data.total_matches.toLocaleString()}{" "}
                            {summary.data.total_matches === 1
                              ? "match"
                              : "matches"}{" "}
                            in 7 days
                          </span>
                        </InfoTooltip>
                      ) : (
                        `${rows.length} ${rows.length === 1 ? "policy" : "policies"}`
                      )
                    }
                  />
                </div>
                <DeletePolicyConfirm
                  name={deleting?.Name ?? ""}
                  consequence={
                    deleting
                      ? deleteConsequence(
                          pending.data?.policies[deleting.ID],
                          pending.data?.own_bundle_groups?.length ?? 0,
                        )
                      : undefined
                  }
                  open={!!deleting}
                  onOpenChange={(open) => {
                    if (!open) setDeleting(undefined);
                  }}
                  onDelete={() => {
                    const p = deleting;
                    setDeleting(undefined);
                    if (p) void remove(p);
                  }}
                />
                {historyPolicy ? (
                  <section
                    id="policy-version-history"
                    aria-labelledby="policy-version-history-title"
                    className="mt-3 scroll-mt-20 overflow-hidden rounded-lg border border-border bg-card shadow-sm"
                  >
                    <div className="flex items-center gap-3 border-b border-border px-4 py-3">
                      <ScrollText
                        size={16}
                        aria-hidden="true"
                        className="text-muted-foreground"
                      />
                      <h2
                        id="policy-version-history-title"
                        className="min-w-0 flex-1 truncate text-[15px] font-semibold text-foreground"
                      >
                        Version history · {historyPolicy.Name}
                      </h2>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => setHistoryFor(undefined)}
                        aria-label={`Close the version history of ${historyPolicy.Name}`}
                      >
                        Close
                      </Button>
                    </div>
                    <div
                      className="px-4 py-3"
                      style={{ background: "var(--wash)" }}
                    >
                      <PolicyVersionHistory
                        policyId={historyPolicy.ID}
                        policyName={historyPolicy.Name}
                        currentVersion={historyPolicy.CurrentVersion}
                        inBundle={
                          pending.data?.policies[historyPolicy.ID]?.in_bundle
                        }
                        canRestore={isAdmin}
                        onRestored={changed}
                        onUnauthenticated={onUnauthenticated}
                      />
                    </div>
                  </section>
                ) : null}
              </>
            )}
            {narrow && rows.length > 0 && summary.data ? (
              <div className="mt-3 px-1 text-[13px] text-foreground-secondary">
                <InfoTooltip text="Events the policies matched in the last 7 days, on any device mode: the sum of each policy's own count.">
                  <span
                    className="inline-flex cursor-help tabular-nums"
                    tabIndex={0}
                  >
                    {rows.length} {rows.length === 1 ? "policy" : "policies"} ·{" "}
                    {summary.data.total_matches.toLocaleString()}{" "}
                    {summary.data.total_matches === 1 ? "match" : "matches"} in
                    7 days
                  </span>
                </InfoTooltip>
              </div>
            ) : null}
            <p className="mt-2 px-1 text-[12.5px] leading-relaxed text-foreground-secondary">
              Enabling, editing or disabling a policy — or saving a custom
              detector, fingerprint, dataset or label — changes nothing on an
              endpoint until it is published. Each publish starts at the pilot
              ring and widens ring by ring on the{" "}
              <Link to="/rollout">Rollout</Link> page.
            </p>
          </>
        )}
      </motion.div>

      {!v2Enabled() ? (
        <motion.div variants={StaggerChildVariants}>
          <PublishedVersions
            bundles={bundles}
            groups={groups.data ?? []}
            pending={pending.data}
            canRestore={canPublish}
            onRestored={onPublished}
            onUnauthenticated={onUnauthenticated}
          />
        </motion.div>
      ) : null}
    </motion.div>
  );
}

/** The publish bar's own words for Preview effect (PolicyPublish's
 *  PREVIEW_HINT), now on the header's ⋯ menu item. */
const PREVIEW_HINT =
  "Replays recent events against every enabled policy as saved now and counts what they would act on and newly block, without changing anything on a device.";

/** Below this width the policies list is cards, not a table. */
export const POLICY_CARDS_QUERY = "(max-width: 639.98px)";

/** Up to three channel squares, the rest as a "+N" with its title. */
function ChannelsCell({ channels }: { channels: string[] }) {
  const named = channels.filter((c) => c !== "*");
  if (named.length === 0) {
    return (
      <span
        className="text-xs text-foreground-secondary"
        title="This policy names no channel, so it fires on every channel."
      >
        any channel
      </span>
    );
  }
  const shown = named.slice(0, 3);
  const rest = named.slice(3);
  return (
    <span className="inline-flex items-center gap-1">
      {shown.map((ch) => (
        <span
          key={ch}
          className="inline-flex size-[26px] items-center justify-center rounded-[7px] border border-border bg-card"
          title={channelLabel(ch)}
          aria-label={channelLabel(ch)}
          role="img"
        >
          <ChannelIcon channel={ch} />
        </span>
      ))}
      {rest.length > 0 ? (
        <span
          className="px-1 text-[11.5px] font-semibold text-muted-foreground"
          title={rest.map((c) => channelLabel(c)).join(", ")}
        >
          +{rest.length}
        </span>
      ) : null}
    </span>
  );
}

/** Up to two data-type chips, the rest as a "+N" with its title. */
function TypesCell({ types, max = 2 }: { types: string[]; max?: number }) {
  if (types.length === 0)
    return <span className="text-muted-foreground">—</span>;
  const shown = types.slice(0, max);
  const rest = types.slice(max);
  return (
    <span className="inline-flex flex-nowrap items-center gap-1">
      {shown.map((t) => (
        <StatusChip
          key={t}
          variant="tint"
          tone="neutral"
          title={t}
          className="max-w-[104px] min-[1600px]:max-w-[140px]"
        >
          <span className="truncate">{t}</span>
        </StatusChip>
      ))}
      {rest.length > 0 ? (
        <StatusChip variant="tint" tone="neutral" title={rest.join(", ")}>
          +{rest.length}
        </StatusChip>
      ) : null}
    </span>
  );
}

/** Enable or disable, Edit, and the ⋯ menu, for one policy (the card
 *  list's row actions; the table's row ⋯ covers the same edits). */
function PolicyRowActions({
  policy,
  onSetEnabled,
  onEdit,
  onDelete,
  consequence,
}: {
  policy: Policy;
  onSetEnabled: (enabled: boolean) => void;
  onEdit: () => void;
  onDelete: () => void;
  consequence?: string;
}) {
  return (
    <div style={{ display: "flex", gap: 6 }}>
      <button
        className={buttonVariants({ variant: "outline", size: "sm" })}
        onClick={() => onSetEnabled(!policy.Enabled)}
        title={
          policy.Enabled
            ? "Stop this rule firing. The rule text is not changed and no new version is published."
            : "Turn this rule on. It reaches endpoints when you publish."
        }
      >
        {policy.Enabled ? "Disable" : "Enable"}
      </button>
      <button
        className={buttonVariants({ variant: "outline", size: "sm" })}
        onClick={onEdit}
      >
        Edit
      </button>
      <PolicyRowMenu
        name={policy.Name}
        onDelete={onDelete}
        consequence={consequence}
      />
    </div>
  );
}

/* --- Schedule and conflict tags (PRD 3.1) ---------------------------------- */

/**
 * A scheduled policy's state, and a warning when another rule shadows or
 * contradicts it. The findings are advice from GET /api/v1/policies/analysis;
 * the full sentence is the tag's title.
 */
function AnalysisTags({
  id,
  analysis,
}: {
  id: string;
  analysis?: PolicyAnalysis;
}) {
  if (!analysis) return null;
  const schedule = analysis.schedules[id];
  const findings = findingsFor(analysis.findings, id).filter(
    (f) => f.policy_id === id,
  );
  return (
    <>
      {schedule ? (
        <StatusChip
          variant="tint"
          tone={schedule.state === "expired" ? "neutral" : "info"}
          title={[
            schedule.active_from
              ? `Starts ${new Date(schedule.active_from).toLocaleString()}`
              : "",
            schedule.active_until
              ? `Ends ${new Date(schedule.active_until).toLocaleString()}`
              : "",
          ]
            .filter(Boolean)
            .join(" · ")}
        >
          {SCHEDULE_STATE_LABEL[schedule.state]}
        </StatusChip>
      ) : null}
      {findings.length > 0 ? (
        <StatusChip
          variant="tint"
          tone="warning"
          title={findings.map((f) => f.message).join(" ")}
        >
          {findings[0]!.kind === "contradictory"
            ? "Contradicts a rule"
            : "Never decides"}
        </StatusChip>
      ) : null}
    </>
  );
}
