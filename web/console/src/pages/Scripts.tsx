import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Archive,
  ChevronLeft,
  ChevronRight,
  CircleCheck,
  FileCode2,
  Info,
  ListPlus,
  Play,
  Plus,
  ScrollText,
  TerminalSquare,
  UserCheck,
  X,
} from "lucide-react";
import { motion } from "motion/react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import { api, type ChangeApproval, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import {
  KIND_LABEL,
  MODE_LABEL,
  SHELL_LABEL,
  TIER_HELP,
  TIER_LABEL,
  blankDraft,
  draftOf,
  draftProblem,
  findingLine,
  isPending,
  modesFor,
  reasonProblem,
  runBlocked,
  runRequirement,
  scriptsApi,
  summaryLine,
  tierTone,
  type Draft,
  type LintResult,
  type RunMode,
  type RunSummary,
  type Script,
  type ScriptKind,
  type Shell,
  type Tier,
} from "../lib/scripts";
import { useAsync } from "../lib/useAsync";
import { ApiError } from "../lib/api";
import { EmptyState, Notice, Switch } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable } from "../components/DataTable";
import { InfoTooltip } from "../components/InfoTooltip";
import { ErrorState } from "../components/ErrorState";
import { RunOutput } from "../components/ScriptRunOutput";
import { ArchivedScripts, ScriptVersionsSheet } from "./scriptHistory";
import { useMediaQuery } from "@/lib/useMediaQuery";
import {
  APPROVAL_LABEL,
  HISTORY_PAGE,
  SCRIPT_OS_LABEL,
  approvalKey,
  countBy,
  filterScripts,
  osWords,
  pendingScriptRuns,
  shellOses,
  type ApprovalKey,
  type ScriptOs,
} from "../lib/scriptsTable";
import { paramsLine } from "../lib/changeApprovals";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { DropdownMenuItem } from "@/components/ui/dropdown-menu";
import { IconTile } from "@/components/ui/icon-tile";
import { StatusChip } from "@/components/ui/status-chip";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion";
import { cn } from "@/lib/utils";

/**
 * Devices › Scripts: the workspace's script library, the editor, running a
 * script on devices or groups, the dry run of a detect/fix pair, and the
 * history of every run with its output.
 *
 * DSS ONE records policy events, not people: the library refuses a script
 * that looks like it collects anything about employees, and the rules say
 * so above the library. Who may run what is the server's call; this page
 * says what it will ask for before it asks.
 *
 * The header stats are computed from the same two calls the page already
 * makes (library + runs), so the band and the tables below can never
 * disagree; a high-tier run is never a failure, it is a pending approval,
 * and the page says so instead of rendering it red.
 */

/* --- Stats, one source each ------------------------------------------------ */

/** How many runs GET /api/v1/script-runs returns without a limit (store
 *  ListScriptRuns' default): the newest 50. */
export const RUN_LIST_LIMIT = 50;

function runsCapped(runs: readonly unknown[]): boolean {
  return runs.length >= RUN_LIST_LIMIT;
}

/** A run's target in words. The device list is never null (an empty array
 *  for a group or fleet run), so it counts only when it has devices. */
export function runTargetLabel(run: {
  target_device_ids?: readonly string[] | null;
  target_group_ids?: readonly string[] | null;
  target_rings?: readonly number[] | null;
}): string {
  const devices = run.target_device_ids?.length ?? 0;
  const groups = run.target_group_ids?.length ?? 0;
  const rings = run.target_rings ?? [];
  if (rings.length > 0 && devices === 0 && groups === 0)
    return rings.length === 1
      ? `${capitalise(RING_WORDS[rings[0]!] ?? `ring ${rings[0]}`)} ring`
      : `${rings.length} rings`;
  if (devices > 0) return devices === 1 ? "1 device" : `${devices} devices`;
  if (groups > 0) return `${groups} group${groups === 1 ? "" : "s"}`;
  return "All devices";
}

/** The rollout rings' names, by index (as on Devices and Rollout). */
const RING_WORDS = ["pilot", "canary", "early", "broad", "general"];
function capitalise(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** The last 30 days, what the spec's "Success · 30 d" meter reads. */
function last30Days(): number {
  return Date.now() - 30 * 86_400_000;
}

function runIsRecent(run: RunSummary, since: number): boolean {
  return Date.parse(run.run.created_at) >= since;
}

function runSucceeded(s: RunSummary): boolean {
  const ok = s.compliant + s.fixed + s.succeeded;
  return ok > 0 && s.failed === 0 && s.pending === 0;
}

function scriptSuccess30d(runs: RunSummary[], scriptId: string) {
  const all = runs.filter((s) => s.run.script_id === scriptId);
  const recent = all.filter((s) => runIsRecent(s, last30Days()));
  if (recent.length === 0) return undefined;
  const ok = recent.filter(runSucceeded).length;
  const pct = Math.round((ok / recent.length) * 100);
  return { ok, total: recent.length, pct };
}

interface LibraryRow {
  script: Script;
  success?: { ok: number; total: number; pct: number };
}

/* --- The page --------------------------------------------------------------- */

export function Scripts({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const lib = useAsync(() => scriptsApi.library(), [], { onUnauthenticated });
  const templates = useAsync(() => scriptsApi.templates(), [], {
    onUnauthenticated,
  });
  const runs = useAsync(() => scriptsApi.runs(), [], {
    onUnauthenticated,
    refreshMs: 15_000,
  });

  const [editing, setEditing] = useState<
    { script?: Script; draft: Draft } | undefined
  >();
  const [running, setRunning] = useState<
    { script: Script; mode: RunMode } | undefined
  >();
  // A hand-off (Device 360, a ?run= link) that the run gate stopped: the
  // gate's own warning then says so, in one banner.
  const [handoffBlocked, setHandoffBlocked] = useState(false);
  const [notice, setNotice] = useState<
    | {
        tone?: "success" | "info";
        text: string;
        link?: boolean;
        /** An archive just done, offered back as Undo. */
        undo?: Script;
      }
    | undefined
  >();
  // The version history sheet, and the archived list under the library.
  const [versionsFor, setVersionsFor] = useState<Script | undefined>();
  const [showArchived, setShowArchived] = useState(false);
  const [archivedKey, setArchivedKey] = useState(0);
  const [error, setError] = useState<string>();
  // the filter is by name or description, case-insensitive.
  const [libQuery, setLibQuery] = useState("");
  // scripts.html's facets: OS (from the shell), Language and Approval.
  const [osF, setOsF] = useState<ScriptOs[]>([]);
  const [langF, setLangF] = useState<Shell[]>([]);
  const [apprF, setApprF] = useState<ApprovalKey[]>([]);
  // High-tier runs waiting for a second person: change approvals, not runs
  // yet (scripts.md §7). A role that can't read them just doesn't see them.
  const approvals = useAsync(
    () => api.changeApprovals("pending").catch(() => undefined),
    [],
    { onUnauthenticated, refreshMs: 30_000 },
  );
  const waiting = approvals.data
    ? pendingScriptRuns(approvals.data)
    : undefined;
  // ?run=<script id>&device=<device id>: Device 360's "Run script" and
  // others land on the run sheet, prefilled.
  const [params, setParams] = useSearchParams();
  const [prefill, setPrefill] = useState<string[]>([]);

  const data = lib.data;
  const blocked = data ? runBlocked(data) : undefined;
  const canWrite = data?.can_run ?? false;
  const canRun = data?.can_run ?? false;
  const runsList = runs.data ?? [];
  // The server returns the newest RUN_LIST_LIMIT runs; at the cap the
  // figures below are over those, and say so.
  const capNote = runsCapped(runsList)
    ? ` Counted over the newest ${RUN_LIST_LIMIT} runs the server returns.`
    : "";

  /* The header band, all four numbers from the library + runs payloads. */
  const stats = useMemo(() => {
    const sevenDaysAgo = Date.now() - 7 * 86_400_000;
    const recent = runsList.filter(
      (s) => Date.parse(s.run.created_at) >= sevenDaysAgo,
    );
    const month = runsList.filter((s) => runIsRecent(s, last30Days()));
    const okShare = month.length
      ? Math.round((month.filter(runSucceeded).length / month.length) * 100)
      : undefined;
    return {
      scripts: data?.scripts.length ?? 0,
      runs7d: recent.length,
      okShare,
      // RunSummary.pending counts target devices that have not reported a
      // result yet (summaryLine's "N waiting"); it says nothing about
      // approvals. A high-tier run that waits for a second person is a
      // change approval, not a run, until it is approved.
      awaitingDevices: recent.filter((s) => s.pending > 0).length,
    };
  }, [data, runsList]);

  const cells = useMemo<StatCell[]>(() => {
    const c: StatCell[] = [
      {
        key: "scripts",
        icon: <ScrollText aria-hidden="true" />,
        tileTone: "c2",
        value: stats.scripts,
        label: "scripts in the library",
        hint: "Signed, tiered scripts this workspace may run on its devices.",
      },
      {
        key: "runs",
        icon: <TerminalSquare aria-hidden="true" />,
        tileTone: "c1",
        value: stats.runs7d,
        label: "runs · 7 d",
        hint: `Script runs started in the last 7 days, all tiers.${capNote}`,
      },
    ];
    // The cell keeps its place with no runs yet: a dash, not a gap.
    c.push(
      stats.okShare !== undefined
        ? {
            key: "ok",
            icon: <CircleCheck aria-hidden="true" />,
            tileTone: "ok",
            value: stats.okShare,
            unit: "%",
            label: "device results OK",
            hint: `Share of the last 30 days' runs whose devices all reported success.${capNote}`,
          }
        : {
            key: "ok",
            icon: <CircleCheck aria-hidden="true" />,
            tileTone: "ok",
            valueLabel: "—",
            label: "device results OK",
            hint: "No run has finished in the last 30 days, so there is no share to give yet.",
          },
    );
    if (waiting)
      c.push({
        key: "approval",
        icon: <UserCheck aria-hidden="true" />,
        tileTone: "warn",
        value: waiting.length,
        label: "runs awaiting approval",
        hint: "High-tier script runs waiting for a second person under Change approvals; they start once approved.",
        to: "/change-approvals",
      });
    c.push({
      key: "pending",
      icon: <TerminalSquare aria-hidden="true" />,
      tileTone: "slate",
      value: stats.awaitingDevices,
      label: "runs still reporting",
      hint: `Runs from the last 7 days where at least one target device has not reported a result yet.${capNote}`,
    });
    return c;
  }, [stats, waiting]);

  const libraryRows = useMemo<LibraryRow[]>(() => {
    if (!data) return [];
    const q = libQuery.trim().toLowerCase();
    return filterScripts(data.scripts, {
      os: osF,
      language: langF,
      approval: apprF,
    })
      .filter(
        (script) =>
          !q ||
          script.name.toLowerCase().includes(q) ||
          (script.description || "").toLowerCase().includes(q),
      )
      .map((script) => ({
        script,
        success: scriptSuccess30d(runsList, script.id),
      }));
  }, [data, runsList, libQuery, osF, langF, apprF]);

  const columns = useMemo<LegacyColumnDef<LibraryRow>[]>(
    () => [
      {
        id: "script",
        meta: { label: "Script" },
        header: "Script",
        cell: ({ row }) => {
          const { script } = row.original as LibraryRow;
          return (
            <div className="flex items-center gap-3">
              <IconTile tone="indigo" size="sm">
                <FileCode2 aria-hidden="true" />
              </IconTile>
              <div className="min-w-0">
                <div className="truncate text-sm font-semibold text-foreground">
                  {script.name}
                </div>
                {/* Version and kind, the old table's columns, on the meta line. */}
                <div
                  className="truncate text-[12.5px] text-foreground-secondary"
                  title={absoluteTime(script.updated_at)}
                >
                  {script.description || SHELL_LABEL[script.current.shell]} · v
                  {script.current_version} · {KIND_LABEL[script.kind]}
                </div>
              </div>
            </div>
          );
        },
      },
      {
        id: "os",
        meta: { label: "OS" },
        header: "OS",
        cell: ({ row }) => (
          <span className="text-[13px] whitespace-nowrap text-foreground-secondary">
            {osWords((row.original as LibraryRow).script.current.shell)}
          </span>
        ),
      },
      {
        id: "language",
        meta: { label: "Language" },
        header: "Language",
        cell: ({ row }) => (
          <StatusChip variant="tint" tone="neutral">
            {SHELL_LABEL[(row.original as LibraryRow).script.current.shell]}
          </StatusChip>
        ),
      },
      {
        id: "last_run",
        meta: { label: "Last run" },
        header: "Last run",
        enableSorting: true,
        accessorFn: (row) => {
          const s = (row as unknown as LibraryRow).script;
          return s.last_run_at ? Date.parse(s.last_run_at) : 0;
        },
        cell: ({ row }) => {
          const s = (row.original as LibraryRow).script;
          return s.last_run_at ? (
            <span className="tabular-nums text-foreground-secondary">
              {relativeTime(s.last_run_at)}
            </span>
          ) : (
            <span className="text-foreground-secondary">Never</span>
          );
        },
      },
      {
        id: "success",
        meta: { label: "Success · 30 d" },
        header: "Success · 30 d",
        cell: ({ row }) => {
          const { success } = row.original as LibraryRow;
          if (!success)
            return (
              <span className="text-[13px] text-foreground-secondary">
                No runs yet
              </span>
            );
          return (
            <div className="flex items-center gap-2">
              {/* 60 × 5 px meter: green at 100 %, amber below it. */}
              <span
                className="inline-block h-[5px] w-[60px] overflow-hidden rounded-full bg-muted"
                role="img"
                aria-label={`${success.pct}% of the last ${success.total} runs succeeded`}
              >
                <span
                  className={cn(
                    "block h-full rounded-full",
                    success.pct === 100
                      ? "bg-tone-success-dot"
                      : "bg-tone-warning-dot",
                  )}
                  style={{ width: `${success.pct}%` }}
                />
              </span>
              <span className="text-sm font-medium tabular-nums">
                {success.pct}%
              </span>
              <span className="text-[12.5px] text-foreground-secondary tabular-nums">
                {success.ok} of {success.total}
              </span>
            </div>
          );
        },
      },
      {
        id: "approval",
        meta: { label: "Approval" },
        header: "Approval",
        cell: ({ row }) => {
          const tier = (row.original as LibraryRow).script.current.tier;
          // A second approver is the server's rule for the high tier only;
          // read-only and change run as soon as a reason is given
          // (lib/scripts runRequirement). The tier (the old Tier column)
          // leads the cell.
          if (tier === "high") {
            return (
              <span className="flex flex-wrap items-center gap-1.5">
                <TierBadge tier={tier} />
                <InfoTooltip text="Each run that is not a dry run asks you for a fresh second factor and waits for another person to approve it.">
                  <span>
                    <StatusChip tone="warning" variant="tint">
                      Second approver
                    </StatusChip>
                  </span>
                </InfoTooltip>
              </span>
            );
          }
          return (
            <span className="flex flex-wrap items-center gap-1.5">
              <TierBadge tier={tier} />
              <span className="text-[13px] text-foreground-secondary">
                Not needed
              </span>
            </span>
          );
        },
      },
      {
        // scripts.html's visible "Run…" on every row; Dry run, Edit and
        // Archive stay in the ⋯ menu.
        id: "run",
        meta: { label: "Run" },
        header: () => <span className="sr-only">Run</span>,
        cell: ({ row }) => {
          const { script } = row.original as LibraryRow;
          const mode = modesFor(script.kind)[0];
          if (!canRun || !mode) return null;
          return (
            <InfoTooltip
              text={blocked ?? `Opens the run sheet for ${script.name}.`}
            >
              <span className="inline-flex">
                <Button
                  intent="neutral"
                  size="sm"
                  disabled={Boolean(blocked)}
                  onClick={() => openRun(script, mode)}
                >
                  Run…
                </Button>
              </span>
            </InfoTooltip>
          );
        },
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [canRun, blocked],
  );

  const addTemplate = async (key: string) => {
    setError(undefined);
    try {
      const { script } = await scriptsApi.addTemplate(key);
      setNotice({
        tone: "success",
        text: `${script.name} added to the library.`,
      });
      lib.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add it");
    }
  };

  const archive = async (s: Script) => {
    setError(undefined);
    try {
      await scriptsApi.archive(s.id);
      setNotice({
        tone: "success",
        text: `${s.name} archived: it can no longer run. Its runs and versions are kept.`,
        undo: s,
      });
      lib.reload();
      setArchivedKey((k) => k + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not archive it");
    }
  };

  const restore = async (s: Script) => {
    setError(undefined);
    try {
      await scriptsApi.restore(s.id);
      setNotice({
        tone: "success",
        text: `${s.name} restored to the library at v${s.current_version}.`,
      });
      lib.reload();
      setArchivedKey((k) => k + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not restore it");
    }
  };

  const openEditor = (kind: ScriptKind, script?: Script) => {
    setNotice(undefined);
    setRunning(undefined);
    setEditing(
      script ? { script, draft: draftOf(script) } : { draft: blankDraft(kind) },
    );
  };

  const openRun = (script: Script, mode: RunMode, devices: string[] = []) => {
    setNotice(undefined);
    setEditing(undefined);
    setPrefill(devices);
    setRunning({ script, mode });
  };

  // The deep link opens the sheet once the library is read, then leaves the
  // address (a reload must not open it again).
  const linkRun = params.get("run");
  const linkDevice = params.get("device");
  useEffect(() => {
    if (!data || (!linkRun && !linkDevice)) return;
    const live = data.scripts.filter((x) => !x.archived_at);
    // NEW-7: ?run= naming a script that is unknown or archived says so,
    // rather than opening a different script in its place.
    const named = linkRun ? live.find((x) => x.id === linkRun) : undefined;
    const script = linkRun
      ? named
      : live.find((x) => x.current.tier !== "high") || live[0];
    if (linkRun && !named) {
      setNotice({
        tone: "info",
        text: data.scripts.some((x) => x.id === linkRun)
          ? "That script is archived, so it cannot run. Choose another from the library."
          : "That script is not in the library. Choose one from the list below.",
      });
    }
    const mode = script ? modesFor(script.kind)[0] : undefined;
    if (script && mode && canRun && !blocked)
      openRun(script, mode, linkDevice ? [linkDevice] : []);
    else if ((!linkRun || named) && (blocked || !canRun))
      // The hand-off (Device 360's Run script, a ?run= link) cannot open
      // the run form; the warning below says why, once, and starts with
      // that it did not open, instead of a second banner saying the same.
      setHandoffBlocked(true);
    const p = new URLSearchParams(params);
    p.delete("run");
    p.delete("device");
    setParams(p, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, linkRun, linkDevice]);

  const stagger = useStaggerContainer();

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Scripts"
          description="Approved scripts you can run on devices. Every run is logged with who ran it, where and what came back."
          actions={
            <>
              {data && canWrite && !editing ? (
                <Button intent="approve" onClick={() => openEditor("single")}>
                  <Plus aria-hidden="true" />
                  New script
                </Button>
              ) : null}
              <InfoTooltip text="Opens the run form for a script; a high-tier script waits for a second approver before it starts.">
                <Button
                  onClick={() => {
                    // The same gate as the row buttons (runBlocked), and a
                    // lower-tier script first: the header never opens a
                    // high-tier run by default when another is there.
                    const first =
                      libraryRows.find(
                        (r) => r.script.current.tier !== "high",
                      ) ?? libraryRows[0];
                    if (!first || blocked) return;
                    const mode = modesFor(first.script.kind)[0];
                    if (mode) openRun(first.script, mode);
                  }}
                  disabled={
                    libraryRows.length === 0 || !canRun || Boolean(blocked)
                  }
                  title={
                    !canRun
                      ? "Your role can view scripts but not run them."
                      : blocked
                  }
                >
                  <Play aria-hidden="true" />
                  Run script
                </Button>
              </InfoTooltip>
            </>
          }
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={lib.loading && !data} />
      </motion.div>

      {error ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice>{error}</Notice>
        </motion.div>
      ) : null}
      {notice ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone={notice.tone}>
            {notice.text}
            {notice.link ? (
              <>
                {" "}
                <Link to="/change-approvals">Open change approvals</Link>
              </>
            ) : null}
            {notice.undo ? (
              <>
                {" "}
                <button
                  type="button"
                  className="linklike"
                  onClick={() => void restore(notice.undo!)}
                >
                  Undo
                </button>
              </>
            ) : null}
          </Notice>
        </motion.div>
      ) : null}

      {lib.loading && !data ? (
        <motion.div variants={StaggerChildVariants}>
          <div className="text-sm text-foreground-secondary">
            Loading the library…
          </div>
        </motion.div>
      ) : lib.error ? (
        <motion.div variants={StaggerChildVariants}>
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ErrorState
              what="the script library"
              onRetry={lib.reload}
              hint={lib.error}
            />
          </div>
        </motion.div>
      ) : data ? (
        <>
          {blocked ? (
            <motion.div variants={StaggerChildVariants}>
              <Notice tone="warning">
                {handoffBlocked
                  ? `The run form did not open: ${blocked}`
                  : blocked}{" "}
                {!data.capability.enabled && session.role === "owner" ? (
                  <Link to="/settings/security">Security controls</Link>
                ) : null}
              </Notice>
            </motion.div>
          ) : null}

          <motion.div variants={StaggerChildVariants} className="min-w-0">
            <SectionHead
              title="Library"
              sub="High-tier scripts (an install, a delete or a network change) need a second approver before every run; the others run as soon as you give a reason."
              actions={
                <>
                  <InfoTooltip text="Lists the archived scripts under the library, where each can be restored.">
                    <Button
                      intent="neutral"
                      size="sm"
                      aria-pressed={showArchived}
                      onClick={() => setShowArchived((v) => !v)}
                    >
                      <Archive aria-hidden="true" />
                      {showArchived ? "Hide archived" : "Show archived"}
                    </Button>
                  </InfoTooltip>
                  {canWrite && !editing ? (
                    <Button
                      intent="approve"
                      size="sm"
                      onClick={() => openEditor("detect_fix")}
                    >
                      <ListPlus aria-hidden="true" />
                      New detect and fix pair
                    </Button>
                  ) : null}
                </>
              }
            />

            {editing ? (
              <ScriptEditor
                script={editing.script}
                draft={editing.draft}
                onChange={(draft) => setEditing({ ...editing, draft })}
                onCancel={() => setEditing(undefined)}
                onSaved={(s) => {
                  setEditing(undefined);
                  setNotice({
                    tone: "success",
                    text: `${s.name} saved as version ${s.current_version}.`,
                  });
                  lib.reload();
                }}
              />
            ) : null}

            {running ? (
              <RunForm
                key={`${running.script.id}:${prefill.join(",")}`}
                script={running.script}
                mode={running.mode}
                scripts={data.scripts.filter((x) => !x.archived_at)}
                initialDevices={prefill}
                onCancel={() => setRunning(undefined)}
                onDone={(text, link) => {
                  setRunning(undefined);
                  setNotice({ tone: link ? "info" : "success", text, link });
                  runs.reload();
                  lib.reload();
                }}
              />
            ) : null}

            <DataTable
              columns={columns}
              data={libraryRows}
              getRowId={(r) => r.script.id}
              search={{
                value: libQuery,
                placeholder: "Filter scripts…",
                onSearch: setLibQuery,
              }}
              facets={[
                {
                  id: "os",
                  label: "OS",
                  hint: "Shows scripts for the chosen systems: PowerShell runs on Windows, bash and zsh on Linux and macOS.",
                  counts: countBy(data.scripts, (x) =>
                    shellOses(x.current.shell),
                  ),
                  valueLabels: SCRIPT_OS_LABEL,
                  appliedValues: osF,
                  onToggle: (v) => setOsF((l) => toggleValue(l, v as ScriptOs)),
                  onClear: () => setOsF([]),
                },
                {
                  id: "language",
                  label: "Language",
                  hint: "Shows scripts written for the chosen shells.",
                  counts: countBy(data.scripts, (x) => [x.current.shell]),
                  valueLabels: SHELL_LABEL,
                  appliedValues: langF,
                  onToggle: (v) => setLangF((l) => toggleValue(l, v as Shell)),
                  onClear: () => setLangF([]),
                },
                {
                  id: "approval",
                  label: "Approval",
                  hint: "Shows scripts by whether each run needs a second approver (the high tier).",
                  counts: countBy(data.scripts, (x) => [approvalKey(x)]),
                  valueLabels: APPROVAL_LABEL,
                  appliedValues: apprF,
                  onToggle: (v) =>
                    setApprF((l) => toggleValue(l, v as ApprovalKey)),
                  onClear: () => setApprF([]),
                },
              ]}
              // Reset clears the filter (the mockup's toolbar Reset), so a
              // search that matches nothing always has a way back.
              onReset={() => {
                setLibQuery("");
                setOsF([]);
                setLangF([]);
                setApprF([]);
              }}
              viewMenu={false}
              // Every script on one page, as the library showed before.
              paginate={false}
              renderRowCard={(row) => {
                const { script, success } = row as unknown as LibraryRow;
                const mode = modesFor(script.kind)[0];
                return (
                  <div className="flex flex-col gap-1">
                    <div className="flex items-center gap-2">
                      <span className="min-w-0 flex-1 truncate text-sm font-semibold">
                        {script.name}
                      </span>
                      <TierBadge tier={script.current.tier} />
                    </div>
                    <div className="text-[12.5px] text-foreground-secondary">
                      {osWords(script.current.shell)} ·{" "}
                      {SHELL_LABEL[script.current.shell]} · v
                      {script.current_version} · {KIND_LABEL[script.kind]} ·
                      last run{" "}
                      {script.last_run_at
                        ? relativeTime(script.last_run_at)
                        : "never"}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <StatusChip
                        variant="tint"
                        tone={
                          success
                            ? success.pct === 100
                              ? "success"
                              : "warning"
                            : "neutral"
                        }
                      >
                        {success
                          ? `${success.pct}% · ${success.ok} of ${success.total}`
                          : "No runs yet"}
                      </StatusChip>
                      {script.current.tier === "high" ? (
                        <StatusChip tone="warning" variant="tint">
                          Second approver
                        </StatusChip>
                      ) : null}
                      {canRun && mode ? (
                        <Button
                          intent="neutral"
                          size="sm"
                          className="ml-auto"
                          disabled={Boolean(blocked)}
                          title={blocked}
                          onClick={() => openRun(script, mode)}
                        >
                          Run…
                        </Button>
                      ) : null}
                    </div>
                  </div>
                );
              }}
              rowActions={(row) => {
                const { script } = row as unknown as LibraryRow;
                const modes = modesFor(script.kind);
                // Menu items, not buttons: DataTable's ⋯ is a Radix menu,
                // so only menu items take the arrow keys and Enter.
                return (
                  <>
                    {canRun &&
                      modes.map((m) => (
                        <DropdownMenuItem
                          key={m}
                          disabled={Boolean(blocked)}
                          title={blocked}
                          onSelect={() => openRun(script, m)}
                        >
                          {m === "dry_run" ? "Dry run" : "Run"}
                        </DropdownMenuItem>
                      ))}
                    {canWrite && (
                      <DropdownMenuItem
                        onSelect={() => openEditor(script.kind, script)}
                      >
                        Edit
                      </DropdownMenuItem>
                    )}
                    <DropdownMenuItem
                      title="Every saved version, with what changed between them."
                      onSelect={() => setVersionsFor(script)}
                    >
                      Version history
                    </DropdownMenuItem>
                    {canWrite && (
                      <ConfirmArchive onConfirm={() => void archive(script)} />
                    )}
                  </>
                );
              }}
              // A filter that matches nothing is not an empty library.
              emptyTitle={
                (libQuery.trim() ||
                  osF.length ||
                  langF.length ||
                  apprF.length) &&
                (data?.scripts.length ?? 0) > 0
                  ? libQuery.trim()
                    ? `No scripts match “${libQuery.trim()}”.`
                    : "No scripts match these filters."
                  : libQuery.trim() && (data?.scripts.length ?? 0) > 0
                    ? `No scripts match “${libQuery.trim()}”.`
                    : "No scripts yet."
              }
              emptyHint={
                (libQuery.trim() ||
                  osF.length ||
                  langF.length ||
                  apprF.length) &&
                (data?.scripts.length ?? 0) > 0
                  ? "Reset clears the filter and shows every script."
                  : templates.data && templates.data.length > 0
                    ? "Add one from a template below, or write your own."
                    : "Write your own: New script opens the editor."
              }
              className="min-w-0"
            />
            {showArchived ? (
              <ArchivedScripts
                canWrite={canWrite}
                reloadKey={archivedKey}
                onRestore={(sc) => void restore(sc)}
              />
            ) : null}
            {versionsFor ? (
              <ScriptVersionsSheet
                script={versionsFor}
                canWrite={canWrite}
                onClose={() => setVersionsFor(undefined)}
                onRestored={(text) => {
                  setVersionsFor(undefined);
                  setNotice({ tone: "success", text });
                  lib.reload();
                }}
              />
            ) : null}
            {/* Below the table, so the mockup's head and toolbar sit
                together above it. */}
            <details className="mt-3 min-w-0 text-[13px]">
              <summary className="cursor-pointer font-medium text-link">
                The library's rules
              </summary>
              <ul
                style={{ margin: "6px 0 0", paddingLeft: 18 }}
                className="text-[13px] text-foreground-secondary"
              >
                {data.rules.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            </details>
          </motion.div>

          {canWrite && templates.data && templates.data.length > 0 ? (
            <motion.div variants={StaggerChildVariants}>
              <Templates
                templates={templates.data}
                onAdd={(key) => void addTemplate(key)}
              />
            </motion.div>
          ) : null}
        </>
      ) : null}

      <motion.div
        variants={StaggerChildVariants}
        className="min-w-0"
        aria-label="Run history"
      >
        <SectionHead
          title="Run history"
          sub={
            data
              ? `Results per device. Output is kept for ${data.settings.output_retention_days} ${
                  data.settings.output_retention_days === 1 ? "day" : "days"
                }.`
              : "Results per device."
          }
        />
        {runs.loading && !runs.data ? (
          <div className="rounded-lg border border-border bg-card p-4 text-sm text-foreground-secondary shadow-sm">
            Loading runs…
          </div>
        ) : runs.error ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ErrorState
              what="the run history"
              onRetry={runs.reload}
              hint={runs.error}
            />
          </div>
        ) : (runs.data ?? []).length === 0 && !waiting?.length ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <EmptyState>No script has run yet.</EmptyState>
          </div>
        ) : (
          <HistoryTable runs={runs.data ?? []} waiting={waiting ?? []} />
        )}
      </motion.div>

      {/* The library's settings sit under the run history: they govern who
          may run and how long output is kept. */}
      {data && !lib.error ? (
        <motion.div variants={StaggerChildVariants} className="min-w-0">
          <ScriptSettingsCard
            settings={data.settings}
            isOwner={data.is_owner}
            onSaved={lib.reload}
          />
        </motion.div>
      ) : null}
    </motion.div>
  );
}

function toggleValue<T>(list: T[], v: T): T[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
}

/* The two-stage archive item, the behavioural control the page keeps:
   the first pick arms it and keeps the menu open, moving off it (focus
   leaves) disarms, Escape closes the menu, and the second pick acts. */
function ConfirmArchive({ onConfirm }: { onConfirm: () => void }) {
  const [armed, setArmed] = useState(false);
  return (
    <DropdownMenuItem
      variant="destructive"
      className={armed ? "font-semibold" : undefined}
      title={
        armed
          ? "Choose again to confirm. It stops the script running; Show archived can restore it."
          : undefined
      }
      onSelect={(e) => {
        if (armed) {
          setArmed(false);
          onConfirm();
        } else {
          e.preventDefault();
          setArmed(true);
        }
      }}
      onBlur={() => setArmed(false)}
    >
      {armed ? "Confirm archive" : "Archive"}
    </DropdownMenuItem>
  );
}

/** scripts.html's .sh: a 15 px title, a 13 px line, actions on the right. */
function SectionHead({
  title,
  sub,
  actions,
}: {
  title: string;
  sub?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mt-1 mb-3 flex flex-wrap items-end justify-between gap-x-4 gap-y-2">
      <div className="min-w-0">
        <h2 className="text-[15px] leading-[22.5px] font-semibold tracking-[-0.01em] text-foreground">
          {title}
        </h2>
        {sub ? (
          <p className="text-[13px] leading-[19.5px] text-foreground-secondary">
            {sub}
          </p>
        ) : null}
      </div>
      {actions}
    </div>
  );
}

/* --- Run history: the expandable rows -------------------------------------- */

function HistoryTable({
  runs: allRuns,
  waiting,
}: {
  runs: RunSummary[];
  /** High-tier runs waiting for a second person (change approvals). */
  waiting: ChangeApproval[];
}) {
  const [open, setOpen] = useState<string>();
  const [page, setPage] = useState(0);
  const phone = useMediaQuery("(max-width: 767.98px)");
  const pages = Math.max(1, Math.ceil(allRuns.length / HISTORY_PAGE));
  const pageNow = Math.min(page, pages - 1);
  const runs = allRuns.slice(
    pageNow * HISTORY_PAGE,
    pageNow * HISTORY_PAGE + HISTORY_PAGE,
  );
  const weekAgo = Date.now() - 7 * 86_400_000;
  const inWeek = allRuns.filter(
    (s) => Date.parse(s.run.created_at) >= weekAgo,
  ).length;
  const from = allRuns.length ? pageNow * HISTORY_PAGE + 1 : 0;
  const to = pageNow * HISTORY_PAGE + runs.length;
  const footer = (
    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-3 py-2 text-[13px] text-foreground-secondary">
      <span className="tabular-nums">
        {runsCapped(allRuns)
          ? `Showing ${from}–${to} of the newest ${allRuns.length} runs`
          : `Showing ${from}–${to} of ${allRuns.length} runs · ${inWeek} in 7 days`}
      </span>
      <span className="flex items-center gap-2">
        <span aria-live="polite" className="tabular-nums">
          Page {pageNow + 1} of {pages}
        </span>
        <button
          type="button"
          aria-label="Previous page"
          disabled={pageNow === 0}
          onClick={() => setPage(pageNow - 1)}
          className="inline-flex size-8 items-center justify-center rounded-md border border-input bg-card hover:bg-muted disabled:opacity-40"
        >
          <ChevronLeft className="size-4" aria-hidden="true" />
        </button>
        <button
          type="button"
          aria-label="Next page"
          disabled={pageNow >= pages - 1}
          onClick={() => setPage(pageNow + 1)}
          className="inline-flex size-8 items-center justify-center rounded-md border border-input bg-card hover:bg-muted disabled:opacity-40"
        >
          <ChevronRight className="size-4" aria-hidden="true" />
        </button>
      </span>
    </div>
  );
  const waitingRows = waiting.map((a) => (
    <li
      key={a.id}
      className="flex flex-wrap items-center gap-3 border-b border-border/60 px-3 py-2.5 text-sm"
    >
      <StatusChip tone="warning">Waiting for approval</StatusChip>
      <div className="min-w-0 flex-1">
        <div className="truncate font-medium">{paramsLine(a)}</div>
        <div className="truncate text-[12.5px] text-foreground-secondary">
          {a.requested_by_email} ·{" "}
          <span title={absoluteTime(a.requested_at)}>
            {relativeTime(a.requested_at)}
          </span>
          {a.reason ? ` · ${a.reason}` : ""}
        </div>
      </div>
      <Link to="/change-approvals" className="text-[13px] text-link">
        Open change approvals
      </Link>
    </li>
  ));
  if (phone) {
    // RESPONSIVE §4: a card per run below 768; tapping opens its devices.
    return (
      <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
        {waitingRows.length ? (
          <ul className="m-0 list-none p-0">{waitingRows}</ul>
        ) : null}
        <ul className="m-0 list-none p-0" aria-label="Runs">
          {runs.map((s) => {
            const isOpen = open === s.run.id;
            return (
              <li
                key={s.run.id}
                className="border-b border-border/60 px-3 py-2.5 last:border-b-0"
              >
                <button
                  type="button"
                  aria-expanded={isOpen}
                  onClick={() => setOpen(isOpen ? undefined : s.run.id)}
                  className="flex w-full cursor-pointer flex-col gap-1 border-0 bg-transparent p-0 text-left"
                >
                  <span className="flex w-full items-center gap-2">
                    <span className="min-w-0 flex-1 truncate text-sm font-semibold">
                      {s.run.script_name}{" "}
                      <span className="font-normal text-foreground-secondary">
                        v{s.run.version}
                      </span>
                    </span>
                    <RunStatus s={s} />
                  </span>
                  <span className="text-[12.5px] text-foreground-secondary">
                    {relativeTime(s.run.created_at)} ·{" "}
                    {s.run.requested_by_email || s.run.source} ·{" "}
                    {runTargetLabel(s.run)}
                  </span>
                  <span className="text-[12.5px] text-foreground-secondary">
                    {MODE_LABEL[s.run.mode]} · {summaryLine(s)}
                  </span>
                </button>
                {s.run.reason ? (
                  <div className="mt-0.5 text-[12.5px] break-words text-foreground-secondary">
                    {s.run.reason}
                    {s.run.approved_by_email
                      ? ` · approved by ${s.run.approved_by_email}`
                      : ""}
                  </div>
                ) : null}
                {isOpen ? (
                  <div className="mt-2 border-l-[3px] border-primary pl-3">
                    <RunOutput runId={s.run.id} defaultOpen />
                  </div>
                ) : null}
              </li>
            );
          })}
        </ul>
        {footer}
      </div>
    );
  }
  return (
    <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
      {waitingRows.length ? (
        <ul className="m-0 list-none p-0">{waitingRows}</ul>
      ) : null}
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="bg-head">
              <th
                scope="col"
                className="h-[42px] w-11 px-3"
                aria-label="Expand"
              />
              <th
                scope="col"
                className="h-[42px] px-3 text-left text-xs font-medium text-muted-foreground"
              >
                When
              </th>
              <th
                scope="col"
                className="h-[42px] px-3 text-left text-xs font-medium text-muted-foreground"
              >
                Script
              </th>
              <th
                scope="col"
                className="h-[42px] px-3 text-left text-xs font-medium text-muted-foreground"
              >
                Who and why
              </th>
              <th
                scope="col"
                className="h-[42px] px-3 text-left text-xs font-medium text-muted-foreground"
              >
                Target
              </th>
              <th
                scope="col"
                className="h-[42px] px-3 text-left text-xs font-medium text-muted-foreground"
              >
                Results
              </th>
              <th
                scope="col"
                className="h-[42px] px-3 text-left text-xs font-medium text-muted-foreground"
              >
                Status
              </th>
            </tr>
          </thead>
          <tbody>
            {runs.map((s) => {
              const isOpen = open === s.run.id;
              // Devices that have not reported yet (summaryLine's "waiting").
              const pending = s.pending;
              const any = s.run;
              const targetLabel = runTargetLabel(any);
              const results = summaryLine(s);
              const failed = s.failed > 0;
              const done = s.done;
              return (
                <FragmentRow
                  key={s.run.id}
                  main={
                    <tr
                      className={cn(
                        "h-[54px] border-b border-border/60 transition-colors",
                        isOpen
                          ? "bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))] shadow-[inset_3px_0_0_0_var(--primary)]"
                          : "hover:bg-muted/60",
                      )}
                    >
                      <td className="px-3 align-middle">
                        <button
                          type="button"
                          aria-expanded={isOpen}
                          aria-controls={`run-detail-${s.run.id}`}
                          onClick={() => setOpen(isOpen ? undefined : s.run.id)}
                          className="inline-flex size-7 items-center justify-center rounded-md text-foreground-secondary hover:bg-muted"
                          aria-label={
                            isOpen
                              ? "Collapse this run's per-device results"
                              : "Expand this run's per-device results"
                          }
                        >
                          <ChevronDownIcon
                            className={cn(
                              "transition-transform",
                              isOpen && "rotate-180",
                            )}
                          />
                        </button>
                      </td>
                      <td
                        className="px-3 text-foreground-secondary tabular-nums"
                        title={absoluteTime(any.created_at)}
                      >
                        {relativeTime(any.created_at)}
                      </td>
                      <td className="px-3">
                        <span className="text-sm font-semibold">
                          {any.script_name}
                        </span>{" "}
                        <span className="text-foreground-secondary">
                          v{any.version}
                        </span>
                        <div className="text-[12.5px] text-foreground-secondary">
                          {MODE_LABEL[any.mode]} · <TierBadge tier={any.tier} />
                        </div>
                      </td>
                      <td className="px-3 py-2 text-foreground-secondary">
                        {any.requested_by_email || any.source}
                        {any.approved_by_email ? (
                          <div className="text-[12.5px]">
                            approved by {any.approved_by_email}
                          </div>
                        ) : null}
                        {any.reason ? (
                          <div
                            className="max-w-[320px] text-[12.5px] break-words"
                            title="The reason given for this run, as recorded in the audit log"
                          >
                            {any.reason}
                          </div>
                        ) : null}
                      </td>
                      <td className="px-3 text-foreground-secondary">
                        {targetLabel}
                      </td>
                      <td className="px-3 text-foreground-secondary">
                        {results}
                      </td>
                      <td className="px-3">
                        {done ? (
                          <StatusChip tone={failed ? "warning" : "success"}>
                            {failed ? "Finished with errors" : "Done"}
                          </StatusChip>
                        ) : (
                          <InfoTooltip
                            text={
                              pending
                                ? `${pending} target ${pending === 1 ? "device has" : "devices have"} not reported a result yet.`
                                : "The run has been sent; its results are still coming in."
                            }
                          >
                            <span>
                              <StatusChip tone="info">Running</StatusChip>
                            </span>
                          </InfoTooltip>
                        )}
                      </td>
                    </tr>
                  }
                  detail={
                    isOpen ? (
                      <tr>
                        <td colSpan={7}>
                          <div
                            id={`run-detail-${s.run.id}`}
                            className="ml-14 border-l-[3px] border-primary bg-[color-mix(in_srgb,var(--primary)_4%,var(--card))] px-4 py-3"
                          >
                            <RunOutput runId={s.run.id} defaultOpen />
                          </div>
                        </td>
                      </tr>
                    ) : null
                  }
                />
              );
            })}
          </tbody>
        </table>
      </div>
      {footer}
    </div>
  );
}

/** A run's state chip: done, done with errors, or still running. */
function RunStatus({ s }: { s: RunSummary }) {
  if (s.done)
    return (
      <StatusChip tone={s.failed > 0 ? "warning" : "success"}>
        {s.failed > 0 ? "Finished with errors" : "Done"}
      </StatusChip>
    );
  return <StatusChip tone="info">Running</StatusChip>;
}

/** A main + detail row pair with the detail hidden-managed, not display:none. */
function FragmentRow({
  main,
  detail,
}: {
  main: React.ReactElement;
  detail: React.ReactNode;
}) {
  return (
    <>
      {main}
      {detail}
    </>
  );
}

function ChevronDownIcon({ className }: { className?: string }) {
  // ChevronDown from lucide, sized to the expander's 28 px square.
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
    >
      <path d="m6 9 6 6 6-6" />
    </svg>
  );
}

/* --- Editor, run form, templates, settings: kept, restyled ----------------- */

export function TierBadge({ tier }: { tier: Tier }) {
  return (
    <Badge className="badge" data-tone={tierTone(tier)} title={TIER_HELP[tier]}>
      <span className="badge-dot" aria-hidden="true" />
      {TIER_LABEL[tier]}
    </Badge>
  );
}

const TIER_RANK: Record<Tier, number> = { read_only: 0, change: 1, high: 2 };

/** Whether the tier chosen is below what the script needs: the refusal the
 *  findings list already explains, so it is said once, there. */
function belowFloor(lint: LintResult | undefined, tier: Tier): boolean {
  return !!lint && TIER_RANK[tier] < TIER_RANK[lint.floor];
}

function LintFindings({
  lint,
  kind,
  tier,
}: {
  lint?: LintResult;
  kind: ScriptKind;
  /** The tier the form has chosen, to say when it is too low. */
  tier?: Tier;
}) {
  if (!lint) return null;
  const items = [...lint.prohibited, ...lint.raised];
  if (items.length === 0)
    return (
      <p
        className="tile-note mt-1.5 text-[13px] text-foreground-secondary mt-1.5"
        style={{ margin: "6px 0 0" }}
      >
        Nothing here raises the tier above read-only.
      </p>
    );
  return (
    <div style={{ marginTop: 6 }}>
      <p
        className={cn(
          "text-[13px]",
          tier && belowFloor(lint, tier)
            ? "text-destructive"
            : "text-foreground-secondary",
        )}
        role={tier && belowFloor(lint, tier) ? "alert" : undefined}
      >
        {tier && belowFloor(lint, tier) ? (
          <>
            It cannot be saved as {TIER_LABEL[tier]}: the lowest tier for it is{" "}
            <strong>{TIER_LABEL[lint.floor]}</strong>, because of the lines
            below.
          </>
        ) : (
          <>
            The lowest tier this can be saved under is{" "}
            <strong>{TIER_LABEL[lint.floor]}</strong>.
          </>
        )}
      </p>
      <ul
        className="text-[13px]"
        style={{ margin: "4px 0 0", paddingLeft: 18 }}
      >
        {lint.prohibited.map((f, i) => (
          <li key={`p${i}`} className="attention">
            Not allowed: {findingLine(f, kind)}
          </li>
        ))}
        {lint.raised.map((f, i) => (
          <li key={`r${i}`}>
            {f.tier ? `${TIER_LABEL[f.tier]}: ` : ""}
            {findingLine(f, kind)}
          </li>
        ))}
      </ul>
    </div>
  );
}

function ScriptEditor({
  script,
  draft,
  onChange,
  onCancel,
  onSaved,
}: {
  script?: Script;
  draft: Draft;
  onChange: (d: Draft) => void;
  onCancel: () => void;
  onSaved: (s: Script) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  // the filter is by name or description, case-insensitive.
  const [lint, setLint] = useState<LintResult>();
  const set = (patch: Partial<Draft>) => onChange({ ...draft, ...patch });
  const pair = draft.kind === "detect_fix";

  const check = async () => {
    setError(undefined);
    try {
      const r = await scriptsApi.lint(draft);
      setLint(r.lint);
      // The tier refusal is said once, by the findings above; any other
      // refusal is shown as it comes.
      if (r.error && !belowFloor(r.lint, draft.tier)) setError(r.error);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not check it");
    }
  };

  const save = async () => {
    const problem = draftProblem(draft);
    if (problem) {
      setError(problem);
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const r = script
        ? await scriptsApi.revise(script.id, script.current_version, draft)
        : await scriptsApi.create(draft);
      onSaved(r.script);
    } catch (err) {
      if (err instanceof ApiError) {
        const body = err.body as { lint?: LintResult } | undefined;
        if (body?.lint) {
          setLint(body.lint);
          if (belowFloor(body.lint, draft.tier)) return;
        }
      }
      setError(err instanceof Error ? err.message : "Could not save it");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      className="card mb-4 rounded-lg border border-border bg-card p-4 shadow-sm"
      aria-label={script ? `Edit ${script.name}` : "New script"}
      onSubmit={(e) => {
        e.preventDefault();
        if (!busy) void save();
      }}
    >
      <h3 className="text-[15px] font-semibold text-foreground">
        {script
          ? `Edit ${script.name} (v${script.current_version} → v${script.current_version + 1})`
          : pair
            ? "New detect and fix pair"
            : "New script"}
      </h3>
      <div className="mt-3 flex flex-wrap items-end gap-3">
        <div className="min-w-[220px] flex-1">
          <label
            htmlFor="sc-name"
            className="mb-1 block text-[12.5px] text-foreground-secondary"
          >
            Name
          </label>
          <Input
            id="sc-name"
            maxLength={100}
            value={draft.name}
            onChange={(e) => set({ name: e.target.value })}
          />
        </div>
        <div>
          <label
            htmlFor="sc-shell"
            className="mb-1 block text-[12.5px] text-foreground-secondary"
          >
            Shell
          </label>
          <Select
            value={draft.shell}
            onValueChange={(v) => set({ shell: v as Shell })}
          >
            <SelectTrigger id="sc-shell">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="powershell">PowerShell (Windows)</SelectItem>
              <SelectItem value="bash">bash (macOS, Linux)</SelectItem>
              <SelectItem value="zsh">zsh (macOS)</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div>
          <label
            htmlFor="sc-tier"
            className="mb-1 block text-[12.5px] text-foreground-secondary"
          >
            Risk tier
          </label>
          <Select
            value={draft.tier}
            onValueChange={(v) => set({ tier: v as Tier })}
          >
            <SelectTrigger id="sc-tier" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(["read_only", "change", "high"] as Tier[]).map((t) => (
                <SelectItem key={t} value={t}>
                  {TIER_LABEL[t]} — {TIER_HELP[t]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div>
          <label
            htmlFor="sc-timeout"
            className="mb-1 block text-[12.5px] text-foreground-secondary"
          >
            Timeout (seconds)
          </label>
          <Input
            id="sc-timeout"
            type="number"
            min={5}
            max={3600}
            style={{ width: 110 }}
            value={draft.timeout_seconds}
            onChange={(e) => set({ timeout_seconds: Number(e.target.value) })}
          />
        </div>
      </div>
      <div className="mt-3">
        <label
          htmlFor="sc-desc"
          className="mb-1 block text-[12.5px] text-foreground-secondary"
        >
          What it does
        </label>
        <Input
          id="sc-desc"
          maxLength={1000}
          value={draft.description}
          onChange={(e) => set({ description: e.target.value })}
        />
      </div>
      <div className="mt-3">
        <label
          htmlFor="sc-body"
          className="mb-1 block text-[12.5px] text-foreground-secondary"
        >
          {pair
            ? "Detect — exit 0 when compliant, 1 when it needs fixing; change nothing"
            : "Script"}
        </label>
        <Textarea
          id="sc-body"
          className="mono"
          rows={pair ? 8 : 14}
          spellCheck={false}
          value={draft.body}
          onChange={(e) => set({ body: e.target.value })}
        />
      </div>
      {pair ? (
        <div className="mt-3">
          <label
            htmlFor="sc-fix"
            className="mb-1 block text-[12.5px] text-foreground-secondary"
          >
            Fix — runs only where detect exited 1
          </label>
          <Textarea
            id="sc-fix"
            className="mono"
            rows={8}
            spellCheck={false}
            value={draft.fix_body}
            onChange={(e) => set({ fix_body: e.target.value })}
          />
        </div>
      ) : null}
      {script ? (
        <div className="mt-3">
          <label
            htmlFor="sc-note"
            className="mb-1 block text-[12.5px] text-foreground-secondary"
          >
            What changed in this version
          </label>
          <Input
            id="sc-note"
            maxLength={500}
            value={draft.note}
            onChange={(e) => set({ note: e.target.value })}
          />
        </div>
      ) : null}
      <LintFindings lint={lint} kind={draft.kind} tier={draft.tier} />
      {error ? (
        <p className="attention mt-2 text-sm text-destructive" role="alert">
          {error}
        </p>
      ) : null}
      <div className="mt-3 flex items-center gap-2">
        <Button type="submit" disabled={busy}>
          {busy ? "Saving…" : "Save"}
        </Button>
        <Button type="button" variant="outline" onClick={() => void check()}>
          Check
        </Button>
        <Button type="button" variant="outline" onClick={() => void onCancel()}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function RunForm({
  script: initialScript,
  mode: initialMode,
  scripts,
  initialDevices = [],
  onCancel,
  onDone,
}: {
  script: Script;
  mode: RunMode;
  /** The library, for the sheet's Script picker. */
  scripts: Script[];
  /** Devices ticked on arrival (the ?device= deep link). */
  initialDevices?: string[];
  onCancel: () => void;
  onDone: (text: string, approvalLink?: boolean) => void;
}) {
  const devices = useAsync(() => api.devices(), []);
  const groups = useAsync(() => api.deviceGroups(), []);
  // scripts.html's sheet: the script can be changed here, and a detect and
  // fix pair's Dry run is a switch rather than a separate menu item.
  const [script, setScript] = useState(initialScript);
  const [mode, setMode] = useState<RunMode>(initialMode);
  const [target, setTarget] = useState<"devices" | "groups" | "rings">(
    "devices",
  );
  const [deviceIds, setDeviceIds] = useState<string[]>(initialDevices);
  const [groupIds, setGroupIds] = useState<string[]>([]);
  // GB6: rings resolve to their live devices on the server when the run
  // starts (for a run that waits for approval, when it is approved).
  const [rings, setRings] = useState<number[]>([]);
  const ringSizes = useMemo(() => {
    const out = new Map<number, number>();
    for (const d of devices.data ?? [])
      if (!d.RetiredAt)
        out.set(d.RolloutRing, (out.get(d.RolloutRing) ?? 0) + 1);
    return out;
  }, [devices.data]);
  const [filter, setFilter] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  // the filter is by name or description, case-insensitive.
  const tier: Tier = mode === "dry_run" ? "read_only" : script.current.tier;
  const canDryRun = modesFor(script.kind).includes("dry_run");

  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return (devices.data ?? [])
      .filter((d) => !d.RetiredAt)
      .filter((d) => !q || d.Hostname.toLowerCase().includes(q));
  }, [devices.data, filter]);
  const byId = useMemo(
    () => new Map((devices.data ?? []).map((d) => [d.ID, d])),
    [devices.data],
  );
  // Targets ticked that have not checked in for a day: the run waits for
  // them (a signed job stays runnable 24 h, scripts.DefaultLifetime).
  const offline = deviceIds.filter((id) => {
    const d = byId.get(id);
    return (
      d && (!d.LastSeenAt || Date.now() - Date.parse(d.LastSeenAt) > 86_400_000)
    );
  }).length;

  const toggle = (list: string[], id: string) =>
    list.includes(id) ? list.filter((x) => x !== id) : [...list, id];

  const submit = async () => {
    const problem =
      deviceIds.length + groupIds.length + rings.length === 0
        ? "Choose at least one device, group or ring."
        : reasonProblem(reason);
    if (problem) {
      setError(problem);
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const r = await scriptsApi.run(script.id, {
        mode,
        version: script.current_version,
        device_ids: deviceIds,
        group_ids: groupIds,
        ...(rings.length ? { rings } : {}),
        reason: reason.trim(),
      });
      if (isPending(r)) {
        onDone(
          "This is a high-tier script, so it waits for a second person to approve it before it runs.",
          true,
        );
      } else {
        onDone(
          `${MODE_LABEL[r.run.mode]} of ${script.name} sent: ${summaryLine(r.summary)}.`,
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not run it");
    } finally {
      setBusy(false);
    }
  };

  const label = "mb-1 block text-[12.5px] text-foreground-secondary";

  return (
    <Sheet
      open
      onOpenChange={(o) => {
        if (!o && !busy) onCancel();
      }}
    >
      <SheetContent
        side="right"
        className="bg-card w-[480px] max-w-[92vw] gap-0 p-0 sm:max-w-[480px]"
      >
        <SheetHeader className="border-b border-border p-4">
          <SheetTitle>Run script</SheetTitle>
          <SheetDescription className="text-[13px]">
            Runs under the agent's service account: SYSTEM on Windows, root on
            Linux and macOS. A per-user install runs it only if this workspace
            allows it.
          </SheetDescription>
        </SheetHeader>
        {/* A real form again, so Enter in the reason submits the run as it
            did before the revamp. */}
        <form
          className="flex min-h-0 flex-1 flex-col"
          aria-label={`${MODE_LABEL[mode]} ${script.name}`}
          onSubmit={(e) => {
            e.preventDefault();
            if (!busy) void submit();
          }}
        >
          <div className="flex-1 space-y-4 overflow-y-auto p-4">
            <div>
              <label htmlFor="run-script" className={label}>
                Script
              </label>
              <Select
                value={script.id}
                onValueChange={(v) => {
                  const next = scripts.find((x) => x.id === v);
                  if (!next) return;
                  setScript(next);
                  setMode(modesFor(next.kind)[0] ?? "run");
                }}
              >
                <SelectTrigger id="run-script" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {scripts.map((x) => (
                    <SelectItem key={x.id} value={x.id}>
                      {x.name} · v{x.current_version} ·{" "}
                      {TIER_LABEL[x.current.tier]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[12.5px] text-foreground-secondary">
                {MODE_LABEL[mode]} · {SHELL_LABEL[script.current.shell]} ·{" "}
                {osWords(script.current.shell)} <TierBadge tier={tier} />
              </div>
            </div>

            <div>
              <span className={label}>Run on</span>
              <div
                role="radiogroup"
                aria-label="Run on"
                className="inline-flex rounded-[8px] bg-muted p-0.5"
              >
                {(["devices", "groups", "rings"] as const).map((t) => (
                  <button
                    key={t}
                    type="button"
                    role="radio"
                    aria-checked={target === t}
                    onClick={() => setTarget(t)}
                    className={cn(
                      "h-8 rounded-[6px] px-3 text-[13px] font-medium",
                      target === t
                        ? "bg-primary text-primary-foreground shadow-sm"
                        : "text-foreground-secondary hover:bg-primary/10",
                    )}
                  >
                    {t === "devices"
                      ? "Devices"
                      : t === "groups"
                        ? "Group"
                        : "Ring"}
                    {t === "devices" && deviceIds.length
                      ? ` · ${deviceIds.length}`
                      : t === "groups" && groupIds.length
                        ? ` · ${groupIds.length}`
                        : t === "rings" && rings.length
                          ? ` · ${rings.length}`
                          : ""}
                  </button>
                ))}
              </div>
              {deviceIds.length + groupIds.length + rings.length > 0 ? (
                <div
                  className="mt-2 flex flex-wrap gap-1.5"
                  aria-label="Chosen targets"
                >
                  {deviceIds.map((id) => (
                    <span
                      key={id}
                      className="inline-flex h-6 items-center gap-1 rounded-[6px] bg-selection px-2 text-xs text-selection-foreground"
                    >
                      {byId.get(id)?.Hostname ?? id}
                      <button
                        type="button"
                        aria-label={`Remove ${byId.get(id)?.Hostname ?? id}`}
                        onClick={() => setDeviceIds(toggle(deviceIds, id))}
                        className="inline-flex cursor-pointer"
                      >
                        <X className="size-3" aria-hidden="true" />
                      </button>
                    </span>
                  ))}
                  {rings.map((r) => (
                    <span
                      key={`ring-${r}`}
                      className="inline-flex h-6 items-center gap-1 rounded-[6px] bg-selection px-2 text-xs text-selection-foreground"
                    >
                      {capitalise(RING_WORDS[r] ?? `ring ${r}`)} ring ·{" "}
                      {ringSizes.get(r) ?? 0}
                      <button
                        type="button"
                        aria-label={`Remove the ${RING_WORDS[r] ?? r} ring`}
                        onClick={() => setRings(rings.filter((x) => x !== r))}
                        className="inline-flex cursor-pointer"
                      >
                        <X className="size-3" aria-hidden="true" />
                      </button>
                    </span>
                  ))}
                  {groupIds.map((id) => (
                    <span
                      key={id}
                      className="inline-flex h-6 items-center gap-1 rounded-[6px] bg-selection px-2 text-xs text-selection-foreground"
                    >
                      {(groups.data ?? []).find((g) => g.ID === id)?.Name ?? id}
                      <button
                        type="button"
                        aria-label="Remove group"
                        onClick={() => setGroupIds(toggle(groupIds, id))}
                        className="inline-flex cursor-pointer"
                      >
                        <X className="size-3" aria-hidden="true" />
                      </button>
                    </span>
                  ))}
                </div>
              ) : null}
            </div>

            {target === "devices" ? (
              <>
                <div>
                  <label htmlFor="run-filter" className={label}>
                    Devices
                  </label>
                  <Input
                    id="run-filter"
                    placeholder="Filter by name"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                  />
                </div>
                <div
                  style={{ maxHeight: 180, overflowY: "auto" }}
                  role="group"
                  aria-label="Devices"
                  className="rounded-lg border border-border bg-card p-2"
                >
                  {devices.loading && !devices.data ? (
                    <div className="px-1 py-0.5 text-[13px] text-foreground-secondary">
                      Loading devices…
                    </div>
                  ) : null}
                  {devices.data && visible.length === 0 && filter.trim() ? (
                    <div
                      role="status"
                      className="px-1 py-0.5 text-[13px] text-foreground-secondary"
                    >
                      No devices match “{filter.trim()}”.
                    </div>
                  ) : null}
                  {visible.map((d) => (
                    <label
                      key={d.ID}
                      className="flex cursor-pointer items-center gap-2 rounded-md px-1 py-0.5 text-sm hover:bg-muted"
                    >
                      <input
                        type="checkbox"
                        className="size-4 accent-primary"
                        checked={deviceIds.includes(d.ID)}
                        onChange={() => setDeviceIds(toggle(deviceIds, d.ID))}
                      />{" "}
                      {d.Hostname}{" "}
                      <span className="text-foreground-secondary">{d.OS}</span>
                    </label>
                  ))}
                </div>
              </>
            ) : target === "rings" ? (
              <div
                role="group"
                aria-label="Rollout rings"
                className="rounded-lg border border-border bg-card p-2"
              >
                <p className="m-0 mb-1 px-1 text-[12.5px] text-foreground-secondary">
                  The run goes to the devices in the ring when it starts,
                  retired and uninstalled ones left out.
                </p>
                {RING_WORDS.map((name, r) =>
                  (ringSizes.get(r) ?? 0) > 0 ? (
                    <label
                      key={r}
                      className="flex cursor-pointer items-center gap-2 rounded-md px-1 py-0.5 text-sm hover:bg-muted"
                    >
                      <input
                        type="checkbox"
                        className="size-4 accent-primary"
                        checked={rings.includes(r)}
                        onChange={() =>
                          setRings(
                            rings.includes(r)
                              ? rings.filter((x) => x !== r)
                              : [...rings, r],
                          )
                        }
                      />{" "}
                      {capitalise(name)} ring{" "}
                      <span className="text-foreground-secondary">
                        · {ringSizes.get(r)} devices
                      </span>
                    </label>
                  ) : null,
                )}
              </div>
            ) : (groups.data ?? []).length > 0 ? (
              <div
                role="group"
                aria-label="Device groups"
                className="rounded-lg border border-border bg-card p-2"
              >
                {(groups.data ?? []).map((g) => (
                  <label
                    key={g.ID}
                    className="flex cursor-pointer items-center gap-2 rounded-md px-1 py-0.5 text-sm hover:bg-muted"
                  >
                    <input
                      type="checkbox"
                      className="size-4 accent-primary"
                      checked={groupIds.includes(g.ID)}
                      onChange={() => setGroupIds(toggle(groupIds, g.ID))}
                    />{" "}
                    {g.Name}
                  </label>
                ))}
              </div>
            ) : (
              <p className="m-0 text-[13px] text-foreground-secondary">
                No device groups yet: groups are made on Add devices, with an
                enrolment token.
              </p>
            )}
            {offline > 0 ? (
              <p className="m-0 flex items-start gap-2 text-[12.5px] text-foreground-secondary">
                <Info className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                {offline === 1
                  ? "1 chosen device is"
                  : `${offline} chosen devices are`}{" "}
                offline; the run waits up to 24 h for{" "}
                {offline === 1 ? "it" : "them"} to check in.
              </p>
            ) : null}

            <div>
              <span className={label}>What it runs</span>
              <pre
                className="m-0 max-h-48 overflow-auto rounded-[10px] bg-[#0f172a] px-3.5 py-3 font-mono text-[12px] leading-[1.5] whitespace-pre-wrap text-[#e2e8f0]"
                aria-label={`${script.name} v${script.current_version}, read only`}
              >
                {script.kind === "detect_fix"
                  ? `# Detect\n${script.current.body}${mode === "dry_run" ? "" : `\n\n# Fix (only where detect exits 1)\n${script.current.fix_body ?? ""}`}`
                  : script.current.body}
              </pre>
            </div>

            {canDryRun ? (
              <div className="rounded-[10px] border border-border bg-card p-3">
                <Switch
                  checked={mode === "dry_run"}
                  onChange={(on) => setMode(on ? "dry_run" : "detect_fix")}
                  label={
                    <span className="text-sm">
                      <span className="font-medium">Dry run</span>
                      <span className="block text-[12.5px] text-foreground-secondary">
                        Sends detect alone and changes nothing: you will see how
                        many devices would be fixed.
                      </span>
                    </span>
                  }
                />
              </div>
            ) : null}

            <div>
              <label htmlFor="run-reason" className={label}>
                Reason (recorded in the audit log)
              </label>
              <Input
                id="run-reason"
                maxLength={500}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </div>
            <p
              className={cn(
                "m-0 rounded-[10px] px-3 py-2.5 text-[13px]",
                tier === "high"
                  ? "bg-tone-warning-bg text-tone-warning-fg"
                  : "bg-tone-info-bg text-tone-info-fg",
              )}
            >
              {mode === "detect_fix"
                ? "Runs detect on each device, and fix only where detect says it needs fixing. "
                : ""}
              {runRequirement(tier)}
            </p>
            {error ? (
              <p className="attention text-sm text-destructive" role="alert">
                {error}
              </p>
            ) : null}
          </div>
          <SheetFooter className="flex-row justify-end gap-2 border-t border-border">
            <Button
              type="button"
              intent="neutral"
              onClick={() => void onCancel()}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={busy}>
              {busy
                ? "Sending…"
                : tier === "high"
                  ? "Ask for approval"
                  : mode === "dry_run"
                    ? "Start dry run"
                    : "Run"}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}

function Templates({
  templates,
  onAdd,
}: {
  templates: import("../lib/scripts").Template[];
  onAdd: (key: string) => void;
}) {
  return (
    <Accordion type="single" collapsible className="w-full">
      <AccordionItem
        value="starters"
        className="border border-border rounded-lg bg-card"
      >
        <AccordionTrigger className="px-4 py-3 text-sm">
          <span className="flex min-w-0 flex-1 flex-col items-start text-left">
            <span className="font-medium">Starters</span>
            <span className="text-[13px] font-normal text-foreground-secondary">
              read-only and change tier, each saying what its exit code means
            </span>
          </span>
        </AccordionTrigger>
        <AccordionContent className="px-4 pb-3">
          <ul className="space-y-3">
            {templates.map((t) => (
              <li
                key={t.key}
                className="rounded-lg border border-border bg-card p-3"
              >
                <div className="flex items-center gap-2">
                  <strong className="text-sm">{t.name}</strong>{" "}
                  <TierBadge tier={t.tier} />{" "}
                  <span className="text-[13px] text-foreground-secondary">
                    {KIND_LABEL[t.kind]} · {SHELL_LABEL[t.shell]} ·{" "}
                    {t.platforms}
                  </span>
                </div>
                <p className="mt-1 text-[13px] text-foreground-secondary">
                  {t.description}
                </p>
                <Button
                  variant="outline"
                  size="sm"
                  className="mt-2"
                  onClick={() => onAdd(t.key)}
                >
                  Add to library
                </Button>
              </li>
            ))}
          </ul>
        </AccordionContent>
      </AccordionItem>
    </Accordion>
  );
}

function ScriptSettingsCard({
  settings,
  isOwner,
  onSaved,
}: {
  settings: { allow_user_installs: boolean; output_retention_days: number };
  isOwner: boolean;
  onSaved: () => void;
}) {
  const [days, setDays] = useState(settings.output_retention_days);
  const [error, setError] = useState<string>();
  const save = async (patch: {
    allow_user_installs?: boolean;
    output_retention_days?: number;
  }) => {
    setError(undefined);
    try {
      await scriptsApi.settings(patch);
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    }
  };
  return (
    <section
      className="card rounded-lg border border-border bg-card p-4 shadow-sm"
      aria-label="Script settings"
    >
      <h3 className="text-[15px] font-semibold text-foreground">Settings</h3>
      <div className="mt-3">
        <Switch
          checked={settings.allow_user_installs}
          disabled={!isOwner}
          onChange={(on) => void save({ allow_user_installs: on })}
          label="Let per-user installs run scripts"
        />
      </div>
      <p className="mt-1.5 text-[13px] text-foreground-secondary">
        A per-user install runs as the person signed in, not as a service
        account, so it runs nothing unless you allow it.
      </p>
      <div className="mt-2 flex items-end gap-3">
        <div>
          <label
            htmlFor="sc-retention"
            className="mb-1 block text-[12.5px] text-foreground-secondary"
          >
            Keep output for (days)
          </label>
          <Input
            id="sc-retention"
            type="number"
            min={1}
            max={365}
            style={{ width: 100 }}
            disabled={!isOwner}
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
          />
        </div>
        {isOwner && days !== settings.output_retention_days ? (
          <Button
            variant="outline"
            size="sm"
            onClick={() => void save({ output_retention_days: days })}
          >
            Save
          </Button>
        ) : null}
      </div>
      <p className="mt-2 text-[13px] text-foreground-secondary">
        After that the output is cleared; who ran what, why, where and the
        result stay in the run history and the audit log.
        {isOwner ? "" : " Only the owner changes these."}
      </p>
      {error ? (
        <p className="attention text-sm text-destructive" role="alert">
          {error}
        </p>
      ) : null}
    </section>
  );
}
