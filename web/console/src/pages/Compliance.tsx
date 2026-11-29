import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { motion } from "motion/react";
import {
  CircleCheck,
  ChevronDown,
  Download,
  CircleHelp,
  FileSearch,
  OctagonAlert,
  RefreshCw,
  TrendingUp,
  UserSearch,
} from "lucide-react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import {
  api,
  type ComplianceControl,
  type ComplianceFramework,
  type ComplianceGap,
  type ComplianceSnapshotRow,
  type ControlStatus,
  type RetentionResponse,
  type RetentionWindows,
  type SessionInfo,
  type SubjectErasure,
  type SubjectExport,
  type User,
  type PrivilegedUsers as PrivilegedUsersSettings,
  type WorkingHours as WorkingHoursSettings,
} from "../lib/api";
import { humanize, relativeTime, sentence } from "../lib/format";
import { gatedReasonProblem, isPendingChange } from "../lib/changeApprovals";
import { useAsync } from "../lib/useAsync";
import { saveText } from "../lib/reportPacks";
import { looksLikeEmail } from "../lib/signup";
import {
  countOf,
  erasureKeptSummary,
  LEGAL_HOLD_ERASURE,
  LEGAL_HOLD_ERASURE_KEPT,
} from "../lib/legalHold";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { FRAMEWORK_LABEL, Ring, ringPct } from "./frameworkUi";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { DataTable } from "../components/DataTable";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { IconTile } from "@/components/ui/icon-tile";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { SeverityChip, StatusChip } from "@/components/ui/status-chip";
import { Notice } from "../components/ui";
import { isShortening, RetentionShrinkConfirm } from "../components/RetentionShrinkConfirm";
import { complianceExtrasApi, controlKey } from "../lib/api-p8";
import {
  ControlExtrasContext,
  OutsideDocsLine,
  OutsideDocsList,
  OwnerCell,
  UploadButton,
  manualWithDocs,
  useControlExtras,
  useControlExtrasState,
} from "./complianceExtras";

/**
 * The Compliance Center.
 *
 * The design constraint that shapes every decision on this page: it will be
 * shown to an auditor. So it never states more than it can evidence. A control
 * the product cannot see reads "not verifiable here" and says why, rather than
 * leaving a blank that a reader fills in generously.
 *
 * There is no percentage in the headline numbers: a single score invites a
 * slide, and the only honest headline is a fraction with its denominator in
 * view. The framework card's ring is the one place a percentage shows, and
 * only because a ring is the shape a card grid can hold.
 */

/**
 * Where a gap's probe is closed, kept client-side next to the probe ids the
 * server reports (internal/server/compliance/probes.go). A gap row offers a
 * Fix only when its probe lands on a real page; clock_sanity is deliberately
 * unmapped -- no page in this console closes it, and a dead link would read
 * as a promise. The label is what the tooltip names: "Opens Rollout where
 * this gap is closed."
 */
const PROBE_FIX_MAP: Record<string, { to: string; label: string }> = {
  enforcement_active: { to: "/rollout", label: "Rollout" },
  enforcement_capable: { to: "/rollout", label: "Rollout" },
  policies_enforcing: { to: "/rollout", label: "Rollout" },
  channel_coverage: { to: "/policies", label: "Policies" },
  removable_media_policy: { to: "/device-control", label: "Device control" },
  fleet_reporting: { to: "/devices", label: "Devices" },
  fleet_delivery: { to: "/devices", label: "Devices" },
  // Agent versions are moved on with the agent rollout, not the OS patches.
  agent_versions_current: { to: "/rollout", label: "Rollout" },
  siem_forwarding: { to: "/siem", label: "SIEM" },
  incident_response_active: { to: "/playbooks", label: "Playbooks" },
  data_inventory_current: { to: "/inventory", label: "Data at rest" },
  discovery_running: { to: "/inventory", label: "Data at rest" },
  exact_matching_configured: { to: "/data-types", label: "Data types" },
  card_data_at_rest: { to: "/data-types", label: "Data types" },
  detection_content_current: { to: "/data-types", label: "Data types" },
  audit_chain_intact: { to: "/audit", label: "Audit log" },
  retention_bounded: { to: "/settings/retention", label: "Data retention" },
  evidence_access_gated: {
    to: "/settings/security",
    label: "Security controls",
  },
  secrets_sealed: { to: "/settings/security", label: "Security controls" },
  secrets_openable: { to: "/settings/security", label: "Security controls" },
  deployment_key_intact: {
    to: "/settings/security",
    label: "Security controls",
  },
  transport_verified: { to: "/settings/security", label: "Security controls" },
  admin_population_bounded: { to: "/members", label: "Members" },
};

/** The probe a control's gap row should deep-link from: the first failing
 *  finding's probe; a control with no findings has nothing to link. */
function gapProbe(control: ComplianceControl): string | undefined {
  const failing =
    control.findings.find((f) => f.status === "gap") ?? control.findings[0];
  return failing?.probe_id;
}

export function Compliance({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const status = useAsync(() => api.compliance(), [], { onUnauthenticated });
  const gaps = useAsync(() => api.complianceGaps(), [], { onUnauthenticated });
  const history = useAsync(() => api.complianceHistory(), [], {
    onUnauthenticated,
  });
  const retention = useAsync(() => api.retention(), [], { onUnauthenticated });
  const workingHours = useAsync(() => api.workingHours(), [], {
    onUnauthenticated,
  });
  const privilegedUsers = useAsync(() => api.privilegedUsers(), [], {
    onUnauthenticated,
  });
  // gaps-p8 (GB9): control owners and outside evidence, and the members an
  // owner can be chosen from (owners and admins only: the list is theirs).
  const mayAssign = session.role === "owner" || session.role === "admin";
  const extras = useAsync(() => complianceExtrasApi.get(), [], { onUnauthenticated });
  const members = useAsync(
    () => (mayAssign ? api.users() : Promise.resolve([] as User[])),
    [mayAssign],
    { onUnauthenticated },
  );
  const extrasState = useControlExtrasState(
    extras.data,
    members.data ?? EMPTY_MEMBERS,
    mayAssign,
    extras.reload,
  );
  // COMP-2: the selected framework is in the address (?fw=), so Back from a
  // Fix returns to it and a framework view can be linked.
  const [params, setParams] = useSearchParams();
  const fwId = params.get("fw") ?? undefined;
  const setFwId = (id: string) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set("fw", id);
        return next;
      },
      { replace: true },
    );
  const [recording, setRecording] = useState(false);
  const [note, setNote] = useState<string | undefined>();
  // A snapshot already taken today is not a success, and a failure is not
  // either: the notice's tone follows what happened.
  const [noteTone, setNoteTone] = useState<"success" | "info" | "error">("success");
  const stagger = useStaggerContainer();

  const reevaluate = () => {
    status.reload();
    gaps.reload();
    history.reload();
  };

  const record = async () => {
    setRecording(true);
    setNote(undefined);
    try {
      const result = await api.takeComplianceSnapshot();
      setNoteTone(result.taken ? "success" : "info");
      setNote(sentence(result.note));
      history.reload();
    } catch (err) {
      setNoteTone("error");
      setNote(err instanceof Error ? err.message : "Could not record today");
    } finally {
      setRecording(false);
    }
  };

  if (status.loading && !status.data) {
    return (
      <motion.div {...stagger} className="flex flex-col gap-4">
        <motion.div variants={StaggerChildVariants}>
          <PageHeader
            title="Compliance"
            description="Every status is a live query against this workspace's own data, not a box someone ticked."
          />
        </motion.div>
        {/* The loading layout is the final layout at the final sizes, so
            nothing shifts when the data lands. */}
        <motion.div variants={StaggerChildVariants}>
          <BlockSkeleton
            size="lg"
            rows={1}
            label="Loading the compliance checks"
          />
        </motion.div>
        <motion.div variants={StaggerChildVariants}>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
            {Array.from({ length: 8 }).map((_, i) => (
              <BlockSkeleton key={i} rows={2} className="h-[104px]" />
            ))}
          </div>
        </motion.div>
        <motion.div variants={StaggerChildVariants}>
          <BlockSkeleton size="lg" rows={6} />
        </motion.div>
      </motion.div>
    );
  }

  if (status.error) {
    return (
      <div className="flex flex-col gap-4">
        <PageHeader
          title="Compliance"
          description="Every status is a live query against this workspace's own data, not a box someone ticked."
        />
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <ErrorState
            what="compliance checks"
            hint={status.error}
            onRetry={reevaluate}
            retrying={status.loading}
          />
        </div>
      </div>
    );
  }

  // Every framework the server returns is listed, a zero-control one too:
  // hiding it would make the page claim less coverage than it reports.
  const frameworks = status.data?.frameworks ?? [];
  const totals = status.data?.totals;

  // Owners outrank admins everywhere else in this console; the admin-only
  // check here left them unable to change retention or working hours.
  const canEdit = session.role === "owner" || session.role === "admin";
  const current = frameworks.find((fw) => fw.id === fwId) ?? frameworks[0];

  // "Checked N ago": the newest measurement behind any status on this page.
  let newestMeasured: string | undefined;
  for (const fw of frameworks)
    for (const c of fw.controls)
      for (const f of c.findings)
        if (!newestMeasured || f.measured_at > newestMeasured)
          newestMeasured = f.measured_at;

  // Band cell 4: today's evidenced count minus the OLDEST daily snapshot
  // within 30 days -- both sides come from the page's own fetches, so the
  // figure is a change over a real recorded month, not an estimate. No
  // snapshot in the window means the honest "—".
  const day30 = new Date(Date.now() - 30 * 86_400_000)
    .toISOString()
    .slice(0, 10);
  const todayStr = new Date().toISOString().slice(0, 10);
  const oldestInWindow = (history.data ?? [])
    .filter(
      (r) =>
        r.taken_on.slice(0, 10) >= day30 &&
        r.taken_on.slice(0, 10) <= todayStr,
    )
    .reduce<ComplianceSnapshotRow | undefined>(
      (min, r) => (!min || r.taken_on < min.taken_on ? r : min),
      undefined,
    );
  const delta30 =
    totals && oldestInWindow && !history.loading
      ? totals.satisfied - oldestInWindow.controls_satisfied
      : undefined;

  // The band is the mockup's four stats. "Could not check" joins them as a
  // fifth only when a check failed to run: with every check run there is
  // nothing to report, and the band keeps the mockup's four columns.
  const cells: StatCell[] = [
    {
      key: "evidenced",
      icon: <CircleCheck />,
      tileTone: "ok",
      valueLabel: totals ? `${totals.satisfied}/${totals.total}` : "—",
      label: "controls evidenced",
      hint: "Checked against this workspace's own data, not a setting anyone ticked.",
    },
    {
      key: "gaps",
      icon: <OctagonAlert />,
      tileTone: "danger",
      value: totals?.gaps ?? 0,
      label: "gaps, worst first",
      hint: "One weakness can fail several controls at once; each is listed under What to fix.",
    },
    {
      key: "outside",
      icon: <FileSearch />,
      tileTone: "c6",
      value: totals?.manual ?? 0,
      label: "need outside evidence",
      hint:
        "Controls this product cannot see; the evidence for them has to come from outside the product." +
        (extras.data
          ? ` ${manualWithDocs(frameworks, extrasState.docs)} of them have a document on file, which is listed but not checked.`
          : ""),
    },
    ...(totals && totals.unknown > 0
      ? [
          {
            key: "unknown",
            icon: <CircleHelp />,
            tileTone: "warn" as const,
            value: totals.unknown,
            label: "could not check",
            hint: "Controls whose check failed to run this time; their evidence says why.",
          },
        ]
      : []),
    delta30 === undefined
      ? {
          key: "delta",
          icon: <TrendingUp />,
          tileTone: "ok",
          valueLabel: "—",
          label: "evidenced in 30 days",
          // A failed history read is not "no snapshot".
          hint:
            history.error && !history.data
              ? `Couldn't read the daily snapshots: ${history.error}`
              : "No daily snapshot inside the last 30 days, so there is no baseline to compare against.",
        }
      : {
          key: "delta",
          icon: <TrendingUp />,
          tileTone: "ok",
          valueLabel:
            delta30 === 0 ? "0" : delta30 > 0 ? `+${delta30}` : `−${Math.abs(delta30)}`,
          label: "evidenced in 30 days",
          hint: "Today's count of evidenced controls minus the oldest daily snapshot in the last 30 days.",
        },
  ];

  const headActions = (
    <>
      {newestMeasured ? (
        <span className="text-xs text-muted-foreground">
          Checked {relativeTime(newestMeasured)}
        </span>
      ) : null}
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="outline" intent="export" className="px-3.5">
            <Download aria-hidden="true" />
            Export
            <ChevronDown aria-hidden="true" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-56">
          <DropdownMenuLabel>Export</DropdownMenuLabel>
          <DropdownMenuItem asChild>
            <a href="/api/v1/compliance/export.csv">
              <Download aria-hidden="true" />
              CSV (all frameworks)
            </a>
          </DropdownMenuItem>
          <DropdownMenuItem asChild>
            <a href="/api/v1/compliance/export.pdf">
              <Download aria-hidden="true" />
              PDF evidence report
            </a>
          </DropdownMenuItem>
          {canEdit ? (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                onClick={record}
                disabled={recording}
                // The server refuses anyone who cannot edit; offering the
                // item to an auditor would only produce a 403 toast.
              >
                {recording ? "Recording…" : "Take today's snapshot"}
              </DropdownMenuItem>
            </>
          ) : null}
        </DropdownMenuContent>
      </DropdownMenu>
      {/* A product action the mockup lacks: an icon button after Export, so
          the header keeps the mockup's shape. */}
      <InfoTooltip text="Re-runs every check against live data; nothing is changed.">
        <Button
          variant="outline"
          intent="refresh"
          size="icon"
          aria-label="Re-evaluate"
          onClick={reevaluate}
        >
          <RefreshCw
            aria-hidden="true"
            className={status.loading ? "animate-spin" : undefined}
          />
        </Button>
      </InfoTooltip>
    </>
  );

  return (
    <motion.div {...stagger} className="flex flex-col gap-4">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Compliance"
          description="Every status is a live query against this workspace's own data, not a box someone ticked."
          actions={headActions}
        />
      </motion.div>

      {note ? <Notice tone={noteTone}>{note}</Notice> : null}

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} />
      </motion.div>

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <h3 className="mb-2.5 text-base font-semibold tracking-tight text-foreground">
          Frameworks
        </h3>
        {frameworks.length === 0 ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <EmptyState
              title="No frameworks."
              hint="The server returned no compliance frameworks."
            />
          </div>
        ) : (
          <div
            role="radiogroup"
            aria-label="Framework"
            // COMP-3: one Tab stop; the arrow keys, Home and End move the
            // selection, as a radio group does.
            onKeyDown={(e) => {
              const keys = ["ArrowRight", "ArrowDown", "ArrowLeft", "ArrowUp", "Home", "End"];
              if (!keys.includes(e.key) || !current) return;
              e.preventDefault();
              const at = frameworks.findIndex((fw) => fw.id === current.id);
              const n = frameworks.length;
              const to =
                e.key === "Home"
                  ? 0
                  : e.key === "End"
                    ? n - 1
                    : e.key === "ArrowRight" || e.key === "ArrowDown"
                      ? (at + 1) % n
                      : (at - 1 + n) % n;
              setFwId(frameworks[to]!.id);
              e.currentTarget.querySelectorAll<HTMLElement>('[role="radio"]')[to]?.focus();
            }}
            className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4"
          >
            {frameworks.map((fw) => (
              <FrameworkCard
                key={fw.id}
                fw={fw}
                selected={current?.id === fw.id}
                onSelect={() => setFwId(fw.id)}
              />
            ))}
          </div>
        )}
      </motion.div>

      {current ? (
        <motion.div variants={StaggerChildVariants} className="min-w-0">
          <ControlExtrasContext.Provider value={extrasState}>
            <ControlsCard fw={current} canEdit={canEdit} />
          </ControlExtrasContext.Provider>
        </motion.div>
      ) : null}

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <Remediation gaps={gaps.data ?? []} loading={gaps.loading} />
      </motion.div>

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <History
          rows={history.data ?? []}
          error={history.data ? undefined : history.error}
          retrying={history.loading}
          onRetry={history.reload}
          onUnauthenticated={onUnauthenticated}
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <Retention
          data={retention.data}
          canEdit={canEdit}
          onSaved={() => {
            retention.reload();
            // The retention probe reads these windows, so the control status is
            // stale the moment they change.
            status.reload();
            gaps.reload();
          }}
        />
      </motion.div>

      {canEdit ? (
        <motion.div variants={StaggerChildVariants} className="min-w-0">
          <DataSubjectRequests />
        </motion.div>
      ) : null}

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <WorkingHoursCard
          data={workingHours.data}
          canEdit={canEdit}
          onSaved={workingHours.reload}
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <PrivilegedUsersCard
          data={privilegedUsers.data}
          canEdit={canEdit}
          onSaved={privilegedUsers.reload}
        />
      </motion.div>
    </motion.div>
  );
}

/* --- Framework cards ------------------------------------------------------ */

/**
 * One framework's card in the grid: the ring, the name, the authority line
 * and the gap chip. A radio in the group -- clicking it drives the controls
 * table below. The selection is in the address (?fw=); only the selected
 * card is a Tab stop, and the arrow keys move between cards.
 */

function FrameworkCard({
  fw,
  selected,
  onSelect,
}: {
  fw: ComplianceFramework;
  selected: boolean;
  onSelect: () => void;
}) {
  const pct = ringPct(fw);
  const noGaps = fw.summary.gaps === 0;
  const label = FRAMEWORK_LABEL[fw.id];
  return (
    <button
      type="button"
      role="radio"
      aria-checked={selected}
      tabIndex={selected ? 0 : -1}
      aria-label={`${fw.name}, ${fw.authority}`}
      title={`${fw.name} — ${fw.authority}`}
      onClick={onSelect}
      className={
        "flex min-h-[104px] items-center gap-3.5 rounded-lg border p-5 text-left transition-[border-color,box-shadow,transform] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring " +
        (selected
          ? "border-primary bg-[color-mix(in_srgb,var(--primary)_5%,var(--card))] shadow-[0_0_0_1px_var(--primary),0_0_0_5px_color-mix(in_srgb,var(--primary)_12%,transparent)]"
          : "border-border bg-card shadow-sm hover:-translate-y-px hover:border-ring/40")
      }
    >
      <Ring pct={pct} noGaps={noGaps} />
      <div className="min-w-0 flex-1">
        <div className="text-sm leading-[21px] font-semibold text-foreground [overflow-wrap:anywhere]">
          {label ? label.short : fw.name}
        </div>
        <div className="flex min-w-0 items-center gap-1.5 text-xs leading-[18px] text-muted-foreground">
          {label ? (
            <>
              <span className="shrink-0 rounded-[4px] border border-border px-1 font-mono text-[11px] leading-[16px] text-muted-foreground">
                {label.region}
              </span>
              <span className="truncate">{label.scope}</span>
            </>
          ) : (
            <span className="truncate">{fw.authority}</span>
          )}
        </div>
        <div className="mt-1 flex">
          {fw.summary.total === 0 ? (
            <StatusChip
              tone="neutral"
              variant="tint"
              dot={false}
              className={FW_CHIP}
            >
              No controls
            </StatusChip>
          ) : noGaps ? (
            <StatusChip
              tone="success"
              variant="tint"
              dot={false}
              className={FW_CHIP}
            >
              No gaps
            </StatusChip>
          ) : (
            <StatusChip
              tone="danger"
              variant="tint"
              dot={false}
              className={FW_CHIP}
            >
              {fw.summary.gaps} gap{fw.summary.gaps === 1 ? "" : "s"}
            </StatusChip>
          )}
        </div>
      </div>
    </button>
  );
}

/** The card's 18 px gap chip, with the mockup's hairline in its own tone. */
const FW_CHIP =
  "!h-[18px] leading-[18px] border border-[color-mix(in_srgb,currentColor_22%,transparent)]";

/* --- Controls card (the selected framework) ------------------------------- */

type Segment = "all" | "gap" | "satisfied";

/** One option of the segmented All | Gaps | Evidenced filter: solid teal
 *  when selected, on a muted track (DESIGN-SYSTEM active state). */
const SEGMENT_ITEM =
  "h-7 !rounded-[6px] border-0 px-3 text-[13px] font-medium text-foreground-secondary shadow-none hover:bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] hover:text-foreground data-[state=on]:bg-primary data-[state=on]:font-semibold data-[state=on]:text-primary-foreground data-[state=on]:shadow-[0_1px_3px_color-mix(in_srgb,var(--primary)_40%,transparent)]";

/** The table's columns at the mockup's grid (140 · 1fr · 160 · 150 · 90,
 *  12 px gaps, 16 px row padding): each cell carries half a gap on either
 *  side, the outer cells the row padding. Owner folds away below 1280, as
 *  the mockup does at 1024. */
const CONTROLS_TABLE =
  "rounded-none border-0 shadow-none [&>div:last-child:empty]:hidden [&_table]:table-fixed [&_th]:h-[43px] [&_th]:px-1.5 [&_th]:font-medium [&_td]:px-1.5 [&_td]:py-3 [&_th:first-child]:pl-4 [&_td:first-child]:pl-4 [&_th:last-child]:pr-4 [&_td:last-child]:pr-4 [&_th:nth-child(1)]:w-[162px] [&_th:nth-child(3)]:w-[172px] [&_th:nth-child(4)]:w-[162px] [&_th:nth-child(5)]:w-[112px] max-xl:[&_th:nth-child(4)]:hidden max-xl:[&_td:nth-child(4)]:hidden";

const EMPTY_MEMBERS: User[] = [];

/** The owner on a phone card, where the Owner column is folded away. */
function ControlOwnerLine({ frameworkId, control }: { frameworkId: string; control: ComplianceControl }) {
  const { owners } = useControlExtras();
  const owner = owners.get(controlKey(frameworkId, control.ref));
  if (!owner) return null;
  return <div className="text-[12.5px] text-foreground-secondary">Owner · {owner.owner_email}</div>;
}

/** The row's action button: the mockup's small 30 px button. */
const ROW_BUTTON = "h-[30px] px-2.5 text-[13px] has-[>svg]:px-2.5";
/** The quiet row button (View): a 9 % teal fill and link-coloured text. */
const ROW_GHOST =
  "h-[30px] border border-transparent bg-[color-mix(in_srgb,var(--primary)_9%,transparent)] px-2.5 text-[13px] font-medium text-link hover:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] hover:text-link";

/**
 * The selected framework's controls, evidenced or not, as a data table.
 *
 * Owner and Upload are the two cells the data does not carry (gap GB9): the
 * control has no owner field, and there is no endpoint that attaches outside
 * evidence. The Owner column keeps its place in the layout with "—" and a
 * header tooltip that says owners are not assigned in the product yet; an
 * outside-evidence control gets View, whose sheet says the evidence is kept
 * outside and links to Report packs, instead of an Upload that cannot work.
 *
 * The local open/view state keeps the behaviour contract: a snapshot detail
 * and the live table can both render the same framework with different
 * controls open, and expanding one never collapses the other.
 */
function ControlsCard({
  fw,
  canEdit,
}: {
  fw: ComplianceFramework;
  canEdit: boolean;
}) {
  // COMP-2: the filter is in the address too (?show=gap|satisfied).
  const [params, setParams] = useSearchParams();
  const showParam = params.get("show");
  const segment: Segment =
    showParam === "gap" || showParam === "satisfied" ? showParam : "all";
  const setSegment = (v: Segment) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (v === "all") next.delete("show");
        else next.set("show", v);
        return next;
      },
      { replace: true },
    );
  const [view, setView] = useState<ComplianceControl | null>(null);
  // Which control's checks are expanded in this card. Local, so a snapshot
  // and the live table can each have their own open.
  const [open, setOpen] = useState<string | null>(null);
  const toggle = (key: string) => setOpen(open === key ? null : key);

  const s = fw.summary;
  // Rows read gaps first (worst severity up top), then outside evidence,
  // then evidenced, then the ones nobody could check.
  const order: Record<ControlStatus, number> = {
    gap: 0,
    manual: 1,
    satisfied: 2,
    unknown: 3,
  };
  const sev: Record<string, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
  };
  const rows = [...fw.controls].sort((a, b) => {
    const g = order[a.status] - order[b.status];
    if (g !== 0) return g;
    if (a.status === "gap" && b.status === "gap")
      return (
        (sev[a.severity] ?? 9) - (sev[b.severity] ?? 9) ||
        a.ref.localeCompare(b.ref)
      );
    return a.ref.localeCompare(b.ref);
  });
  const shown =
    segment === "all"
      ? rows
      : segment === "gap"
        ? rows.filter((c) => c.status === "gap")
        : rows.filter((c) => c.status === "satisfied");

  const meta = [
    fw.authority,
    `${s.total} control${s.total === 1 ? "" : "s"}`,
    `${s.satisfied} evidenced`,
    s.gaps > 0 ? `${s.gaps} gap${s.gaps === 1 ? "" : "s"}` : "no gaps",
    s.manual > 0 ? `${s.manual} need outside evidence` : undefined,
    s.unknown > 0 ? `${s.unknown} could not be checked` : undefined,
  ]
    .filter((m): m is string => m !== undefined)
    .join(" · ");

  const columns: LegacyColumnDef<ComplianceControl>[] = [
    {
      id: "status",
      meta: { label: "Status" },
      header: "Status",
      enableSorting: false,
      cell: ({ row }) => <LiveControlStatus control={row.original} />,
    },
    {
      id: "control",
      meta: { label: "Control" },
      header: "Control",
      enableSorting: false,
      cell: ({ row }) => {
        const c = row.original;
        return (
          <div className="min-w-0">
            <div className="text-sm leading-[21px] font-medium text-foreground">{c.title}</div>
            <div className="text-xs leading-[18px] text-muted-foreground">
              {c.ref} · {c.requirement}
            </div>
            {/* The control's note qualifies its evidence; it reads here, in
                the wide column, rather than stretching the Evidence cell. */}
            {c.note && c.findings.length > 0 ? (
              <div className="mt-0.5 text-xs leading-[18px] text-muted-foreground">
                {c.note}
              </div>
            ) : null}
          </div>
        );
      },
    },
    {
      id: "evidence",
      meta: { label: "Evidence" },
      header: "Evidence",
      enableSorting: false,
      cell: ({ row }) => {
        const key = `${fw.id}:${row.original.ref}`;
        return (
          <>
            <Evidence
              control={row.original}
              expanded={open === key}
              onToggle={() => toggle(key)}
              showNote={false}
            />
            <OutsideDocsLine frameworkId={fw.id} control={row.original} onOpen={setView} />
          </>
        );
      },
    },
    {
      id: "owner",
      meta: { label: "Owner" },
      header: () => (
        <InfoTooltip text="The member who answers for this control; owners and admins assign it.">
          <span tabIndex={0} className="rounded-sm focus-visible:outline-2 focus-visible:outline-ring">
            Owner
          </span>
        </InfoTooltip>
      ),
      enableSorting: false,
      cell: ({ row }) => <OwnerCell frameworkId={fw.id} control={row.original} />,
    },
    {
      id: "action",
      meta: { label: "Action" },
      header: () => <span className="sr-only">Action</span>,
      enableSorting: false,
      cell: ({ row }) => (
        <ControlAction
          frameworkId={fw.id}
          control={row.original}
          canEdit={canEdit}
          onView={setView}
        />
      ),
    },
  ];

  return (
    <section
      aria-label={fw.name}
      className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
    >
      <div className="flex flex-wrap items-center gap-4 border-b border-border px-4 py-3.5">
        <div className="min-w-0 flex-1">
          <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
            {fw.name}
          </h3>
          <p className="text-xs leading-[18px] text-muted-foreground">{meta}</p>
        </div>
        <ToggleGroup
          type="single"
          size="sm"
          value={segment}
          onValueChange={(v) => setSegment((v as Segment) || "all")}
          aria-label="Filter controls"
          className="gap-0.5 rounded-md border border-border bg-muted p-[3px]"
        >
          <ToggleGroupItem value="all" className={SEGMENT_ITEM}>
            All
          </ToggleGroupItem>
          <ToggleGroupItem value="gap" className={SEGMENT_ITEM}>
            Gaps
          </ToggleGroupItem>
          <ToggleGroupItem value="satisfied" className={SEGMENT_ITEM}>
            Evidenced
          </ToggleGroupItem>
        </ToggleGroup>
      </div>

      {s.gaps === 0 && s.manual === 0 && s.unknown === 0 ? (
        <div className="flex items-center gap-2.5 border-b border-border px-4 py-3 text-sm">
          <CircleCheck
            className="size-4 shrink-0 text-tone-success-dot"
            aria-hidden="true"
          />
          <span>Every control in {fw.name} is evidenced.</span>
        </div>
      ) : null}

      <DataTable
        // Every control is listed, as before the restyle: no paging. The
        // table sits flush inside this card, and the footer it would draw
        // with nothing in it is hidden.
        className={CONTROLS_TABLE}
        paginate={false}
        columns={columns}
        data={shown}
        getRowId={(c) => `${fw.id}:${c.ref}`}
        viewMenu={false}
        emptyTitle={
          segment === "gap"
            ? "No gaps in this framework."
            : segment === "satisfied"
              ? "No controls are evidenced yet."
              : "This framework has no controls."
        }
        emptyHint={
          segment === "gap"
            ? "Every control here is evidenced, outside this product's view, or unchecked."
            : undefined
        }
        renderRowCard={(c) => {
          const key = `${fw.id}:${c.ref}`;
          return (
            <ControlRowCard
              frameworkId={fw.id}
              control={c}
              canEdit={canEdit}
              onView={setView}
              expanded={open === key}
              onToggle={() => toggle(key)}
            />
          );
        }}
      />

      <Sheet open={view !== null} onOpenChange={(o) => o || setView(null)}>
        <SheetContent side="right" className="sm:max-w-[440px] p-0">
          {view ? (
            <>
              <SheetHeader className="border-b border-border">
                <SheetTitle>{view.title}</SheetTitle>
                <SheetDescription>
                  {view.ref} · {view.findings.length} check
                  {view.findings.length === 1 ? "" : "s"}
                </SheetDescription>
              </SheetHeader>
              <div className="flex flex-col gap-4 overflow-y-auto p-4">
                {view.findings.map((f) => (
                  <div
                    key={f.probe_id}
                    className="rounded-lg border border-border bg-background p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <StatusChip
                        tone={
                          f.status === "satisfied"
                            ? "success"
                            : f.status === "gap"
                              ? "danger"
                              : "neutral"
                        }
                        variant="tint"
                        dot={false}
                      >
                        {FINDING_WORD[f.status] ?? humanize(f.status)}
                      </StatusChip>
                      <span
                        className="text-[12.5px] font-medium text-foreground-secondary"
                        title={`Check ${f.probe_id}`}
                      >
                        {humanize(f.probe_id)}
                      </span>
                    </div>
                    <p className="mt-2 text-sm text-foreground">{sentence(f.summary)}</p>
                    {/* COMP-4: the check's id and recorded figures are for
                        whoever verifies the check, kept out of the sentence. */}
                    {f.detail ? (
                      <details className="mt-2 text-[12.5px] text-foreground-secondary">
                        <summary className="cursor-pointer select-none">Technical details</summary>
                        <p className="mt-1.5">
                          Check <span className="font-mono">{f.probe_id}</span>, as recorded:
                        </p>
                        <pre className="mt-1 overflow-x-auto rounded-md bg-muted p-2 font-mono text-[12px]">
                          {JSON.stringify(f.detail, null, 2)}
                        </pre>
                      </details>
                    ) : null}
                    <p className="mt-1.5 text-[12.5px] text-foreground-secondary">
                      measured {relativeTime(f.measured_at)}
                    </p>
                  </div>
                ))}
                {view.findings.length === 0 ? (
                  <p className="text-sm text-foreground-secondary">
                    {view.note || "This product cannot evidence this control."}
                  </p>
                ) : null}
                {view.status === "manual" ? (
                  <>
                    <OutsideDocsList frameworkId={fw.id} control={view} />
                    <p className="text-sm text-foreground-secondary">
                      Report packs list this control as not covered by the
                      product&rsquo;s own checks.{" "}
                      <Link
                        to="/report-packs"
                        className="font-medium text-link hover:underline"
                      >
                        Report packs →
                      </Link>
                    </p>
                  </>
                ) : null}
              </div>
            </>
          ) : null}
        </SheetContent>
      </Sheet>
    </section>
  );
}

/** A live control's status badge, the same in the table's Status column
 *  and on the phone card (COMP-1). */
function LiveControlStatus({ control: c }: { control: ComplianceControl }) {
  if (c.status === "satisfied") return <StatusChip tone="success">Evidenced</StatusChip>;
  if (c.status === "gap") return <StatusChip tone="danger">Gap</StatusChip>;
  if (c.status === "manual") return <StatusChip tone="neutral">Outside evidence</StatusChip>;
  return (
    <InfoTooltip
      text={c.findings[0]?.summary ?? c.note ?? "The check could not be run this time."}
    >
      <span
        tabIndex={0}
        className="inline-flex rounded-md focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
      >
        <StatusChip tone="warning" dot={false}>
          Can&rsquo;t check
        </StatusChip>
      </span>
    </InfoTooltip>
  );
}

/** The control row's action cell: the one thing that moves this control.
 *  Gap → Fix (or the honest "no in-console fix"); evidenced → View;
 *  outside evidence → record it in Report packs; unchecked → nothing. */
function ControlAction({
  frameworkId,
  control,
  canEdit,
  onView,
}: {
  frameworkId: string;
  control: ComplianceControl;
  canEdit: boolean;
  onView: (c: ComplianceControl) => void;
}) {
  const probe = gapProbe(control);
  const target = probe ? PROBE_FIX_MAP[probe] : undefined;
  if (control.status === "gap") {
    if (canEdit && target)
      return (
        <InfoTooltip text={`Opens ${target.label} where this gap is closed.`}>
          <Link
            to={target.to}
            className={buttonVariants({
              variant: "outline",
              intent: "neutral",
              size: "sm",
              className: ROW_BUTTON,
            })}
          >
            Fix
          </Link>
        </InfoTooltip>
      );
    return (
      <span className="text-[13px] leading-[18px] text-foreground-secondary">
        {/* A gap is a failed in-product check, never outside evidence. */}
        {!canEdit && target ? `An admin fixes this in ${target.label}` : "No in-console fix"}
      </span>
    );
  }
  if (control.status === "satisfied")
    return (
      <button
        type="button"
        className={buttonVariants({ variant: "ghost", size: "sm", className: ROW_GHOST })}
        onClick={() => onView(control)}
      >
        View
      </button>
    );
  // Outside evidence (gaps-p8, GB9): owners and admins upload; everyone
  // else, and a control that already has documents, can open the sheet
  // that lists them.
  if (control.status === "manual" && canEdit)
    return <UploadButton frameworkId={frameworkId} control={control} className={ROW_BUTTON} />;
  if (control.status === "manual")
    return (
      <InfoTooltip text="Lists the outside evidence on file for this control; the product does not check it.">
        <button
          type="button"
          className={buttonVariants({
            variant: "outline",
            intent: "neutral",
            size: "sm",
            className: ROW_BUTTON,
          })}
          onClick={() => onView(control)}
        >
          View
        </button>
      </InfoTooltip>
    );
  return null;
}

/** The phone card row: the status badge on its own line, then control, then
 *  evidence as the muted third line (the spec's build rule -- evidence is
 *  demoted, not dropped). */
function ControlRowCard({
  frameworkId,
  control: c,
  canEdit,
  onView,
  expanded,
  onToggle,
}: {
  frameworkId: string;
  control: ComplianceControl;
  canEdit: boolean;
  onView: (c: ComplianceControl) => void;
  expanded: boolean;
  onToggle: () => void;
}) {
  return (
    <div className="flex flex-col gap-1.5 py-1">
      {/* COMP-1: the status on its own line, as the table's Status column
          says it; the one View (or Fix, or Upload) is the action below. */}
      <div>
        <LiveControlStatus control={c} />
      </div>
      <div className="min-w-0 text-sm font-medium text-foreground">{c.title}</div>
      <div className="text-[12.5px] text-foreground-secondary">
        {c.ref} · {c.requirement}
      </div>
      <Evidence control={c} expanded={expanded} onToggle={onToggle} />
      <OutsideDocsLine frameworkId={frameworkId} control={c} onOpen={onView} />
      <ControlOwnerLine frameworkId={frameworkId} control={c} />
      <ControlAction frameworkId={frameworkId} control={c} canEdit={canEdit} onView={onView} />
    </div>
  );
}

/**
 * Evidence for one control: every check behind it, not just the first.
 *
 * Shown for passing controls as well as failing ones. Answering "why do you
 * believe this" only for the failures would make the green rows the ones
 * nobody could check, which is the wrong way round for a page an auditor
 * reads. The first finding's summary stays visible; the "N checks" toggle
 * lists each probe, its summary and when it was measured, and the control's
 * own note is always shown.
 */
function Evidence({
  control,
  expanded,
  onToggle,
  showNote = true,
}: {
  control: ComplianceControl;
  expanded: boolean;
  onToggle: () => void;
  /** False where the caller shows the control's note itself (the live
   *  table puts it under the control, in the wide column). */
  showNote?: boolean;
}) {
  if (control.findings.length === 0) {
    return (
      <div className="text-sm text-foreground-secondary">
        {control.note || "This product cannot evidence this control."}
      </div>
    );
  }
  const n = control.findings.length;
  return (
    <div className="flex min-w-0 flex-col gap-1 text-sm text-foreground-secondary">
      {/* Two lines at most in the row; the whole sentence is the title and
          is listed again, with every other check, under "N checks". */}
      {!expanded ? (
        <div className="line-clamp-2" title={sentence(control.findings[0]!.summary)}>
          {sentence(control.findings[0]!.summary)}
        </div>
      ) : null}
      {showNote && control.note ? <div>{control.note}</div> : null}
      <div>
        <button
          type="button"
          className="inline-flex items-center gap-1 rounded-sm text-[12.5px] font-medium text-link hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
          aria-expanded={expanded}
          onClick={onToggle}
        >
          {expanded ? "Hide" : `${n} check${n === 1 ? "" : "s"}`}
          <ChevronDown
            aria-hidden="true"
            className={"size-3.5 transition-transform " + (expanded ? "rotate-180" : "")}
          />
        </button>
      </div>
      {expanded ? (
        <ul className="flex flex-col gap-1.5">
          {control.findings.map((f) => (
            <li key={f.probe_id} className="border-l-2 border-border pl-2.5">
              <span className="font-medium text-foreground" title={`Check ${f.probe_id}`}>
                {humanize(f.probe_id)}
              </span>{" "}
              — {sentence(f.summary)}
              <div className="text-[12px] text-muted-foreground">
                measured {relativeTime(f.measured_at)}
              </div>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

/** COMP-5: the summary's categories are written to the person the data is
 *  about ("notes you wrote"), for the text file they are sent; an admin
 *  reads this table, so it says "this person". Unknown keys keep the
 *  server's label. */
const DSAR_ADMIN_LABEL: Record<string, string> = {
  mail_check_events: "Of which: email checks by the Outlook add-in",
  pseudonym_reveals: "Times an analyst was shown this person's name on a case while names were hidden",
  incident_notes: "Investigation notes this person wrote",
  approval_requests: "Exception requests this person made",
  exception_grants: "Exceptions granted to this person",
  false_positive_reports: "False-positive reports this person made, with their comments",
  tamper_reports: "Tamper-protection reports from devices this person used",
  audit_entries: "Actions this person took in the console (audit log)",
};

/** One check's result, in the page's words (COMP-4: not the raw
 *  lower-case status). */
const FINDING_WORD: Record<string, string> = {
  satisfied: "Evidenced",
  gap: "Gap",
  manual: "Outside evidence",
  unknown: "Can't check",
};

/** A control's status, in the words the page uses everywhere. */
function ControlStatusChip({ status }: { status: ControlStatus }) {
  if (status === "satisfied")
    return <StatusChip tone="success">Evidenced</StatusChip>;
  if (status === "gap") return <StatusChip tone="danger">Gap</StatusChip>;
  if (status === "manual")
    return <StatusChip tone="neutral">Not verifiable here</StatusChip>;
  return <StatusChip tone="warning">Could not check</StatusChip>;
}

/**
 * One framework's controls inside a stored snapshot: read-only, every
 * control with its status and its evidence, expandable per control. Its own
 * open state, so two copies of the same framework (live and archived) can be
 * on screen with different controls expanded in each.
 */
function SnapshotFramework({ fw }: { fw: ComplianceFramework }) {
  const [open, setOpen] = useState<string | null>(null);
  const s = fw.summary;
  return (
    <div className="rounded-lg border border-border bg-card">
      <div className="border-b border-border px-4 py-3">
        <div className="text-sm font-semibold text-foreground">{fw.name}</div>
        <div className="text-[13px] text-foreground-secondary">
          {fw.authority} · {s.satisfied} of {s.total} controls evidenced
          {s.manual > 0 ? ` · ${s.manual} not verifiable here` : ""}
          {s.gaps > 0 ? ` · ${s.gaps} gap${s.gaps === 1 ? "" : "s"}` : ""}
          {s.unknown > 0 ? ` · ${s.unknown} could not be checked` : ""}
        </div>
      </div>
      {fw.controls.length === 0 ? (
        <p className="px-4 py-3 text-[13px] text-foreground-secondary">
          This framework had no controls.
        </p>
      ) : (
        <div className="max-w-full overflow-x-auto">
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="bg-head">
                <th scope="col" className="h-[38px] px-3 text-left text-xs font-semibold text-foreground-secondary">
                  Reference
                </th>
                <th scope="col" className="h-[38px] px-3 text-left text-xs font-semibold text-foreground-secondary">
                  Control
                </th>
                <th scope="col" className="h-[38px] px-3 text-left text-xs font-semibold text-foreground-secondary">
                  Status
                </th>
                <th scope="col" className="h-[38px] px-3 text-left text-xs font-semibold text-foreground-secondary">
                  Evidence
                </th>
              </tr>
            </thead>
            <tbody>
              {fw.controls.map((c) => {
                const key = `${fw.id}:${c.ref}`;
                return (
                  <tr key={key} className="border-b border-border/60 align-top last:border-0">
                    <td className="px-3 py-2.5 font-mono text-[12.5px]">{c.ref}</td>
                    <td className="px-3 py-2.5">
                      <div className="font-medium text-foreground">{c.title}</div>
                      <div className="text-[12.5px] text-foreground-secondary">
                        {c.requirement}
                      </div>
                    </td>
                    <td className="px-3 py-2.5">
                      <ControlStatusChip status={c.status} />
                    </td>
                    <td className="px-3 py-2.5">
                      <Evidence
                        control={c}
                        expanded={open === key}
                        onToggle={() => setOpen(open === key ? null : key)}
                      />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/* --- What to fix ----------------------------------------------------------- */

/**
 * The remediation list, grouped by the thing that needs fixing.
 *
 * One weakness fails controls under several frameworks at once. Listing it
 * per control would read as several problems and hide that one afternoon's
 * work clears all of them -- so the row is the fix, and the controls are
 * what it buys.
 */
function Remediation({
  gaps,
  loading,
}: {
  gaps: ComplianceGap[];
  loading: boolean;
}) {
  if (loading && gaps.length === 0) return null;

  return (
    <section className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3.5">
        <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
          What to fix
        </h3>
        {gaps.length > 0 ? (
          <a
            className={buttonVariants({
              variant: "outline",
              intent: "export",
              size: "sm",
            })}
            href="/api/v1/compliance/gaps/export.csv"
          >
            <Download aria-hidden="true" />
            Export CSV
          </a>
        ) : null}
      </div>
      {gaps.length === 0 ? (
        <EmptyState
          title="Nothing is failing."
          hint="Controls marked “not verifiable here” still need evidence from outside this product."
        />
      ) : (
        // On a phone (below sm) each fix stacks into a block: severity,
        // finding, then the controls it unblocks at full width. As three
        // columns the control list (often 400+ characters) was squeezed to
        // about 100px and every row ran 700px tall. One DOM, restyled, so
        // nothing is duplicated and every column stays.
        <div className="max-w-full overflow-x-auto">
          <table className="w-full border-collapse text-sm max-sm:block">
            <thead className="max-sm:sr-only">
              <tr className="bg-head">
                <th
                  scope="col"
                  className="h-[42px] px-3 text-left text-xs font-semibold text-foreground-secondary"
                >
                  Severity
                </th>
                <th
                  scope="col"
                  className="h-[42px] px-3 text-left text-xs font-semibold text-foreground-secondary"
                >
                  Finding
                </th>
                <th
                  scope="col"
                  className="h-[42px] px-3 text-left text-xs font-semibold text-foreground-secondary"
                >
                  Unblocks
                </th>
              </tr>
            </thead>
            <tbody className="max-sm:block">
              {gaps.map((g) => (
                <tr
                  key={g.probe_id}
                  className="h-[54px] border-b border-border/60 last:border-0 max-sm:flex max-sm:h-auto max-sm:flex-col max-sm:items-start max-sm:gap-1.5 max-sm:py-3"
                >
                  <td className="px-3 align-middle max-sm:h-auto max-sm:border-0 max-sm:py-0">
                    <SeverityChip level={g.severity} />
                  </td>
                  <td className="min-w-[260px] px-3 py-2.5 align-middle max-sm:h-auto max-sm:min-w-0 max-sm:border-0 max-sm:py-0">
                    {sentence(g.summary)}
                    <div className="text-[12.5px] text-foreground-secondary">
                      Check: {humanize(g.probe_id).toLowerCase()}
                    </div>
                  </td>
                  <td className="min-w-[240px] px-3 py-2.5 align-middle max-sm:h-auto max-sm:min-w-0 max-sm:border-0 max-sm:py-0">
                    <span className="sm:hidden">Unblocks </span>
                    {g.controls.length} control
                    {g.controls.length === 1 ? "" : "s"}
                    <div className="text-[12.5px] text-foreground-secondary">
                      {g.controls
                        .map((c) => `${c.framework} ${c.ref}`)
                        .join(" · ")}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

/* --- Recorded history ------------------------------------------------------ */

/**
 * The point-in-time archive.
 *
 * The page above answers "how are we doing now". The question a regulator
 * actually asks is "how were you doing on 12 March", and that cannot be
 * recomputed: by April the events have rolled off and the devices have been
 * rebuilt. Each row is a stored evaluation, filed once a day and never
 * edited. Shown as a list rather than a chart on purpose: a line going up is
 * a picture somebody puts on a slide; a dated row with a count beside it is
 * a record somebody can be asked to produce.
 */
function History({
  rows,
  error,
  retrying = false,
  onRetry,
  onUnauthenticated,
}: {
  rows: ComplianceSnapshotRow[];
  /** A failed read with nothing to show: not "nothing recorded". */
  error?: string;
  retrying?: boolean;
  onRetry: () => void;
  onUnauthenticated: () => void;
}) {
  const [expanded, setExpanded] = useState<string | null>(null);

  return (
    <section className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
      <div className="border-b border-border px-4 py-3.5">
        <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
          Recorded history
        </h3>
        <p className="text-[13px] text-foreground-secondary">
          One evaluation stored per day, append-only. This is what answers
          "how were you doing on the 12th" — a question the live page
          cannot, because the evidence behind it has its own retention.
        </p>
      </div>
      {error ? (
        <ErrorState
          what="the recorded history"
          hint={error}
          retrying={retrying}
          onRetry={onRetry}
        />
      ) : rows.length === 0 ? (
        <EmptyState
          title="Nothing recorded yet."
          hint="One snapshot is filed automatically each day; “Take today's snapshot” in the Export menu files one now."
        />
      ) : (
        <div className="max-w-full overflow-x-auto">
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="bg-head">
                <th
                  scope="col"
                  className="h-[42px] px-3 text-left text-xs font-semibold text-foreground-secondary"
                >
                  Date
                </th>
                <th
                  scope="col"
                  className="h-[42px] px-3 text-right text-xs font-semibold text-foreground-secondary"
                >
                  Evidenced
                </th>
                <th
                  scope="col"
                  className="h-[42px] px-3 text-right text-xs font-semibold text-foreground-secondary"
                >
                  Gaps
                </th>
                <th
                  scope="col"
                  className="h-[42px] px-3 text-right text-xs font-semibold text-foreground-secondary"
                >
                  Not verifiable
                </th>
                <th
                  scope="col"
                  className="h-[42px] px-3 text-left text-xs font-semibold text-foreground-secondary"
                >
                  Recorded
                </th>
                <th
                  scope="col"
                  className="h-[42px] px-3 text-left text-xs font-semibold text-foreground-secondary"
                >
                  <span className="sr-only">Detail</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => {
                const date = s.taken_on.slice(0, 10);
                const open = expanded === date;
                return (
                  <HistoryRow
                    key={s.id}
                    row={s}
                    date={date}
                    open={open}
                    onToggle={() => setExpanded(open ? null : date)}
                    onUnauthenticated={onUnauthenticated}
                  />
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function HistoryRow({
  row: s,
  date,
  open,
  onToggle,
  onUnauthenticated,
}: {
  row: ComplianceSnapshotRow;
  date: string;
  open: boolean;
  onToggle: () => void;
  onUnauthenticated: () => void;
}) {
  return (
    <>
      <tr
        className={
          "border-b border-border/60 transition-colors last:border-0 " +
          (open
            ? "bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))] shadow-[inset_3px_0_0_0_var(--primary)]"
            : "hover:bg-muted/40")
        }
      >
        <td className="px-3 py-2.5 font-medium tabular-nums">{date}</td>
        <td className="px-3 py-2.5 text-right tabular-nums">
          {s.controls_satisfied} / {s.controls_total}
        </td>
        <td className="px-3 py-2.5 text-right tabular-nums">
          {s.controls_gaps}
        </td>
        <td className="px-3 py-2.5 text-right tabular-nums">
          {s.controls_manual}
        </td>
        <td className="px-3 py-2.5 text-foreground-secondary">
          {s.created_by ? "by hand" : "scheduled"}
        </td>
        <td className="px-3 py-2.5">
          <button
            type="button"
            className={buttonVariants({
              variant: "outline",
              intent: "neutral",
              size: "sm",
            })}
            aria-expanded={open}
            aria-controls={`snapshot-${date}`}
            onClick={onToggle}
          >
            {open ? "Hide" : "View"}
          </button>
        </td>
      </tr>
      {open ? (
        <tr id={`snapshot-${date}`}>
          <td
            colSpan={6}
            className="bg-[color-mix(in_srgb,var(--primary)_4%,var(--card))] px-5 py-3 shadow-[inset_3px_0_0_0_var(--primary)]"
          >
            <SnapshotDetail date={date} onUnauthenticated={onUnauthenticated} />
          </td>
        </tr>
      ) : null}
    </>
  );
}

/**
 * What this date's evaluation actually found, loaded only when the row is
 * opened -- fetching all ninety days' full documents up front for a list
 * that only ever shows their aggregate counts would be ninety framework
 * evaluations nobody asked to see yet.
 */
function SnapshotDetail({
  date,
  onUnauthenticated,
}: {
  date: string;
  onUnauthenticated: () => void;
}) {
  const detail = useAsync(() => api.complianceSnapshot(date), [date], {
    onUnauthenticated,
  });

  if (detail.loading && !detail.data)
    return (
      <div className="py-2 text-[13px] text-foreground-secondary">Loading…</div>
    );
  if (detail.error)
    return (
      <ErrorState
        what="this snapshot"
        hint={detail.error}
        onRetry={detail.reload}
      />
    );

  const frameworks = detail.data?.document.frameworks ?? [];
  return (
    <div className="flex flex-col gap-3">
      {frameworks.map((fw) => (
        <SnapshotFramework key={fw.id} fw={fw} />
      ))}
    </div>
  );
}

/* --- Retention ------------------------------------------------------------- */

/**
 * How long this product keeps the tenant's data, and the controls for
 * changing it.
 *
 * On the compliance page rather than a settings page, because "what does
 * your vendor hold and for how long" is a question an auditor asks in the
 * same sitting as the rest of this. It is also the one page where a reader
 * is primed to notice what is missing, which is why the classes the sweep
 * does *not* touch are listed beside the ones it does rather than left to a
 * doc.
 */
function Retention({
  data,
  canEdit,
  onSaved,
}: {
  data: RetentionResponse | undefined;
  canEdit: boolean;
  onSaved: () => void;
}) {
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<string | undefined>();
  // RET-1: the shortening confirm is open.
  const [confirming, setConfirming] = useState(false);
  // Whether this tenant makes a retention change wait for a second person
  // (Governance > Change approvals). When it does the server wants a reason
  // with the change and queues it instead of applying it, so the form asks
  // for one and says "sent for approval" rather than "saved". Asked only for
  // someone who can edit; a failure leaves the form as it always was.
  const [reason, setReason] = useState("");
  const gate = useAsync(
    () => (canEdit ? api.changeSettings() : Promise.resolve(undefined)),
    [canEdit],
    {},
  );
  const gated = gate.data?.settings["retention.change"] === "two_person";

  // Reset the form whenever the server's answer changes, so a save that the
  // server adjusted -- the evidence window clamped to a shortened event
  // window -- shows what was actually stored rather than what was typed.
  useEffect(() => {
    if (!data) return;
    setDraft({
      event_days: String(data.retention.event_days),
      evidence_days: String(data.retention.evidence_days),
      incident_days: String(data.retention.incident_days),
    });
  }, [data]);

  if (!data) return null;

  const fields = [
    {
      key: "event_days" as const,
      label: "Raw events",
      min: data.limits.min_event_days,
      note: "every observation the agents report",
    },
    {
      key: "evidence_days" as const,
      label: "Match evidence",
      min: data.limits.min_evidence_days,
      note: "the redacted matched text — the most sensitive thing held, and deleted first",
    },
    {
      key: "incident_days" as const,
      label: "Incidents",
      min: data.limits.min_incident_days,
      note: "the investigation record and its notes",
    },
  ];

  const changed = fields.filter(
    (f) => draft[f.key] !== String(data.retention[f.key]),
  );

  // Only what changed. Sending all three would overwrite a window
  // somebody else altered between this page loading and this click.
  const changeBody: Partial<RetentionWindows> = {};
  for (const f of changed) changeBody[f.key] = Number(draft[f.key]);
  const labels: Partial<Record<keyof RetentionWindows, string>> = {};
  for (const f of fields) labels[f.key] = f.label;

  // Sends the change; throws the server's message so the shortening
  // confirm (RET-1) can show it in view.
  const persist = async (why: string) => {
    const body: Partial<RetentionWindows> & { reason?: string } = { ...changeBody };
    if (why) body.reason = why;
    const result = await api.setRetention(body);
    if (isPendingChange(result)) {
      // Nothing was applied: the windows on screen go back to what is
      // stored, and the request waits on the Change approvals page.
      setNote(
        "Sent for approval. Nothing has changed yet: a second person has to approve it under Governance › Change approvals within 24 hours.",
      );
      setReason("");
      onSaved();
      return;
    }
    setNote(
      result.clamped
        ? `Saved. Match evidence was shortened to ${result.retention.evidence_days} days: it is stored on the event row, so it cannot outlive it.`
        : "Saved. The next sweep applies it.",
    );
    onSaved();
  };

  const save = async () => {
    setNote(undefined);
    // RET-1: a shorter window (a typo like 400 → 40 included) deletes data
    // at the next sweep, so it is confirmed first. Lengthening is not.
    if (isShortening(data.retention, changeBody)) {
      setConfirming(true);
      return;
    }
    setSaving(true);
    try {
      await persist(gated ? reason.trim() : "");
    } catch (err) {
      setNote(err instanceof Error ? err.message : "Could not save");
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
      <div className="border-b border-border px-5 py-3.5">
        <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
          Retention
        </h3>
        <p className="text-[13px] text-foreground-secondary">
          {data.retention.is_default
            ? "These are the shipped defaults; nothing has been configured for this tenant."
            : `Configured ${data.retention.updated_at ? relativeTime(data.retention.updated_at) : "for this tenant"}` +
              `${data.retention.updated_by_email ? ` by ${data.retention.updated_by_email}` : ""}.`}{" "}
          Deletion runs every six hours, in batches, and each pass that
          deletes anything is written to the audit log. Every kind of data
          and its plan limit:{" "}
          <Link
            to="/settings/retention"
            className="font-medium text-foreground hover:underline"
          >
            Settings › Data retention
          </Link>
          .
        </p>
      </div>
      <div className="flex flex-col gap-4 p-5">
        {capNote(data) ? (
          <Notice tone="warning">{capNote(data)}</Notice>
        ) : null}

        <div className="max-w-full overflow-x-auto">
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="bg-head">
                <th
                  scope="col"
                  className="h-[42px] px-3 text-left text-xs font-semibold text-foreground-secondary"
                >
                  Class
                </th>
                <th
                  scope="col"
                  className="h-[42px] px-3 text-left text-xs font-semibold text-foreground-secondary"
                >
                  Kept for
                </th>
                <th
                  scope="col"
                  className="h-[42px] px-3 text-left text-xs font-semibold text-foreground-secondary"
                >
                  What it covers
                </th>
              </tr>
            </thead>
            <tbody>
              {fields.map((f) => (
                <tr
                  key={f.key}
                  className="h-[54px] border-b border-border/60 last:border-0"
                >
                  <td className="px-3 align-middle">{f.label}</td>
                  <td className="px-3 align-middle">
                    {canEdit ? (
                      <div className="flex items-center gap-2">
                        <Input
                          type="number"
                          min={f.min}
                          max={data.limits.max_days}
                          value={draft[f.key] ?? ""}
                          onChange={(e) =>
                            setDraft({ ...draft, [f.key]: e.target.value })
                          }
                          className="w-24"
                          aria-label={`${f.label} retention in days`}
                        />
                        <span className="text-[13px] text-foreground-secondary">
                          days · no less than {f.min}
                        </span>
                      </div>
                    ) : (
                      <span className="tabular-nums">
                        {data.retention[f.key]} days
                      </span>
                    )}
                  </td>
                  <td className="px-3 align-middle text-foreground-secondary">
                    {f.note}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {canEdit && gated ? (
          <div>
            <label
              htmlFor="retention-reason"
              className="mb-1.5 block text-[13px] font-medium text-foreground"
            >
              Reason for the change (a second person approves it)
            </label>
            <Input
              id="retention-reason"
              value={reason}
              maxLength={500}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Why these windows are changing"
            />
            {changed.length > 0 && gatedReasonProblem(reason) ? (
              <p className="mt-1 text-[12.5px] text-foreground-secondary">
                {gatedReasonProblem(reason)}
              </p>
            ) : null}
          </div>
        ) : null}

        {canEdit ? (
          <div className="flex flex-wrap items-center gap-3">
            <Button
              variant="outline"
              intent="neutral"
              size="sm"
              onClick={save}
              disabled={
                saving ||
                changed.length === 0 ||
                (gated && gatedReasonProblem(reason) !== undefined)
              }
            >
              {saving ? "Saving…" : gated ? "Send for approval" : "Save"}
            </Button>
            <span className="text-[13px] text-foreground-secondary">
              Shortening a window deletes data on the next sweep and cannot be
              undone, so you confirm it first, with a reason.
            </span>
          </div>
        ) : null}

        {note ? (
          <Notice
            tone={
              // A held change is a warning, never a success check (D5).
              /^Sent for approval/.test(note)
                ? "warning"
                : /^Saved/.test(note)
                  ? "success"
                  : undefined
            }
          >
            {note}
          </Notice>
        ) : null}

        <RetentionShrinkConfirm
          open={confirming}
          change={changeBody}
          labels={labels}
          gated={gated}
          initialReason={reason}
          onCancel={() => setConfirming(false)}
          onConfirm={async (why) => {
            await persist(why);
            setConfirming(false);
          }}
        />

        <p className="text-[13px] text-foreground-secondary">
          <strong className="font-medium text-foreground">
            Not covered by this sweep.
          </strong>{" "}
          {data.not_swept.map((n) => `${n.class} — ${n.reason}`).join("; ")}.
        </p>
      </div>
    </section>
  );
}

/* --- Data subject requests ------------------------------------------------- */

const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

const minutesToClock = (minutes: number) =>
  `${String(Math.floor(minutes / 60)).padStart(2, "0")}:${String(minutes % 60).padStart(2, "0")}`;

const clockToMinutes = (clock: string) => {
  const parts = clock.split(":").map(Number);
  return (parts[0] ?? 0) * 60 + (parts[1] ?? 0);
};

/**
 * A data-subject access request: find and download everything this
 * tenant's database holds about one person, by email, and -- the harder
 * half -- erase it. Admin-only on the server for both actions, so this
 * card only renders for someone who can edit in the first place rather than
 * showing a form that would just 403.
 */
export function DataSubjectRequests({
  layout = "section",
  onLogged,
}: {
  /** "card": Data retention's right-column card (retention.html
   *  "Requests about a person's data"), the same function. */
  layout?: "section" | "card";
  /** After a search or an erasure the server logged, so a request list
   *  beside the card re-reads at once. */
  onLogged?: () => void;
} = {}) {
  const card = layout === "card";
  const [identifier, setIdentifier] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<SubjectExport | undefined>();

  // Erasure is irreversible, so it gets its own stage rather than firing on
  // one click: "eraseConfirming" reveals a warning naming exactly what will
  // be redacted and requires retyping the identifier before "Erase" itself
  // is even clickable -- the same weight GitHub's own "type the repo name"
  // pattern gives a delete, which nothing else in this console currently
  // asks for because nothing else here is this hard to take back.
  const [eraseConfirming, setEraseConfirming] = useState(false);
  const [eraseConfirmText, setEraseConfirmText] = useState("");
  const [erasing, setErasing] = useState(false);
  const [eraseError, setEraseError] = useState<string | undefined>();
  const [erasure, setErasure] = useState<SubjectErasure | undefined>();

  // Checked here before anything is sent: a search is itself an audited
  // act, and one for "not-an-email" only records a mistake. The server's own
  // refusal still shows as before for anything this lets through.
  const [invalid, setInvalid] = useState(false);
  const search = async () => {
    const trimmed = identifier.trim();
    if (!trimmed) return;
    if (!looksLikeEmail(trimmed)) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    setLoading(true);
    setError(undefined);
    setResult(undefined);
    setErasure(undefined);
    setEraseConfirming(false);
    setEraseConfirmText("");
    try {
      setResult(await api.dsarExport(trimmed));
      onLogged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not search");
    } finally {
      setLoading(false);
    }
  };

  const download = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `dsar-${result.identifier}-${result.generated_at.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const confirmErase = async () => {
    if (!result || eraseConfirmText.trim() !== result.identifier) return;
    setErasing(true);
    setEraseError(undefined);
    try {
      const erased = await api.dsarErase(result.identifier);
      setErasure(erased);
      setEraseConfirming(false);
      setEraseConfirmText("");
      // The identifying link is now gone -- re-running the search shows
      // that directly, the same "prove it, don't just claim it" reasoning
      // the operation-selector's own live verification used.
      setResult(await api.dsarExport(result.identifier));
      onLogged?.();
    } catch (err) {
      setEraseError(err instanceof Error ? err.message : "Could not erase");
    } finally {
      setErasing(false);
    }
  };

  const downloadSummary = () => {
    if (!result?.summary) return;
    saveText(
      `dsar-${result.identifier}-${result.generated_at.slice(0, 10)}-summary.txt`,
      result.summary.text,
    );
  };

  // A server that reports its own per-category summary is the authority on
  // what it searched; an older one gets the five categories it always had.
  const counts: [string, number, boolean][] = result
    ? result.summary
      ? result.summary.categories.map(
          (c) =>
            [DSAR_ADMIN_LABEL[c.key] ?? c.label.trim(), c.count, c.truncated] as [
              string,
              number,
              boolean,
            ],
        )
      : [
          ["Events", result.events.length, false],
          ["Incidents", result.incidents.length, false],
          ["Incident notes", result.incident_notes.length, false],
          ["Approval requests", result.approval_requests.length, false],
          ["Audit entries", result.audit_entries.length, false],
        ]
    : [];
  const nothingLeftToErase = result
    ? result.events.length === 0 &&
      result.incidents.length === 0 &&
      result.incident_notes.length === 0 &&
      result.approval_requests.length === 0 &&
      (result.exception_grants?.length ?? 0) === 0 &&
      (result.false_positive_reports?.length ?? 0) === 0 &&
      (result.adaptive_escalations?.length ?? 0) === 0
    : false;

  return (
    <section
      aria-labelledby={card ? "dsar-card-title" : undefined}
      className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
    >
      {card ? (
        <div className="flex items-center gap-3 px-5 pt-5">
          <IconTile tone="sky">
            <UserSearch aria-hidden="true" />
          </IconTile>
          <div className="min-w-0">
            <h3
              id="dsar-card-title"
              className="text-[15px] font-semibold tracking-tight text-foreground"
            >
              Requests about a person&rsquo;s data
            </h3>
            <p className="text-[13px] text-foreground-secondary">
              Export or erase what DSS ONE holds about one person (DPDP Act).
              Every search and erasure is recorded in the audit log.
            </p>
          </div>
        </div>
      ) : (
        <div className="border-b border-border px-5 py-3.5">
          <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
            Data subject requests
          </h3>
          <p className="text-[13px] text-foreground-secondary">
            Find everything this tenant's database holds about one person, by
            email — for an access, portability, or erasure request. Every
            search and every erasure is itself recorded in the audit log.
          </p>
        </div>
      )}
      <div className="flex flex-col gap-4 p-5">
        {card ? (
          <label
            htmlFor="dsar-person"
            className="-mb-2.5 block text-[12.5px] text-foreground-secondary"
          >
            Person
          </label>
        ) : null}
        <div className="flex flex-wrap items-center gap-2">
          <Input
            type="email"
            placeholder="employee@bank.example"
            value={identifier}
            onChange={(e) => {
              setIdentifier(e.target.value);
              setInvalid(false);
            }}
            onKeyDown={(e) => e.key === "Enter" && search()}
            id={card ? "dsar-person" : undefined}
            className={card ? "min-w-0 flex-1 basis-56" : "w-72"}
            aria-label="Email address to search for"
            aria-invalid={invalid || undefined}
            aria-describedby={invalid ? "dsar-email-problem" : undefined}
          />
          <Button
            variant="outline"
            size="sm"
            onClick={search}
            disabled={loading || !identifier.trim()}
          >
            {loading ? "Searching…" : "Search"}
          </Button>
        </div>
        {invalid ? (
          <p id="dsar-email-problem" role="alert" className="-mt-2 text-[13px] text-destructive-text">
            Enter an email address, such as name@company.com.
          </p>
        ) : null}

        {error ? <Notice>{error}</Notice> : null}

        {erasure?.erased.withheld ? (
          <Notice tone="warning">
            {LEGAL_HOLD_ERASURE_KEPT}{" "}
            {erasureKeptSummary(erasure.erased.withheld)} The request is
            recorded beside the audit log.
          </Notice>
        ) : erasure ? (
          <Notice tone="success">
            Erased {erasure.identifier}: {countOf(erasure.erased.events, "event")},{" "}
            {countOf(erasure.erased.incidents, "incident")},{" "}
            {countOf(erasure.erased.incident_notes, "note")},{" "}
            {countOf(erasure.erased.approval_requests, "approval request")}
            {erasure.erased.exception_grants !== undefined
              ? `, ${countOf(erasure.erased.exception_grants, "exception grant")}`
              : ""}
            {erasure.erased.false_positive_reports !== undefined
              ? `, ${countOf(erasure.erased.false_positive_reports, "false-positive comment")}`
              : ""}
            {erasure.erased.adaptive_escalations !== undefined
              ? `, ${countOf(erasure.erased.adaptive_escalations, "stricter-on-repeat block")}`
              : ""}
            {erasure.erased.tamper_reports !== undefined
              ? `, ${countOf(erasure.erased.tamper_reports, "tamper report")}`
              : ""}
            . The audit log is not rewritten: the erasure is recorded beside
            it, so its hash chain still verifies.
          </Notice>
        ) : null}

        {result ? (
          <>
            <p className="text-[13px] text-foreground-secondary">
              {sentence(`This search ${result.coverage_note}`)}
            </p>
            {result.truncated && result.truncated.length > 0 ? (
              <Notice>
                This export may be incomplete: {result.truncated.join(", ")}{" "}
                hit the page cap and were cut off.
              </Notice>
            ) : null}

            <div className="max-w-full overflow-x-auto">
              <table className="w-full border-collapse text-sm">
                <tbody>
                  <tr className="border-b border-border/60">
                    <td className="px-3 py-2.5 text-foreground-secondary">
                      Console account
                    </td>
                    <td className="px-3 py-2.5">
                      {result.account
                        ? `${result.account.email} (${result.account.role}${result.account.disabled ? ", disabled" : ""})`
                        : "none — not a console user"}
                    </td>
                  </tr>
                  {counts.map(([label, n, cut]) => (
                    <tr
                      key={label}
                      className="border-b border-border/60 last:border-0"
                    >
                      <td className="px-3 py-2 text-foreground-secondary">
                        {label}
                      </td>
                      <td className="px-3 py-2 tabular-nums">
                        {n}
                        {cut ? " (cut off at the page cap)" : ""}
                      </td>
                    </tr>
                  ))}
                  {result.erasures && result.erasures.length > 0 ? (
                    <tr>
                      <td className="px-3 py-2 text-foreground-secondary">
                        Earlier erasures
                      </td>
                      <td className="px-3 py-2">
                        {result.erasures
                          .map((e) =>
                            e.withheld
                              ? `${relativeTime(e.erased_at)} (${erasureKeptSummary(e.withheld)})`
                              : relativeTime(e.erased_at),
                          )
                          .join(", ")}
                      </td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={download}
                title="Downloads everything found about this person as a JSON file; the person is not sent anything"
              >
                {card ? "Export their data (JSON)" : "Download JSON"}
              </Button>
              {result.summary ? (
                <Button variant="outline" size="sm" onClick={downloadSummary}>
                  Download summary
                </Button>
              ) : null}
              {!eraseConfirming ? (
                <Button
                  variant="destructive-outline"
                  size="sm"
                  onClick={() => setEraseConfirming(true)}
                  disabled={nothingLeftToErase}
                  title={
                    nothingLeftToErase
                      ? "Nothing found to erase"
                      : "Redact this person's identifier out of events, incidents, incident notes, and approval requests"
                  }
                >
                  {card ? "Erase their data…" : <>Erase this person&rsquo;s data…</>}
                </Button>
              ) : null}
            </div>

            {eraseConfirming ? (
              <div className="rounded-lg border border-tone-danger-dot/40 bg-tone-danger-bg p-4">
                <Notice tone="error">
                  This redacts <strong>{result.identifier}</strong> out of{" "}
                  {result.events.length} event(s), {result.incidents.length}{" "}
                  incident(s), {result.incident_notes.length} incident
                  note(s), and {result.approval_requests.length} approval
                  request(s) in this tenant. It cannot be undone. The audit
                  log itself is never touched — see the coverage note above.{" "}
                  {LEGAL_HOLD_ERASURE}
                </Notice>
                <div className="mt-2">
                  <label
                    htmlFor="erase-confirm"
                    className="mb-1.5 block text-[13px] font-medium text-foreground"
                  >
                    Type <strong>{result.identifier}</strong> to confirm
                  </label>
                  <Input
                    id="erase-confirm"
                    value={eraseConfirmText}
                    onChange={(e) => setEraseConfirmText(e.target.value)}
                    autoComplete="off"
                    placeholder={result.identifier}
                  />
                </div>
                {eraseError ? <Notice>{eraseError}</Notice> : null}
                <div className="mt-3 flex flex-wrap gap-2">
                  <Button
                    variant="destructive"
                    size="sm"
                    onClick={confirmErase}
                    disabled={
                      erasing || eraseConfirmText.trim() !== result.identifier
                    }
                  >
                    {erasing ? "Erasing…" : "Erase, permanently"}
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setEraseConfirming(false);
                      setEraseConfirmText("");
                      setEraseError(undefined);
                    }}
                    disabled={erasing}
                  >
                    Cancel
                  </Button>
                </div>
              </div>
            ) : null}
          </>
        ) : null}
      </div>
    </section>
  );
}

/* --- Working hours --------------------------------------------------------- */

/**
 * What the risk scorer's off-hours factor is evaluated against
 * (`internal/server/risk/score.go`'s `Input.OffHours`, computed from this in
 * `internal/server/ingest/hours.go`). A restricted file going to a USB stick
 * at 03:00 on a Sunday is not the same event as the identical copy at 11:00
 * on a Tuesday, and this is the one place a tenant tells the scorer which is
 * which.
 */
function WorkingHoursCard({
  data,
  canEdit,
  onSaved,
}: {
  data: WorkingHoursSettings | undefined;
  canEdit: boolean;
  onSaved: () => void;
}) {
  const [draft, setDraft] = useState<{
    start: string;
    end: string;
    days: number;
    timezone: string;
  } | null>(null);
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<string | undefined>();

  // Reset the form whenever the server's answer changes, the same reason
  // Retention's form does: show what is actually stored, not what was typed.
  useEffect(() => {
    if (!data) return;
    setDraft({
      start: minutesToClock(data.start_minute),
      end: minutesToClock(data.end_minute),
      days: data.days,
      timezone: data.timezone,
    });
  }, [data]);

  if (!data || !draft) return null;

  const changed =
    draft.start !== minutesToClock(data.start_minute) ||
    draft.end !== minutesToClock(data.end_minute) ||
    draft.days !== data.days ||
    draft.timezone !== data.timezone;

  const toggleDay = (bit: number) => {
    setDraft({ ...draft, days: draft.days ^ (1 << bit) });
  };

  const save = async () => {
    setSaving(true);
    setNote(undefined);
    try {
      await api.setWorkingHours({
        start_minute: clockToMinutes(draft.start),
        end_minute: clockToMinutes(draft.end),
        days: draft.days,
        timezone: draft.timezone,
      });
      setNote("Saved. Every event scored from now on uses this working week.");
      onSaved();
    } catch (err) {
      setNote(err instanceof Error ? err.message : "Could not save");
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
      <div className="border-b border-border px-5 py-3.5">
        <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
          Working hours
        </h3>
        <p className="text-[13px] text-foreground-secondary">
          Risk scoring weighs a restricted action outside this window more
          heavily than the same action during it — a copy to a USB stick at
          03:00 on a Sunday is not the same event as the identical one at
          11:00 on a Tuesday. Every tenant starts on the shipped default
          (09:00–19:00, Monday–Friday, India time) until this is changed.
        </p>
      </div>
      <div className="flex flex-col gap-4 p-5">
        {canEdit ? (
          <>
            <div className="flex flex-wrap items-end gap-4">
              <div>
                <label
                  htmlFor="wh-start"
                  className="mb-1.5 block text-[13px] font-medium text-foreground"
                >
                  Start
                </label>
                <Input
                  id="wh-start"
                  type="time"
                  value={draft.start}
                  onChange={(e) => setDraft({ ...draft, start: e.target.value })}
                />
              </div>
              <div>
                <label
                  htmlFor="wh-end"
                  className="mb-1.5 block text-[13px] font-medium text-foreground"
                >
                  End
                </label>
                <Input
                  id="wh-end"
                  type="time"
                  value={draft.end}
                  onChange={(e) => setDraft({ ...draft, end: e.target.value })}
                />
              </div>
              <div>
                <label
                  htmlFor="wh-tz"
                  className="mb-1.5 block text-[13px] font-medium text-foreground"
                >
                  Timezone
                </label>
                <Input
                  id="wh-tz"
                  placeholder="Asia/Kolkata"
                  value={draft.timezone}
                  onChange={(e) =>
                    setDraft({ ...draft, timezone: e.target.value })
                  }
                  className="w-40"
                />
              </div>
            </div>

            <div className="flex flex-wrap gap-3">
              {WEEKDAYS.map((label, bit) => {
                const on = (draft.days & (1 << bit)) !== 0;
                return (
                  <label
                    key={label}
                    className="flex cursor-default items-center gap-1.5 text-[13px] text-foreground select-none"
                  >
                    <input
                      type="checkbox"
                      checked={on}
                      onChange={() => toggleDay(bit)}
                    />
                    {label}
                  </label>
                );
              })}
            </div>

            <div>
              <Button
                variant="outline"
                intent="neutral"
                size="sm"
                onClick={save}
                // A week with no day ticked is refused by the server: it
                // would score every event as off-hours.
                disabled={saving || !changed || draft.days === 0}
                title={
                  draft.days === 0
                    ? "Choose at least one working day"
                    : undefined
                }
              >
                {saving ? "Saving…" : "Save"}
              </Button>
            </div>
          </>
        ) : (
          <p className="text-[13px] text-foreground-secondary">
            {minutesToClock(data.start_minute)}–
            {minutesToClock(data.end_minute)},{" "}
            {WEEKDAYS.filter((_, bit) => data.days & (1 << bit)).join("/")},{" "}
            {data.timezone}. Changing this requires an admin role.
          </p>
        )}

        {note ? (
          <Notice
            tone={/^(Saved|Sent for approval)/.test(note) ? "success" : undefined}
          >
            {note}
          </Notice>
        ) : null}
      </div>
    </section>
  );
}

/* --- Privileged users ------------------------------------------------------ */

/**
 * What the risk scorer's privileged-actor factor is evaluated against
 * (`internal/server/risk/score.go`'s `Input.PrivilegedUser`, matched in
 * `internal/server/ingest/privileged.go`). A factor declared since the
 * scorer was written and never reachable before this shipped, because
 * nothing told the server which actor held elevated rights for a given
 * tenant.
 */
function PrivilegedUsersCard({
  data,
  canEdit,
  onSaved,
}: {
  data: PrivilegedUsersSettings | undefined;
  canEdit: boolean;
  onSaved: () => void;
}) {
  const [draft, setDraft] = useState<string[] | null>(null);
  const [entry, setEntry] = useState("");
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<string | undefined>();

  // Reset the form whenever the server's answer changes, the same reason
  // WorkingHoursCard's form does: show what is actually stored, not what was
  // typed.
  useEffect(() => {
    if (!data) return;
    setDraft(data.identifiers);
  }, [data]);

  if (!data || !draft) return null;

  const changed =
    draft.length !== data.identifiers.length ||
    draft.some((id, i) => id !== data.identifiers[i]);

  const addEntry = () => {
    const id = entry.trim();
    if (
      !id ||
      draft.some((existing) => existing.toLowerCase() === id.toLowerCase())
    ) {
      setEntry("");
      return;
    }
    setDraft([...draft, id]);
    setEntry("");
  };

  const removeEntry = (id: string) => {
    setDraft(draft.filter((existing) => existing !== id));
  };

  const save = async () => {
    setSaving(true);
    setNote(undefined);
    try {
      await api.setPrivilegedUsers(draft);
      setNote("Saved. Every event scored from now on checks this list.");
      onSaved();
    } catch (err) {
      setNote(err instanceof Error ? err.message : "Could not save");
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
      <div className="border-b border-border px-5 py-3.5">
        <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
          Privileged users
        </h3>
        <p className="text-[13px] text-foreground-secondary">
          Risk scoring adds points when the actor on an event matches one of
          these identifiers — an executive, an administrator, anyone whose
          ordinary access already carries more risk if misused. Enter the
          exact form an endpoint reports (check an event&rsquo;s actor on the{" "}
          <Link to="/events" className="font-medium text-foreground hover:underline">
            Events
          </Link>{" "}
          page) — an email address, an OS username, and a domain-qualified
          name count as different identifiers, not variations of one.
        </p>
      </div>
      <div className="flex flex-col gap-4 p-5">
        {canEdit ? (
          <>
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-60 flex-1">
                <label
                  htmlFor="pu-entry"
                  className="mb-1.5 block text-[13px] font-medium text-foreground"
                >
                  Add an identifier
                </label>
                <Input
                  id="pu-entry"
                  placeholder="jane.doe@bank.example"
                  value={entry}
                  onChange={(e) => setEntry(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      addEntry();
                    }
                  }}
                />
              </div>
              <Button
                variant="outline"
                size="sm"
                onClick={addEntry}
                disabled={!entry.trim()}
              >
                Add
              </Button>
            </div>

            {draft.length > 0 ? (
              <ul className="flex flex-wrap gap-2">
                {draft.map((id) => (
                  <li
                    key={id}
                    className="flex items-center gap-1.5 rounded-md border border-border bg-background px-2.5 py-1 text-[13px]"
                  >
                    {id}
                    <button
                      type="button"
                      aria-label={`Remove ${id}`}
                      onClick={() => removeEntry(id)}
                      className="text-foreground-secondary hover:text-foreground"
                    >
                      ×
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-[13px] text-foreground-secondary">
                No privileged users configured. Every event scores as an
                ordinary actor.
              </p>
            )}

            <div>
              <Button
                variant="outline"
                intent="neutral"
                size="sm"
                onClick={save}
                disabled={saving || !changed}
              >
                {saving ? "Saving…" : "Save"}
              </Button>
            </div>
          </>
        ) : (
          <p className="text-[13px] text-foreground-secondary">
            {data.identifiers.length === 0
              ? "No privileged users configured."
              : `${data.identifiers.length} identifier${data.identifiers.length === 1 ? "" : "s"} configured.`}{" "}
            Changing this requires an admin role.
          </p>
        )}

        {note ? (
          <Notice
            tone={/^(Saved|Sent for approval)/.test(note) ? "success" : undefined}
          >
            {note}
          </Notice>
        ) : null}
      </div>
    </section>
  );
}

/* --- capNote --------------------------------------------------------------- */

/**
 * Said when an events, evidence or log-lake window is set longer than the
 * plan keeps: the sweep deletes those at the plan's cap, so the longer
 * number is a setting that takes no effect. Incident history is never cut by
 * a plan, so its window is not part of the comparison.
 */
export function capNote(data: {
  retention: {
    event_days: number;
    evidence_days: number;
    lake_days?: number;
  };
  plan_cap_days?: number;
}): string | undefined {
  const cap = data.plan_cap_days ?? 0;
  if (cap <= 0) return undefined;
  const r = data.retention;
  if (Math.max(r.event_days, r.evidence_days, r.lake_days ?? 0) <= cap)
    return undefined;
  return `Your plan keeps events and evidence for at most ${cap} days. Longer windows for those take no effect: anything older is deleted at ${cap} days. Incident history is kept for its own window.`;
}
