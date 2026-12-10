import {
  createContext,
  useContext,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  ArrowDown,
  ArrowUp,
  CalendarClock,
  CalendarPlus,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  CircleAlert,
  CircleCheck,
  Download,
  FileText,
  Files,
  FileSpreadsheet,
  History,
  Info,
  Link2,
  Pencil,
  Play,
  Send,
  X,
} from "lucide-react";
import { motion } from "motion/react";
import {
  api,
  type ComplianceFramework,
  type ReportCadence,
  type ReportPack,
  type ReportSchedule,
  type ReportScheduleInput,
  type SessionInfo,
} from "../lib/api";
import { formatBytes, fullTime, relativeTime } from "../lib/format";
import {
  CADENCE_LABEL,
  defaultPeriod,
  generateProblem,
  packAuthor,
  packDelivery,
  parseRecipients,
  scheduleProblem,
} from "../lib/reportPacks";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { cn } from "@/lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { FRAMEWORK_LABEL, Ring, ringPct } from "./frameworkUi";
import {
  CHIP_TINT,
  STATUS_TONE_CLASS,
  StatusChip,
} from "@/components/ui/status-chip";
import { ConfirmButton, Notice, Switch } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { InfoTooltip } from "../components/InfoTooltip";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { FacetButton } from "../components/DataTable";
import {
  SearchBox,
  WindowChip,
  withinHours,
  type WindowOption,
} from "./govParts";
import {
  keepLabel,
  linkLive,
  packFileURL,
  reportPackExtrasApi,
  reportPackTrustApi,
  type PackFormat,
  type ReportPackLink,
} from "../lib/api-p8";
import {
  FormatMark,
  formatWord,
  PackSettingsDialog,
  PreviewSheet,
} from "./reportPackExtras";
import { SHARE_HINT, SharePackSheet } from "./reportPackShare";
import {
  AttestSheet,
  PackSigningKeyBlock,
  ProfilesList,
} from "./reportPackTrust";

/** History's range chip; "All time" (every pack loaded) by default. */
const HISTORY_RANGES: WindowOption[] = [
  { label: "All time", hours: 0 },
  { label: "Last 30 days", hours: 24 * 30 },
  { label: "Last 90 days", hours: 24 * 90 },
  { label: "Last 365 days", hours: 24 * 365 },
];

/** The newest packs the page reads (api.reportPacks(100)). */
const PACKS_CAP = 100;

/** History's filters, over the packs loaded: the search (pack, recipient,
 *  author), the frameworks ticked and the range. */
export function filterPacks(
  packs: ReportPack[],
  f: { q: string; frameworks: string[]; hours: number; formats?: string[] },
  now = Date.now(),
): ReportPack[] {
  const needle = f.q.trim().toLowerCase();
  return packs.filter(
    (p) =>
      (!needle ||
        [
          p.framework_name,
          p.framework_id,
          ...(p.emailed_to ?? []),
          p.generated_by_email ?? "",
          p.schedule_name ?? "",
        ]
          .join(" ")
          .toLowerCase()
          .includes(needle)) &&
      (f.frameworks.length === 0 || f.frameworks.includes(p.framework_id)) &&
      (!f.formats ||
        f.formats.length === 0 ||
        f.formats.includes(p.format ?? "pdf")) &&
      withinHours(p.generated_at, f.hours, now),
  );
}

type Framework = {
  id: string;
  name: string;
  authority: string;
  contents?: {
    ref: string;
    title: string;
    status: ComplianceFramework["controls"][number]["status"];
    covered: boolean;
    outside_docs?: number;
  }[];
};

const TH =
  "h-[42px] px-3 text-left align-middle font-sans text-xs font-semibold text-foreground-secondary";
const ROW =
  "h-[54px] border-b border-border/60 transition-colors last:border-0 hover:bg-muted/60";
const CARD = "rounded-lg border border-border bg-card shadow-sm";

/**
 * Reports › Report packs: the document a regulator is handed.
 *
 * One PDF per framework -- a cover page, a summary, and per control its
 * status, the evidence (masked) and the date range it was observed over --
 * produced on demand or on a schedule that emails it or keeps it for
 * download. Every pack is kept, so the history below can hand back the very
 * file that was sent. Administrators and the auditor read and generate;
 * schedules, which email outside the console, are the administrators'.
 */
export function ReportPacks({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const meta = useAsync(() => api.reportPackFrameworks(), [], {
    onUnauthenticated,
  });
  const packs = useAsync(() => api.reportPacks(100), [], {
    onUnauthenticated,
  });
  const schedules = useAsync(() => api.reportSchedules(), [], {
    onUnauthenticated,
  });
  // Each card's ring and "What's included" read today's compliance status:
  // the same controls a pack is built from. Optional -- if it cannot be
  // read, the cards simply leave both out.
  const compliance = useAsync(() => api.compliance(), [], {});
  // gaps-p8 (GC3): the file keep period and the links sent, for History.
  const settings = useAsync(() => reportPackExtrasApi.settings(), [], {});
  const links = useAsync(() => reportPackExtrasApi.links(), [], {});
  // R2 (G-83): the deployment's pack-signing identity, for Verification.
  const signingKey = useAsync(() => reportPackTrustApi.signingKey(), [], {});
  // R2 (G-85): the pack whose sign-off sheet is open.
  const [attesting, setAttesting] = useState<ReportPack | undefined>();
  const [settingsOpen, setSettingsOpen] = useState(false);
  const canSchedule = session.role === "owner" || session.role === "admin";
  // R2 (G-85): the sign-off step is the auditor's whole purpose, so the
  // owner, admin and auditor may record a stance; an analyst may not.
  const canAttest = canSchedule || session.role === "auditor";
  const stagger = useStaggerContainer();

  // The schedule form's state lives here so the header's New schedule
  // opens the same form the Scheduled reports section shows.
  // undefined: no form open; "" a new schedule; otherwise the id edited.
  const [editing, setEditing] = useState<string | undefined>();
  const [draft, setDraft] = useState<Draft>(emptyDraft());
  const [scheduleMessage, setScheduleMessage] = useState<
    { tone: "success" | "warning" | "error"; text: string } | undefined
  >();
  const formRef = useRef<HTMLDivElement>(null);

  const m = meta.data;
  const openSchedule = (s?: ReportSchedule, frameworkId?: string) => {
    setScheduleMessage(undefined);
    if (!s) {
      setDraft({
        ...emptyDraft(),
        framework_ids: frameworkId ? [frameworkId] : [],
        delivery: m?.mail_configured ? "email" : "download",
      });
      setEditing("");
    } else {
      setDraft({ ...s, recipientsText: s.recipients.join(", ") });
      setEditing(s.id);
    }
    // After the form renders, bring it into view.
    window.setTimeout(
      () =>
        formRef.current?.scrollIntoView?.({
          block: "nearest",
          behavior: "smooth",
        }),
      0,
    );
  };

  const header = (
    <PageHeader
      title="Report packs"
      description="Ready-made evidence for auditors, built from this workspace's own records. Every file carries a SHA-256 hash."
      actions={
        canSchedule && m && editing === undefined ? (
          <InfoTooltip text="Sets up a recurring pack, emailed as a file or as a link that expires, or kept here for download.">
            <Button
              variant="outline"
              intent="share"
              className="px-3.5"
              onClick={() => openSchedule()}
            >
              <CalendarPlus aria-hidden="true" />
              New schedule
            </Button>
          </InfoTooltip>
        ) : null
      }
    />
  );

  if (meta.loading && !meta.data) {
    return (
      <div className="flex flex-col gap-5">
        {header}
        <StatBand cells={statCells([], [], undefined)} loading />
        <BlockSkeleton size="lg" rows={8} label="Loading the report packs" />
      </div>
    );
  }
  if (meta.error && !meta.data)
    return (
      <div className="flex flex-col gap-5">
        {header}
        <div className={CARD}>
          <ErrorState
            what="report packs"
            onRetry={meta.reload}
            hint={meta.error}
          />
        </div>
      </div>
    );
  if (!m) return null;
  const names = new Map(m.frameworks.map((f) => [f.id, f.name]));

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div
        variants={StaggerChildVariants}
        className="flex flex-col gap-[18px]"
      >
        {header}
        <StatBand
          cells={statCells(m.frameworks, schedules.data ?? [], packs.data)}
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <Generate
          frameworks={m.frameworks}
          compliance={compliance.data?.frameworks}
          packs={packs.data ?? []}
          schedules={schedules.data ?? []}
          onDone={() => {
            // A schedule's old "Schedule saved." is not about this.
            setScheduleMessage(undefined);
            packs.reload();
          }}
          linkDays={settings.data?.link_days}
          onSetUp={
            canSchedule && editing === undefined
              ? (id) => openSchedule(undefined, id)
              : undefined
          }
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <Schedules
          state={schedules}
          frameworks={m.frameworks}
          names={names}
          cadences={m.cadences}
          mailConfigured={m.mail_configured}
          linkReady={m.link_ready ?? false}
          linkDays={settings.data?.link_days}
          canEdit={canSchedule}
          editing={editing}
          setEditing={setEditing}
          draft={draft}
          setDraft={setDraft}
          message={scheduleMessage}
          setMessage={setScheduleMessage}
          onOpen={openSchedule}
          onRan={() => {
            packs.reload();
            links.reload();
          }}
          formRef={formRef}
        />
      </motion.div>

      <motion.section
        variants={StaggerChildVariants}
        className="min-w-0"
        aria-labelledby="trust-title"
      >
        <SectionHead
          id="trust-title"
          title="Verification & sign-off"
          sub="How a pack is checked and who has assessed one, before it goes to a regulator."
        />
        <div className={cn(CARD, "flex flex-col gap-3 p-4")}>
          <PackSigningKeyBlock signingKey={signingKey} />
          <div>
            <InfoTooltip text="The saved report configurations this workspace generates packs from; opening one shows its current settings and every version it has replaced.">
              <span
                tabIndex={0}
                className="cursor-help text-[12.5px] font-medium text-foreground-secondary"
              >
                Report configurations
              </span>
            </InfoTooltip>
            <ProfilesList />
          </div>
        </div>
        {attesting ? (
          <AttestSheet
            pack={attesting}
            canAttest={canAttest}
            onClose={() => setAttesting(undefined)}
          />
        ) : null}
      </motion.section>

      <motion.section
        variants={StaggerChildVariants}
        className="min-w-0"
        aria-labelledby="history-title"
      >
        <SectionHead
          id="history-title"
          title="History"
          sub={
            settings.data
              ? `Files are kept for ${keepLabel(settings.data.keep_days)} · downloads and link downloads are logged in the audit log`
              : "Downloads and link downloads are logged in the audit log"
          }
          action={
            canSchedule && settings.data ? (
              <InfoTooltip text="Sets how long generated files are kept and how long an emailed link works; the change is in the audit log.">
                <button
                  type="button"
                  onClick={() => setSettingsOpen(true)}
                  className="text-xs font-medium text-link underline-offset-2 hover:underline"
                >
                  Change
                </button>
              </InfoTooltip>
            ) : null
          }
        />
        {settingsOpen && settings.data ? (
          <PackSettingsDialog
            current={settings.data}
            onClose={() => setSettingsOpen(false)}
            onSaved={() => settings.reload()}
          />
        ) : null}
        {packs.error ? (
          <div className={CARD}>
            <ErrorState
              what="pack history"
              onRetry={packs.reload}
              hint={packs.error}
            />
          </div>
        ) : packs.data && packs.data.length === 0 ? (
          <div className={CARD}>
            <EmptyState title="No packs yet." hint="Generate one above." />
          </div>
        ) : packs.data && packs.data.length > 0 ? (
          <PackHistory
            packs={packs.data}
            links={links.data ?? []}
            canRevoke={canSchedule}
            onLinksChanged={links.reload}
            onAssess={canAttest ? setAttesting : undefined}
          />
        ) : (
          <BlockSkeleton rows={6} />
        )}
      </motion.section>
    </motion.div>
  );
}

function statCells(
  frameworks: Framework[],
  schedules: ReportSchedule[],
  packs: ReportPack[] | undefined,
): StatCell[] {
  const enabled = schedules.filter((s) => s.enabled);
  const next = enabled
    .map((s) => s.next_run_at)
    .filter(Boolean)
    .sort()[0];
  const since = Date.now() - 90 * 24 * 3600_000;
  const recent = (packs ?? []).filter(
    (p) => new Date(p.generated_at).getTime() >= since,
  ).length;
  // The list holds the newest 100; when all 100 are recent there may be more.
  const capped = (packs?.length ?? 0) >= 100 && recent >= 100;
  // Packs (frameworks) that at least one enabled schedule makes, and the
  // cadence they share when there is only one.
  const scheduled = new Set(enabled.flatMap((s) => s.framework_ids)).size;
  const cadences = [...new Set(enabled.map((s) => s.cadence))];
  const cadence =
    cadences.length === 1
      ? (CADENCE_LABEL[cadences[0]!] ?? cadences[0]!).toLowerCase()
      : undefined;
  const nextSchedule = enabled
    .filter((s) => s.next_run_at)
    .sort((a, b) => a.next_run_at!.localeCompare(b.next_run_at!))[0];
  const emailed =
    (nextSchedule?.delivery === "email" || nextSchedule?.delivery === "link") &&
    nextSchedule.recipients.length > 0;
  return [
    {
      key: "frameworks",
      icon: <Files />,
      tileTone: "c1",
      value: frameworks.length,
      label:
        frameworks.length === 1
          ? "pack ready to generate"
          : "packs ready to generate",
      hint: "One pack per framework, built from live data whenever you generate it.",
    },
    {
      key: "schedules",
      icon: <CalendarClock />,
      tileTone: "c2",
      value: scheduled,
      label: cadence ? `on a ${cadence} schedule` : "on a schedule",
      hint: `Packs at least one enabled schedule makes: ${enabled.length} ${enabled.length === 1 ? "schedule is" : "schedules are"} running; a paused one is not counted.`,
    },
    {
      key: "next",
      icon: <Send />,
      tileTone: "ok",
      valueLabel: next
        ? new Date(next).toLocaleDateString("en-GB", {
            day: "numeric",
            month: "short",
          })
        : "—",
      label: next
        ? emailed
          ? "next scheduled send"
          : "next scheduled pack"
        : "no schedule running",
      hint: next
        ? `The earliest next run of an enabled schedule: ${fullTime(next)}${emailed ? `, emailed to ${nextSchedule!.recipients.join(", ")}` : ", kept here for download"}.`
        : undefined,
    },
    {
      key: "recent",
      icon: <History />,
      tileTone: "slate",
      valueLabel: `${recent}${capped ? "+" : ""}`,
      label: "generated in 90 days",
    },
  ];
}

function SectionHead({
  id,
  title,
  sub,
  action,
}: {
  id?: string;
  title: string;
  sub?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="mb-2.5 flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <h2
        id={id}
        className="text-base font-semibold tracking-tight text-foreground"
      >
        {title}
      </h2>
      {sub ? (
        <span className="text-xs text-muted-foreground sm:ml-auto">{sub}</span>
      ) : null}
      {action}
    </div>
  );
}

/**
 * SEG-2: one row per framework, so Scheduled reports and History are on the
 * first screen. Each row keeps what the card had: today's ring and coverage,
 * what the pack includes (behind a disclosure), when it was last made, which
 * schedules include it, and Generate PDF, CSV and Preview for that framework
 * alone. Ticking Include on several rows and choosing a period in the
 * table's header makes them in one go -- the same request as before (any
 * number of frameworks, one period); a row's own buttons use that period
 * too. On a phone the rows are a stacked list.
 */
function Generate({
  frameworks,
  compliance,
  packs,
  schedules,
  onDone,
  onSetUp,
  linkDays,
}: {
  frameworks: Framework[];
  compliance?: ComplianceFramework[];
  packs: ReportPack[];
  schedules: ReportSchedule[];
  onDone: () => void;
  onSetUp?: (frameworkId: string) => void;
  linkDays?: number;
}) {
  const initial = defaultPeriod();
  const [chosen, setChosen] = useState<string[]>([]);
  const [from, setFrom] = useState(initial.from);
  const [to, setTo] = useState(initial.to);
  // G-86: a redacted copy pseudonymises owners and user ids and masks IP
  // addresses in the evidence text; off by default.
  const [redacted, setRedacted] = useState(false);
  // What is being generated: "several" for the header, or one framework id.
  const [busy, setBusy] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [made, setMade] = useState<ReportPack[] | undefined>();
  const [previewing, setPreviewing] = useState<Framework | undefined>();
  // The rows whose "What's included" is open.
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const phone = useMediaQuery("(max-width: 767.98px)");

  const problem = generateProblem(chosen, from, to);
  const toggle = (id: string, on: boolean) =>
    setChosen((c) => (on ? [...c, id] : c.filter((x) => x !== id)));
  const toggleOpen = (id: string) =>
    setOpen((o) => {
      const next = new Set(o);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const run = async (
    ids: string[],
    what: string,
    format: PackFormat = "pdf",
  ) => {
    setBusy(what);
    setError(undefined);
    setMade(undefined);
    try {
      setMade(
        await api.generateReportPacks({
          framework_ids: ids,
          from,
          to,
          format,
          redacted,
        }),
      );
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not generate");
    } finally {
      setBusy(undefined);
    }
  };
  const generate = () => {
    if (problem) return;
    void run(chosen, "several");
  };

  // SEG-2: the first SHOWN rows, so Scheduled reports and History stay on
  // the first screen; the rest are one click away. A ticked row is always
  // shown, so a Generate never makes a pack the reader cannot see.
  const [all, setAll] = useState(false);
  const rows: RowProps[] = frameworks.map((f) => ({
    framework: f,
    status: compliance?.find((c) => c.id === f.id),
    chosen: chosen.includes(f.id),
    onToggle: (on) => toggle(f.id, on),
    open: open.has(f.id),
    onToggleOpen: () => toggleOpen(f.id),
    last: packs.find((p) => p.framework_id === f.id),
    schedules: schedules.filter((sc) => sc.framework_ids.includes(f.id)),
    period: `${from} to ${to}`,
    generating: busy === f.id,
    generatingCSV: busy === `${f.id}:csv`,
    disabled:
      busy !== undefined || generateProblem([f.id], from, to) !== undefined,
    disabledWhy: generateProblem([f.id], from, to),
    onGenerate: () => void run([f.id], f.id),
    onGenerateCSV: () => void run([f.id], `${f.id}:csv`, "csv_zip"),
    onPreview: () => setPreviewing(f),
    onSetUp: onSetUp ? () => onSetUp(f.id) : undefined,
    linkDays,
  }));
  const shown = all ? rows : rows.filter((r, i) => i < SHOWN || r.chosen);
  const hidden = rows.length - shown.length;
  const more =
    rows.length > SHOWN ? (
      <InfoTooltip
        text={
          all
            ? "Shows the first frameworks only."
            : "Lists every framework this product makes a pack for."
        }
      >
        <button
          type="button"
          aria-expanded={all}
          onClick={() => setAll((v) => !v)}
          className="inline-flex items-center gap-1 text-[12.5px] font-medium text-link underline-offset-2 hover:underline"
        >
          {all ? (
            <ChevronUp aria-hidden="true" className="size-3.5" />
          ) : (
            <ChevronDown aria-hidden="true" className="size-3.5" />
          )}
          {all
            ? "Show fewer frameworks"
            : `Show all ${rows.length} frameworks (${hidden} more)`}
        </button>
      </InfoTooltip>
    ) : null;

  return (
    <section aria-labelledby="generate-title" className="flex flex-col gap-3">
      {error ? <Notice>{error}</Notice> : null}
      {made && made.length > 0 ? (
        <Notice tone="success">
          Ready:{" "}
          {made.map((p, i) => (
            <span key={p.id}>
              {i > 0 ? ", " : null}
              <a
                className="text-link underline-offset-4 hover:underline"
                href={packFileURL(p.id)}
              >
                {p.framework_name} ({formatWord(p.format)})
              </a>
            </span>
          ))}
          .
        </Notice>
      ) : null}
      <div className={cn(CARD, "min-w-0 overflow-hidden")}>
        {/* The period and several-at-once controls head the table they
            apply to, in one line, so they cost no row of their own. */}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-border px-4 py-2.5">
          <div className="flex min-w-0 flex-1 basis-64 flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
            <h2
              id="generate-title"
              className="text-base font-semibold tracking-tight text-foreground"
            >
              Frameworks
            </h2>
            <span className="text-[12.5px] text-foreground-secondary">
              {chosen.length === 0
                ? "Every Generate uses this period."
                : `${chosen.length} ${chosen.length === 1 ? "framework" : "frameworks"} ticked: one PDF each.`}
            </span>
            <InfoTooltip text="Evidence in a pack is masked: it carries counts and measurements, never a matched value or a person's name. Each control shows the date range its status was observed over, from the daily compliance record.">
              <span
                tabIndex={0}
                className="inline-flex cursor-help items-center gap-1 text-[12.5px] text-foreground-secondary underline decoration-dotted underline-offset-2"
              >
                <Info aria-hidden="true" className="size-3.5" />
                Evidence is masked
              </span>
            </InfoTooltip>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="flex items-center gap-1.5 text-[12.5px] text-foreground-secondary">
              From
              <Input
                type="date"
                value={from}
                max={to}
                onChange={(e) => setFrom(e.target.value)}
                className="h-8 w-[146px]"
              />
            </label>
            <label className="flex items-center gap-1.5 text-[12.5px] text-foreground-secondary">
              to
              <Input
                type="date"
                value={to}
                min={from}
                onChange={(e) => setTo(e.target.value)}
                className="h-8 w-[146px]"
              />
            </label>
            <InfoTooltip text="Builds a redacted copy: owners, user ids and IP addresses in the evidence are stable pseudonyms, so the file names no machine or person. A pack that cannot be redacted here says so on its cover page.">
              <span className="inline-flex cursor-help items-center gap-1.5 rounded-[8px] border border-border px-2 py-1.5">
                <input
                  type="checkbox"
                  role="switch"
                  checked={redacted}
                  onChange={(e) => setRedacted(e.target.checked)}
                  className="size-3.5 accent-[var(--primary)]"
                />
                <span className="text-[12.5px] font-medium">Redacted copy</span>
              </span>
            </InfoTooltip>
            <InfoTooltip text="Tick Include on several rows, then this builds one PDF per ticked framework for this period from live data; each is added to History and nothing is sent.">
              <Button
                size="sm"
                className="h-8"
                onClick={generate}
                disabled={busy !== undefined || problem !== undefined}
                title={problem}
              >
                <FileText aria-hidden="true" />
                {busy === "several"
                  ? "Generating…"
                  : chosen.length > 1
                    ? `Generate ${chosen.length} packs`
                    : "Generate"}
              </Button>
            </InfoTooltip>
          </div>
        </div>
        {phone ? (
          <>
            <ul aria-label="Frameworks" className="m-0 list-none p-0">
              {shown.map((r) => (
                <FrameworkItem key={r.framework.id} {...r} />
              ))}
            </ul>
            {more ? (
              <div className="border-t border-border px-4 py-2.5">{more}</div>
            ) : null}
          </>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[960px] border-collapse text-sm">
              <thead>
                <tr className="bg-head">
                  <th scope="col" className={cn(TH, "h-9 w-10 pl-4")}>
                    <span className="sr-only">Include</span>
                  </th>
                  <th scope="col" className={cn(TH, "h-9")}>
                    Framework
                  </th>
                  <th scope="col" className={cn(TH, "h-9")}>
                    <InfoTooltip text="Today's status of the controls a pack carries: covered ones are evidenced from this workspace's own records.">
                      <span tabIndex={0} className="cursor-help">
                        Coverage today
                      </span>
                    </InfoTooltip>
                  </th>
                  <th scope="col" className={cn(TH, "h-9")}>
                    Last generated
                  </th>
                  <th scope="col" className={cn(TH, "h-9")}>
                    Schedule
                  </th>
                  <th scope="col" className={cn(TH, "h-9 pr-4 text-right")}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <FrameworkRow key={r.framework.id} {...r} />
                ))}
              </tbody>
            </table>
            {more ? (
              <div className="border-t border-border px-4 py-2">{more}</div>
            ) : null}
          </div>
        )}
      </div>
      {previewing ? (
        <PreviewSheet
          frameworkId={previewing.id}
          title={FRAMEWORK_LABEL[previewing.id]?.short ?? previewing.name}
          from={from}
          to={to}
          onClose={() => setPreviewing(undefined)}
        />
      ) : null}
    </section>
  );
}

/** How many framework rows show before "Show all". */
const SHOWN = 6;

type Coverage = {
  total: number;
  satisfied: number;
  gap: number;
  manual: number;
  unknown: number;
};

/** The counts behind "What's included": the server's contents[] when it
 *  sent them, else today's status, as Included reads them. */
function coverageOf(
  fw?: ComplianceFramework,
  contents?: Framework["contents"],
): Coverage | undefined {
  const source = contents ?? fw?.controls;
  if (!source || source.length === 0) return undefined;
  const c: Coverage = {
    total: source.length,
    satisfied: 0,
    gap: 0,
    manual: 0,
    unknown: 0,
  };
  for (const x of source) c[x.status] += 1;
  return c;
}

/** "1 of 2 covered · 1 open · 1 not covered · 1 not checked"; short: the
 *  first two only, for the table's one line (the rest is in its title and
 *  in What's included). */
function coverageLine(c: Coverage, short = false): string {
  const parts = [`${c.satisfied} of ${c.total} covered`];
  if (c.gap) parts.push(`${c.gap} open`);
  if (!short && c.manual) parts.push(`${c.manual} not covered`);
  if (!short && c.unknown) parts.push(`${c.unknown} not checked`);
  return parts.join(" · ");
}

/** "What's included": the framework's controls as the pack carries them,
 *  covered ones first, six at most. */
function Included({
  fw,
  contents,
}: {
  fw?: ComplianceFramework;
  contents?: Framework["contents"];
}) {
  const order = { satisfied: 0, gap: 1, manual: 2, unknown: 3 } as const;
  // gaps-p8 (GC3): the server's contents[] when it sent them (the pack's
  // own list, with outside documents counted); else today's status.
  const source: {
    ref: string;
    title: string;
    status: keyof typeof order;
    outside_docs?: number;
  }[] = contents ?? fw?.controls ?? [];
  const controls = [...source].sort(
    (a, b) => order[a.status] - order[b.status],
  );
  const shown = controls.slice(0, 6);
  const rest = controls.length - shown.length;
  if (controls.length === 0) return null;
  const note = {
    satisfied: "",
    gap: ": open item",
    manual: ": not covered",
    unknown: ": not checked",
  } as const;
  return (
    <div>
      <div className="mb-2 text-[12.5px] text-muted-foreground">
        What&rsquo;s included
      </div>
      <ul className="m-0 grid list-none grid-cols-1 gap-x-4 gap-y-1.5 p-0 text-[13px] text-foreground sm:grid-cols-2 lg:grid-cols-3">
        {shown.map((c) => (
          <li key={c.ref} className="flex items-start gap-2">
            {c.status === "satisfied" ? (
              <CircleCheck
                aria-label="Covered"
                className="mt-0.5 size-3.5 shrink-0 text-tone-success-dot"
              />
            ) : (
              <CircleAlert
                aria-label="Not covered"
                className="mt-0.5 size-3.5 shrink-0 text-tone-warning-dot"
              />
            )}
            <span>
              {c.title}
              {c.status === "manual" && (c.outside_docs ?? 0) > 0
                ? `: not covered, ${c.outside_docs} outside ${c.outside_docs === 1 ? "document" : "documents"} listed`
                : note[c.status]}
            </span>
          </li>
        ))}
      </ul>
      {rest > 0 ? (
        <div className="mt-1.5 text-[12.5px] text-muted-foreground">
          and {rest} more {rest === 1 ? "control" : "controls"}; Preview lists
          every one
        </div>
      ) : null}
    </div>
  );
}

type RowProps = {
  framework: Framework;
  status?: ComplianceFramework;
  chosen: boolean;
  onToggle: (on: boolean) => void;
  open: boolean;
  onToggleOpen: () => void;
  last?: ReportPack;
  schedules: ReportSchedule[];
  period: string;
  generating: boolean;
  generatingCSV: boolean;
  disabled: boolean;
  disabledWhy?: string;
  onGenerate: () => void;
  onGenerateCSV: () => void;
  onPreview: () => void;
  onSetUp?: () => void;
  linkDays?: number;
};

/** The framework's name, region and scope (or authority), and the Include
 *  box whose accessible name is the full framework name. */
function FrameworkName({ f }: { f: Framework }) {
  const label = FRAMEWORK_LABEL[f.id];
  return (
    <div
      className="flex min-w-0 items-center gap-1.5"
      title={label ? `${f.name} · ${label.scope}` : f.authority}
    >
      <span className="truncate text-[13.5px] font-medium text-foreground">
        {label ? label.short : f.name}
      </span>
      <span className="shrink-0 rounded-[4px] border border-border px-1 font-mono text-[10.5px] leading-[15px] text-muted-foreground">
        {label ? label.region : f.authority}
      </span>
    </div>
  );
}

function IncludeBox({
  f,
  chosen,
  onToggle,
}: {
  f: Framework;
  chosen: boolean;
  onToggle: (on: boolean) => void;
}) {
  return (
    <input
      id={`gen-${f.id}`}
      type="checkbox"
      title={`Include in Generate · ${f.authority}`}
      aria-label={`Include ${f.name}`}
      className="size-4 accent-[var(--primary)]"
      checked={chosen}
      onChange={(e) => onToggle(e.target.checked)}
    />
  );
}

function CoverageCell({ r }: { r: RowProps }) {
  const { status, framework: f } = r;
  const pct = status ? ringPct(status) : undefined;
  const cov = coverageOf(status, f.contents);
  return (
    <div className="flex min-w-0 items-center gap-2 whitespace-nowrap text-[12.5px]">
      {status && pct !== undefined ? (
        <>
          <Ring
            pct={pct}
            noGaps={status.summary.gaps === 0}
            size={20}
            stroke={3}
            inner={false}
            title={
              pct === null
                ? "This framework has no controls to evidence"
                : `${pct}% of this framework's controls are evidenced today`
            }
          />
          <span className="w-9 font-semibold tabular-nums text-foreground">
            {pct === null ? "—" : `${pct}%`}
          </span>
        </>
      ) : null}
      {cov ? (
        <button
          type="button"
          aria-expanded={r.open}
          aria-controls={`included-${f.id}`}
          aria-label={`What’s included in ${f.name}`}
          title="What’s included: the controls this pack carries"
          onClick={r.onToggleOpen}
          className="inline-flex min-w-0 items-center gap-1 rounded-[6px] text-foreground-secondary underline-offset-2 hover:text-foreground hover:underline"
        >
          <span className="truncate" title={coverageLine(cov)}>
            {coverageLine(cov, true)}
          </span>
          {r.open ? (
            <ChevronUp aria-hidden="true" className="size-3.5 shrink-0" />
          ) : (
            <ChevronDown aria-hidden="true" className="size-3.5 shrink-0" />
          )}
        </button>
      ) : (
        <span className="text-foreground-secondary">Not read</span>
      )}
    </div>
  );
}

function LastGenerated({
  last,
  compact = false,
}: {
  last?: ReportPack;
  compact?: boolean;
}) {
  if (!last) return <span className="text-foreground-secondary">Not yet</span>;
  const day = new Date(last.generated_at).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
  });
  // The table's one line keeps the size in the tooltip; the phone's list
  // has room for it.
  return (
    <span
      title={`${fullTime(last.generated_at)} · ${formatBytes(last.size_bytes)}`}
      className="whitespace-nowrap"
    >
      {day}
      {compact ? null : ` · ${formatBytes(last.size_bytes)}`}
    </span>
  );
}

function ScheduleCell({ r }: { r: RowProps }) {
  return r.schedules.length === 0 ? (
    <span className="text-foreground-secondary">
      Not scheduled
      {r.onSetUp ? (
        <>
          {" · "}
          <InfoTooltip text="Opens the schedule form with this framework ticked.">
            <button
              type="button"
              onClick={r.onSetUp}
              className="font-medium text-link underline-offset-2 hover:underline"
            >
              set up
            </button>
          </InfoTooltip>
        </>
      ) : null}
    </span>
  ) : (
    <>
      {r.schedules.map((s) => (
        <div key={s.id} className="truncate" title={s.name}>
          {CADENCE_LABEL[s.cadence] ?? s.cadence}
          {(s.delivery === "email" || s.delivery === "link") &&
          s.recipients.length > 0
            ? ` → ${s.recipients.join(", ")}${s.delivery === "link" ? ` (link, ${r.linkDays ?? 7} days)` : ""}`
            : " · saved for download"}
          {s.format === "csv_zip" ? " · CSV" : ""}
          {!s.enabled ? (
            <span className="text-foreground-secondary"> (paused)</span>
          ) : null}
        </div>
      ))}
    </>
  );
}

function RowActions({ r }: { r: RowProps }) {
  return (
    <div className="flex flex-wrap items-center gap-1.5 md:flex-nowrap md:justify-end">
      <InfoTooltip
        text={`Builds this framework's PDF for ${r.period} from live data now; it is added to History and nothing is sent.`}
      >
        <Button
          size="sm"
          className="h-7 px-2.5 text-[12.5px]"
          onClick={r.onGenerate}
          disabled={r.disabled}
          title={r.disabledWhy}
        >
          <FileText aria-hidden="true" />
          {r.generating ? "Generating…" : "Generate PDF"}
        </Button>
      </InfoTooltip>
      <InfoTooltip
        text={`Builds the same evidence as CSV files in a ZIP for ${r.period}, for the auditor's own tools; it is added to History and nothing is sent.`}
      >
        <Button
          size="sm"
          variant="outline"
          intent="export"
          className="h-7 px-2.5 text-[12.5px]"
          onClick={r.onGenerateCSV}
          disabled={r.disabled}
          title={r.disabledWhy}
        >
          <FileSpreadsheet aria-hidden="true" />
          {r.generatingCSV ? "Generating…" : "CSV"}
        </Button>
      </InfoTooltip>
      <InfoTooltip text="Shows, section by section, what the next pack will contain; nothing is saved or sent.">
        <Button
          size="sm"
          variant="ghost"
          className="h-7 px-2 text-[12.5px] text-link"
          onClick={r.onPreview}
          aria-label={`Preview ${r.framework.name}`}
        >
          Preview
        </Button>
      </InfoTooltip>
    </div>
  );
}

function FrameworkRow(r: RowProps) {
  const f = r.framework;
  const selected = r.chosen
    ? "bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))]"
    : undefined;
  return (
    <>
      <tr
        className={cn(
          "border-b border-border/60 transition-colors hover:bg-muted/60",
          r.open && "border-b-0",
          selected,
        )}
      >
        <td className="h-9 py-0 pl-4 pr-1 align-middle">
          <IncludeBox f={f} chosen={r.chosen} onToggle={r.onToggle} />
        </td>
        <td className="h-9 max-w-[220px] px-3 py-0 align-middle">
          <FrameworkName f={f} />
        </td>
        <td className="h-9 w-[236px] min-w-[236px] px-3 py-0 align-middle">
          <CoverageCell r={r} />
        </td>
        <td className="h-9 px-3 py-0 align-middle text-[12.5px] text-foreground">
          <LastGenerated last={r.last} compact />
        </td>
        <td className="h-9 max-w-[200px] px-3 py-0 align-middle text-[12.5px] text-foreground">
          <ScheduleCell r={r} />
        </td>
        <td className="h-9 px-3 py-0 pr-4 align-middle">
          <RowActions r={r} />
        </td>
      </tr>
      {r.open ? (
        <tr className={cn("border-b border-border/60", selected)}>
          <td className="h-auto" />
          <td
            id={`included-${f.id}`}
            colSpan={5}
            className="h-auto px-3 pb-3 pt-0.5"
          >
            <Included fw={r.status} contents={f.contents} />
          </td>
        </tr>
      ) : null}
    </>
  );
}

/** A phone's stacked row: the same facts and actions, one under another. */
function FrameworkItem(r: RowProps) {
  const f = r.framework;
  return (
    <li
      className={cn(
        "flex min-w-0 flex-col gap-2 border-b border-border/60 px-4 py-3 last:border-0",
        r.chosen && "bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))]",
      )}
    >
      <div className="flex min-w-0 items-start gap-3">
        <span className="pt-0.5">
          <IncludeBox f={f} chosen={r.chosen} onToggle={r.onToggle} />
        </span>
        <div className="min-w-0 flex-1">
          <FrameworkName f={f} />
        </div>
      </div>
      <CoverageCell r={r} />
      {r.open ? (
        <div id={`included-${f.id}`}>
          <Included fw={r.status} contents={f.contents} />
        </div>
      ) : null}
      <dl className="m-0 grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-[12.5px]">
        <dt className="text-foreground-secondary">Last generated</dt>
        <dd className="m-0 text-foreground">
          <LastGenerated last={r.last} />
        </dd>
        <dt className="text-foreground-secondary">Schedule</dt>
        <dd className="m-0 text-foreground [overflow-wrap:anywhere]">
          <ScheduleCell r={r} />
        </dd>
      </dl>
      <RowActions r={r} />
    </li>
  );
}

/** report-packs.html's History: a filter bar over the packs loaded, the
 *  table, and a footer that says what is shown. */
function PackHistory({
  packs,
  links,
  canRevoke = false,
  onLinksChanged,
  onAssess,
}: {
  packs: ReportPack[];
  links: ReportPackLink[];
  canRevoke?: boolean;
  onLinksChanged?: () => void;
  onAssess?: (p: ReportPack) => void;
}) {
  const [q, setQ] = useState("");
  const [frameworks, setFrameworks] = useState<string[]>([]);
  const [formats, setFormats] = useState<string[]>([]);
  const [hours, setHours] = useState(0);
  const [oldestFirst, setOldestFirst] = useState(false);
  const shown = useMemo(() => {
    const f = filterPacks(packs, { q, frameworks, hours, formats });
    return oldestFirst ? [...f].reverse() : f;
  }, [packs, q, frameworks, hours, formats, oldestFirst]);
  const counts: Record<string, number> = {};
  const labels: Record<string, string> = {};
  const formatCounts: Record<string, number> = {};
  for (const p of packs) {
    counts[p.framework_id] = (counts[p.framework_id] ?? 0) + 1;
    labels[p.framework_id] =
      FRAMEWORK_LABEL[p.framework_id]?.short ??
      p.framework_name ??
      p.framework_id;
    const fm = p.format ?? "pdf";
    formatCounts[fm] = (formatCounts[fm] ?? 0) + 1;
  }
  // The Format facet appears once a CSV pack exists (report-packs.md).
  const hasCSV = (formatCounts.csv_zip ?? 0) > 0;
  const linksByPack = useMemo(() => {
    const m = new Map<string, ReportPackLink[]>();
    for (const l of links) m.set(l.pack_id, [...(m.get(l.pack_id) ?? []), l]);
    return m;
  }, [links]);
  // RP-2: the pack whose Share sheet is open.
  const [sharing, setSharing] = useState<ReportPack | undefined>();
  const filtered =
    q.trim() !== "" || frameworks.length > 0 || formats.length > 0;
  const range =
    HISTORY_RANGES.find((r) => r.hours === hours)?.label.toLowerCase() ??
    "all time";
  const capped = packs.length >= PACKS_CAP;
  return (
    <>
      <div
        data-slot="dt-bar"
        className="mb-3 flex flex-wrap items-center gap-2"
      >
        <InfoTooltip text="Narrows the packs listed to those whose framework, recipient, author or schedule contain these words.">
          <span className="inline-flex">
            <SearchBox
              value={q}
              onChange={setQ}
              placeholder="Filter by pack or recipient…"
            />
          </span>
        </InfoTooltip>
        <FacetButton
          facet={{
            id: "framework",
            label: "Framework",
            counts,
            valueLabels: labels,
            appliedValues: frameworks,
            onToggle: (v) =>
              setFrameworks((l) =>
                l.includes(v) ? l.filter((x) => x !== v) : [...l, v],
              ),
            onClear: () => setFrameworks([]),
            hint: "Shows only the packs of the frameworks you pick.",
          }}
        />
        {hasCSV ? (
          <FacetButton
            facet={{
              id: "format",
              label: "Format",
              counts: formatCounts,
              valueLabels: { pdf: "PDF", csv_zip: "CSV · ZIP" },
              appliedValues: formats,
              onToggle: (v) =>
                setFormats((l) =>
                  l.includes(v) ? l.filter((x) => x !== v) : [...l, v],
                ),
              onClear: () => setFormats([]),
              hint: "Shows only the packs in the formats you pick.",
            }}
          />
        ) : null}
        {filtered ? (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setQ("");
              setFrameworks([]);
              setFormats([]);
            }}
            className="h-[30px] bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] px-2.5 text-[13px] font-medium text-link"
          >
            Reset
            <X size={13} aria-hidden="true" />
          </Button>
        ) : null}
        <span className="ml-auto" aria-hidden="true" />
        <WindowChip
          label="Generated"
          hours={hours}
          options={HISTORY_RANGES}
          onChange={setHours}
          hint={`Shows only packs generated in this range, among the newest ${PACKS_CAP} loaded.`}
        />
      </div>
      <div className={cn(CARD, "overflow-hidden")}>
        {shown.length === 0 ? (
          <EmptyState
            title="No pack matches these filters."
            hint="Widen the range or reset a filter."
          />
        ) : (
          <LinkActions.Provider
            value={{
              canRevoke,
              onChanged: onLinksChanged,
              onShare: canRevoke ? setSharing : undefined,
              onAssess,
            }}
          >
            <PackTable
              packs={shown}
              links={linksByPack}
              oldestFirst={oldestFirst}
              onSort={() => setOldestFirst((o) => !o)}
            />
          </LinkActions.Provider>
        )}
      </div>
      <div className="px-1 pt-3 text-[13px] text-muted-foreground">
        {shown.length === packs.length
          ? `${packs.length} ${packs.length === 1 ? "file" : "files"}`
          : `${shown.length} of ${packs.length} files`}{" "}
        · {range} · {oldestFirst ? "oldest first" : "newest first"}
        {capped ? ` · only the newest ${PACKS_CAP} are loaded` : ""}
      </div>
      {sharing ? (
        <SharePackSheet
          pack={sharing}
          links={linksByPack.get(sharing.id) ?? []}
          onClose={() => setSharing(undefined)}
          onChanged={onLinksChanged}
        />
      ) : null}
    </>
  );
}

/** The hash, with a button that copies all of it (report-packs.html). */
function HashCell({ hash }: { hash: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <span className="inline-flex items-center gap-1">
      <span
        className="font-mono text-[12px] text-foreground-secondary"
        title={`SHA-256 ${hash}`}
      >
        {shortHash(hash)}
      </span>
      <InfoTooltip text="Copies the full SHA-256 so it can be compared with the auditor's copy.">
        <button
          type="button"
          aria-label="Copy full hash"
          onClick={() => {
            void navigator.clipboard
              ?.writeText(hash)
              .then(() => setCopied(true));
          }}
          className="grid size-6 place-items-center rounded-[6px] text-muted-foreground hover:bg-muted hover:text-foreground"
        >
          {copied ? (
            <Check
              aria-hidden="true"
              className="size-3.5 text-tone-success-dot"
            />
          ) : (
            <Copy aria-hidden="true" className="size-3.5" />
          )}
        </button>
      </InfoTooltip>
    </span>
  );
}

function shortHash(h: string): string {
  return h.length > 14 ? `${h.slice(0, 6)}…${h.slice(-4)}` : h;
}

function PackTable({
  packs,
  links,
  oldestFirst,
  onSort,
}: {
  packs: ReportPack[];
  links: Map<string, ReportPackLink[]>;
  oldestFirst: boolean;
  onSort: () => void;
}) {
  const phone = useMediaQuery("(max-width: 767.98px)");
  if (phone) {
    return (
      <ul aria-label="Packs" className="m-0 list-none p-0">
        {packs.map((p) => (
          <li
            key={p.id}
            className="flex flex-col gap-1 border-b border-border/60 px-4 py-3 last:border-0"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-foreground">
                {p.framework_name || p.framework_id}
              </span>
              <span className="text-[12px]">
                <FormatMark format={p.format} />
              </span>
            </div>
            <div className="text-[13px] text-foreground-secondary">
              {p.period_from} to {p.period_to} ·{" "}
              <span title={fullTime(p.generated_at)}>
                {relativeTime(p.generated_at)}
              </span>{" "}
              · {packAuthor(p)}
            </div>
            <div className="text-[12.5px] text-foreground-secondary">
              <Controls p={p} /> · <Delivery p={p} links={links.get(p.id)} />
            </div>
            <div className="flex items-center gap-3 text-[12.5px] text-foreground-secondary">
              <span>{formatBytes(p.size_bytes)}</span>
              <HashCell hash={p.sha256} />
              <DownloadLink p={p} />
            </div>
          </li>
        ))}
      </ul>
    );
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[960px] border-collapse text-sm">
        <thead>
          <tr className="bg-head">
            <th
              scope="col"
              aria-sort={oldestFirst ? "ascending" : "descending"}
              className={cn(TH, "pl-4")}
            >
              <button
                type="button"
                onClick={onSort}
                title={
                  oldestFirst
                    ? "Oldest first; click for newest first"
                    : "Newest first; click for oldest first"
                }
                className="-ml-1.5 inline-flex items-center gap-1 rounded-[6px] px-1.5 py-1 font-semibold hover:bg-muted hover:text-foreground"
              >
                Generated
                {oldestFirst ? (
                  <ArrowUp size={12} aria-hidden="true" />
                ) : (
                  <ArrowDown size={12} aria-hidden="true" />
                )}
              </button>
            </th>
            <th scope="col" className={TH}>
              Pack
            </th>
            <th scope="col" className={TH}>
              Period
            </th>
            <th scope="col" className={TH}>
              Format
            </th>
            <th scope="col" className={TH}>
              Size
            </th>
            <th scope="col" className={TH}>
              <InfoTooltip text="SHA-256 of the file; compare it with the auditor's copy. Hover a hash for all of it.">
                <span tabIndex={0} className="cursor-help">
                  SHA-256
                </span>
              </InfoTooltip>
            </th>
            <th scope="col" className={TH}>
              Sent to
            </th>
            <th scope="col" className={cn(TH, "pr-4")}>
              <span className="sr-only">Download</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {packs.map((p) => (
            <tr key={p.id} className={ROW}>
              <td className="px-3 py-2 pl-4">
                <div
                  className="whitespace-nowrap text-foreground"
                  title={fullTime(p.generated_at)}
                >
                  {relativeTime(p.generated_at)}
                </div>
                <div className="text-[12px] text-foreground-secondary">
                  {packAuthor(p)}
                </div>
              </td>
              <td className="px-3 py-2">
                <div className="font-medium text-foreground">
                  {p.framework_name || p.framework_id}
                </div>
                <div className="text-[12px] text-foreground-secondary">
                  <Controls p={p} />
                </div>
              </td>
              <td className="whitespace-nowrap px-3 text-foreground-secondary">
                {p.period_from} to {p.period_to}
              </td>
              <td className="px-3 text-[13px]">
                <FormatMark format={p.format} />
              </td>
              <td className="whitespace-nowrap px-3 tabular-nums text-foreground-secondary">
                {formatBytes(p.size_bytes)}
              </td>
              <td className="px-3">
                <HashCell hash={p.sha256} />
              </td>
              <td className="max-w-[260px] px-3 text-[12.5px] text-foreground-secondary [overflow-wrap:anywhere]">
                <Delivery p={p} links={links.get(p.id)} />
              </td>
              <td className="px-3 pr-4 text-right">
                <DownloadLink p={p} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Controls({ p }: { p: ReportPack }) {
  return (
    <>
      {p.summary.satisfied} of {p.summary.total} evidenced, {p.summary.gaps} gap
      {p.summary.gaps === 1 ? "" : "s"}, {p.summary.manual} manual
      {p.summary.unknown > 0 ? `, ${p.summary.unknown} not checked` : ""}
    </>
  );
}

/** Whether the reader may revoke and share links, what to do after one
 *  changes, how to open a pack's Share sheet (RP-2) and its sign-off
 *  sheet (R2, G-85). */
const LinkActions = createContext<{
  canRevoke: boolean;
  onChanged?: () => void;
  onShare?: (p: ReportPack) => void;
  onAssess?: (p: ReportPack) => void;
}>({
  canRevoke: false,
});

/** A live link's Revoke: it stops working at once (gaps security L4). */
function RevokeLink({ link }: { link: ReportPackLink }) {
  const { onChanged } = useContext(LinkActions);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <InfoTooltip
        text={`Stops the link sent to ${link.recipient} working now. The file stays in History; the revocation is recorded in the audit log.`}
      >
        <span className="inline-flex">
          <ConfirmButton
            label={busy ? "Revoking…" : `Revoke link for ${link.recipient}`}
            armedLabel="Confirm revoke"
            danger
            disabled={busy}
            onConfirm={() => {
              setBusy(true);
              setError(undefined);
              reportPackExtrasApi
                .revokeLink(link.id)
                .then(() => onChanged?.())
                .catch((err: unknown) =>
                  setError(
                    err instanceof Error
                      ? err.message
                      : "Could not revoke the link",
                  ),
                )
                .finally(() => setBusy(false));
            }}
          />
        </span>
      </InfoTooltip>
      {error ? <span className="text-destructive">{error}</span> : null}
    </span>
  );
}

/** packDelivery's words; a failed email also gets a danger chip so it is
 *  seen in a column of addresses. */
function Delivery({ p, links }: { p: ReportPack; links?: ReportPackLink[] }) {
  const { canRevoke } = useContext(LinkActions);
  if (p.email_error) {
    return (
      <span className="inline-flex flex-wrap items-center gap-1.5">
        <span className={cn(CHIP_TINT, STATUS_TONE_CLASS.danger)}>
          Email failed
        </span>
        <span>{p.email_error}</span>
      </span>
    );
  }
  // RP-2: links made on demand are their own line, not "sent to".
  const shared = (links ?? []).filter((l) => l.kind === "shared");
  const sharedLive = shared.filter((l) => linkLive(l));
  const sharedLine =
    shared.length > 0 ? (
      <InfoTooltip text="Links made with Share and copied by an owner or admin; Share lists them with their expiry and revokes them.">
        <span tabIndex={0} className="block">
          {sharedLive.length > 0
            ? `${sharedLive.length} shared ${sharedLive.length === 1 ? "link works" : "links work"} until ${fullTime(
                sharedLive
                  .map((l) => l.expires_at)
                  .sort()
                  .at(-1),
              )}`
            : "Shared links have expired or been revoked"}
        </span>
      </InfoTooltip>
    ) : null;
  const emailed = (links ?? []).filter((l) => l.kind !== "shared");
  if (emailed.length === 0) {
    return sharedLine ? (
      <span className="inline-flex flex-col gap-1">
        <span>{packDelivery(p)}</span>
        {sharedLine}
      </span>
    ) : (
      <>{packDelivery(p)}</>
    );
  }
  return (
    <EmailedDelivery links={emailed} canRevoke={canRevoke} extra={sharedLine} />
  );
}

/** A pack sent as emailed links (gaps-p8, GC3): to whom, when they expire
 *  and how often they were used (from the link records, not a guess). */
function EmailedDelivery({
  links,
  canRevoke,
  extra,
}: {
  links: ReportPackLink[];
  canRevoke: boolean;
  extra?: ReactNode;
}) {
  const to = [...new Set(links.map((l) => l.recipient))];
  const used = links.reduce((n, l) => n + l.downloads, 0);
  const expires = links
    .map((l) => l.expires_at)
    .sort()
    .at(-1)!;
  const live = new Date(expires).getTime() > Date.now();
  const working = links.filter(
    (l) => !l.revoked_at && new Date(l.expires_at).getTime() > Date.now(),
  );
  const revoked = links.filter((l) => l.revoked_at).length;
  const state = !live
    ? " · expired"
    : working.length === 0
      ? " · revoked"
      : revoked > 0
        ? ` · ${revoked} revoked`
        : "";
  return (
    <span className="inline-flex flex-col gap-1">
      <InfoTooltip
        text={`Each recipient got a download link; ${live ? `the links work until ${fullTime(expires)} unless revoked` : "the links have expired"}. Every download is in the audit log.`}
      >
        <span tabIndex={0}>
          Link sent to {to.join(", ")} ·{" "}
          {used === 0
            ? "not downloaded yet"
            : `downloaded ${used} ${used === 1 ? "time" : "times"}`}
          {state}
        </span>
      </InfoTooltip>
      {canRevoke
        ? working.map((l) => <RevokeLink key={l.id} link={l} />)
        : null}
      {extra}
    </span>
  );
}

function DownloadLink({ p }: { p: ReportPack }) {
  const { onShare, onAssess } = useContext(LinkActions);
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      {onShare ? (
        <InfoTooltip text={SHARE_HINT}>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-link"
            onClick={() => onShare(p)}
            aria-label={`Share ${p.framework_name || p.framework_id} pack`}
          >
            <Link2 aria-hidden="true" />
            Share
          </Button>
        </InfoTooltip>
      ) : null}
      {onAssess ? (
        <InfoTooltip text="Records your assessment of this pack; a pack with no recorded stance shows as not assessed.">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-link"
            onClick={() => onAssess(p)}
            aria-label={`Assess ${p.framework_name || p.framework_id} pack`}
          >
            <CircleCheck aria-hidden="true" />
            Assess
          </Button>
        </InfoTooltip>
      ) : null}
      <InfoTooltip text="Downloads the file; the download is recorded in the audit log.">
        <a
          className={buttonVariants({
            variant: "ghost",
            size: "sm",
            className: "text-link",
          })}
          href={packFileURL(p.id)}
          title={`SHA-256 ${p.sha256}`}
        >
          <Download aria-hidden="true" />
          Download
        </a>
      </InfoTooltip>
    </span>
  );
}

type Draft = ReportScheduleInput & { recipientsText: string; enabled: boolean };

const emptyDraft = (): Draft => ({
  name: "",
  framework_ids: [],
  cadence: "monthly",
  delivery: "download",
  recipients: [],
  recipientsText: "",
  enabled: true,
});

function Schedules({
  state,
  frameworks,
  names,
  cadences,
  mailConfigured,
  linkReady,
  linkDays,
  canEdit,
  editing,
  setEditing,
  draft,
  setDraft,
  message,
  setMessage,
  onOpen,
  onRan,
  formRef,
}: {
  state: {
    data: ReportSchedule[] | undefined;
    error: string | undefined;
    reload: () => void;
  };
  frameworks: Framework[];
  names: Map<string, string>;
  cadences: ReportCadence[];
  mailConfigured: boolean;
  linkReady: boolean;
  linkDays?: number;
  canEdit: boolean;
  editing: string | undefined;
  setEditing: (v: string | undefined) => void;
  draft: Draft;
  setDraft: (d: Draft) => void;
  message: { tone: "success" | "warning" | "error"; text: string } | undefined;
  setMessage: (
    m: { tone: "success" | "warning" | "error"; text: string } | undefined,
  ) => void;
  onOpen: (s?: ReportSchedule) => void;
  /** After Run now made packs, so History shows them. */
  onRan: () => void;
  formRef: React.RefObject<HTMLDivElement | null>;
}) {
  const [busy, setBusy] = useState(false);
  // RP-3: the schedule running now, and the emailed one whose Run now was
  // clicked once and waits for the second click that sends it.
  const [running, setRunning] = useState<string | undefined>();
  const [armedRun, setArmedRun] = useState<string | undefined>();

  const runNow = async (s: ReportSchedule) => {
    const sends = s.delivery !== "download" && mailConfigured;
    if (sends && armedRun !== s.id) {
      setArmedRun(s.id);
      return;
    }
    setArmedRun(undefined);
    setRunning(s.id);
    setMessage(undefined);
    try {
      const r = await api.runReportSchedule(s.id);
      const n = r.packs.length;
      const made = `${n} ${n === 1 ? "pack" : "packs"}`;
      if (r.deliveryError) {
        const why =
          r.deliveryError.charAt(0).toUpperCase() + r.deliveryError.slice(1);
        setMessage({
          tone: "warning",
          text: `Ran “${s.name}” now: ${made} made, but not delivered. ${why.endsWith(".") ? why : `${why}.`}`,
        });
      } else {
        setMessage({
          tone: "success",
          text: sends
            ? `Ran “${s.name}” now: ${made} sent to ${s.recipients.join(", ")} and listed under History.`
            : `Ran “${s.name}” now: ${made} listed under History.`,
        });
      }
      state.reload();
      onRan();
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not run the schedule",
      });
    } finally {
      setRunning(undefined);
    }
  };

  const input: ReportScheduleInput = {
    name: draft.name.trim(),
    framework_ids: draft.framework_ids,
    cadence: draft.cadence,
    delivery: draft.delivery,
    recipients: parseRecipients(draft.recipientsText),
    format: draft.format ?? "pdf",
  };
  const problem = scheduleProblem(input);

  const save = async () => {
    if (problem || editing === undefined) return;
    setBusy(true);
    setMessage(undefined);
    try {
      if (editing === "") await api.createReportSchedule(input);
      else
        await api.updateReportSchedule(editing, {
          ...input,
          enabled: draft.enabled,
        });
      setEditing(undefined);
      setMessage({ tone: "success", text: "Schedule saved." });
      state.reload();
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not save",
      });
    } finally {
      setBusy(false);
    }
  };

  const remove = async (s: ReportSchedule) => {
    setMessage(undefined);
    try {
      await api.deleteReportSchedule(s.id);
      setMessage({ tone: "success", text: `Deleted “${s.name}”.` });
      state.reload();
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not delete",
      });
    }
  };

  const list = state.data ?? [];

  return (
    <section aria-labelledby="schedules-title" className="flex flex-col gap-3">
      <div>
        <SectionHead id="schedules-title" title="Scheduled reports" />
        <p className="-mt-1.5 text-[13px] text-foreground-secondary">
          A schedule produces one pack per framework each week, month or
          quarter, covering the period just ended, and emails it to the
          recipients or keeps it here for download.
        </p>
      </div>
      {!mailConfigured ? (
        <Notice tone="warning">
          This deployment has no mail relay configured, so packs cannot be
          emailed. Scheduled packs are saved here for download instead.
        </Notice>
      ) : null}
      {state.error ? <Notice>{state.error}</Notice> : null}
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      {list.length === 0 && state.data ? (
        <div className={CARD}>
          <EmptyState title="No schedules." />
        </div>
      ) : null}
      {list.length > 0 ? (
        <div className={cn(CARD, "overflow-hidden")}>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[960px] border-collapse text-sm">
              <thead>
                <tr className="bg-head">
                  <th scope="col" className={cn(TH, "pl-4")}>
                    Name
                  </th>
                  <th scope="col" className={TH}>
                    Frameworks
                  </th>
                  <th scope="col" className={TH}>
                    Cadence
                  </th>
                  <th scope="col" className={TH}>
                    Delivery
                  </th>
                  <th scope="col" className={TH}>
                    Next run
                  </th>
                  <th scope="col" className={TH}>
                    Last run
                  </th>
                  {canEdit ? (
                    <th scope="col" className={cn(TH, "pr-4")}>
                      <span className="sr-only">Actions</span>
                    </th>
                  ) : null}
                </tr>
              </thead>
              <tbody>
                {list.map((s) => (
                  <tr key={s.id} className={ROW}>
                    <td className="px-3 pl-4 font-medium text-foreground">
                      {s.name}
                      {!s.enabled ? (
                        <StatusChip
                          tone="neutral"
                          className="ml-2 align-middle"
                        >
                          paused
                        </StatusChip>
                      ) : null}
                    </td>
                    <td className="px-3 text-[13px] text-foreground-secondary">
                      {s.framework_ids
                        .map((id) => names.get(id) ?? id)
                        .join(", ")}
                    </td>
                    <td className="px-3 text-foreground">
                      {CADENCE_LABEL[s.cadence] ?? s.cadence}
                    </td>
                    <td className="max-w-[260px] px-3 text-[13px] text-foreground-secondary [overflow-wrap:anywhere]">
                      {s.delivery === "email"
                        ? `Email to ${s.recipients.join(", ")}`
                        : s.delivery === "link"
                          ? `Link to ${s.recipients.join(", ")}, expires after ${linkDays ?? 7} days`
                          : "Saved for download"}
                      {s.format === "csv_zip" ? " · CSV in a ZIP" : " · PDF"}
                    </td>
                    <td
                      className="px-3 text-[13px] text-foreground"
                      title={fullTime(s.next_run_at)}
                    >
                      {s.enabled ? fullTime(s.next_run_at) : "—"}
                    </td>
                    <td className="px-3 py-2 text-[13px] text-foreground">
                      {s.last_run_at ? relativeTime(s.last_run_at) : "never"}
                      {s.last_error ? (
                        <div className="text-[12px] text-tone-danger-fg">
                          {s.last_error}
                        </div>
                      ) : null}
                    </td>
                    {canEdit ? (
                      <td className="whitespace-nowrap px-3 pr-4 text-right">
                        <span className="inline-flex items-center gap-2">
                          <InfoTooltip
                            text={
                              s.delivery !== "download" && mailConfigured
                                ? `Makes this schedule's packs for the period that ended yesterday and emails them to ${s.recipients.length} ${s.recipients.length === 1 ? "recipient" : "recipients"} now; click twice to send. The next run stays as it is.`
                                : "Makes this schedule's packs for the period that ended yesterday now and lists them under History. The next run stays as it is."
                            }
                          >
                            <Button
                              variant="outline"
                              intent="share"
                              size="sm"
                              disabled={running !== undefined}
                              onClick={() => void runNow(s)}
                              onBlur={() =>
                                setArmedRun((a) => (a === s.id ? undefined : a))
                              }
                            >
                              <Play aria-hidden="true" />
                              {running === s.id
                                ? "Running…"
                                : armedRun === s.id
                                  ? `Send to ${s.recipients.length} now`
                                  : "Run now"}
                            </Button>
                          </InfoTooltip>
                          <Button
                            intent="configure"
                            size="sm"
                            onClick={() => onOpen(s)}
                          >
                            <Pencil aria-hidden="true" />
                            Edit
                          </Button>
                          <ConfirmButton
                            className="border border-intent-danger-border bg-intent-danger bg-none font-semibold text-intent-danger-foreground hover:bg-intent-danger hover:opacity-90"
                            label="Delete"
                            armedLabel="Delete schedule"
                            danger
                            onConfirm={() => remove(s)}
                          />
                        </span>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {canEdit && editing !== undefined ? (
        <div ref={formRef} className={cn(CARD, "overflow-hidden")}>
          <div className="border-b border-border border-t-[3px] border-t-primary bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))] px-5 py-3">
            <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
              {editing === "" ? "New schedule" : "Edit schedule"}
            </h3>
          </div>
          <div className="flex flex-col gap-4 p-5">
            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="schedule-name"
                className="text-[13px] font-medium text-foreground"
              >
                Name
              </label>
              <Input
                id="schedule-name"
                maxLength={120}
                value={draft.name}
                placeholder="Quarterly RBI and CERT-In"
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                className="max-w-md"
              />
            </div>
            <fieldset className="m-0 border-0 p-0">
              <legend className="mb-1.5 text-[13px] font-medium text-foreground">
                Frameworks
              </legend>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {frameworks.map((f) => {
                  const on = draft.framework_ids.includes(f.id);
                  return (
                    <label
                      key={f.id}
                      htmlFor={`sched-${f.id}`}
                      title={f.authority}
                      className={cn(
                        "flex cursor-pointer items-center gap-2 rounded-[10px] border px-3 py-2 text-[13px]",
                        on
                          ? "border-primary bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))] text-foreground"
                          : "border-border bg-card text-foreground-secondary hover:bg-muted/40",
                      )}
                    >
                      <input
                        id={`sched-${f.id}`}
                        type="checkbox"
                        className="size-4 accent-[var(--primary)]"
                        checked={on}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            framework_ids: e.target.checked
                              ? [...draft.framework_ids, f.id]
                              : draft.framework_ids.filter((x) => x !== f.id),
                          })
                        }
                      />{" "}
                      {f.name}
                    </label>
                  );
                })}
              </div>
            </fieldset>
            <div className="flex flex-wrap gap-4">
              <div className="flex flex-col gap-1.5 text-[13px] font-medium text-foreground">
                <label htmlFor="schedule-cadence">Cadence</label>
                <Select
                  value={draft.cadence}
                  onValueChange={(v) =>
                    setDraft({
                      ...draft,
                      cadence: v as ReportCadence,
                    })
                  }
                >
                  <SelectTrigger id="schedule-cadence">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {cadences.map((c) => (
                      <SelectItem key={c} value={c}>
                        {CADENCE_LABEL[c] ?? c}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex flex-col gap-1.5 text-[13px] font-medium text-foreground">
                <label htmlFor="schedule-delivery">Delivery</label>
                <Select
                  value={draft.delivery}
                  onValueChange={(v) =>
                    setDraft({
                      ...draft,
                      delivery: v as "email" | "download" | "link",
                    })
                  }
                >
                  <SelectTrigger id="schedule-delivery">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="email" disabled={!mailConfigured}>
                      Email the files
                    </SelectItem>
                    <SelectItem value="link" disabled={!linkReady}>
                      Email a link that expires after {linkDays ?? 7} days
                    </SelectItem>
                    <SelectItem value="download">
                      Save for download only
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="flex flex-col gap-1.5 text-[13px] font-medium text-foreground">
                <label htmlFor="schedule-format">Format</label>
                <Select
                  value={draft.format ?? "pdf"}
                  onValueChange={(v) =>
                    setDraft({ ...draft, format: v as PackFormat })
                  }
                >
                  <SelectTrigger id="schedule-format">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="pdf">PDF</SelectItem>
                    <SelectItem value="csv_zip">CSV files in a ZIP</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="schedule-recipients"
                className="text-[13px] font-medium text-foreground"
              >
                Recipients{" "}
                {draft.delivery === "download" ? "(optional, not emailed)" : ""}
              </label>
              <Input
                id="schedule-recipients"
                value={draft.recipientsText}
                placeholder="ciso@bank.example, auditor@firm.example"
                onChange={(e) =>
                  setDraft({ ...draft, recipientsText: e.target.value })
                }
                className="max-w-xl"
              />
            </div>
            {editing !== "" ? (
              <Switch
                checked={draft.enabled}
                onChange={(on) => setDraft({ ...draft, enabled: on })}
                label="Enabled"
              />
            ) : null}
            {problem ? (
              <p className="text-[12.5px] text-foreground-secondary">
                {problem}
              </p>
            ) : null}
          </div>
          <div className="flex gap-2 border-t border-border bg-head px-5 py-3">
            <Button onClick={save} disabled={busy || problem !== undefined}>
              {busy ? "Saving…" : "Save schedule"}
            </Button>
            <Button
              variant="ghost"
              className="text-foreground-secondary"
              onClick={() => setEditing(undefined)}
              disabled={busy}
            >
              Cancel
            </Button>
          </div>
        </div>
      ) : null}
    </section>
  );
}
