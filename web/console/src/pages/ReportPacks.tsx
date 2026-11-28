import { useMemo, useRef, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  CalendarClock,
  CalendarPlus,
  Check,
  Copy,
  CircleAlert,
  CircleCheck,
  Download,
  FileBadge,
  FileText,
  Files,
  History,
  Info,
  Pencil,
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
import { absoluteTime, formatBytes, relativeTime } from "../lib/format";
import {
  CADENCE_LABEL,
  defaultPeriod,
  generateProblem,
  packAuthor,
  packDelivery,
  packDownloadURL,
  parseRecipients,
  scheduleProblem,
} from "../lib/reportPacks";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { cn } from "@/lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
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
import { SearchBox, WindowChip, withinHours, type WindowOption } from "./govParts";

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
  f: { q: string; frameworks: string[]; hours: number },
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
      withinHours(p.generated_at, f.hours, now),
  );
}

type Framework = { id: string; name: string; authority: string };

const TH =
  "h-[42px] px-3 text-left align-middle font-sans text-xs font-semibold text-foreground-secondary";
const ROW =
  "h-[54px] border-b border-border/60 transition-colors last:border-0 hover:bg-muted/60";
const CARD = "rounded-lg border border-border bg-card shadow-sm";
const SELECT =
  "h-9 rounded-md border border-input bg-card px-2.5 text-sm text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring";
/** The pack cards' tile colours, in the mockup's order (its named
 *  `.tile ti-*` tiles: emerald, orange, indigo, violet). */
const TILE_TONES: IconTileTone[] = ["emerald", "orange", "indigo", "violet"];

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
  const canSchedule = session.role === "owner" || session.role === "admin";
  const stagger = useStaggerContainer();

  // The schedule form's state lives here so the header's New schedule
  // opens the same form the Scheduled reports section shows.
  // undefined: no form open; "" a new schedule; otherwise the id edited.
  const [editing, setEditing] = useState<string | undefined>();
  const [draft, setDraft] = useState<Draft>(emptyDraft());
  const [scheduleMessage, setScheduleMessage] = useState<
    { tone: "success" | "error"; text: string } | undefined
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
      () => formRef.current?.scrollIntoView?.({ block: "nearest", behavior: "smooth" }),
      0,
    );
  };

  const header = (
    <PageHeader
      title="Report packs"
      description="Ready-made evidence for auditors, built from this workspace's own records. Every file carries a SHA-256 hash."
      actions={
        canSchedule && m && editing === undefined ? (
          <InfoTooltip text="Opens the schedule form: a recurring pack, emailed to the recipients you choose or kept here for download.">
            <Button variant="outline" intent="share" className="px-3.5" onClick={() => openSchedule()}>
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
        <div className="grid gap-4 md:grid-cols-2">
          {Array.from({ length: 4 }).map((_, i) => (
            <BlockSkeleton key={i} rows={4} className="min-h-[220px]" />
          ))}
        </div>
      </div>
    );
  }
  if (meta.error && !meta.data)
    return (
      <div className="flex flex-col gap-5">
        {header}
        <div className={CARD}>
          <ErrorState what="report packs" onRetry={meta.reload} hint={meta.error} />
        </div>
      </div>
    );
  if (!m) return null;
  const names = new Map(m.frameworks.map((f) => [f.id, f.name]));

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants} className="flex flex-col gap-[18px]">
        {header}
        <StatBand
          cells={statCells(m.frameworks, schedules.data ?? [], packs.data)}
        />
      </motion.div>

      <motion.div
        variants={StaggerChildVariants}
        className="flex items-start gap-2.5 rounded-lg border border-border bg-card px-4 py-3 text-[13px] text-foreground-secondary"
      >
        <Info aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
        <span>
          Evidence in a pack is masked: it carries counts and measurements,
          never a matched value or a person's name. Each control shows the date
          range its status was observed over, from the daily compliance record.
        </span>
      </motion.div>

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <Generate
          frameworks={m.frameworks}
          compliance={compliance.data?.frameworks}
          packs={packs.data ?? []}
          schedules={schedules.data ?? []}
          onDone={() => packs.reload()}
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
          canEdit={canSchedule}
          editing={editing}
          setEditing={setEditing}
          draft={draft}
          setDraft={setDraft}
          message={scheduleMessage}
          setMessage={setScheduleMessage}
          onOpen={openSchedule}
          formRef={formRef}
        />
      </motion.div>

      <motion.section
        variants={StaggerChildVariants}
        className="min-w-0"
        aria-labelledby="history-title"
      >
        <SectionHead
          id="history-title"
          title="History"
          sub="Each pack is kept three years, then deleted, so this list hands back the very file that was sent; downloads are recorded in the audit log."
        />
        {packs.error ? (
          <div className={CARD}>
            <ErrorState what="pack history" onRetry={packs.reload} hint={packs.error} />
          </div>
        ) : packs.data && packs.data.length === 0 ? (
          <div className={CARD}>
            <EmptyState title="No packs yet." hint="Generate one above." />
          </div>
        ) : packs.data && packs.data.length > 0 ? (
          <PackHistory packs={packs.data} />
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
    cadences.length === 1 ? (CADENCE_LABEL[cadences[0]!] ?? cadences[0]!).toLowerCase() : undefined;
  const nextSchedule = enabled
    .filter((s) => s.next_run_at)
    .sort((a, b) => a.next_run_at!.localeCompare(b.next_run_at!))[0];
  const emailed =
    nextSchedule?.delivery === "email" && nextSchedule.recipients.length > 0;
  return [
    {
      key: "frameworks",
      icon: <Files />,
      tileTone: "c1",
      value: frameworks.length,
      label: frameworks.length === 1 ? "pack ready to generate" : "packs ready to generate",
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
        ? new Date(next).toLocaleDateString("en-GB", { day: "numeric", month: "short" })
        : "—",
      label: next ? (emailed ? "next scheduled send" : "next scheduled pack") : "no schedule running",
      hint: next
        ? `The earliest next run of an enabled schedule: ${absoluteTime(next)}${emailed ? `, emailed to ${nextSchedule!.recipients.join(", ")}` : ", kept here for download"}.`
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
      <h2 id={id} className="text-base font-semibold tracking-tight text-foreground">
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
 * One card per framework, as on the mockup: its ring and what the pack
 * covers, when it was last made and which schedules include it, and
 * Generate PDF for that framework alone. Ticking Include on several cards
 * and choosing a period in the bar below the cards makes them in one go --
 * the same request as before (any number of frameworks, one period); the
 * per-card button uses that period too.
 */
function Generate({
  frameworks,
  compliance,
  packs,
  schedules,
  onDone,
  onSetUp,
}: {
  frameworks: Framework[];
  compliance?: ComplianceFramework[];
  packs: ReportPack[];
  schedules: ReportSchedule[];
  onDone: () => void;
  onSetUp?: (frameworkId: string) => void;
}) {
  const initial = defaultPeriod();
  const [chosen, setChosen] = useState<string[]>([]);
  const [from, setFrom] = useState(initial.from);
  const [to, setTo] = useState(initial.to);
  // What is being generated: "several" for the bar, or one framework id.
  const [busy, setBusy] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [made, setMade] = useState<ReportPack[] | undefined>();

  const problem = generateProblem(chosen, from, to);
  const toggle = (id: string, on: boolean) =>
    setChosen((c) => (on ? [...c, id] : c.filter((x) => x !== id)));

  const run = async (ids: string[], what: string) => {
    setBusy(what);
    setError(undefined);
    setMade(undefined);
    try {
      setMade(await api.generateReportPacks({ framework_ids: ids, from, to }));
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

  return (
    <section aria-labelledby="generate-title" className="flex flex-col gap-4">
      <h2 id="generate-title" className="sr-only">
        Generate a pack
      </h2>
      {error ? <Notice>{error}</Notice> : null}
      {made && made.length > 0 ? (
        <Notice tone="success">
          Ready:{" "}
          {made.map((p, i) => (
            <span key={p.id}>
              {i > 0 ? ", " : null}
              <a className="text-link underline-offset-4 hover:underline" href={packDownloadURL(p.id)}>
                {p.framework_name} (PDF)
              </a>
            </span>
          ))}
          .
        </Notice>
      ) : null}
      <fieldset className="m-0 min-w-0 border-0 p-0">
        <legend className="sr-only">Frameworks</legend>
        <div className="grid gap-4 md:grid-cols-2">
          {frameworks.map((f, i) => (
            <FrameworkCard
              key={f.id}
              framework={f}
              status={compliance?.find((c) => c.id === f.id)}
              tone={TILE_TONES[i % TILE_TONES.length]!}
              chosen={chosen.includes(f.id)}
              onToggle={(on) => toggle(f.id, on)}
              last={packs.find((p) => p.framework_id === f.id)}
              schedules={schedules.filter((s) => s.framework_ids.includes(f.id))}
              period={`${from} to ${to}`}
              generating={busy === f.id}
              disabled={busy !== undefined || generateProblem([f.id], from, to) !== undefined}
              disabledWhy={generateProblem([f.id], from, to)}
              onGenerate={() => void run([f.id], f.id)}
              onSetUp={onSetUp ? () => onSetUp(f.id) : undefined}
            />
          ))}
        </div>
      </fieldset>
      {/* Product features beyond the mockup -- a period of your own and
          several frameworks at once -- in one bar under the cards. */}
      <div className={cn(CARD, "flex flex-wrap items-end gap-3 p-4")}>
        <div className="min-w-0 flex-1 basis-56">
          <div className="text-[15px] font-semibold tracking-tight text-foreground">
            Period and several at once
          </div>
          <p className="text-[13px] text-foreground-secondary">
            {chosen.length === 0
              ? "Every Generate PDF covers this period. Tick Include on several cards to make them together."
              : `${chosen.length} ${chosen.length === 1 ? "framework" : "frameworks"} chosen: one PDF each.`}
          </p>
        </div>
        <label className="flex flex-col gap-1 text-[12.5px] text-foreground-secondary">
          From
          <Input
            type="date"
            value={from}
            max={to}
            onChange={(e) => setFrom(e.target.value)}
            className="w-[160px]"
          />
        </label>
        <label className="flex flex-col gap-1 text-[12.5px] text-foreground-secondary">
          To
          <Input
            type="date"
            value={to}
            min={from}
            onChange={(e) => setTo(e.target.value)}
            className="w-[160px]"
          />
        </label>
        <InfoTooltip text="Builds one PDF per ticked framework for this period from live data; it is added to Pack history and nothing is sent.">
          <Button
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
    </section>
  );
}

/** "What's included": the framework's controls as the pack carries them,
 *  covered ones first, six at most. */
function Included({ fw }: { fw: ComplianceFramework }) {
  const order = { satisfied: 0, gap: 1, manual: 2, unknown: 3 } as const;
  const controls = [...fw.controls].sort((a, b) => order[a.status] - order[b.status]);
  const shown = controls.slice(0, 6);
  const rest = controls.length - shown.length;
  if (controls.length === 0) return null;
  const note = { satisfied: "", gap: ": open item", manual: ": not covered", unknown: ": not checked" } as const;
  return (
    <div>
      <div className="mb-2 text-[12.5px] text-muted-foreground">What&rsquo;s included</div>
      <ul className="m-0 grid list-none grid-cols-1 gap-x-4 gap-y-1.5 p-0 text-[13px] text-foreground sm:grid-cols-2">
        {shown.map((c) => (
          <li key={c.ref} className="flex items-start gap-2">
            {c.status === "satisfied" ? (
              <CircleCheck aria-label="Covered" className="mt-0.5 size-3.5 shrink-0 text-tone-success-dot" />
            ) : (
              <CircleAlert aria-label="Not covered" className="mt-0.5 size-3.5 shrink-0 text-tone-warning-dot" />
            )}
            <span>
              {c.title}
              {note[c.status]}
            </span>
          </li>
        ))}
      </ul>
      {rest > 0 ? (
        <div className="mt-1.5 text-[12.5px] text-muted-foreground">
          and {rest} more {rest === 1 ? "control" : "controls"}
        </div>
      ) : null}
    </div>
  );
}

function FrameworkCard({
  framework: f,
  status,
  tone,
  chosen,
  onToggle,
  last,
  schedules,
  period,
  generating,
  disabled,
  disabledWhy,
  onGenerate,
  onSetUp,
}: {
  framework: Framework;
  status?: ComplianceFramework;
  tone: IconTileTone;
  chosen: boolean;
  onToggle: (on: boolean) => void;
  last?: ReportPack;
  schedules: ReportSchedule[];
  period: string;
  generating: boolean;
  disabled: boolean;
  disabledWhy?: string;
  onGenerate: () => void;
  onSetUp?: () => void;
}) {
  const id = `gen-${f.id}`;
  const label = FRAMEWORK_LABEL[f.id];
  const pct = status ? ringPct(status) : undefined;
  return (
    <article
      className={cn(
        CARD,
        "flex flex-col gap-4 p-5 transition-shadow",
        chosen &&
          "border-primary bg-[color-mix(in_srgb,var(--primary)_5%,var(--card))] shadow-[0_0_0_1px_var(--primary),0_0_0_5px_color-mix(in_srgb,var(--primary)_12%,transparent)]",
      )}
    >
      <div className="flex items-start gap-3">
        <IconTile tone={tone}>
          <FileBadge />
        </IconTile>
        <div className="min-w-0 flex-1">
          <h3
            className="text-[15px] font-semibold tracking-tight text-foreground"
            title={label ? f.name : undefined}
          >
            {label ? label.short : f.name}
          </h3>
          <p className="flex min-w-0 items-center gap-1.5 text-xs leading-[18px] text-muted-foreground">
            {label ? (
              <>
                <span className="shrink-0 rounded-[4px] border border-border px-1 font-mono text-[11px] leading-[16px]">
                  {label.region}
                </span>
                <span className="truncate">{label.scope}</span>
              </>
            ) : (
              <span className="truncate">{f.authority}</span>
            )}
          </p>
        </div>
        {status && pct !== undefined ? (
          <Ring
            pct={pct}
            noGaps={status.summary.gaps === 0}
            size={46}
            stroke={5}
            title={
              pct === null
                ? "This framework has no controls to evidence"
                : `${pct}% of this framework's controls are evidenced today`
            }
          />
        ) : null}
      </div>
      {status ? <Included fw={status} /> : null}
      <dl className="grid gap-3 rounded-[10px] bg-muted/60 px-3.5 py-3 text-[13px] sm:grid-cols-2">
        <div className="min-w-0">
          <dt className="text-[12px] text-foreground-secondary">Last generated</dt>
          <dd className="m-0 text-foreground">
            {last ? (
              <span title={absoluteTime(last.generated_at)}>
                {new Date(last.generated_at).toLocaleDateString("en-GB", {
                  day: "numeric",
                  month: "short",
                  year: "numeric",
                })}{" "}
                · {formatBytes(last.size_bytes)}
              </span>
            ) : (
              <span className="text-foreground-secondary">Not yet</span>
            )}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-[12px] text-foreground-secondary">Schedule</dt>
          <dd className="m-0 text-foreground [overflow-wrap:anywhere]">
            {schedules.length === 0 ? (
              <span className="text-foreground-secondary">
                Not scheduled
                {onSetUp ? (
                  <>
                    {" · "}
                    <InfoTooltip text="Opens the schedule form with this framework ticked.">
                      <button
                        type="button"
                        onClick={onSetUp}
                        className="font-medium text-link underline-offset-2 hover:underline"
                      >
                        set up
                      </button>
                    </InfoTooltip>
                  </>
                ) : null}
              </span>
            ) : (
              schedules.map((s) => (
                <div key={s.id}>
                  {CADENCE_LABEL[s.cadence] ?? s.cadence}
                  {s.delivery === "email" && s.recipients.length > 0
                    ? ` → ${s.recipients.join(", ")}`
                    : " · saved for download"}
                  {!s.enabled ? (
                    <span className="text-foreground-secondary"> (paused)</span>
                  ) : null}
                </div>
              ))
            )}
          </dd>
        </div>
      </dl>
      <div className="mt-auto flex items-center gap-2">
        <InfoTooltip text={`Builds this framework's PDF for ${period} from live data now; it is added to Pack history and nothing is sent.`}>
          <Button
            size="sm"
            className="h-[30px] px-2.5 text-[13px]"
            onClick={onGenerate}
            disabled={disabled}
            title={disabledWhy}
          >
            <FileText aria-hidden="true" />
            {generating ? "Generating…" : "Generate PDF"}
          </Button>
        </InfoTooltip>
        <span className="flex-1" aria-hidden="true" />
        <label
          htmlFor={id}
          title={f.authority}
          className={cn(
            "inline-flex h-[30px] cursor-pointer items-center gap-2 rounded-md border px-2.5 text-[13px] font-medium",
            chosen
              ? "border-primary bg-[color-mix(in_srgb,var(--primary)_10%,var(--card))] text-foreground"
              : "border-transparent bg-[color-mix(in_srgb,var(--primary)_9%,transparent)] text-link",
          )}
        >
          <input
            id={id}
            type="checkbox"
            className="size-4 accent-[var(--primary)]"
            checked={chosen}
            onChange={(e) => onToggle(e.target.checked)}
          />
          <span>
            Include <span className="sr-only">{f.name}</span>
          </span>
        </label>
      </div>
    </article>
  );
}

/** report-packs.html's History: a filter bar over the packs loaded, the
 *  table, and a footer that says what is shown. */
function PackHistory({ packs }: { packs: ReportPack[] }) {
  const [q, setQ] = useState("");
  const [frameworks, setFrameworks] = useState<string[]>([]);
  const [hours, setHours] = useState(0);
  const [oldestFirst, setOldestFirst] = useState(false);
  const shown = useMemo(() => {
    const f = filterPacks(packs, { q, frameworks, hours });
    return oldestFirst ? [...f].reverse() : f;
  }, [packs, q, frameworks, hours, oldestFirst]);
  const counts: Record<string, number> = {};
  const labels: Record<string, string> = {};
  for (const p of packs) {
    counts[p.framework_id] = (counts[p.framework_id] ?? 0) + 1;
    labels[p.framework_id] = FRAMEWORK_LABEL[p.framework_id]?.short ?? p.framework_name ?? p.framework_id;
  }
  const filtered = q.trim() !== "" || frameworks.length > 0;
  const range = HISTORY_RANGES.find((r) => r.hours === hours)?.label.toLowerCase() ?? "all time";
  const capped = packs.length >= PACKS_CAP;
  return (
    <>
      <div data-slot="dt-bar" className="mb-3 flex flex-wrap items-center gap-2">
        <InfoTooltip text="Narrows the packs listed to those whose framework, recipient, author or schedule contain these words.">
          <span className="inline-flex">
            <SearchBox value={q} onChange={setQ} placeholder="Filter by pack or recipient…" />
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
              setFrameworks((l) => (l.includes(v) ? l.filter((x) => x !== v) : [...l, v])),
            onClear: () => setFrameworks([]),
            hint: "Shows only the packs of the frameworks you pick.",
          }}
        />
        {filtered ? (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setQ("");
              setFrameworks([]);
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
          <EmptyState title="No pack matches these filters." hint="Widen the range or reset a filter." />
        ) : (
          <PackTable
            packs={shown}
            oldestFirst={oldestFirst}
            onSort={() => setOldestFirst((o) => !o)}
          />
        )}
      </div>
      <div className="px-1 pt-3 text-[13px] text-muted-foreground">
        {shown.length === packs.length
          ? `${packs.length} ${packs.length === 1 ? "file" : "files"}`
          : `${shown.length} of ${packs.length} files`}{" "}
        · {range} · {oldestFirst ? "oldest first" : "newest first"}
        {capped ? ` · only the newest ${PACKS_CAP} are loaded` : ""}
      </div>
    </>
  );
}

/** The hash, with a button that copies all of it (report-packs.html). */
function HashCell({ hash }: { hash: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <span className="inline-flex items-center gap-1">
      <span className="font-mono text-[12px] text-foreground-secondary" title={`SHA-256 ${hash}`}>
        {shortHash(hash)}
      </span>
      <InfoTooltip text="Copies the full SHA-256 so it can be compared with the auditor's copy.">
        <button
          type="button"
          aria-label="Copy full hash"
          onClick={() => {
            void navigator.clipboard?.writeText(hash).then(() => setCopied(true));
          }}
          className="grid size-6 place-items-center rounded-[6px] text-muted-foreground hover:bg-muted hover:text-foreground"
        >
          {copied ? (
            <Check aria-hidden="true" className="size-3.5 text-tone-success-dot" />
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
  oldestFirst,
  onSort,
}: {
  packs: ReportPack[];
  oldestFirst: boolean;
  onSort: () => void;
}) {
  const phone = useMediaQuery("(max-width: 767.98px)");
  if (phone) {
    return (
      <ul aria-label="Packs" className="m-0 list-none p-0">
        {packs.map((p) => (
          <li key={p.id} className="flex flex-col gap-1 border-b border-border/60 px-4 py-3 last:border-0">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-foreground">
                {p.framework_name || p.framework_id}
              </span>
              <span className="text-[12px] text-foreground-secondary">PDF</span>
            </div>
            <div className="text-[13px] text-foreground-secondary">
              {p.period_from} to {p.period_to} ·{" "}
              <span title={absoluteTime(p.generated_at)}>{relativeTime(p.generated_at)}</span>{" "}
              · {packAuthor(p)}
            </div>
            <div className="text-[12.5px] text-foreground-secondary">
              <Controls p={p} /> · <Delivery p={p} />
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
      <table className="w-full min-w-[980px] border-collapse text-sm">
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
                title={oldestFirst ? "Oldest first; click for newest first" : "Newest first; click for oldest first"}
                className="-ml-1.5 inline-flex items-center gap-1 rounded-[6px] px-1.5 py-1 font-semibold hover:bg-muted hover:text-foreground"
              >
                Generated
                {oldestFirst ? <ArrowUp size={12} aria-hidden="true" /> : <ArrowDown size={12} aria-hidden="true" />}
              </button>
            </th>
            <th scope="col" className={TH}>Pack</th>
            <th scope="col" className={TH}>Period</th>
            <th scope="col" className={TH}>Size</th>
            <th scope="col" className={TH}>
              <InfoTooltip text="SHA-256 of the file; compare it with the auditor's copy. Hover a hash for all of it.">
                <span tabIndex={0} className="cursor-help">SHA-256</span>
              </InfoTooltip>
            </th>
            <th scope="col" className={TH}>Sent to</th>
            <th scope="col" className={cn(TH, "pr-4")}>
              <span className="sr-only">Download</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {packs.map((p) => (
            <tr key={p.id} className={ROW}>
              <td className="px-3 py-2 pl-4">
                <div className="whitespace-nowrap text-foreground" title={absoluteTime(p.generated_at)}>
                  {relativeTime(p.generated_at)}
                </div>
                <div className="text-[12px] text-foreground-secondary">{packAuthor(p)}</div>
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
              <td className="whitespace-nowrap px-3 tabular-nums text-foreground-secondary">
                {formatBytes(p.size_bytes)}
              </td>
              <td className="px-3">
                <HashCell hash={p.sha256} />
              </td>
              <td className="max-w-[260px] px-3 text-[12.5px] text-foreground-secondary [overflow-wrap:anywhere]">
                <Delivery p={p} />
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

/** packDelivery's words; a failed email also gets a danger chip so it is
 *  seen in a column of addresses. */
function Delivery({ p }: { p: ReportPack }) {
  if (p.email_error) {
    return (
      <span className="inline-flex flex-wrap items-center gap-1.5">
        <span className={cn(CHIP_TINT, STATUS_TONE_CLASS.danger)}>Email failed</span>
        <span>{p.email_error}</span>
      </span>
    );
  }
  return <>{packDelivery(p)}</>;
}

function DownloadLink({ p }: { p: ReportPack }) {
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <a
        className={buttonVariants({ variant: "ghost", size: "sm", className: "text-link" })}
        href={packDownloadURL(p.id)}
        title={`SHA-256 ${p.sha256}`}
      >
        <Download aria-hidden="true" />
        Download PDF
      </a>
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
  canEdit,
  editing,
  setEditing,
  draft,
  setDraft,
  message,
  setMessage,
  onOpen,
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
  canEdit: boolean;
  editing: string | undefined;
  setEditing: (v: string | undefined) => void;
  draft: Draft;
  setDraft: (d: Draft) => void;
  message: { tone: "success" | "error"; text: string } | undefined;
  setMessage: (m: { tone: "success" | "error"; text: string } | undefined) => void;
  onOpen: (s?: ReportSchedule) => void;
  formRef: React.RefObject<HTMLDivElement | null>;
}) {
  const [busy, setBusy] = useState(false);

  const input: ReportScheduleInput = {
    name: draft.name.trim(),
    framework_ids: draft.framework_ids,
    cadence: draft.cadence,
    delivery: draft.delivery,
    recipients: parseRecipients(draft.recipientsText),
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
            <table className="w-full min-w-[860px] border-collapse text-sm">
              <thead>
                <tr className="bg-head">
                  <th scope="col" className={cn(TH, "pl-4")}>Name</th>
                  <th scope="col" className={TH}>Frameworks</th>
                  <th scope="col" className={TH}>Cadence</th>
                  <th scope="col" className={TH}>Delivery</th>
                  <th scope="col" className={TH}>Next run</th>
                  <th scope="col" className={TH}>Last run</th>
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
                        <StatusChip tone="neutral" className="ml-2 align-middle">
                          paused
                        </StatusChip>
                      ) : null}
                    </td>
                    <td className="px-3 text-[13px] text-foreground-secondary">
                      {s.framework_ids.map((id) => names.get(id) ?? id).join(", ")}
                    </td>
                    <td className="px-3 text-foreground">
                      {CADENCE_LABEL[s.cadence] ?? s.cadence}
                    </td>
                    <td className="max-w-[260px] px-3 text-[13px] text-foreground-secondary [overflow-wrap:anywhere]">
                      {s.delivery === "email"
                        ? `Email to ${s.recipients.join(", ")}`
                        : "Saved for download"}
                    </td>
                    <td className="px-3 text-[13px] text-foreground" title={absoluteTime(s.next_run_at)}>
                      {s.enabled ? absoluteTime(s.next_run_at) : "—"}
                    </td>
                    <td className="px-3 py-2 text-[13px] text-foreground">
                      {s.last_run_at ? relativeTime(s.last_run_at) : "never"}
                      {s.last_error ? (
                        <div className="text-[12px] text-tone-danger-fg">{s.last_error}</div>
                      ) : null}
                    </td>
                    {canEdit ? (
                      <td className="whitespace-nowrap px-3 pr-4 text-right">
                        <span className="inline-flex items-center gap-2">
                          <Button intent="configure" size="sm" onClick={() => onOpen(s)}>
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
        <div
          ref={formRef}
          className={cn(CARD, "overflow-hidden")}
        >
          <div className="border-b border-border border-t-[3px] border-t-primary bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))] px-5 py-3">
            <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
              {editing === "" ? "New schedule" : "Edit schedule"}
            </h3>
          </div>
          <div className="flex flex-col gap-4 p-5">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="schedule-name" className="text-[13px] font-medium text-foreground">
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
              <label className="flex flex-col gap-1.5 text-[13px] font-medium text-foreground">
                Cadence
                <select
                  className={SELECT}
                  value={draft.cadence}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      cadence: e.target.value as ReportCadence,
                    })
                  }
                >
                  {cadences.map((c) => (
                    <option key={c} value={c}>
                      {CADENCE_LABEL[c] ?? c}
                    </option>
                  ))}
                </select>
              </label>
              <label className="flex flex-col gap-1.5 text-[13px] font-medium text-foreground">
                Delivery
                <select
                  className={SELECT}
                  value={draft.delivery}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      delivery: e.target.value as "email" | "download",
                    })
                  }
                >
                  <option value="email" disabled={!mailConfigured}>
                    Email the PDFs
                  </option>
                  <option value="download">Save for download only</option>
                </select>
              </label>
            </div>
            <div className="flex flex-col gap-1.5">
              <label htmlFor="schedule-recipients" className="text-[13px] font-medium text-foreground">
                Recipients{" "}
                {draft.delivery === "email" ? "" : "(optional, not emailed)"}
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
              <p className="text-[12.5px] text-foreground-secondary">{problem}</p>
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
