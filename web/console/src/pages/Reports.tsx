import { useState } from "react";
import { CalendarClock, Download, Link2, Play, Save } from "lucide-react";
import type { SessionInfo } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { cn } from "@/lib/utils";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ConfirmButton, Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import {
  exportURL,
  lastDays,
  parseRecipients,
  periodProblem,
  reportFileURL,
  reportsApi,
  type BuiltinReport,
  type ExportFormat,
  type ReportOutput,
  type ReportsCatalog,
  type ReportSpec,
  type RunPeriod,
  type SavedReport,
  type SharedReportLink,
} from "../lib/reports";
import { ReportRun } from "./reportView";
import { ReportBuilder } from "./ReportBuilder";

/*
 * Reports (PRD 19). Executive and operational reports over the workspace's
 * own records, run for a period and compared with the period before it;
 * a builder for custom reports; and saved reports, which can be shared by
 * link and delivered on a schedule. Readers of reports (owner, admin,
 * auditor) see this page; scheduling and sharing are an owner's or admin's,
 * as for report packs.
 */

type Tab = "reports" | "builder" | "saved" | "delivery";

const TABS: { id: Tab; label: string }[] = [
  { id: "reports", label: "Reports" },
  { id: "builder", label: "Custom report" },
  { id: "saved", label: "Saved reports" },
  { id: "delivery", label: "Schedules and links" },
];

const FORMATS: ExportFormat[] = ["csv", "xlsx", "pdf"];

function PeriodBar({
  period,
  onChange,
  maxDays,
}: {
  period: RunPeriod;
  onChange: (p: RunPeriod) => void;
  maxDays: number;
}) {
  const problem = periodProblem(period, maxDays);
  return (
    <div className="flex flex-wrap items-end gap-3" aria-label="Report period">
      <label className="text-[13px]">
        <span className="block text-muted-foreground">From</span>
        <Input
          type="date"
          aria-label="From"
          value={period.from}
          onChange={(e) => onChange({ ...period, from: e.target.value })}
        />
      </label>
      <label className="text-[13px]">
        <span className="block text-muted-foreground">To</span>
        <Input
          type="date"
          aria-label="To"
          value={period.to}
          onChange={(e) => onChange({ ...period, to: e.target.value })}
        />
      </label>
      <div className="flex gap-1">
        {[7, 30, 90].map((d) => (
          <Button
            key={d}
            variant="outline"
            size="sm"
            onClick={() =>
              onChange({ ...lastDays(d), compare: period.compare })
            }
          >
            Last {d} days
          </Button>
        ))}
      </div>
      <label className="flex items-center gap-1.5 text-[13px]">
        <input
          type="checkbox"
          checked={period.compare}
          onChange={(e) => onChange({ ...period, compare: e.target.checked })}
        />
        Compare with the previous period
      </label>
      {problem && (
        <p className="w-full text-[13px] text-tone-danger-fg" role="alert">
          {problem}
        </p>
      )}
    </div>
  );
}

function ExportLinks({
  target,
  period,
}: {
  target: { builtin: string } | { saved: string };
  period: RunPeriod;
}) {
  return (
    <div className="flex flex-wrap gap-2">
      {FORMATS.map((f) => (
        <a
          key={f}
          href={exportURL(target, period, f)}
          className={buttonVariants({ variant: "outline", size: "sm" })}
        >
          <Download /> {f.toUpperCase()}
        </a>
      ))}
    </div>
  );
}

function BuiltinList({
  title,
  reports,
  onRun,
}: {
  title: string;
  reports: BuiltinReport[];
  onRun: (b: BuiltinReport) => void;
}) {
  return (
    <section className="space-y-2" aria-label={title}>
      <h2 className="text-base font-semibold">{title}</h2>
      <ul className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
        {reports.map((b) => (
          <li
            key={b.id}
            className="flex flex-col justify-between gap-2 rounded-lg border border-border bg-card p-3"
          >
            <div>
              <div className="font-medium">{b.title}</div>
              <p className="text-[13px] text-muted-foreground">
                {b.description}
              </p>
            </div>
            <div>
              <Button
                size="sm"
                onClick={() => onRun(b)}
                aria-label={`Run ${b.title}`}
              >
                <Play /> Run
              </Button>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** One built-in or saved report, run for the period. */
function RunPanel({
  title,
  run,
  target,
  period,
  onSave,
  onOpenInBuilder,
  onClose,
}: {
  title: string;
  run: { loading: boolean; error?: string; out?: ReportOutput };
  target: { builtin: string } | { saved: string };
  period: RunPeriod;
  onSave?: () => void;
  onOpenInBuilder?: (spec: ReportSpec) => void;
  onClose: () => void;
}) {
  return (
    <section
      className="space-y-3 rounded-lg border border-border bg-card p-4"
      aria-label={`${title} report`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-semibold">{title}</h2>
        <div className="flex flex-wrap items-center gap-2">
          <ExportLinks target={target} period={period} />
          {onSave && (
            <Button variant="secondary" size="sm" onClick={onSave}>
              <Save /> Save to schedule or share
            </Button>
          )}
          {onOpenInBuilder && run.out?.sections[0] && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                const first = run.out?.sections[0];
                if (first) onOpenInBuilder(first.spec);
              }}
            >
              Open in the builder
            </Button>
          )}
          <Button variant="ghost" size="sm" onClick={onClose}>
            Close
          </Button>
        </div>
      </div>
      {run.loading && <BlockSkeleton />}
      {run.error && <Notice>{run.error}</Notice>}
      {run.out && <ReportRun out={run.out} />}
    </section>
  );
}

function useRun() {
  const [state, setState] = useState<{
    key?: string;
    title?: string;
    target?: { builtin: string } | { saved: string };
    loading: boolean;
    error?: string;
    out?: ReportOutput;
  }>({ loading: false });
  const start = async (
    key: string,
    title: string,
    target: { builtin: string } | { saved: string },
    load: () => Promise<ReportOutput>,
  ) => {
    setState({ key, title, target, loading: true });
    try {
      const out = await load();
      setState({ key, title, target, loading: false, out });
    } catch (err) {
      setState({
        key,
        title,
        target,
        loading: false,
        error: (err as Error).message,
      });
    }
  };
  return { state, start, close: () => setState({ loading: false }) };
}

function ShareForm({
  report,
  period,
  onDone,
}: {
  report: SavedReport;
  period: RunPeriod;
  onDone: () => void;
}) {
  const [format, setFormat] = useState<ExportFormat>("pdf");
  const [days, setDays] = useState(7);
  const [label, setLabel] = useState("");
  const [shared, setShared] = useState<SharedReportLink | undefined>();
  const [error, setError] = useState<string | undefined>();
  const share = async () => {
    setError(undefined);
    try {
      setShared(
        await reportsApi.share(report.id, { ...period, format, days, label }),
      );
      onDone();
    } catch (err) {
      setError((err as Error).message);
    }
  };
  return (
    <div
      className="space-y-2 rounded-md border border-border p-3"
      aria-label="Share by link"
    >
      <p className="text-[13px] text-muted-foreground">
        Makes the file for the chosen period now and an expiring link to exactly
        that file. Every download is recorded in the audit log, and the link can
        be revoked under Schedules and links.
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Select
          value={format}
          onValueChange={(v) => setFormat(v as ExportFormat)}
        >
          <SelectTrigger aria-label="Share format" size="sm">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {FORMATS.map((f) => (
              <SelectItem key={f} value={f}>
                {f.toUpperCase()}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select
          value={String(days)}
          onValueChange={(v) => setDays(Number(v))}
        >
          <SelectTrigger aria-label="Link lasts" size="sm">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="1">1 day</SelectItem>
            <SelectItem value="7">7 days</SelectItem>
            <SelectItem value="30">30 days</SelectItem>
          </SelectContent>
        </Select>
        <Input
          aria-label="Who the link is for"
          className="w-56"
          placeholder="Who it is for (optional)"
          value={label}
          onChange={(e) => setLabel(e.target.value)}
        />
        <Button size="sm" onClick={share}>
          <Link2 /> Make link
        </Button>
      </div>
      {error && <Notice>{error}</Notice>}
      {shared && (
        <Notice tone="success">
          Link made. Copy it now; it is not shown again:{" "}
          <code className="break-all">{shared.url ?? shared.path}</code>
        </Notice>
      )}
    </div>
  );
}

function ScheduleForm({
  report,
  catalog,
  onDone,
}: {
  report: SavedReport;
  catalog: ReportsCatalog;
  onDone: () => void;
}) {
  const [cadence, setCadence] = useState("monthly");
  const [delivery, setDelivery] = useState(
    catalog.mail_configured ? "email" : "download",
  );
  const [format, setFormat] = useState<ExportFormat>("pdf");
  const [recipients, setRecipients] = useState("");
  const [compare, setCompare] = useState(true);
  const [error, setError] = useState<string | undefined>();
  const save = async () => {
    setError(undefined);
    try {
      await reportsApi.createSchedule({
        report_id: report.id,
        cadence,
        delivery,
        format,
        recipients: parseRecipients(recipients),
        compare,
      });
      onDone();
    } catch (err) {
      setError((err as Error).message);
    }
  };
  return (
    <div
      className="space-y-2 rounded-md border border-border p-3"
      aria-label="Schedule"
    >
      <p className="text-[13px] text-muted-foreground">
        Runs at 02:00 UTC on each boundary for the week, month or quarter that
        just ended, like report-pack schedules.
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Select value={cadence} onValueChange={setCadence}>
          <SelectTrigger aria-label="Cadence" size="sm">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {catalog.cadences.map((c) => (
              <SelectItem key={c} value={c}>
                {c}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={delivery} onValueChange={setDelivery}>
          <SelectTrigger aria-label="Delivery" size="sm">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="email">Email the file</SelectItem>
            <SelectItem value="link" disabled={!catalog.link_ready}>
              Email a link
            </SelectItem>
            <SelectItem value="download">Keep for download</SelectItem>
          </SelectContent>
        </Select>
        <Select
          value={format}
          onValueChange={(v) => setFormat(v as ExportFormat)}
        >
          <SelectTrigger aria-label="Schedule format" size="sm">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {FORMATS.map((f) => (
              <SelectItem key={f} value={f}>
                {f.toUpperCase()}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <label className="flex items-center gap-1.5 text-[13px]">
          <input
            type="checkbox"
            checked={compare}
            onChange={(e) => setCompare(e.target.checked)}
          />
          Compare with the previous period
        </label>
      </div>
      {delivery !== "download" && (
        <Input
          aria-label="Recipients"
          placeholder="Email addresses, separated by commas"
          value={recipients}
          onChange={(e) => setRecipients(e.target.value)}
        />
      )}
      {!catalog.mail_configured && (
        <p className="text-[13px] text-muted-foreground">
          No mail relay is configured, so scheduled files are kept for download.
        </p>
      )}
      <Button size="sm" onClick={save}>
        <CalendarClock /> Create schedule
      </Button>
      {error && <Notice>{error}</Notice>}
    </div>
  );
}

function SavedList({
  catalog,
  session,
  period,
  saved,
  onRun,
  reload,
}: {
  catalog: ReportsCatalog;
  session: SessionInfo;
  period: RunPeriod;
  saved: SavedReport[];
  onRun: (r: SavedReport) => void;
  reload: () => void;
}) {
  const [open, setOpen] = useState<
    { id: string; what: "share" | "schedule" } | undefined
  >();
  const [error, setError] = useState<string | undefined>();
  if (saved.length === 0)
    return (
      <EmptyState
        title="No saved reports yet"
        hint="Run a report and save it, or build a custom one, to schedule it or share it by link."
      />
    );
  return (
    <div className="space-y-2">
      {error && <Notice>{error}</Notice>}
      <ul className="space-y-2">
        {saved.map((r) => {
          const mine = r.owner_id === session.user_id;
          const mayChange =
            mine || (catalog.can_manage && r.visibility !== "private");
          return (
            <li
              key={r.id}
              className="space-y-2 rounded-lg border border-border bg-card p-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-medium">{r.name}</div>
                  <div className="text-xs text-muted-foreground">
                    {r.kind === "builtin" ? "Built-in report" : "Custom report"}{" "}
                    ·{" "}
                    {r.visibility === "private"
                      ? "only its owner"
                      : r.visibility === "workspace"
                        ? "everyone who can read reports"
                        : `roles: ${r.roles.join(", ")}`}{" "}
                    · saved by {mine ? "you" : r.owner_email}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    onClick={() => onRun(r)}
                    aria-label={`Run ${r.name}`}
                  >
                    <Play /> Run
                  </Button>
                  <ExportLinks target={{ saved: r.id }} period={period} />
                  {catalog.can_manage && (
                    <>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() =>
                          setOpen(
                            open?.id === r.id && open.what === "share"
                              ? undefined
                              : { id: r.id, what: "share" },
                          )
                        }
                      >
                        <Link2 /> Share
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() =>
                          setOpen(
                            open?.id === r.id && open.what === "schedule"
                              ? undefined
                              : { id: r.id, what: "schedule" },
                          )
                        }
                      >
                        <CalendarClock /> Schedule
                      </Button>
                    </>
                  )}
                  {mayChange && (
                    <ConfirmButton
                      label="Delete"
                      ariaLabel={`Delete ${r.name}`}
                      danger
                      onConfirm={async () => {
                        setError(undefined);
                        try {
                          await reportsApi.remove(r.id);
                          reload();
                        } catch (err) {
                          setError((err as Error).message);
                        }
                      }}
                    />
                  )}
                </div>
              </div>
              {open?.id === r.id && open.what === "share" && (
                <ShareForm report={r} period={period} onDone={reload} />
              )}
              {open?.id === r.id && open.what === "schedule" && (
                <ScheduleForm
                  report={r}
                  catalog={catalog}
                  onDone={() => {
                    setOpen(undefined);
                    reload();
                  }}
                />
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function Delivery({
  catalog,
  onUnauthenticated,
}: {
  catalog: ReportsCatalog;
  onUnauthenticated: () => void;
}) {
  const schedules = useAsync(() => reportsApi.schedules(), [], {
    onUnauthenticated,
  });
  const files = useAsync(() => reportsApi.files(), [], { onUnauthenticated });
  const links = useAsync(() => reportsApi.links(), [], { onUnauthenticated });
  const [message, setMessage] = useState<
    { tone: "error" | "success" | "warning"; text: string } | undefined
  >();
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setMessage(undefined);
    try {
      const res = (await fn()) as { delivery_error?: string } | undefined;
      setMessage(
        res?.delivery_error
          ? {
              tone: "warning",
              text: `${ok} The file was kept, but: ${res.delivery_error}`,
            }
          : { tone: "success", text: ok },
      );
      schedules.reload();
      files.reload();
      links.reload();
    } catch (err) {
      setMessage({ tone: "error", text: (err as Error).message });
    }
  };
  return (
    <div className="space-y-6">
      {message && <Notice tone={message.tone}>{message.text}</Notice>}
      <section className="space-y-2" aria-label="Schedules">
        <h2 className="text-base font-semibold">Schedules</h2>
        {schedules.error && (
          <ErrorState what="schedules" onRetry={schedules.reload} />
        )}
        {schedules.data?.length === 0 && (
          <p className="text-[13px] text-muted-foreground">
            No schedules. Schedule a saved report from Saved reports.
          </p>
        )}
        <ul className="space-y-2">
          {schedules.data?.map((s) => (
            <li
              key={s.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card p-3 text-[13px]"
            >
              <div>
                <div className="font-medium">{s.report_name}</div>
                <div className="text-muted-foreground">
                  {s.cadence}, {s.format.toUpperCase()},{" "}
                  {s.delivery === "download"
                    ? "kept for download"
                    : `${s.delivery} to ${s.recipients.join(", ")}`}
                  {s.compare && ", compared with the previous period"} · next
                  run{" "}
                  {new Date(s.next_run_at)
                    .toISOString()
                    .slice(0, 16)
                    .replace("T", " ")}{" "}
                  UTC
                  {!s.enabled && " · paused"}
                </div>
                {s.last_error && (
                  <div className="text-tone-danger-fg">
                    Last run: {s.last_error}
                  </div>
                )}
              </div>
              {catalog.can_manage && (
                <div className="flex gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() =>
                      act(
                        () => reportsApi.runSchedule(s.id),
                        "Ran the schedule now.",
                      )
                    }
                  >
                    <Play /> Run now
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() =>
                      act(
                        () =>
                          reportsApi.updateSchedule(s.id, {
                            report_id: s.report_id,
                            cadence: s.cadence,
                            delivery: s.delivery,
                            format: s.format,
                            recipients: s.recipients,
                            compare: s.compare,
                            enabled: !s.enabled,
                          }),
                        s.enabled ? "Paused." : "Resumed.",
                      )
                    }
                  >
                    {s.enabled ? "Pause" : "Resume"}
                  </Button>
                  <ConfirmButton
                    label="Delete"
                    ariaLabel={`Delete schedule for ${s.report_name}`}
                    danger
                    onConfirm={() =>
                      act(
                        () => reportsApi.deleteSchedule(s.id),
                        "Schedule deleted.",
                      )
                    }
                  />
                </div>
              )}
            </li>
          ))}
        </ul>
      </section>

      <section className="space-y-2" aria-label="Files">
        <h2 className="text-base font-semibold">Files produced</h2>
        {files.loading && !files.data && <BlockSkeleton />}
        {files.data?.length === 0 && (
          <p className="text-[13px] text-muted-foreground">
            Files appear here when a schedule runs or a report is shared.
          </p>
        )}
        <ul className="space-y-1 text-[13px]">
          {files.data?.map((f) => (
            <li key={f.id} className="flex flex-wrap items-center gap-2">
              <a
                className="text-link hover:underline"
                href={reportFileURL(f.id)}
              >
                {f.report_name}, {f.period_from} to {f.period_to} (
                {f.format.toUpperCase()})
              </a>
              <span className="text-muted-foreground">
                {f.trigger === "scheduled"
                  ? "scheduled"
                  : f.trigger === "share"
                    ? "shared"
                    : "on demand"}
                {f.emailed_to.length > 0 &&
                  ` · sent to ${f.emailed_to.join(", ")}`}
                {f.signed ? " · signed" : ""}
              </span>
              {f.email_error && (
                <span className="text-tone-danger-fg">{f.email_error}</span>
              )}
            </li>
          ))}
        </ul>
      </section>

      <section className="space-y-2" aria-label="Links">
        <h2 className="text-base font-semibold">Links</h2>
        {links.data?.length === 0 && (
          <p className="text-[13px] text-muted-foreground">
            No links have been made.
          </p>
        )}
        <ul className="space-y-1 text-[13px]">
          {links.data?.map((l) => {
            const live = !l.revoked_at && Date.parse(l.expires_at) > Date.now();
            return (
              <li key={l.id} className="flex flex-wrap items-center gap-2">
                <span>
                  {l.report_name} ({l.format.toUpperCase()}) for {l.recipient}
                </span>
                <span
                  className={cn(
                    "text-muted-foreground",
                    !live && "line-through",
                  )}
                >
                  {l.revoked_at
                    ? "revoked"
                    : live
                      ? `until ${l.expires_at.slice(0, 10)}`
                      : "expired"}{" "}
                  · {l.downloads} download{l.downloads === 1 ? "" : "s"}
                </span>
                {live && catalog.can_manage && (
                  <Button
                    size="xs"
                    variant="outline"
                    onClick={() =>
                      act(() => reportsApi.revokeLink(l.id), "Link revoked.")
                    }
                  >
                    Revoke
                  </Button>
                )}
              </li>
            );
          })}
        </ul>
      </section>
    </div>
  );
}

export function Reports({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const catalog = useAsync(() => reportsApi.catalog(), [], {
    onUnauthenticated,
  });
  const saved = useAsync(() => reportsApi.saved(), [], { onUnauthenticated });
  const [tab, setTab] = useState<Tab>("reports");
  const [period, setPeriod] = useState<RunPeriod>(() => lastDays(30));
  const [builderSeed, setBuilderSeed] = useState<{
    n: number;
    spec?: ReportSpec;
  }>({ n: 0 });
  const [message, setMessage] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();
  const run = useRun();
  const c = catalog.data;
  const periodOK = !periodProblem(period, c?.max_period_days);

  const runBuiltin = (b: BuiltinReport) => {
    if (!periodOK) return;
    void run.start(`b:${b.id}`, b.title, { builtin: b.id }, () =>
      reportsApi.runBuiltin(b.id, period),
    );
  };
  const runSaved = (r: SavedReport) => {
    if (!periodOK) return;
    setTab("saved");
    void run.start(`s:${r.id}`, r.name, { saved: r.id }, () =>
      reportsApi.runSaved(r.id, period),
    );
  };
  const saveBuiltin = async (id: string, title: string) => {
    setMessage(undefined);
    try {
      await reportsApi.save({
        name: title,
        builtin_id: id,
        visibility: "private",
      });
      setMessage({
        tone: "success",
        text: `Saved “${title}” under Saved reports, where it can be scheduled or shared.`,
      });
      saved.reload();
    } catch (err) {
      setMessage({ tone: "error", text: (err as Error).message });
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Reports"
        description="Executive and operational reports from this workspace's own records, for any period and against the period before it. People are not named in reports."
      />
      <div
        role="tablist"
        aria-label="Reports sections"
        className="flex flex-wrap gap-1 border-b border-border"
      >
        {TABS.map((t) => (
          <button
            key={t.id}
            role="tab"
            type="button"
            aria-selected={tab === t.id}
            className={cn(
              "-mb-px border-b-2 px-3 py-2 text-sm",
              tab === t.id
                ? "border-primary font-medium text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground",
            )}
            onClick={() => setTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>

      {catalog.error && <ErrorState what="reports" onRetry={catalog.reload} />}
      {!c && catalog.loading && <BlockSkeleton />}
      {message && <Notice tone={message.tone}>{message.text}</Notice>}

      {c && tab !== "delivery" && (
        <PeriodBar
          period={period}
          onChange={setPeriod}
          maxDays={c.max_period_days}
        />
      )}

      {c && tab === "reports" && (
        <div className="space-y-6">
          {run.state.target && "builtin" in run.state.target && (
            <RunPanel
              title={run.state.title ?? ""}
              run={run.state}
              target={run.state.target}
              period={period}
              onSave={() => {
                const id = (run.state.target as { builtin: string }).builtin;
                void saveBuiltin(id, run.state.title ?? id);
              }}
              onOpenInBuilder={(spec) => {
                setBuilderSeed((s) => ({ n: s.n + 1, spec }));
                setTab("builder");
              }}
              onClose={run.close}
            />
          )}
          <BuiltinList
            title="Executive reports"
            reports={c.builtins.filter((b) => b.kind === "executive")}
            onRun={runBuiltin}
          />
          <BuiltinList
            title="Operational reports"
            reports={c.builtins.filter((b) => b.kind === "operational")}
            onRun={runBuiltin}
          />
        </div>
      )}

      {c && tab === "builder" && (
        <ReportBuilder
          key={builderSeed.n}
          catalog={c}
          period={period}
          initial={builderSeed.spec}
          onSaved={saved.reload}
        />
      )}

      {c && tab === "saved" && (
        <div className="space-y-4">
          {run.state.target && "saved" in run.state.target && (
            <RunPanel
              title={run.state.title ?? ""}
              run={run.state}
              target={run.state.target}
              period={period}
              onClose={run.close}
            />
          )}
          {saved.error && (
            <ErrorState what="saved reports" onRetry={saved.reload} />
          )}
          {saved.data && (
            <SavedList
              catalog={c}
              session={session}
              period={period}
              saved={saved.data}
              onRun={runSaved}
              reload={saved.reload}
            />
          )}
        </div>
      )}

      {c && tab === "delivery" && (
        <Delivery catalog={c} onUnauthenticated={onUnauthenticated} />
      )}
    </div>
  );
}
