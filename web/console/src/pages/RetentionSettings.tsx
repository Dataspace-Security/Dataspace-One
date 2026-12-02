import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { motion } from "motion/react";
import {
  Activity,
  AlertTriangle,
  Archive,
  ArchiveX,
  CalendarCheck,
  ChevronsUpDown,
  CircleSlash,
  Clock,
  Database,
  FileCheck,
  FileSearch,
  FileText,
  Flag,
  Gavel,
  History,
  Info,
  Lock,
  Repeat,
  ShieldAlert,
  UserSearch,
  Users,
  Video,
  type LucideIcon,
} from "lucide-react";
import {
  api,
  type RetentionClass,
  type RetentionWindows,
  type SessionInfo,
} from "../lib/api";
import { gatedReasonProblem, isPendingChange } from "../lib/changeApprovals";
import { relativeTime } from "../lib/format";
import { capLabel, cappedByPlan, daysLabel } from "../lib/reportPacks";
import { useAsync } from "../lib/useAsync";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { RetentionLegalHoldCard } from "../components/RetentionLegalHold";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { IconTile } from "@/components/ui/icon-tile";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { capNote, DataSubjectRequests } from "./Compliance";
import { EmployeeNoticeCard } from "./EmployeeNotice";
import { LegalHoldNotice } from "../components/LegalHold";
import {
  isShortening,
  RetentionShrinkConfirm,
} from "../components/RetentionShrinkConfirm";
import {
  DeletionLogButton,
  DsarRequestLog,
  dayTime,
} from "../components/RetentionExtras";
import { retentionExtrasApi, type RetentionExtras } from "../lib/api-p8";

type Field = keyof RetentionWindows;

const TITLE = "Data retention";
const DESCRIPTION =
  "How long each kind of data is kept, what a legal hold freezes, and what happens when a person asks for their data.";

/** The mockup's named tile colours (IconTile's flat tiles). */
type TileTone = "sky" | "orange" | "rose" | "violet" | "indigo" | "emerald";

/** A decorative tile per kind of data the server lists; anything else gets
 *  the generic one. The tile never carries meaning. */
const KIND_TILE: Record<string, { icon: LucideIcon; tone: TileTone }> = {
  events: { icon: Activity, tone: "sky" },
  evidence: { icon: FileSearch, tone: "rose" },
  lake: { icon: Archive, tone: "violet" },
  incidents: { icon: ShieldAlert, tone: "orange" },
  false_positive_reports: { icon: Flag, tone: "sky" },
  adaptive_escalations: { icon: Repeat, tone: "orange" },
  exception_requests: { icon: FileCheck, tone: "emerald" },
  tamper_reports: { icon: AlertTriangle, tone: "rose" },
  report_packs: { icon: FileText, tone: "violet" },
  compliance_snapshots: { icon: CalendarCheck, tone: "emerald" },
  audit: { icon: History, tone: "indigo" },
  recordings: { icon: Video, tone: "violet" },
};
const GENERIC_TILE: { icon: LucideIcon; tone: TileTone } = {
  icon: Database,
  tone: "indigo",
};

/** The row grid (mockup `.rt`): name · keep for · what this means at
 *  ≥ 1024; the explanation drops to its own row at 768–1023; one column
 *  below 768. */
const ROW_GRID =
  "grid-cols-1 gap-2.5 px-4 md:grid-cols-[minmax(0,1fr)_160px] md:gap-4 md:px-5 lg:grid-cols-[minmax(0,1.3fr)_170px_minmax(0,1.6fr)]";

/** The 150 × 34 "Keep for" control (mockup `.keep`). */
const KEEP =
  "inline-flex h-[34px] w-[150px] max-w-full items-center gap-2 rounded-[9px] border border-input bg-card px-2.5 text-[13.5px] font-medium whitespace-nowrap text-foreground tabular-nums";

const LINK = "text-link underline-offset-4 hover:underline";

/**
 * Settings › Data retention: every kind of data this product keeps, how long,
 * what the plan allows and what the tenant chose.
 *
 * Readable by every role, as the API is: how long a vendor keeps your data is
 * the auditor's question. The windows the plan allows to change are edited
 * here by owners and administrators -- the one place they are edited
 * (SEG-1: Compliance links here) -- and where the workspace requires a second person for
 * "retention.change", the change is sent for approval rather than applied.
 */
export function RetentionSettings({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const data = useAsync(() => api.retention(), [], { onUnauthenticated });
  const canEdit = session.role === "owner" || session.role === "admin";
  // The legal hold is the owner's alone: the server refuses an admin.
  const isOwner = session.role === "owner";
  const hold = useAsync(() => api.legalHold(), [], { onUnauthenticated });
  // gaps-p8 (GC10): the sweep's schedule, recordings, the 90-day request
  // count and the notice version. The page stands without it.
  const extras = useAsync(() => retentionExtrasApi.extras(), [hold.data], {
    onUnauthenticated,
  });
  const gate = useAsync(
    () => (canEdit ? api.changeSettings() : Promise.resolve(undefined)),
    [canEdit],
    {},
  );
  const gated = gate.data?.settings["retention.change"] === "two_person";
  const stagger = useStaggerContainer();

  // Bumped after a DSAR search or erasure, so the request log re-reads.
  const [dsarLogKey, setDsarLogKey] = useState(0);
  const [draft, setDraft] = useState<Partial<Record<Field, string>>>({});
  // Fields switched from the preset list to typing a number of days.
  const [custom, setCustom] = useState<ReadonlySet<Field>>(new Set());
  const [reason, setReason] = useState("");
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<
    { tone: "success" | "warning" | "error"; text: string } | undefined
  >();
  // RET-1: the shortening confirm is open.
  const [confirming, setConfirming] = useState(false);

  const classes: RetentionClass[] = data.data?.classes ?? [];

  // Reset to what the server holds whenever it answers, so a value the server
  // adjusted (evidence clamped to a shorter event window) is what shows.
  useEffect(() => {
    if (!data.data) return;
    const next: Partial<Record<Field, string>> = {};
    for (const c of data.data.classes ?? []) {
      if (!c.field) continue;
      const stored = data.data.retention[c.field];
      if (stored !== undefined) next[c.field] = String(stored);
    }
    setDraft(next);
  }, [data.data]);

  // Compliance and Settings link here as #data-requests and #legal-hold;
  // the router does not scroll to a hash by itself, so the page does once
  // the cards below have rendered.
  const { hash } = useLocation();
  const loaded = !!data.data;
  useEffect(() => {
    if (!loaded || (hash !== "#data-requests" && hash !== "#legal-hold"))
      return;
    document
      .getElementById(hash.slice(1))
      ?.scrollIntoView?.({ block: "start" });
  }, [loaded, hash]);

  if (data.loading && !data.data)
    return (
      <div className="flex flex-col gap-5">
        <PageHeader title={TITLE} description={DESCRIPTION} />
        <StatBand cells={placeholderCells()} loading />
        <BlockSkeleton label="Loading retention settings" rows={6} size="lg" />
      </div>
    );
  if (data.error && !data.data)
    return (
      <div className="flex flex-col gap-5">
        <PageHeader title={TITLE} />
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <ErrorState
            what="retention settings"
            hint={data.error}
            onRetry={data.reload}
          />
        </div>
      </div>
    );
  const d = data.data;
  if (!d) return null;

  const changed = (Object.keys(draft) as Field[]).filter(
    (f) => draft[f] !== String(d.retention[f] ?? ""),
  );
  // The range each class already states ("30 to 3650") is checked here, so
  // a value the server would refuse is caught as it is typed; the server's
  // own answer still shows if it refuses for another reason.
  const problems: Partial<Record<Field, string>> = {};
  for (const c of classes) {
    if (!c.field || !changed.includes(c.field)) continue;
    const msg = daysProblem(draft[c.field] ?? "", c.min_days, c.max_days);
    if (msg) problems[c.field] = msg;
  }
  const invalid = Object.keys(problems).length > 0;

  // Only what changed: the server treats an absent field as "leave it alone".
  const changeBody: Partial<RetentionWindows> = {};
  for (const f of changed) changeBody[f] = Number(draft[f]);
  const labels: Partial<Record<Field, string>> = {};
  for (const c of classes) if (c.field) labels[c.field] = c.label;

  // Sends the change. Throws the server's message, so the shortening
  // confirm (RET-1) can show it where the person is looking.
  const persist = async (why: string) => {
    const body: Partial<RetentionWindows> & { reason?: string } = {
      ...changeBody,
    };
    if (why) body.reason = why;
    const result = await api.setRetention(body);
    if (isPendingChange(result)) {
      // Held for a second person: a warning, never a success check (D5).
      setNote({
        tone: "warning",
        text: "Sent for approval. Nothing has changed yet: a second person has to approve it under Settings › Change approvals within 24 hours.",
      });
      setReason("");
    } else {
      setNote({
        tone: "success",
        text: result.clamped
          ? `Saved. Match evidence was shortened to ${result.retention.evidence_days} days: it is stored on the event, so it cannot outlive it.`
          : "Saved. The next sweep applies it.",
      });
    }
    data.reload();
  };

  const save = async () => {
    setNote(undefined);
    // RET-1: a shorter window deletes data at the next sweep, so it is
    // confirmed first, with the impact and a reason. Lengthening is not.
    if (isShortening(d.retention, changeBody)) {
      setConfirming(true);
      return;
    }
    setSaving(true);
    try {
      await persist(gated ? reason.trim() : "");
    } catch (err) {
      setNote({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not save",
      });
    } finally {
      setSaving(false);
    }
  };

  const cap = capNote(d);
  const configured = d.retention.is_default
    ? "Nothing has been configured for this workspace: the shipped defaults apply."
    : `Configured ${d.retention.updated_at ? relativeTime(d.retention.updated_at) : ""}${d.retention.updated_by_email ? ` by ${d.retention.updated_by_email}` : ""}.`;

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div
        variants={StaggerChildVariants}
        className="flex flex-col gap-5"
      >
        <PageHeader
          title={TITLE}
          description={DESCRIPTION}
          actions={
            canEdit || session.role === "auditor" ? (
              <DeletionLogButton />
            ) : undefined
          }
        />
        <StatBand cells={statCells(classes, hold.data, extras.data)} />
      </motion.div>

      <LegalHoldNotice hold={hold.data} />

      <motion.section
        variants={StaggerChildVariants}
        aria-labelledby="retention-kinds-title"
        className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
      >
        <div className="px-5 pt-[18px] pb-3.5">
          <h2
            id="retention-kinds-title"
            className="text-[15px] font-semibold tracking-tight text-foreground"
          >
            Retention by kind of data
          </h2>
          <p className="text-[13px] text-foreground-secondary">
            {configured} {sweepSentence(extras.data)} Each pass that deletes
            anything is written to the{" "}
            <Link to="/audit?action=retention.swept" className={LINK}>
              audit log
            </Link>
            .
          </p>
        </div>
        {cap ? (
          <div className="px-5 pb-3.5">
            <Notice tone="warning">{cap}</Notice>
          </div>
        ) : null}
        {classes.length === 0 ? (
          <div className="px-5 pb-5">
            <Notice tone="info">
              This server does not list its data types yet, so the windows
              cannot be changed here. Update the server to edit them.
            </Notice>
          </div>
        ) : (
          <>
            <div
              aria-hidden="true"
              className={`${ROW_GRID} hidden border-t border-border bg-head py-2.5 text-xs font-medium text-foreground-secondary md:grid`}
            >
              <span>Kind of data</span>
              <span>Keep for</span>
              <span className="md:hidden lg:block">What this means</span>
            </div>
            <ul
              aria-label="Retention by kind of data"
              className="m-0 list-none p-0"
            >
              {classes.map((c) => (
                <li
                  key={c.key}
                  className={`${ROW_GRID} grid items-center border-t border-border py-3.5`}
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <KindTile kind={c.key} />
                    <div className="min-w-0">
                      <b className="block font-semibold text-foreground">
                        {c.label}
                      </b>
                      <span className="block text-[12px] text-foreground-secondary">
                        {c.description}
                      </span>
                    </div>
                  </div>

                  <div>
                    {c.field && canEdit ? (
                      <>
                        {custom.has(c.field) ||
                        presetsFor(c.min_days, c.max_days, draft[c.field])
                          .length === 0 ? (
                          <span
                            className={`${KEEP} focus-within:ring-2 focus-within:ring-ring`}
                          >
                            <input
                              type="number"
                              min={c.min_days}
                              max={c.max_days}
                              step={1}
                              aria-invalid={
                                problems[c.field] ? true : undefined
                              }
                              aria-describedby={
                                problems[c.field]
                                  ? `retention-${c.field}-problem`
                                  : undefined
                              }
                              value={draft[c.field] ?? ""}
                              onChange={(e) =>
                                setDraft({
                                  ...draft,
                                  [c.field!]: e.target.value,
                                })
                              }
                              className="w-full min-w-0 bg-transparent font-medium tabular-nums text-foreground outline-none"
                              aria-label={`${c.label} retention in days`}
                            />
                            <span className="text-[13px] font-normal text-foreground-secondary">
                              days
                            </span>
                          </span>
                        ) : (
                          <InfoTooltip text="Shortening this deletes older data at the next sweep, and deleted data can't be restored. Choose Custom to type any number of days in range.">
                            <span
                              className={`${KEEP} relative justify-between focus-within:ring-2 focus-within:ring-ring`}
                            >
                              <span className="truncate">
                                {keepLabel(Number(draft[c.field]))}
                              </span>
                              <ChevronsUpDown
                                aria-hidden="true"
                                className="size-4 shrink-0 text-muted-foreground"
                              />
                              <select
                                aria-label={`${c.label} keep for`}
                                value={draft[c.field] ?? ""}
                                onChange={(e) => {
                                  const v = e.target.value;
                                  if (v === "custom") {
                                    setCustom((s) => new Set(s).add(c.field!));
                                    return;
                                  }
                                  setDraft({ ...draft, [c.field!]: v });
                                }}
                                className="absolute inset-0 cursor-pointer opacity-0"
                              >
                                {presetsFor(
                                  c.min_days,
                                  c.max_days,
                                  draft[c.field],
                                ).map((d) => (
                                  <option key={d} value={String(d)}>
                                    {keepLabel(d)}
                                  </option>
                                ))}
                                <option value="custom">Custom…</option>
                              </select>
                            </span>
                          </InfoTooltip>
                        )}
                        {problems[c.field] ? (
                          <div
                            id={`retention-${c.field}-problem`}
                            role="alert"
                            className="mt-1 text-[12px] font-medium text-tone-danger-fg tabular-nums"
                          >
                            {problems[c.field]}
                          </div>
                        ) : c.min_days !== undefined ? (
                          <div className="mt-1 text-[12px] text-foreground-secondary tabular-nums">
                            {c.min_days} to {c.max_days ?? "…"}
                          </div>
                        ) : null}
                        {!problems[c.field] &&
                        c.plan_cap_days > 0 &&
                        Number(draft[c.field]) > c.plan_cap_days ? (
                          <div className="mt-0.5 text-[12px] text-tone-warning-fg tabular-nums">
                            Above the plan&rsquo;s {c.plan_cap_days}-day cap:
                            the sweep keeps {c.plan_cap_days} days.
                          </div>
                        ) : null}
                      </>
                    ) : c.set_days !== null ? (
                      <span className={KEEP}>{daysLabel(c.set_days)}</span>
                    ) : c.field ? (
                      <span className={KEEP}>Default</span>
                    ) : (
                      <span
                        className={`${KEEP} justify-between border-transparent bg-muted text-foreground-secondary`}
                      >
                        Not adjustable
                        <Lock aria-hidden="true" className="size-4 shrink-0" />
                      </span>
                    )}
                  </div>

                  <div className="text-[13px] leading-[1.45] text-foreground-secondary md:col-span-2 lg:col-span-1">
                    {c.note}
                    <div className="mt-1 text-[12.5px] tabular-nums">
                      Applies{" "}
                      <b className="font-medium text-foreground">
                        {daysLabel(c.effective_days)}
                      </b>
                      {cappedByPlan(c) ? ", cut to the plan's cap" : ""} ·
                      Default {daysLabel(c.default_days)}
                      {c.field
                        ? ` · Plan cap ${capLabel(c.plan_cap_days)}`
                        : ""}
                    </div>
                  </div>
                </li>
              ))}
              {extras.data && !classes.some((c) => c.key === "recordings") ? (
                <li
                  key="recordings"
                  data-testid="retention-recordings"
                  className={`${ROW_GRID} grid items-center border-t border-border py-3.5`}
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <KindTile kind="recordings" />
                    <div className="min-w-0">
                      <b className="block font-semibold text-foreground">
                        Remote session recordings
                      </b>
                      <span className="block text-[12px] text-foreground-secondary">
                        Only sessions where recording was on
                      </span>
                    </div>
                  </div>
                  <div>
                    <InfoTooltip text="Remote session recording is not available yet, so no recording is ever stored and there is nothing to delete.">
                      <span
                        className={`${KEEP} justify-between border-transparent bg-muted text-foreground-secondary`}
                      >
                        Not recorded
                        <Lock aria-hidden="true" className="size-4 shrink-0" />
                      </span>
                    </InfoTooltip>
                  </div>
                  <div className="text-[13px] leading-[1.45] text-foreground-secondary md:col-span-2 lg:col-span-1">
                    Session recording isn&rsquo;t available, so no recording is
                    kept. The activity log of every session is kept with the
                    audit log.
                  </div>
                </li>
              ) : null}
            </ul>

            <div className="flex flex-wrap items-center gap-2.5 border-t border-border bg-head px-4 py-3 text-[13px] text-foreground-secondary md:px-5">
              {canEdit && gated ? (
                <div className="basis-full">
                  <label
                    htmlFor="retention-settings-reason"
                    className="mb-1 block text-[12.5px] text-foreground-secondary"
                  >
                    Reason for the change (a second person approves it)
                  </label>
                  <Input
                    id="retention-settings-reason"
                    value={reason}
                    maxLength={500}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder="Why these windows are changing"
                    className="max-w-xl bg-card"
                  />
                  {changed.length > 0 && gatedReasonProblem(reason) ? (
                    <div className="mt-1 text-[12.5px] text-foreground-secondary">
                      {gatedReasonProblem(reason)}
                    </div>
                  ) : null}
                </div>
              ) : null}
              <Info
                aria-hidden="true"
                className="size-4 shrink-0 self-start md:self-center"
              />
              {canEdit ? (
                <>
                  <span className="min-w-0 flex-[1_1_220px]">
                    Shortening a window deletes data on the next sweep and
                    cannot be undone, so you confirm it first, with a reason.
                  </span>
                  <Button
                    size="sm"
                    intent={changed.length > 0 ? "primary" : "neutral"}
                    className="ml-auto"
                    onClick={save}
                    disabled={
                      saving ||
                      changed.length === 0 ||
                      invalid ||
                      (gated && gatedReasonProblem(reason) !== undefined)
                    }
                  >
                    {saving
                      ? "Saving…"
                      : gated
                        ? "Send for approval"
                        : "Save changes"}
                  </Button>
                </>
              ) : (
                <span className="min-w-0 flex-1">
                  Only an owner or administrator can change these.
                </span>
              )}
              {note ? (
                <div className="basis-full">
                  <Notice tone={note.tone}>{note.text}</Notice>
                </div>
              ) : null}
            </div>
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
          </>
        )}
      </motion.section>

      <motion.div
        variants={StaggerChildVariants}
        className="grid gap-4 lg:grid-cols-2"
      >
        {/* Settings and others point at #legal-hold: it wraps the card. */}
        <div
          id="legal-hold"
          className="min-w-0 scroll-mt-20 [&>section]:h-full"
        >
          <RetentionLegalHoldCard isOwner={isOwner} hold={hold} />
        </div>

        {/* retention.html's "Requests about a person's data": the one
            search, export and erasure tool (admin-only on the server);
            Compliance links here (SEG-1). */}
        <div
          id="data-requests"
          className="flex min-w-0 scroll-mt-20 flex-col gap-4"
        >
          {canEdit ? (
            <>
              <DataSubjectRequests
                onLogged={() => setDsarLogKey((k) => k + 1)}
              />
              <DsarRequestLog reloadKey={dsarLogKey} />
            </>
          ) : (
            <section
              aria-labelledby="dsar-readonly-title"
              className="h-full rounded-lg border border-border bg-card p-5 shadow-sm"
            >
              <div className="flex items-center gap-3">
                <IconTile tone="sky">
                  <UserSearch aria-hidden="true" />
                </IconTile>
                <div className="min-w-0">
                  <h2
                    id="dsar-readonly-title"
                    className="text-[15px] font-semibold tracking-tight text-foreground"
                  >
                    Requests about a person&rsquo;s data
                  </h2>
                  <p className="text-[13px] text-foreground-secondary">
                    Export or erase what DSS ONE holds about one person (DPDP
                    Act).
                  </p>
                </div>
              </div>
              <p className="mt-3.5 text-[13px] text-foreground-secondary">
                Only an owner or administrator can search for, export or erase a
                person&rsquo;s data. Each search and erasure is recorded in the{" "}
                <Link to="/audit" className={LINK}>
                  audit log
                </Link>
                .
              </p>
            </section>
          )}
        </div>
      </motion.div>

      {d.not_swept.length > 0 ? (
        <motion.div variants={StaggerChildVariants}>
          <section
            aria-labelledby="retention-not-swept-title"
            className="rounded-lg border border-border bg-card p-5 shadow-sm"
          >
            <div className="mb-3.5 flex items-center gap-3">
              <IconTile tone="sky">
                <ArchiveX aria-hidden="true" />
              </IconTile>
              <div className="min-w-0">
                <h2
                  id="retention-not-swept-title"
                  className="text-[15px] font-semibold tracking-tight text-foreground"
                >
                  Not covered by the sweep.
                </h2>
                <p className="text-[13px] text-foreground-secondary">
                  What the retention sweep does not touch, and why.
                </p>
              </div>
            </div>
            <ul className="m-0 flex list-none flex-col gap-[7px] p-0 text-[13px] leading-[1.45] text-foreground-secondary">
              {d.not_swept.map((n) => (
                <li key={n.class} className="flex items-start gap-2">
                  <CircleSlash
                    aria-hidden="true"
                    className="mt-0.5 size-[15px] shrink-0"
                  />
                  <span>
                    <b className="font-medium text-foreground">{n.class}</b> —{" "}
                    {n.reason}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        </motion.div>
      ) : null}

      <motion.div variants={StaggerChildVariants}>
        <EmployeeNoticeCard
          session={session}
          onUnauthenticated={onUnauthenticated}
        />
      </motion.div>
    </motion.div>
  );
}

/** A 32 px decorative tile per kind of data (the mockup's row tiles); the
 *  tile never carries meaning, and a kind the page does not know gets the
 *  generic one. */
function KindTile({ kind }: { kind: string }) {
  const t = KIND_TILE[kind] ?? GENERIC_TILE;
  const Icon = t.icon;
  return (
    <IconTile tone={t.tone} className="size-8 rounded-[9px] [&_svg]:size-4">
      <Icon />
    </IconTile>
  );
}

/** Skeleton cells while the settings load: the band keeps its size. */
function placeholderCells(): StatCell[] {
  return ["events", "legal-hold", "evidence", "sweep"].map((key) => ({
    key,
    icon: null,
    label: "",
  }));
}

/** The band (mockup: events kept, legal hold, data requests, next run).
 *  Only real numbers: the event window the sweep applies (after the plan
 *  cap), the hold, the data requests run in 90 days and when the sweep
 *  next runs (gaps-p8). Without the extras the last two fall back to the
 *  evidence window and the sweep's interval, as before. */
function statCells(
  classes: RetentionClass[],
  hold: { held_at: string; scope?: string } | null | undefined,
  extras?: RetentionExtras,
): StatCell[] {
  const kept = (field: Field) => {
    const c = classes.find((k) => k.field === field);
    if (!c) return undefined;
    return c.effective_days === null ? "Indefinitely" : `${c.effective_days} d`;
  };
  const hint =
    "What the retention sweep applies today, with any plan cap taken into account; the table below shows how it is made up.";
  const cells: StatCell[] = [];
  const events = kept("event_days");
  if (events !== undefined)
    cells.push({
      key: "events",
      icon: <Database aria-hidden="true" />,
      tileTone: "sky",
      valueLabel: events,
      label: "events kept",
      hint,
    });
  cells.push({
    key: "legal-hold",
    icon: <Gavel aria-hidden="true" />,
    tileTone: hold ? "orange" : "indigo",
    valueLabel:
      hold === undefined
        ? "—"
        : hold
          ? hold.scope === "scoped"
            ? "Scoped"
            : "On"
          : "Off",
    label: "legal hold",
    hint: "Whether a legal hold is on for this workspace, and whether it covers everyone or only named people and devices; only an owner can place or release one.",
  });
  if (extras) {
    cells.push({
      key: "requests",
      icon: <Users aria-hidden="true" />,
      tileTone: "violet",
      value: extras.data_requests_90d,
      label: "data requests · 90 days",
      hint: "Searches, exports and erasures of one person's data recorded in the last 90 days.",
    });
  } else {
    const evidence = kept("evidence_days");
    if (evidence !== undefined)
      cells.push({
        key: "evidence",
        icon: <FileSearch aria-hidden="true" />,
        tileTone: "orange",
        valueLabel: evidence,
        label: "match evidence kept",
        hint,
      });
  }
  const next = extras?.sweep.next_run_at;
  cells.push(
    next
      ? {
          key: "sweep",
          icon: <Clock aria-hidden="true" />,
          tileTone: "emerald",
          valueLabel: new Date(next).toLocaleTimeString(undefined, {
            hour: "2-digit",
            minute: "2-digit",
            hourCycle: "h23",
          }),
          label: `next deletion run · ${dayWord(next)}`,
          hint: `The retention sweep runs every ${extras!.sweep.interval_hours} hours and once each time the server starts; this is the last pass plus ${extras!.sweep.interval_hours} hours.`,
        }
      : {
          key: "sweep",
          icon: <Clock aria-hidden="true" />,
          tileTone: "emerald",
          valueLabel: `${extras?.sweep.interval_hours ?? 6} h`,
          label: "between deletion runs",
          hint: "The retention sweep runs every six hours and deletes in batches.",
        },
  );
  return cells;
}

/** "today", "tonight" (after 18:00 today) or "tomorrow", else the date. */
export function dayWord(iso: string, now = new Date()): string {
  const d = new Date(iso);
  const sameDay = (a: Date, b: Date) => a.toDateString() === b.toDateString();
  if (sameDay(d, now)) return d.getHours() >= 18 ? "tonight" : "today";
  const tomorrow = new Date(now);
  tomorrow.setDate(now.getDate() + 1);
  if (sameDay(d, tomorrow)) return "tomorrow";
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
}

/** The table's sub-line about when deletion happens, from the real schedule. */
export function sweepSentence(extras?: RetentionExtras): string {
  const h = extras?.sweep.interval_hours ?? 6;
  const base = `Anything older than its period is deleted by the sweep, which runs every ${h} hours and at each server start`;
  if (extras?.sweep.next_run_at)
    return `${base}; the next run is due ${dayTime(extras.sweep.next_run_at)}.`;
  return `${base}.`;
}

/** What is wrong with a typed number of days, or undefined when the server
 *  would take it: whole days within the class's own range. */
export function daysProblem(
  raw: string,
  min: number | undefined,
  max: number | undefined,
): string | undefined {
  if (raw.trim() === "") return "Enter a number of days.";
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n)) return "Whole days only.";
  if (min !== undefined && n < min) return `At least ${min} days.`;
  if (max !== undefined && n > max) return `At most ${max} days.`;
  return undefined;
}

/** The "Keep for" presets (retention.html's select: "400 days", "3 years"). */
const KEEP_PRESETS = [
  7, 14, 30, 60, 90, 180, 365, 400, 730, 1095, 1825, 2555, 3650,
];

/** The presets the server's range allows, plus the value now set when it
 *  is not one of them (so the select always shows what is set). Empty
 *  when the value is not a whole number: the typed field shows instead. */
export function presetsFor(
  min: number | undefined,
  max: number | undefined,
  current: string | undefined,
): number[] {
  const out = KEEP_PRESETS.filter(
    (d) => (min === undefined || d >= min) && (max === undefined || d <= max),
  );
  const n = Number(current);
  if (current === undefined || current.trim() === "" || !Number.isInteger(n))
    return [];
  if (!out.includes(n)) out.push(n);
  return out.sort((a, b) => a - b);
}

/** "400 days", "3 years". */
export function keepLabel(days: number): string {
  if (days >= 365 && days % 365 === 0) {
    const y = days / 365;
    return `${y} year${y === 1 ? "" : "s"}`;
  }
  return `${days} days`;
}
