import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { motion } from "motion/react";
import {
  Activity,
  Archive,
  Database,
  FileSearch,
  Gavel,
  History,
  Info,
  ShieldAlert,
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
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { capNote } from "./Compliance";
import { LegalHoldCard, LegalHoldNotice } from "../components/LegalHold";

type Field = keyof RetentionWindows;

const TITLE = "Data retention";
const DESCRIPTION =
  "How long each kind of data is kept, the most your plan keeps, and what this workspace has chosen.";

/** A decorative tile per kind of data the server lists; anything else gets
 *  the generic one. The tile never carries meaning. */
const KIND_TILE: Record<string, { icon: LucideIcon; tone: IconTileTone }> = {
  events: { icon: Activity, tone: "sky" },
  evidence: { icon: FileSearch, tone: "orange" },
  lake: { icon: Archive, tone: "sky" },
  incidents: { icon: ShieldAlert, tone: "orange" },
  audit: { icon: History, tone: "indigo" },
};
const GENERIC_TILE: { icon: LucideIcon; tone: IconTileTone } = {
  icon: Database,
  tone: "indigo",
};

/** The stat band's windows: what the sweep applies, read from the classes. */
const STAT_FIELDS: { field: Field; label: string; tone: IconTileTone }[] = [
  { field: "event_days", label: "policy events kept", tone: "sky" },
  { field: "evidence_days", label: "match evidence kept", tone: "orange" },
  { field: "incident_days", label: "incidents kept", tone: "indigo" },
];

const TH =
  "h-[42px] px-4 text-left text-xs font-semibold whitespace-nowrap text-foreground-secondary";

const LINK = "text-link underline-offset-4 hover:underline";

/**
 * Settings › Data retention: every kind of data this product keeps, how long,
 * what the plan allows and what the tenant chose.
 *
 * Readable by every role, as the API is: how long a vendor keeps your data is
 * the auditor's question. The windows the plan allows to change are edited
 * here by owners and administrators, through the same PUT the Compliance
 * page's card uses -- and where the workspace requires a second person for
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
  const gate = useAsync(
    () => (canEdit ? api.changeSettings() : Promise.resolve(undefined)),
    [canEdit],
    {},
  );
  const gated = gate.data?.settings["retention.change"] === "two_person";
  const stagger = useStaggerContainer();

  const [draft, setDraft] = useState<Partial<Record<Field, string>>>({});
  const [reason, setReason] = useState("");
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();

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

  const save = async () => {
    setSaving(true);
    setNote(undefined);
    try {
      const body: Partial<RetentionWindows> & { reason?: string } = {};
      for (const f of changed) body[f] = Number(draft[f]);
      if (gated) body.reason = reason.trim();
      const result = await api.setRetention(body);
      if (isPendingChange(result)) {
        setNote({
          tone: "success",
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

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants} className="flex flex-col gap-5">
        <PageHeader title={TITLE} description={DESCRIPTION} />
        <StatBand cells={statCells(classes, hold.data)} />
      </motion.div>

      <LegalHoldNotice hold={hold.data} />

      <motion.p
        variants={StaggerChildVariants}
        className="text-[13px] text-foreground-secondary"
      >
        {d.retention.is_default
          ? "Nothing has been configured for this workspace: the shipped defaults apply."
          : `Configured ${d.retention.updated_at ? relativeTime(d.retention.updated_at) : ""}${d.retention.updated_by_email ? ` by ${d.retention.updated_by_email}` : ""}.`}{" "}
        Deletion runs every six hours, in batches, and each pass that deletes
        anything is written to the{" "}
        <Link to="/audit" className={LINK}>
          audit log
        </Link>
        .
      </motion.p>
      {cap ? <Notice tone="warning">{cap}</Notice> : null}
      {classes.length === 0 ? (
        <Notice tone="info">
          This server does not list its data types yet. The windows can still be
          changed from{" "}
          <Link to="/compliance" className={LINK}>
            Compliance
          </Link>
          .
        </Notice>
      ) : null}

      {classes.length > 0 ? (
        <motion.section
          variants={StaggerChildVariants}
          aria-labelledby="retention-kinds-title"
          className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
        >
          <div className="px-5 pt-4 pb-3">
            <h2
              id="retention-kinds-title"
              className="text-[15px] font-semibold tracking-tight text-foreground"
            >
              Retention by kind of data
            </h2>
            <p className="text-[13px] text-foreground-secondary">
              Every kind of data this workspace keeps: what you set, the
              default, the plan's cap and what applies.
            </p>
          </div>
          <div className="max-w-full overflow-x-auto border-t border-border">
            <table className="w-full border-collapse text-sm">
              <thead>
                <tr className="bg-head">
                  <th scope="col" className={TH}>Data type</th>
                  <th scope="col" className={TH}>You set</th>
                  <th scope="col" className={TH}>Default</th>
                  <th scope="col" className={TH}>Plan cap</th>
                  <th scope="col" className={TH}>Applies</th>
                  <th scope="col" className={TH}>Note</th>
                </tr>
              </thead>
              <tbody>
                {classes.map((c) => {
                  const tile = KIND_TILE[c.key] ?? GENERIC_TILE;
                  const Icon = tile.icon;
                  return (
                    <tr key={c.key} className="border-t border-border align-top">
                      <td className="min-w-[260px] px-4 py-3">
                        <div className="flex items-start gap-3">
                          <IconTile tone={tile.tone} size="sm">
                            <Icon aria-hidden="true" />
                          </IconTile>
                          <div className="min-w-0">
                            <strong className="font-semibold text-foreground">
                              {c.label}
                            </strong>
                            <div className="text-[12.5px] text-foreground-secondary">
                              {c.description}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        {c.field && canEdit ? (
                          <>
                            <span className="inline-flex items-center gap-2">
                              <Input
                                type="number"
                                min={c.min_days}
                                max={c.max_days}
                                value={draft[c.field] ?? ""}
                                onChange={(e) =>
                                  setDraft({ ...draft, [c.field!]: e.target.value })
                                }
                                className="h-[34px] w-[90px] tabular-nums"
                                aria-label={`${c.label} retention in days`}
                              />
                              <span className="text-foreground-secondary">days</span>
                            </span>
                            {c.min_days !== undefined ? (
                              <div className="mt-1 text-[12px] text-foreground-secondary tabular-nums">
                                {c.min_days} to {c.max_days ?? "…"}
                              </div>
                            ) : null}
                          </>
                        ) : c.set_days !== null ? (
                          <span className="tabular-nums">{daysLabel(c.set_days)}</span>
                        ) : c.field ? (
                          "Default"
                        ) : (
                          <span className="text-foreground-secondary">
                            Not adjustable
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap tabular-nums">
                        {daysLabel(c.default_days)}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap tabular-nums">
                        {c.field ? capLabel(c.plan_cap_days) : "—"}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap tabular-nums">
                        <span className="font-medium">
                          {daysLabel(c.effective_days)}
                        </span>
                        {cappedByPlan(c) ? (
                          <div className="text-[12px] text-foreground-secondary">
                            cut to the plan's cap
                          </div>
                        ) : null}
                      </td>
                      <td className="min-w-[240px] px-4 py-3 text-[13px] text-foreground-secondary">
                        {c.note}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="flex flex-col gap-3 border-t border-border bg-head px-5 py-3">
            {canEdit && gated ? (
              <div className="max-w-xl">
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
                />
                {changed.length > 0 && gatedReasonProblem(reason) ? (
                  <div className="mt-1 text-[12.5px] text-foreground-secondary">
                    {gatedReasonProblem(reason)}
                  </div>
                ) : null}
              </div>
            ) : null}

            {canEdit ? (
              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="flex items-start gap-2 text-[13px] text-foreground-secondary">
                  <Info aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
                  Shortening a window deletes data on the next sweep and cannot
                  be undone.
                </p>
                <Button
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
              </div>
            ) : (
              <p className="text-[13px] text-foreground-secondary">
                Only an owner or administrator can change these.
              </p>
            )}
            {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}
          </div>
        </motion.section>
      ) : null}

      <motion.div
        variants={StaggerChildVariants}
        className={
          d.not_swept.length > 0
            ? "grid items-start gap-5 lg:grid-cols-2"
            : "flex flex-col"
        }
      >
        {/* The legal-hold anchor wraps the card itself. The card carries its
            own bottom margin; here the page's gap spaces it instead. */}
        <div id="legal-hold" className="min-w-0 [&_.card]:mb-0!">
          <LegalHoldCard isOwner={isOwner} hold={hold} />
        </div>

        {d.not_swept.length > 0 ? (
          <section
            aria-labelledby="retention-not-swept-title"
            className="rounded-lg border border-border bg-card p-5 shadow-sm"
          >
            <h2
              id="retention-not-swept-title"
              className="text-[15px] font-semibold tracking-tight text-foreground"
            >
              Not covered by the sweep.
            </h2>
            <ul className="mt-2 flex flex-col gap-1.5 text-[13px] text-foreground-secondary">
              {d.not_swept.map((n) => (
                <li key={n.class}>
                  <span className="font-medium text-foreground">{n.class}</span>{" "}
                  — {n.reason}
                </li>
              ))}
            </ul>
          </section>
        ) : null}
      </motion.div>
    </motion.div>
  );
}

/** Skeleton cells while the settings load: the band keeps its size. */
function placeholderCells(): StatCell[] {
  return [...STAT_FIELDS.map((s) => s.field as string), "legal-hold"].map(
    (key) => ({ key, icon: null, label: "" }),
  );
}

/** The band: the three editable windows as the sweep applies them (after the
 *  plan cap), and the legal hold. A window the server does not list is left
 *  out, and a hold that is not known (loading or unreadable) shows "—". */
function statCells(
  classes: RetentionClass[],
  hold: { held_at: string } | null | undefined,
): StatCell[] {
  const cells: StatCell[] = [];
  for (const s of STAT_FIELDS) {
    const c = classes.find((k) => k.field === s.field);
    if (!c) continue;
    const Icon = (KIND_TILE[c.key] ?? GENERIC_TILE).icon;
    cells.push({
      key: s.field,
      icon: <Icon aria-hidden="true" />,
      tileTone: s.tone,
      valueLabel:
        c.effective_days === null ? "Indefinitely" : `${c.effective_days} d`,
      label: s.label,
      hint: "What the retention sweep applies today, with any plan cap taken into account; the table below shows how it is made up.",
    });
  }
  cells.push({
    key: "legal-hold",
    icon: <Gavel aria-hidden="true" />,
    tileTone: "emerald",
    valueLabel: hold === undefined ? "—" : hold ? "On" : "Off",
    label: "legal hold",
    hint: "Whether a legal hold is on for this workspace; only an owner can place or release one.",
  });
  return cells;
}
