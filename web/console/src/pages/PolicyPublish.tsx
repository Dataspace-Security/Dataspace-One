import { useEffect, useId, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import {
  ArrowLeft,
  Eye,
  GitCompare,
  History,
  Rocket,
  RotateCcw,
  Send,
  X,
} from "lucide-react";
import {
  api,
  policyApi,
  type BundleChange,
  type BundleComparison,
  type BundlePending,
  type BundleScope,
  type BundleSummary,
  type DeviceGroup,
  type PublishOutcome,
  type PublishSpeed,
  type SimulationResult,
} from "../lib/api";
import { gatedReasonProblem } from "../lib/changeApprovals";
import { SPEED_INFO, SPEEDS, pilotEmptyWarning } from "../lib/stages";
import { absoluteTime, detectorShort, relativeTime } from "../lib/format";
import {
  EMPTY_PUBLISH_WARNING,
  KIND_LABEL,
  canPublish,
  changeBreakdown,
  changeLabel,
  compactDiff,
  lineDiff,
  nextVersion,
  ownBundleGroupsWarning,
  pendingHeadline,
  pendingHint,
  publishSentence,
  ruleText,
  scopesLine,
  supersedeWarning,
} from "../lib/protection";
import { useAsync } from "../lib/useAsync";
import { Loading, Notice } from "../components/ui";
import { EmptyState } from "@/components/EmptyState";
import { BlockSkeleton } from "@/components/BlockSkeleton";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetTitle,
} from "@/components/ui/sheet";
import { cn } from "@/lib/utils";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { Hint } from "@/components/ui/hint";
import { OwnBundleNote } from "../components/OwnBundleNote";
import { v2Enabled } from "../lib/v2flag";

/*
 * Publishing, on the Policies page.
 *
 * Nothing an administrator edits -- a policy, a custom detector, a
 * fingerprint, a dataset, a label -- reaches an endpoint until a publish
 * compiles it into a signed bundle. These pieces keep that visible: a bar
 * saying what is live and what is not yet, a review that lists exactly what a
 * publish would change before it happens, and the history of what was
 * published, by whom and why, with any two versions comparable and any one
 * restorable as a new version.
 */

const errorText = (err: unknown, fallback: string) =>
  err instanceof Error ? err.message : fallback;

/* Shared look (DESIGN-SYSTEM §3). */
const CARD = "min-w-0 rounded-lg border border-border bg-card shadow-sm";
const NOTE = "m-0 text-[12.5px] leading-normal text-foreground-secondary";
const SECTION_TITLE =
  "m-0 text-xs font-semibold tracking-[0.02em] text-foreground-secondary";

/* --- The pending-changes bar --------------------------------------------- */

/** ImpactPreview's own words: recent events, every enabled policy, nothing
 *  sent to a device. */
export const PREVIEW_HINT =
  "Replays recent events against every enabled policy as saved now and counts what they would act on and newly block, without changing anything on a device.";

export function PendingBar({
  pending,
  error,
  preview,
  previewBusy,
  onPreview,
  onReview,
}: {
  pending: BundlePending | undefined;
  error: string | undefined;
  preview: SimulationResult | undefined;
  previewBusy: boolean;
  onPreview: () => void;
  onReview: () => void;
}) {
  if (error && !pending) return <Notice>{error}</Notice>;
  if (!pending) return null;

  const scope = pending.scope;
  const ready = canPublish(scope);
  const allLive = scope.pending === 0 && !!scope.live;
  return (
    <div
      className={cn(
        CARD,
        "flex flex-wrap items-center justify-between gap-4 px-4 py-3.5",
        ready &&
          "border-[color-mix(in_srgb,var(--tone-warning-dot)_45%,var(--border))]",
      )}
      data-state={ready ? "pending" : "live"}
      role="region"
      aria-label="Publishing"
    >
      <div className="flex min-w-0 flex-col gap-2">
        {allLive && !(ready && pending.changes.length > 0) ? null : (
          <div className="flex flex-wrap items-center gap-2.5 text-[13px]">
            {/* "Everything is live" is said once, by the rollout line above
                (C8); here a chip appears only when there is something to say. */}
            {allLive ? null : (
              <Hint text={pendingHint(scope)}>
                <StatusChip
                  tabIndex={0}
                  className="cursor-help"
                  tone={
                    scope.pending === null
                      ? "neutral"
                      : ready
                        ? "warning"
                        : "neutral"
                  }
                >
                  {pendingHeadline(scope)}
                </StatusChip>
              </Hint>
            )}
            {ready && pending.changes.length > 0 ? (
              <span className="text-foreground-secondary">
                {changeBreakdown(pending.changes)}
              </span>
            ) : null}
          </div>
        )}
        <div className="text-[12.5px] text-foreground-secondary">
          <span className="mr-1.5 text-[11px] font-semibold uppercase tracking-[0.04em] text-foreground">
            Live
          </span>{" "}
          {scopesLine(pending.scopes)}
          {scope.rolling ? (
            <>
              {" · "}
              <Link to="/rollout" className="text-link hover:underline">
                v{scope.rolling.version} rolling out · {scope.rolling.ring_name}
              </Link>
            </>
          ) : null}
        </div>
      </div>
      {pending.can_publish ? (
        <div className="flex flex-wrap items-center gap-2">
          <Hint text={PREVIEW_HINT}>
            <span
              className="inline-flex"
              tabIndex={
                previewBusy || pending.policy_count === 0 ? 0 : undefined
              }
            >
              <Button
                type="button"
                intent="export"
                onClick={onPreview}
                disabled={previewBusy || pending.policy_count === 0}
              >
                <Eye aria-hidden="true" />
                {previewBusy
                  ? "Simulating…"
                  : preview
                    ? "Preview again"
                    : "Preview effect"}
              </Button>
            </span>
          </Hint>
          {/* The wrapper carries the tooltip: a disabled button takes no
              pointer events or focus, so the wrapper is what hovers and what
              a keyboard user tabs to while there is nothing to publish. */}
          <Tooltip>
            <TooltipTrigger asChild>
              <span className="inline-flex" tabIndex={ready ? undefined : 0}>
                <Button type="button" onClick={onReview} disabled={!ready}>
                  <Rocket aria-hidden="true" />
                  Review &amp; publish
                </Button>
              </span>
            </TooltipTrigger>
            <TooltipContent>
              {ready
                ? "See exactly what this publish changes, then publish it."
                : "Nothing to publish: every change is already live."}
            </TooltipContent>
          </Tooltip>
        </div>
      ) : null}
    </div>
  );
}

/* --- The impact preview -------------------------------------------------- */

function MiniStat({
  label,
  value,
  note,
  attention,
}: {
  label: string;
  value: ReactNode;
  note?: ReactNode;
  attention?: boolean;
}) {
  return (
    <div className="min-w-0 rounded-[10px] border border-border bg-card px-3.5 py-3">
      <div className="text-xs text-foreground-secondary">{label}</div>
      <div className="mt-0.5 text-[22px] font-semibold leading-tight tabular-nums">
        {value}
      </div>
      {note ? (
        <div
          className={cn(
            "text-xs",
            attention
              ? "font-medium text-tone-warning-fg"
              : "text-foreground-secondary",
          )}
        >
          {note}
        </div>
      ) : null}
    </div>
  );
}

export function ImpactPreview({ preview }: { preview: SimulationResult }) {
  return (
    <div className="flex flex-col gap-3">
      <p className={NOTE}>
        Against {preview.evaluated.toLocaleString()} recent events, with the
        strictest matching policy applied across every enabled policy.
      </p>
      <div className="grid gap-2 sm:grid-cols-3">
        <MiniStat
          label="Would act on"
          value={preview.matched.toLocaleString()}
        />
        <MiniStat
          label="Newly blocked"
          value={preview.newly_blocked.toLocaleString()}
          attention={preview.newly_blocked > 0}
          note={
            preview.newly_blocked > 0
              ? "permitted today"
              : "nothing new stopped"
          }
        />
        <MiniStat
          label="People affected"
          value={preview.affected_users}
          note={`on ${preview.affected_devices} ${preview.affected_devices === 1 ? "device" : "devices"}`}
        />
      </div>
    </div>
  );
}

/* --- Changes -------------------------------------------------------------- */

function RuleDiff({ before, after }: { before: unknown; after: unknown }) {
  const lines = compactDiff(lineDiff(ruleText(before), ruleText(after)), 3);
  if (lines.length === 0) {
    return (
      <p className={cn(NOTE, "mt-2")}>
        Saved again with no change to the rule itself.
      </p>
    );
  }
  return (
    <pre
      className="m-0 mt-2.5 overflow-x-auto rounded-[10px] border border-border bg-muted/30 py-2.5 font-mono text-xs leading-relaxed"
      aria-label="Rule changes"
    >
      {lines.map((l, i) => (
        <span
          key={i}
          data-op={l.op}
          className={cn(
            "block whitespace-pre px-3",
            l.op === "+"
              ? "bg-tone-success-bg text-tone-success-fg"
              : l.op === "-"
                ? "bg-tone-danger-bg text-tone-danger-fg"
                : "text-foreground-secondary",
          )}
        >
          <span
            className="inline-block w-[1.5ch] select-none"
            aria-hidden="true"
          >
            {l.op}
          </span>
          {l.op === "+" ? (
            <span className="sr-only">added: </span>
          ) : l.op === "-" ? (
            <span className="sr-only">removed: </span>
          ) : null}
          {l.text}
          {"\n"}
        </span>
      ))}
    </pre>
  );
}

function ChangeRow({ change }: { change: BundleChange }) {
  const [open, setOpen] = useState(false);
  const badge = changeLabel(change);
  const hasRule = change.kind === "policy" && (change.before || change.after);
  return (
    <li className="border-t border-border px-3.5 py-2.5 first:border-t-0">
      <div className="flex flex-wrap items-center gap-2 text-[13px]">
        <StatusChip variant="tint" tone={statusToneOf(badge.tone)}>
          {badge.label}
        </StatusChip>
        <span className="text-foreground-secondary">
          {KIND_LABEL[change.kind]}
        </span>
        <strong
          className="min-w-0 break-words font-semibold"
          title={change.kind === "detector_off" ? change.name : undefined}
        >
          {change.kind === "detector_off"
            ? detectorShort(change.name)
            : change.name}
        </strong>
        {change.summary && change.kind !== "detector_off" ? (
          <span className="text-foreground-secondary">{change.summary}</span>
        ) : null}
        {hasRule ? (
          <Button
            type="button"
            size="sm"
            intent="export"
            className="ml-auto"
            aria-expanded={open}
            onClick={() => setOpen((o) => !o)}
          >
            <GitCompare aria-hidden="true" />
            {open
              ? "Hide rule"
              : change.change === "changed"
                ? "Show diff"
                : "Show rule"}
          </Button>
        ) : null}
      </div>
      {open && hasRule ? (
        <RuleDiff before={change.before} after={change.after} />
      ) : null}
    </li>
  );
}

export function ChangeList({
  changes,
  empty,
}: {
  changes: readonly BundleChange[];
  empty: string;
}) {
  if (changes.length === 0) return <p className={NOTE}>{empty}</p>;
  return (
    <ul className="m-0 list-none rounded-[10px] border border-border bg-card p-0">
      {changes.map((c) => (
        <ChangeRow key={`${c.kind}:${c.id}`} change={c} />
      ))}
    </ul>
  );
}

/* --- Review & publish ------------------------------------------------------ */

export function ReviewPublishSheet({
  groups,
  bundles,
  preview,
  previewBusy,
  previewError,
  onPreview,
  onClose,
  onPublished,
  onUnauthenticated,
}: {
  groups: readonly DeviceGroup[];
  bundles: readonly BundleSummary[];
  preview: SimulationResult | undefined;
  previewBusy: boolean;
  previewError: string | undefined;
  onPreview: () => void;
  onClose: () => void;
  onPublished: (result: PublishOutcome, scopeName: string) => void;
  onUnauthenticated: () => void;
}) {
  const [groupID, setGroupID] = useState("");
  const [note, setNote] = useState("");
  const [speed, setSpeed] = useState<PublishSpeed>("standard");
  // v2: carry on from the ring the release being replaced had reached.
  const [carryRing, setCarryRing] = useState(false);
  const [step, setStep] = useState<"review" | "confirm">("review");
  // An empty publish takes every policy off the scope; it needs its own tick.
  const [emptyUnderstood, setEmptyUnderstood] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const noteId = useId();
  const targetId = useId();

  // The changes are measured against the chosen scope's own live bundle, so
  // switching the target re-reads them.
  const review = useAsync(
    () => api.bundlePending(groupID || undefined),
    [groupID],
    { onUnauthenticated },
  );

  // The pilot ring's device count, from the same endpoint the Rollout page
  // reads; a failed read just shows no warning.
  const rolloutRings = useAsync(() => api.rolloutStatus(), [], {
    onUnauthenticated,
  });
  const pilotWarning = pilotEmptyWarning(rolloutRings.data?.rings, speed);

  // The impact preview is the first thing a reviewer wants; run it on open
  // unless the bar already did.
  useEffect(() => {
    if (!preview && !previewBusy) onPreview();
    // Mount only: a re-run is the reviewer's choice.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const data = review.data;
  const scope: BundleScope | undefined = data?.scope;
  const version = nextVersion(bundles);
  const warning = supersedeWarning(scope?.rolling, version);
  // A tenant-wide publish does not reach a group with a bundle of its own;
  // nothing merges the two, so say which groups it misses.
  const missedGroups = groupID
    ? undefined
    : ownBundleGroupsWarning(data?.own_bundle_groups);
  // An emergency publish goes to a second person, whose queue wants the
  // same minimum reason every gated change has.
  const noteProblem =
    speed === "emergency" ? gatedReasonProblem(note) : undefined;
  const ready =
    !!data &&
    !!scope &&
    canPublish(scope) &&
    note.trim().length > 0 &&
    !noteProblem &&
    !busy;
  const empty = !!data && data.policy_count === 0;

  const publish = async () => {
    if (!scope) return;
    setBusy(true);
    setError(undefined);
    try {
      const result = await api.publishBundle(
        groupID || undefined,
        note.trim(),
        speed,
        empty && emptyUnderstood,
        // Sent only when asked for, so the call is unchanged without v2.
        ...(v2Enabled() && carryRing && speed !== "emergency"
          ? ([true] as const)
          : ([] as const)),
      );
      onPublished(result, scope.name);
    } catch (err) {
      setError(errorText(err, "Could not publish"));
      setStep("review");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Sheet
      open
      onOpenChange={(open) => {
        // Escape and the scrim close it, except while a publish is going.
        if (!open && !busy) onClose();
      }}
    >
      <SheetContent
        side="right"
        showCloseButton={false}
        aria-label="Review and publish"
        className="w-full gap-0 bg-card p-0 sm:m-2 sm:h-[calc(100%-16px)] sm:w-[640px] sm:max-w-[min(640px,calc(100vw-16px))] sm:rounded-[14px] sm:border sm:border-border"
      >
        <div className="flex flex-col gap-3 border-b border-border px-5 pb-4 pt-4">
          <div className="flex items-start gap-3">
            <span
              aria-hidden="true"
              className="inline-flex size-9 shrink-0 items-center justify-center rounded-[10px] bg-(--tile-indigo-bg) text-(--tile-indigo-fg) [&_svg]:size-5"
            >
              <Rocket />
            </span>
            <div className="min-w-0 flex-1">
              <p className="m-0 text-xs text-foreground-secondary">
                Policies · publish
              </p>
              <SheetTitle className="m-0 text-lg font-semibold tracking-tight">
                Review &amp; publish
              </SheetTitle>
              <SheetDescription className="sr-only">
                Everything this publish changes, its effect on recent activity,
                how it spreads and the change note.
              </SheetDescription>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onClose}
              disabled={busy}
            >
              <X aria-hidden="true" />
              Close
            </Button>
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor={targetId} className="text-[13px] font-medium">
              Publish to
            </label>
            <Select
              value={groupID || "__all__"}
              onValueChange={(v) => {
                setGroupID(v === "__all__" ? "" : v);
                setStep("review");
              }}
              disabled={busy}
            >
              <SelectTrigger id={targetId} className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__all__">
                  All devices (tenant-wide)
                </SelectItem>
                {groups.map((g) => (
                  <SelectItem key={g.ID} value={g.ID}>
                    Device group: {g.Name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {groupID ? (
              <OwnBundleNote
                version={
                  groups.find((g) => g.ID === groupID)?.own_bundle_version
                }
              />
            ) : null}
          </div>
        </div>

        <div className="flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto px-5 py-4">
          {error ? <Notice>{error}</Notice> : null}
          {review.error && !data ? <Notice>{review.error}</Notice> : null}
          {!data || !scope ? (
            <Loading />
          ) : (
            <>
              <section className="flex flex-col gap-2.5">
                <h3 className={SECTION_TITLE}>
                  {scope.live
                    ? `Changes since v${scope.live.version}${scope.inherited ? " (the tenant-wide bundle this group runs today)" : ""}`
                    : "Everything that will be published"}
                </h3>
                {scope.pending === null ? (
                  <Notice tone="warning">
                    v{scope.live?.version}'s contents were not recorded, so the
                    changes since cannot be listed. Publishing records them from
                    here on.
                  </Notice>
                ) : (
                  <ChangeList
                    changes={data.changes}
                    empty="Nothing has changed since the live bundle."
                  />
                )}
                <p className={NOTE}>
                  The bundle will carry {data.policy_count}{" "}
                  {data.policy_count === 1
                    ? "enabled policy"
                    : "enabled policies"}{" "}
                  and {data.classifier_count}{" "}
                  {data.classifier_count === 1 ? "classifier" : "classifiers"}.
                </p>
              </section>

              <section className="flex flex-col gap-2.5 border-t border-border pt-4">
                <h3 className={SECTION_TITLE}>Effect on recent activity</h3>
                {previewBusy && !preview ? (
                  <Loading />
                ) : preview ? (
                  <ImpactPreview preview={preview} />
                ) : previewError && data.policy_count > 0 ? (
                  <Notice tone="warning">
                    The preview could not run: {previewError}
                  </Notice>
                ) : (
                  <p className={NOTE}>
                    No preview: there are no enabled policies to replay.
                  </p>
                )}
              </section>

              {warning ? <Notice tone="warning">{warning}</Notice> : null}
              {v2Enabled() && scope?.rolling && speed !== "emergency" ? (
                <label className="flex items-start gap-2 text-[13px]">
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={carryRing}
                    disabled={busy}
                    onChange={(e) => setCarryRing(e.target.checked)}
                  />
                  <span>
                    Carry on from the {scope.rolling.ring_name} ring. Otherwise
                    the new release starts again at the pilot ring.
                  </span>
                </label>
              ) : null}
              {missedGroups ? (
                <Notice tone="warning">{missedGroups}</Notice>
              ) : null}

              <fieldset
                className="m-0 flex min-w-0 flex-col gap-2 border-0 border-t border-border p-0 pt-4"
                disabled={busy}
              >
                <legend className="float-left mb-2.5 w-full p-0 text-xs font-semibold tracking-[0.02em] text-foreground-secondary">
                  How it spreads
                </legend>
                <div className="clear-both flex flex-col gap-2">
                  {SPEEDS.map((s) => {
                    const on = speed === s;
                    return (
                      <label
                        key={s}
                        data-selected={on}
                        className={cn(
                          "flex cursor-pointer items-start gap-3 rounded-[10px] border p-3 transition-colors",
                          on
                            ? "border-primary bg-[color-mix(in_srgb,var(--primary)_5%,var(--card))] shadow-[0_0_0_1px_var(--primary),0_0_0_5px_color-mix(in_srgb,var(--primary)_12%,transparent)]"
                            : "border-border bg-card hover:border-input",
                        )}
                      >
                        <input
                          type="radio"
                          name="publish-speed"
                          value={s}
                          checked={on}
                          className="mt-0.5 size-4 shrink-0 accent-primary"
                          onChange={() => {
                            setSpeed(s);
                            setStep("review");
                          }}
                        />
                        <span className="flex min-w-0 flex-col gap-0.5">
                          <strong
                            className={cn(
                              "text-sm font-semibold",
                              on && "text-link",
                            )}
                          >
                            {SPEED_INFO[s].label}
                          </strong>
                          <span className="text-[12.5px] leading-normal text-foreground-secondary">
                            {SPEED_INFO[s].description}
                          </span>
                        </span>
                      </label>
                    );
                  })}
                </div>
              </fieldset>

              <div className="flex flex-col gap-1.5">
                <label htmlFor={noteId} className="text-[13px] font-medium">
                  Change note (required)
                </label>
                <Textarea
                  id={noteId}
                  rows={3}
                  maxLength={2000}
                  value={note}
                  onChange={(e) => {
                    setNote(e.target.value);
                    setStep("review");
                  }}
                  placeholder="Why this is going out, for whoever reads the history next. Recorded in the audit log."
                  disabled={busy}
                />
              </div>
            </>
          )}
        </div>

        <div className="border-t border-border px-5 py-3.5">
          {step === "confirm" && scope && data ? (
            <div className="flex flex-col gap-3" role="alert">
              <strong className="text-sm font-semibold">
                {publishSentence({
                  version,
                  policyCount: data.policy_count,
                  scopeName: scope.name,
                  speed,
                })}
              </strong>
              {pilotWarning ? (
                <Notice tone="warning">{pilotWarning}</Notice>
              ) : null}
              {empty ? (
                <>
                  <Notice tone="error">{EMPTY_PUBLISH_WARNING}</Notice>
                  <label className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      className="size-4 accent-primary"
                      checked={emptyUnderstood}
                      onChange={(e) => setEmptyUnderstood(e.target.checked)}
                      disabled={busy}
                    />
                    I understand
                  </label>
                </>
              ) : null}
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant={empty ? "destructive" : "default"}
                  onClick={publish}
                  disabled={!ready || (empty && !emptyUnderstood)}
                  autoFocus={!empty}
                >
                  {speed === "emergency" ? (
                    <Send aria-hidden="true" />
                  ) : (
                    <Rocket aria-hidden="true" />
                  )}
                  {busy
                    ? speed === "emergency"
                      ? "Sending…"
                      : "Publishing…"
                    : speed === "emergency"
                      ? "Send for approval"
                      : `Publish v${version}`}
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => setStep("review")}
                  disabled={busy}
                >
                  <ArrowLeft aria-hidden="true" />
                  Back
                </Button>
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-3">
              <Button
                type="button"
                onClick={() => {
                  // The tick is per confirm: it never carries over a change.
                  setEmptyUnderstood(false);
                  setStep("confirm");
                }}
                disabled={!ready}
              >
                Continue to publish
              </Button>
              <span className="text-[12.5px] text-foreground-secondary">
                {!scope
                  ? ""
                  : !canPublish(scope)
                    ? "Everything is live in this scope."
                    : !note.trim()
                      ? "Write a change note to continue."
                      : noteProblem
                        ? noteProblem
                        : "You will confirm on the next step."}
              </span>
            </div>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}

/* --- Published versions ---------------------------------------------------- */

function scopeName(groups: readonly DeviceGroup[], id?: string) {
  if (!id) return "All devices";
  return groups.find((g) => g.ID === id)?.Name ?? "a device group";
}

function RestoreForm({
  bundle,
  version,
  scope,
  rolling,
  onCancel,
  onRestored,
}: {
  bundle: BundleSummary;
  version: number;
  scope: string;
  rolling: BundleScope["rolling"];
  onCancel: () => void;
  onRestored: (result: PublishOutcome) => void;
}) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const noteId = useId();
  const warning = supersedeWarning(rolling, version);

  return (
    <form
      className="flex flex-col gap-2.5"
      onSubmit={async (e) => {
        e.preventDefault();
        if (!note.trim()) return;
        setBusy(true);
        setError(undefined);
        try {
          onRestored(await api.restoreBundle(bundle.version, note.trim()));
        } catch (err) {
          setError(errorText(err, "Could not restore"));
          setBusy(false);
        }
      }}
    >
      <strong className="text-sm font-semibold">
        {publishSentence({
          version,
          policyCount: bundle.policy_count,
          scopeName: scope,
          restoredFrom: bundle.version,
        })}
      </strong>
      <span className={NOTE}>
        Agents only accept a newer version, so v{bundle.version} is not sent
        again: its policies, detectors, fingerprints, datasets and labels go out
        as v{version}. Policies as edited today stay as they are and show as
        unpublished changes.
      </span>
      {warning ? <Notice tone="warning">{warning}</Notice> : null}
      {error ? <Notice>{error}</Notice> : null}
      <label className="text-[13px] font-medium" htmlFor={noteId}>
        Why restore this version? (required)
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <Input
          id={noteId}
          autoFocus
          required
          maxLength={2000}
          value={note}
          onChange={(e) => setNote(e.target.value)}
          placeholder="Recorded with the new version and in the audit log."
          disabled={busy}
          className="min-w-[16rem] flex-1"
        />
        <Button
          type="submit"
          size="sm"
          intent="undo"
          disabled={busy || !note.trim()}
        >
          <RotateCcw aria-hidden="true" />
          {busy ? "Restoring…" : `Restore as v${version}`}
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={onCancel}
          disabled={busy}
        >
          Cancel
        </Button>
      </div>
    </form>
  );
}

function Comparison({
  rows,
  onUnauthenticated,
}: {
  rows: readonly BundleSummary[];
  onUnauthenticated: () => void;
}) {
  const [from, setFrom] = useState<number>(rows[1]?.version ?? 0);
  const [to, setTo] = useState<number>(rows[0]?.version ?? 0);
  const fromId = useId();
  const toId = useId();
  const result = useAsync<BundleComparison | undefined>(
    () =>
      from && to && from !== to
        ? api.compareBundles(from, to)
        : Promise.resolve(undefined),
    [from, to],
    { onUnauthenticated },
  );

  const option = (b: BundleSummary) => (
    <SelectItem key={b.id} value={String(b.version)}>
      v{b.version} · {relativeTime(b.compiled_at)}
    </SelectItem>
  );

  return (
    <div className={cn(CARD, "flex flex-col gap-3 p-4")}>
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="m-0 mr-1 flex items-center gap-2 text-[15px] font-semibold">
          <GitCompare aria-hidden="true" className="size-4 text-primary" />
          Compare
        </h3>
        <label htmlFor={fromId} className="sr-only">
          From version
        </label>
        <Select value={String(from)} onValueChange={(v) => setFrom(Number(v))}>
          <SelectTrigger id={fromId}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>{rows.map(option)}</SelectContent>
        </Select>
        <span className="text-sm text-foreground-secondary">with</span>
        <label htmlFor={toId} className="sr-only">
          To version
        </label>
        <Select value={String(to)} onValueChange={(v) => setTo(Number(v))}>
          <SelectTrigger id={toId}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>{rows.map(option)}</SelectContent>
        </Select>
      </div>
      {from === to ? (
        <p className={NOTE}>Pick two different versions.</p>
      ) : result.error ? (
        <Notice>{result.error}</Notice>
      ) : !result.data ? (
        <Loading />
      ) : !result.data.contents_recorded ? (
        <Notice tone="warning">
          The contents of one of these versions were not recorded, so they
          cannot be compared.
        </Notice>
      ) : (
        <ChangeList
          changes={result.data.changes}
          empty={`v${from} and v${to} carry the same policies and classifiers.`}
        />
      )}
    </div>
  );
}

export function PublishedVersions({
  bundles,
  groups,
  pending,
  canRestore,
  onRestored,
  onUnauthenticated,
}: {
  bundles: { data?: BundleSummary[]; error?: string; loading: boolean };
  groups: readonly DeviceGroup[];
  pending: BundlePending | undefined;
  canRestore: boolean;
  onRestored: (result: PublishOutcome, scopeName: string) => void;
  onUnauthenticated: () => void;
}) {
  const [restoring, setRestoring] = useState<number | undefined>();
  const rows = bundles.data ?? [];
  // The newest version of each scope is what that scope runs; restoring it
  // would publish exactly what is already live.
  const newestOfScope = new Set<number>();
  const seen = new Set<string>();
  for (const b of rows) {
    const key = b.device_group_id ?? "";
    if (!seen.has(key)) {
      seen.add(key);
      newestOfScope.add(b.version);
    }
  }
  const rollingIn = (groupId?: string) =>
    pending?.scopes.find((s) => (s.device_group_id ?? "") === (groupId ?? ""))
      ?.rolling;

  return (
    <section id="versions" className="mt-2 flex scroll-mt-20 flex-col gap-3">
      <div>
        <h2 className="m-0 flex items-center gap-2 text-lg font-semibold tracking-tight">
          <History aria-hidden="true" className="size-[18px] text-primary" />
          Published versions
        </h2>
        <p className="m-0 mt-1 text-sm text-foreground-secondary">
          Versions count up across every scope and never repeat: agents refuse
          any bundle that is not newer than the one they hold. Restoring an old
          version publishes its content as a new one.
        </p>
      </div>

      {rows.length >= 2 ? (
        <Comparison rows={rows} onUnauthenticated={onUnauthenticated} />
      ) : null}

      {bundles.loading && !bundles.data ? (
        <BlockSkeleton rows={4} label="Loading published versions" />
      ) : bundles.error ? (
        <Notice>{bundles.error}</Notice>
      ) : rows.length === 0 ? (
        <div className={CARD}>
          <EmptyState
            title="Nothing published yet"
            hint="Agents are reporting, but no policy is being evaluated on them."
          />
        </div>
      ) : (
        <div className={cn(CARD, "overflow-x-auto")}>
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="border-b border-border bg-head text-left text-xs font-medium text-foreground-secondary">
                <th scope="col" className="h-10 px-4 font-medium">
                  Version
                </th>
                <th scope="col" className="h-10 px-4 font-medium">
                  Scope
                </th>
                <th scope="col" className="h-10 px-4 text-right font-medium">
                  Policies
                </th>
                <th scope="col" className="h-10 px-4 font-medium">
                  Published
                </th>
                <th scope="col" className="h-10 px-4 font-medium">
                  Note
                </th>
                {canRestore ? (
                  <th scope="col" className="h-10 px-4">
                    <span className="sr-only">Restore</span>
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((b) => (
                <VersionRow
                  key={b.id}
                  b={b}
                  scope={scopeName(groups, b.device_group_id)}
                  live={newestOfScope.has(b.version)}
                  canRestore={canRestore}
                  restoring={restoring === b.version}
                  onRestore={() =>
                    setRestoring(
                      restoring === b.version ? undefined : b.version,
                    )
                  }
                >
                  <RestoreForm
                    bundle={b}
                    version={nextVersion(rows)}
                    scope={scopeName(groups, b.device_group_id)}
                    rolling={rollingIn(b.device_group_id)}
                    onCancel={() => setRestoring(undefined)}
                    onRestored={(result) => {
                      setRestoring(undefined);
                      onRestored(result, scopeName(groups, b.device_group_id));
                    }}
                  />
                </VersionRow>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function VersionRow({
  b,
  scope,
  live,
  canRestore,
  restoring,
  onRestore,
  children,
}: {
  b: BundleSummary;
  scope: string;
  live: boolean;
  canRestore: boolean;
  restoring: boolean;
  onRestore: () => void;
  children: ReactNode;
}) {
  return (
    <>
      <tr
        className={cn(
          "h-[53px] border-b border-border last:border-b-0",
          restoring && "bg-[color-mix(in_srgb,var(--primary)_6%,transparent)]",
        )}
      >
        <td
          data-label="Version"
          className="whitespace-nowrap px-4 font-mono tabular-nums"
        >
          v{b.version}
          {live ? (
            <StatusChip tone="success" className="ml-2 font-sans">
              newest
            </StatusChip>
          ) : null}
        </td>
        <td data-label="Scope" className="px-4 text-foreground-secondary">
          {scope}
        </td>
        <td data-label="Policies" className="px-4 text-right tabular-nums">
          {b.policy_count}
        </td>
        <td
          data-label="Published"
          className="whitespace-nowrap px-4 text-foreground-secondary"
        >
          <span title={absoluteTime(b.compiled_at)}>
            {relativeTime(b.compiled_at)}
          </span>
          {b.published_by ? <> · {b.published_by}</> : null}
        </td>
        <td data-label="Note" className="min-w-[14rem] px-4 py-2">
          {b.restored_from ? (
            <StatusChip variant="tint" tone="info" className="mr-1.5">
              restored from v{b.restored_from}
            </StatusChip>
          ) : null}
          {b.note ?? <span className="text-foreground-secondary">—</span>}
        </td>
        {canRestore ? (
          <td className="whitespace-nowrap px-4 text-right">
            {live ? null : (
              <Button
                type="button"
                size="sm"
                intent="undo"
                aria-expanded={restoring}
                onClick={onRestore}
              >
                <RotateCcw aria-hidden="true" />
                Restore this version
              </Button>
            )}
          </td>
        ) : null}
      </tr>
      {restoring ? (
        <tr className="border-b border-border bg-[color-mix(in_srgb,var(--primary)_6%,transparent)]">
          <td colSpan={canRestore ? 6 : 5} className="px-4 py-3.5">
            {children}
          </td>
        </tr>
      ) : null}
    </>
  );
}

/** Runs the whole-bundle impact preview, shared by the bar and the sheet. */
export function useImpactPreview() {
  const [preview, setPreview] = useState<SimulationResult | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const run = async () => {
    setBusy(true);
    setError(undefined);
    try {
      setPreview(await policyApi.simulateBundle());
    } catch (err) {
      setError(errorText(err, "Could not simulate"));
    } finally {
      setBusy(false);
    }
  };
  return { preview, busy, error, run, clear: () => setPreview(undefined) };
}
