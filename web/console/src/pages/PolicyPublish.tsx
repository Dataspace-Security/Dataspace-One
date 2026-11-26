import { useEffect, useId, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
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
import { absoluteTime, relativeTime } from "../lib/format";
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
import { EmptyState, Loading, Notice, Sheet } from "../components/ui";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { Hint } from "@/components/ui/hint";
import { OwnBundleNote } from "../components/OwnBundleNote";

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
      className="card publish-bar"
      data-state={ready ? "pending" : "live"}
      role="region"
      aria-label="Publishing"
    >
      <div className="publish-bar-text">
        <div className="publish-bar-headline">
          {/* "Everything is live" is said once, by the rollout line above
              (C8); here a chip appears only when there is something to say. */}
          {allLive ? null : (
            <Hint text={pendingHint(scope)}>
              <Badge
                className="badge cursor-help"
                tabIndex={0}
                data-tone={
                  scope.pending === null ? "neutral" : ready ? "warning" : "neutral"
                }
              >
                <span className="badge-dot" aria-hidden="true" />
                {pendingHeadline(scope)}
              </Badge>
            </Hint>
          )}
          {ready && pending.changes.length > 0 ? (
            <span className="muted">{changeBreakdown(pending.changes)}</span>
          ) : null}
        </div>
        <div className="publish-bar-live">
          <span className="eyebrow">Live</span> {scopesLine(pending.scopes)}
          {scope.rolling ? (
            <>
              {" · "}
              <Link to="/rollout">
                v{scope.rolling.version} rolling out · {scope.rolling.ring_name}
              </Link>
            </>
          ) : null}
        </div>
      </div>
      {pending.can_publish ? (
        <div className="publish-bar-actions">
          <Hint text={PREVIEW_HINT}>
            <span
              className="inline-flex"
              tabIndex={previewBusy || pending.policy_count === 0 ? 0 : undefined}
            >
              <button
                type="button"
                className={buttonVariants({ variant: "outline" })}
                onClick={onPreview}
                disabled={previewBusy || pending.policy_count === 0}
              >
                {previewBusy
                  ? "Simulating…"
                  : preview
                    ? "Preview again"
                    : "Preview effect"}
              </button>
            </span>
          </Hint>
          {/* The wrapper carries the tooltip: a disabled button takes no
              pointer events or focus, so the wrapper is what hovers and what
              a keyboard user tabs to while there is nothing to publish. */}
          <Tooltip>
            <TooltipTrigger asChild>
              <span className="inline-flex" tabIndex={ready ? undefined : 0}>
                <button
                  type="button"
                  className={buttonVariants({ variant: "default" })}
                  onClick={onReview}
                  disabled={!ready}
                >
                  Review &amp; publish
                </button>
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

export function ImpactPreview({ preview }: { preview: SimulationResult }) {
  return (
    <div className="impact">
      <p className="tile-note" style={{ marginTop: 0 }}>
        Against {preview.evaluated.toLocaleString()} recent events, with the
        strictest matching policy applied across every enabled policy.
      </p>
      <div className="tile-row" style={{ marginBottom: 0 }}>
        <div className="tile">
          <div className="tile-label">Would act on</div>
          <div className="tile-value">{preview.matched.toLocaleString()}</div>
        </div>
        <div className="tile">
          <div className="tile-label">Newly blocked</div>
          <div className="tile-value">
            {preview.newly_blocked.toLocaleString()}
          </div>
          <div
            className={
              preview.newly_blocked > 0 ? "tile-note attention" : "tile-note"
            }
          >
            {preview.newly_blocked > 0
              ? "permitted today"
              : "nothing new stopped"}
          </div>
        </div>
        <div className="tile">
          <div className="tile-label">People affected</div>
          <div className="tile-value">{preview.affected_users}</div>
          <div className="tile-note">
            on {preview.affected_devices}{" "}
            {preview.affected_devices === 1 ? "device" : "devices"}
          </div>
        </div>
      </div>
    </div>
  );
}

/* --- Changes -------------------------------------------------------------- */

function RuleDiff({ before, after }: { before: unknown; after: unknown }) {
  const lines = compactDiff(lineDiff(ruleText(before), ruleText(after)), 3);
  if (lines.length === 0) {
    return (
      <p className="tile-note">
        Saved again with no change to the rule itself.
      </p>
    );
  }
  return (
    <pre className="rule-diff" aria-label="Rule changes">
      {lines.map((l, i) => (
        <span key={i} className="rule-diff-line" data-op={l.op}>
          <span className="rule-diff-op" aria-hidden="true">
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
    <li className="change-row">
      <div className="change-row-head">
        <Badge className="badge" data-tone={badge.tone}>
          <span className="badge-dot" aria-hidden="true" />
          {badge.label}
        </Badge>
        <span className="change-kind">{KIND_LABEL[change.kind]}</span>
        <strong className="change-name">{change.name}</strong>
        {change.summary ? (
          <span className="muted">{change.summary}</span>
        ) : null}
        {hasRule ? (
          <button
            type="button"
            className={cn(buttonVariants({ variant: "outline", size: "sm" }), "change-toggle")}
            aria-expanded={open}
            onClick={() => setOpen((o) => !o)}
          >
            {open
              ? "Hide rule"
              : change.change === "changed"
                ? "Show diff"
                : "Show rule"}
          </button>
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
  if (changes.length === 0) return <p className="tile-note">{empty}</p>;
  return (
    <ul className="change-list">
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
      label="Review and publish"
      panelClassName="triage-aside review-sheet sm:max-w-[640px] sm:w-[640px]"
      onClose={busy ? () => {} : onClose}
    >
      <div className="triage-aside-head">
        <div className="triage-aside-topline">
          <span>Policies · publish</span>
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={onClose}
            disabled={busy}
          >
            Close
          </button>
        </div>
        <h2 className="card-title" style={{ margin: 0 }}>
          Review &amp; publish
        </h2>
        <div className="field" style={{ margin: 0 }}>
          <label htmlFor={targetId}>Publish to</label>
          <select
            id={targetId}
            className="input"
            value={groupID}
            onChange={(e) => {
              setGroupID(e.target.value);
              setStep("review");
            }}
            disabled={busy}
          >
            <option value="">All devices (tenant-wide)</option>
            {groups.map((g) => (
              <option key={g.ID} value={g.ID}>
                Device group: {g.Name}
              </option>
            ))}
          </select>
          {groupID ? (
            <OwnBundleNote
              version={groups.find((g) => g.ID === groupID)?.own_bundle_version}
            />
          ) : null}
        </div>
      </div>

      <div className="triage-aside-body">
        {error ? <Notice>{error}</Notice> : null}
        {review.error && !data ? <Notice>{review.error}</Notice> : null}
        {!data || !scope ? (
          <Loading />
        ) : (
          <>
            <section>
              <h3 className="card-title">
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
              <p className="tile-note">
                The bundle will carry {data.policy_count}{" "}
                {data.policy_count === 1
                  ? "enabled policy"
                  : "enabled policies"}{" "}
                and {data.classifier_count}{" "}
                {data.classifier_count === 1 ? "classifier" : "classifiers"}.
              </p>
            </section>

            <section>
              <h3 className="card-title">Effect on recent activity</h3>
              {previewBusy && !preview ? (
                <Loading />
              ) : preview ? (
                <ImpactPreview preview={preview} />
              ) : previewError && data.policy_count > 0 ? (
                <Notice tone="warning">
                  The preview could not run: {previewError}
                </Notice>
              ) : (
                <p className="tile-note">
                  No preview: there are no enabled policies to replay.
                </p>
              )}
            </section>

            {warning ? <Notice tone="warning">{warning}</Notice> : null}
            {missedGroups ? (
              <Notice tone="warning">{missedGroups}</Notice>
            ) : null}

            <fieldset className="speed-options" disabled={busy}>
              <legend>How it spreads</legend>
              {SPEEDS.map((s) => (
                <label
                  key={s}
                  className="speed-option"
                  data-selected={speed === s}
                >
                  <input
                    type="radio"
                    name="publish-speed"
                    value={s}
                    checked={speed === s}
                    onChange={() => {
                      setSpeed(s);
                      setStep("review");
                    }}
                  />
                  <span>
                    <strong>{SPEED_INFO[s].label}</strong>
                    <span className="tile-note">
                      {SPEED_INFO[s].description}
                    </span>
                  </span>
                </label>
              ))}
            </fieldset>

            <div className="field" style={{ margin: 0 }}>
              <label htmlFor={noteId}>Change note (required)</label>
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

      <div className="triage-aside-foot">
        {step === "confirm" && scope && data ? (
          <div className="publish-confirm" role="alert">
            <strong>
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
                <label className="checkbox" style={{ margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={emptyUnderstood}
                    onChange={(e) => setEmptyUnderstood(e.target.checked)}
                    disabled={busy}
                  />{" "}
                  I understand
                </label>
              </>
            ) : null}
            <div className="triage-actions">
              <button
                type="button"
                className={buttonVariants({
                  variant: empty ? "destructive" : "default",
                })}
                onClick={publish}
                disabled={!ready || (empty && !emptyUnderstood)}
                autoFocus={!empty}
              >
                {busy
                  ? speed === "emergency"
                    ? "Sending…"
                    : "Publishing…"
                  : speed === "emergency"
                    ? "Send for approval"
                    : `Publish v${version}`}
              </button>
              <button
                type="button"
                className={buttonVariants({ variant: "outline" })}
                onClick={() => setStep("review")}
                disabled={busy}
              >
                Back
              </button>
            </div>
          </div>
        ) : (
          <div className="triage-actions">
            <button
              type="button"
              className={buttonVariants({ variant: "default" })}
              onClick={() => {
                // The tick is per confirm: it never carries over a change.
                setEmptyUnderstood(false);
                setStep("confirm");
              }}
              disabled={!ready}
            >
              Continue to publish
            </button>
            <span className="tile-note" style={{ margin: 0 }}>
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
      className="restore-form"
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
      <strong>
        {publishSentence({
          version,
          policyCount: bundle.policy_count,
          scopeName: scope,
          restoredFrom: bundle.version,
        })}
      </strong>
      <span className="tile-note" style={{ margin: 0 }}>
        Agents only accept a newer version, so v{bundle.version} is not sent
        again: its policies, detectors, fingerprints, datasets and labels go out
        as v{version}. Policies as edited today stay as they are and show as
        unpublished changes.
      </span>
      {warning ? <Notice tone="warning">{warning}</Notice> : null}
      {error ? <Notice>{error}</Notice> : null}
      <label className="confirm-inline-label" htmlFor={noteId}>
        Why restore this version? (required)
      </label>
      <div className="confirm-inline-row">
        <Input
          id={noteId}
          autoFocus
          required
          maxLength={2000}
          value={note}
          onChange={(e) => setNote(e.target.value)}
          placeholder="Recorded with the new version and in the audit log."
          disabled={busy}
        />
        <button
          type="submit"
          className={buttonVariants({ variant: "default", size: "sm" })}
          disabled={busy || !note.trim()}
        >
          {busy ? "Restoring…" : `Restore as v${version}`}
        </button>
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={onCancel}
          disabled={busy}
        >
          Cancel
        </button>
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
    <option key={b.id} value={b.version}>
      v{b.version} · {relativeTime(b.compiled_at)}
    </option>
  );

  return (
    <div className="card compare">
      <div className="compare-pick">
        <h3 className="card-title" style={{ margin: 0 }}>
          Compare
        </h3>
        <label htmlFor={fromId} className="sr-only">
          From version
        </label>
        <select
          id={fromId}
          className="input"
          value={from}
          onChange={(e) => setFrom(Number(e.target.value))}
        >
          {rows.map(option)}
        </select>
        <span className="muted">with</span>
        <label htmlFor={toId} className="sr-only">
          To version
        </label>
        <select
          id={toId}
          className="input"
          value={to}
          onChange={(e) => setTo(Number(e.target.value))}
        >
          {rows.map(option)}
        </select>
      </div>
      {from === to ? (
        <p className="tile-note">Pick two different versions.</p>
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
    <section id="versions" className="versions">
      <h2 className="section-title">Published versions</h2>
      <p className="tile-note" style={{ marginTop: -4 }}>
        Versions count up across every scope and never repeat: agents refuse any
        bundle that is not newer than the one they hold. Restoring an old
        version publishes its content as a new one.
      </p>

      {rows.length >= 2 ? (
        <Comparison rows={rows} onUnauthenticated={onUnauthenticated} />
      ) : null}

      {bundles.loading && !bundles.data ? (
        <Loading />
      ) : bundles.error ? (
        <Notice>{bundles.error}</Notice>
      ) : rows.length === 0 ? (
        <div className="table-wrap">
          <EmptyState>
            Nothing published yet. Agents are reporting, but no policy is being
            evaluated on them.
          </EmptyState>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="table-cards">
            <thead>
              <tr>
                <th className="num">Version</th>
                <th>Scope</th>
                <th className="num">Policies</th>
                <th>Published</th>
                <th>Note</th>
                {canRestore ? <th /> : null}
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
      <tr>
        <td data-label="Version" className="num">
          v{b.version}
          {live ? (
            <Badge className="badge version-live" data-tone="good">
              <span className="badge-dot" aria-hidden="true" />
              newest
            </Badge>
          ) : null}
        </td>
        <td data-label="Scope" className="muted">
          {scope}
        </td>
        <td data-label="Policies" className="num">
          {b.policy_count}
        </td>
        <td data-label="Published" className="muted">
          <span title={absoluteTime(b.compiled_at)}>
            {relativeTime(b.compiled_at)}
          </span>
          {b.published_by ? <> · {b.published_by}</> : null}
        </td>
        <td data-label="Note" data-wide className="cell-text">
          {b.restored_from ? (
            <span className="chip-inline">
              restored from v{b.restored_from}
            </span>
          ) : null}{" "}
          {b.note ?? <span className="muted">—</span>}
        </td>
        {canRestore ? (
          <td>
            {live ? null : (
              <button
                type="button"
                className={buttonVariants({ variant: "outline", size: "sm" })}
                aria-expanded={restoring}
                onClick={onRestore}
              >
                Restore this version
              </button>
            )}
          </td>
        ) : null}
      </tr>
      {restoring ? (
        <tr>
          <td
            colSpan={canRestore ? 6 : 5}
            style={{ background: "var(--wash)" }}
          >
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
