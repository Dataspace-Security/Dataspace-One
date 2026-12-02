import { useEffect, useId, useState } from "react";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Notice } from "./ui";
import {
  api,
  type RetentionImpact,
  type RetentionImpactClass,
  type RetentionWindows,
} from "../lib/api";
import { gatedReasonProblem } from "../lib/changeApprovals";

type Field = keyof RetentionWindows;

/** What each window is called when the page did not pass its own label. */
const DEFAULT_LABEL: Record<RetentionImpactClass["key"], string> = {
  events: "Policy events",
  evidence: "Match evidence",
  lake: "Log lake copy",
  incidents: "Incidents, notes and tags",
};

/**
 * RET-1: whether a change shortens any window, and so needs the confirm.
 * Lengthening (or leaving a window alone) never does. Shortening the event
 * window below the stored evidence window shortens evidence too: the server
 * clamps it, because evidence lives on the event row.
 */
export function isShortening(
  stored: RetentionWindows,
  change: Partial<RetentionWindows>,
): boolean {
  for (const f of Object.keys(change) as Field[]) {
    const v = change[f];
    const was = stored[f];
    if (typeof v === "number" && typeof was === "number" && v < was)
      return true;
  }
  return (
    change.evidence_days === undefined &&
    typeof change.event_days === "number" &&
    change.event_days < stored.evidence_days
  );
}

/** "About 1,234 events deleted at the next sweep", from the server's count. */
export function impactLine(c: RetentionImpactClass): string {
  if (c.rows === null) {
    return c.key === "lake"
      ? "The log lake's files can't be counted from here; anything older than the new window goes at the next sweep."
      : "Couldn't be counted; anything older than the new window goes at the next sweep.";
  }
  if (c.rows === 0) return "Nothing is old enough to be deleted yet.";
  const n = c.rows.toLocaleString("en-IN");
  const plural = c.rows === 1 ? "" : "s";
  const what =
    c.key === "evidence"
      ? `event${plural} lose their match evidence`
      : c.key === "incidents"
        ? `resolved incident${plural} deleted, with their notes`
        : `event${plural} deleted`;
  return `${c.rows_capped ? "At least" : "About"} ${n} ${what} at the next sweep.`;
}

/**
 * The confirm every retention editor shows before it sends a shorter window
 * (RET-1): which data, the old and new window, roughly how much the next
 * sweep removes (the server counts it), that it can't be undone, and a
 * required reason the server writes to the audit row. Both editors
 * (Settings › Data retention and Compliance › Retention) use this one.
 */
export function RetentionShrinkConfirm({
  open,
  change,
  labels,
  gated,
  initialReason = "",
  onCancel,
  onConfirm,
}: {
  open: boolean;
  /** The body the editor is about to send. */
  change: Partial<RetentionWindows>;
  /** The editor's own names for each field. */
  labels?: Partial<Record<Field, string>>;
  /** The workspace sends retention changes to a second person. */
  gated: boolean;
  initialReason?: string;
  onCancel: () => void;
  /** Sends the change with the reason; rejects with the server's message. */
  onConfirm: (reason: string) => Promise<void>;
}) {
  return (
    <AlertDialog
      open={open}
      onOpenChange={(o) => {
        if (!o) onCancel();
      }}
    >
      <AlertDialogContent>
        {open ? (
          <ShrinkForm
            change={change}
            labels={labels}
            gated={gated}
            initialReason={initialReason}
            onCancel={onCancel}
            onConfirm={onConfirm}
          />
        ) : null}
      </AlertDialogContent>
    </AlertDialog>
  );
}

function ShrinkForm({
  change,
  labels,
  gated,
  initialReason,
  onCancel,
  onConfirm,
}: {
  change: Partial<RetentionWindows>;
  labels?: Partial<Record<Field, string>>;
  gated: boolean;
  initialReason: string;
  onCancel: () => void;
  onConfirm: (reason: string) => Promise<void>;
}) {
  const [impact, setImpact] = useState<RetentionImpact | undefined>();
  const [impactError, setImpactError] = useState<string | undefined>();
  const [reason, setReason] = useState(initialReason);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const reasonId = useId();
  const changeKey = JSON.stringify(change);

  useEffect(() => {
    let live = true;
    api
      .retentionImpact(JSON.parse(changeKey) as Partial<RetentionWindows>)
      .then((r) => {
        if (live) setImpact(r);
      })
      .catch((err: unknown) => {
        if (live)
          setImpactError(
            err instanceof Error ? err.message : "the server did not answer",
          );
      });
    return () => {
      live = false;
    };
  }, [changeKey]);

  const shortened = (impact?.classes ?? []).filter((c) => c.shortened);
  const reasonProblem = gated
    ? gatedReasonProblem(reason)
    : reason.trim() === ""
      ? "Say why these windows are getting shorter."
      : undefined;
  const ready = !busy && reasonProblem === undefined;

  return (
    <form
      className="grid gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (!ready) return;
        setBusy(true);
        setError(undefined);
        onConfirm(reason.trim())
          .catch((err: unknown) =>
            setError(err instanceof Error ? err.message : "Could not save"),
          )
          .finally(() => setBusy(false));
      }}
    >
      <AlertDialogHeader>
        <AlertDialogTitle>Shorten data retention?</AlertDialogTitle>
        <AlertDialogDescription>
          The next retention sweep permanently deletes everything older than the
          new window. This can&rsquo;t be undone: deleted data can&rsquo;t be
          restored.
          {gated
            ? " A second person approves it first; nothing is deleted until then."
            : ""}
        </AlertDialogDescription>
      </AlertDialogHeader>

      {impactError ? (
        <Notice tone="warning">
          Couldn&rsquo;t count what would be deleted ({impactError}). You can
          still go ahead; everything older than the new windows goes at the next
          sweep.
        </Notice>
      ) : !impact ? (
        <p className="text-[13px] text-foreground-secondary" role="status">
          Counting what the next sweep would delete…
        </p>
      ) : (
        <ul
          aria-label="Windows getting shorter"
          className="m-0 grid list-none gap-2.5 p-0 text-[13px]"
        >
          {shortened.map((c) => (
            <li
              key={c.key}
              className="rounded-md border border-border bg-muted/40 px-3 py-2"
            >
              <b className="font-semibold text-foreground">
                {labels?.[c.field] ?? DEFAULT_LABEL[c.key]}
              </b>
              <span className="text-foreground tabular-nums">
                {": "}
                {c.from_days} days → {c.to_days} days
              </span>
              {c.key === "evidence" &&
              impact.clamped &&
              change.evidence_days === undefined ? (
                <span className="text-foreground-secondary">
                  {" "}
                  (follows the shorter event window)
                </span>
              ) : null}
              <div className="mt-0.5 text-foreground-secondary tabular-nums">
                {impactLine(c)}
              </div>
            </li>
          ))}
        </ul>
      )}
      {impact?.legal_hold ? (
        <Notice tone="info">
          A legal hold is in force: nothing it covers is deleted while it lasts,
          and the counts above leave it out.
        </Notice>
      ) : null}

      <div className="grid gap-1.5">
        <Label htmlFor={reasonId} className="text-xs">
          Reason
        </Label>
        <Input
          id={reasonId}
          autoFocus
          required
          maxLength={500}
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Required, and written to the audit log."
        />
        {reason !== "" && reasonProblem ? (
          <p className="text-[12.5px] text-foreground-secondary">
            {reasonProblem}
          </p>
        ) : null}
      </div>

      {error ? (
        <div role="alert">
          <Notice>{error}</Notice>
        </div>
      ) : null}

      <AlertDialogFooter>
        <AlertDialogCancel type="button" disabled={busy} onClick={onCancel}>
          Cancel
        </AlertDialogCancel>
        <Button type="submit" variant="destructive" disabled={!ready}>
          {busy
            ? "Saving…"
            : gated
              ? "Send for approval"
              : "Shorten and delete"}
        </Button>
      </AlertDialogFooter>
    </form>
  );
}
