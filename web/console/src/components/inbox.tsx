import { AnalystFeedbackCard } from "./AnalystFeedback";
import { useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  type ApprovalRequest,
  type Incident,
  type SessionInfo,
  type User,
} from "../lib/api";
import { assignableMembers, memberLabel } from "../lib/assign";
import { destinationsApi } from "../lib/destinations";
import { durationWords, kindLabel } from "../lib/exceptions";
import { absoluteTime, channelLabel, relativeTime } from "../lib/format";
import {
  FP_CAUSES,
  RESOLUTIONS,
  bulkSummary,
  inboxApi,
  normaliseTag,
  percent,
  policyEditorLink,
  rankRates,
  rankSuggestions,
  suggestionTitle,
  trustedScope,
  type BulkAction,
  type FPCause,
  type ResolutionValue,
  type TrustedActivity,
  type TuningSuggestion,
} from "../lib/inbox";
import { useAsync } from "../lib/useAsync";
import { v2Enabled } from "../lib/v2flag";
import {
  fleetReleases,
  releaseHref,
  releaseKey,
  STATUS_LABEL,
  type FleetRelease,
} from "../lib/fleetReleases";
import { subjectLabel } from "../lib/userDisplay";
import { EmptyState, Loading, Notice } from "./ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { IconTile } from "@/components/ui/icon-tile";
import {
  CircleCheck,
  Hourglass,
  Mail,
  Tag,
  UserRoundPlus,
  X,
} from "lucide-react";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

function message(err: unknown, fallback: string): string {
  return err instanceof Error ? err.message : fallback;
}

/* --- Needs a decision ------------------------------------------------------ */

/**
 * Pending exception and approval requests, above the queue, so the analyst
 * sees them without switching tabs. Each links to Exception requests, where
 * they are decided; nothing is decided from here.
 */
export function NeedsDecisionStrip({ session }: { session: SessionInfo }) {
  // The auditor cannot decide, and the server refuses (and audits) the read.
  const canDecide = session.role !== "auditor";
  const v2 = v2Enabled();
  const pending = useAsync(
    () =>
      canDecide
        ? api.approvals().catch(() => [] as ApprovalRequest[])
        : Promise.resolve([] as ApprovalRequest[]),
    [canDecide],
    { refreshMs: canDecide ? 30_000 : undefined },
  );
  // v2: a release held by a check or paused at a ring is a decision too.
  const releases = useAsync(
    () =>
      canDecide && v2
        ? fleetReleases({ status: ["held", "paused"], limit: 20 })
            .then((r) => r.releases)
            .catch(() => [] as FleetRelease[])
        : Promise.resolve([] as FleetRelease[]),
    [canDecide, v2],
    { refreshMs: canDecide && v2 ? 30_000 : undefined },
  );
  const rows = pending.data ?? [];
  const held = (releases.data ?? []).filter(
    (r) => r.status === "held" || r.status === "paused",
  );
  const total = rows.length + held.length;
  if (total === 0) return null;
  const inbox = v2 ? "/approval-inbox" : "/requests";
  const shownHeld = held.slice(0, 3);
  const shown = rows.slice(0, Math.max(0, 3 - shownHeld.length));
  // The mockup's "2 decisions are waiting on you" banner: an orange
  // hourglass tile, the count as the title, what is waiting beneath (each a
  // link to where it is decided), and the one button to the queue.
  return (
    <section
      className="flex flex-wrap items-center gap-3.5 rounded-lg border border-border border-l-4 border-l-warning bg-card p-5 shadow-sm"
      aria-label="Needs a decision"
      title="Requests and releases waiting for someone to decide them."
    >
      <IconTile tone="orange">
        <Hourglass aria-hidden="true" />
      </IconTile>
      <div className="min-w-0 flex-1">
        <div className="font-semibold text-foreground">
          {total === 1
            ? "1 decision is waiting on you"
            : `${total} decisions are waiting on you`}
        </div>
        <ul className="m-0 list-none p-0 text-[13px] text-foreground-secondary">
          {shownHeld.map((r) => (
            <li key={releaseKey(r)} className="truncate">
              <Link
                to={releaseHref(r)}
                className="text-foreground-secondary hover:text-foreground hover:underline"
              >
                <strong className="font-medium text-foreground">
                  {r.title}
                </strong>{" "}
                release {STATUS_LABEL[r.status].toLowerCase()} at {r.ring_name}
                {r.reason ? ` · ${r.reason}` : ""}
              </Link>
            </li>
          ))}
          {shown.map((r) => (
            <li key={r.id} className="truncate">
              <Link
                to={inbox}
                className="text-foreground-secondary hover:text-foreground hover:underline"
              >
                <strong className="font-medium text-foreground">
                  {kindLabel(r)}
                </strong>{" "}
                · {r.policy_name ? `${r.policy_name} · ` : ""}
                {channelLabel(r.channel)}
                {r.duration ? ` · for ${durationWords(r.duration)}` : ""}
              </Link>
              {" · "}
              <span title={absoluteTime(r.requested_at)}>
                {relativeTime(r.requested_at)}
              </span>
            </li>
          ))}
        </ul>
      </div>
      <Button asChild intent="neutral" variant="secondary">
        <Link to={rows.length > 0 || held.length === 0 ? inbox : "/releases"}>
          {rows.length > 0
            ? rows.length > shown.length
              ? `All ${rows.length} requests`
              : "Open requests"
            : "Open releases"}
        </Link>
      </Button>
    </section>
  );
}

/* --- Resolve, with what misfired ------------------------------------------- */

/**
 * The verdict buttons. One click each; a false positive also records which
 * detector misfired and why, pre-filled with the likeliest answer so the
 * click stays one click.
 */
export function ResolveButtons({
  detectors,
  defaultDetector,
  busy,
  onResolve,
}: {
  detectors: readonly string[];
  defaultDetector: string;
  busy: boolean;
  onResolve: (
    resolution: ResolutionValue,
    fp?: { fp_detector?: string; fp_cause?: FPCause },
  ) => void;
}) {
  const [detector, setDetector] = useState(defaultDetector);
  const [cause, setCause] = useState<FPCause>("detector");
  // The default arrives after the events load.
  const chosen = detector || defaultDetector;
  return (
    <div className="inbox-resolve">
      <span className="eyebrow">Resolve as</span>
      <div className="triage-actions">
        {RESOLUTIONS.map((r) => (
          <button
            key={r.value}
            type="button"
            className={
              r.value === "true_positive"
                ? buttonVariants({ variant: "default", size: "sm" })
                : buttonVariants({ variant: "outline", size: "sm" })
            }
            disabled={busy}
            onClick={() =>
              r.value === "false_positive"
                ? onResolve(r.value, {
                    fp_detector: cause === "detector" ? chosen : undefined,
                    fp_cause: cause,
                  })
                : onResolve(r.value)
            }
          >
            {r.label}
          </button>
        ))}
      </div>
      <div className="inbox-fp-detail">
        <label className="flex flex-col gap-1">
          <span className="muted">If false positive, what misfired</span>
          <Select value={cause} onValueChange={(v) => setCause(v as FPCause)}>
            <SelectTrigger size="sm" className="w-fit min-w-[180px]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {FP_CAUSES.map((c) => (
                <SelectItem key={c.value} value={c.value}>
                  {c.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </label>
        {cause === "detector" && detectors.length > 0 ? (
          <label className="flex flex-col gap-1">
            <span className="muted">Detector</span>
            <Select value={chosen} onValueChange={setDetector}>
              <SelectTrigger size="sm" className="w-fit min-w-[160px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {detectors.map((d) => (
                  <SelectItem key={d} value={d}>
                    {d}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </label>
        ) : null}
      </div>
    </div>
  );
}

/* --- Tags ------------------------------------------------------------------- */

export function TagEditor({
  incident,
  canTriage,
  onChanged,
}: {
  incident: Incident;
  canTriage: boolean;
  onChanged: () => void;
}) {
  const [draft, setDraft] = useState("");
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const tags = incident.tags ?? [];

  const change = async (c: { add?: string[]; remove?: string[] }) => {
    setBusy(true);
    setError(undefined);
    try {
      await inboxApi.tags(incident.id, c);
      setDraft("");
      onChanged();
    } catch (err) {
      setError(message(err, "Could not change the tags"));
    } finally {
      setBusy(false);
    }
  };

  const add = (e: React.FormEvent) => {
    e.preventDefault();
    const tag = normaliseTag(draft);
    if (!tag) {
      setError("A tag is 1-40 letters, digits, spaces or _ . : / -");
      return;
    }
    void change({ add: [tag] });
  };

  return (
    <div className="inbox-tags">
      {tags.length === 0 && !canTriage ? (
        <span className="muted">No tags</span>
      ) : null}
      {tags.map((t) => (
        <Badge variant="muted" key={t}>
          {t}
          {canTriage ? (
            <button
              type="button"
              className="link-button"
              aria-label={`Remove tag ${t}`}
              disabled={busy}
              onClick={() => void change({ remove: [t] })}
            >
              ×
            </button>
          ) : null}
        </Badge>
      ))}
      {canTriage ? (
        <form onSubmit={add} className="inbox-tag-form">
          <Input
            aria-label="Add a tag"
            placeholder="Add a tag"
            value={draft}
            maxLength={40}
            onChange={(e) => setDraft(e.target.value)}
          />
          <Button
            variant="outline"
            size="sm"
            type="submit"
            disabled={busy || !draft.trim()}
          >
            Tag
          </Button>
        </form>
      ) : null}
      {error ? (
        <span className="text-xs font-semibold text-destructive mt-1.5">
          {error}
        </span>
      ) : null}
    </div>
  );
}

/* --- Escalate to manager ---------------------------------------------------- */

/**
 * Emails the subject's manager. Available only when the identity provider
 * has told us who that is; otherwise the button is disabled and says why.
 */
export function EscalateControl({
  incident,
  canTriage,
  onChanged,
  stacked = false,
}: {
  incident: Incident;
  canTriage: boolean;
  onChanged: () => void;
  /** A full-width row with its mail icon (the detail page's Next steps). */
  stacked?: boolean;
}) {
  const state = useAsync(
    () => inboxApi.escalation(incident.id),
    [incident.id, incident.manager_escalated_at],
  );
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<
    { ok: boolean; text: string } | undefined
  >();

  if (!canTriage) return null;
  const s = state.data;
  const escalated = s?.escalated_at ?? incident.manager_escalated_at;

  const send = async () => {
    setBusy(true);
    setResult(undefined);
    try {
      const r = await inboxApi.escalate(incident.id, note.trim());
      setResult({ ok: true, text: `Emailed ${r.manager}.` });
      setOpen(false);
      setNote("");
      onChanged();
      state.reload();
    } catch (err) {
      setResult({ ok: false, text: message(err, "Could not escalate") });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="inbox-escalate">
      {open && s?.available ? (
        <div className="inline-form" style={{ marginTop: 0 }}>
          <div className="field" style={{ margin: 0, flex: 1 }}>
            <label htmlFor={`esc-${incident.id}`}>
              Note to {s.manager} (optional; the email leaves out the file and
              the data)
            </label>
            <Input
              id={`esc-${incident.id}`}
              value={note}
              maxLength={500}
              onChange={(e) => setNote(e.target.value)}
              placeholder="What do you need from them?"
            />
          </div>
          <Button
            variant="default"
            size="sm"
            type="button"
            disabled={busy}
            onClick={send}
          >
            {busy ? "Sending…" : "Send"}
          </Button>
          <Button
            variant="outline"
            size="sm"
            type="button"
            onClick={() => setOpen(false)}
          >
            Cancel
          </Button>
        </div>
      ) : (
        <Button
          variant="outline"
          size={stacked ? "default" : "sm"}
          intent={stacked ? "share" : undefined}
          className={
            stacked
              ? cn(
                  "w-full justify-start",
                  // Off, the row stays legible and says why on the right
                  // (the mockup's "email not set up"), rather than fading.
                  s &&
                    !s.available &&
                    "disabled:border-border disabled:bg-muted disabled:text-foreground-secondary disabled:opacity-100",
                )
              : undefined
          }
          type="button"
          disabled={!s?.available || busy}
          title={
            s
              ? s.available
                ? `Email ${s.manager}, ${subjectLabel(s.subject, "case")}'s manager`
                : s.reason
              : "Checking whether a manager is known…"
          }
          onClick={() => setOpen(true)}
        >
          {stacked ? <Mail aria-hidden="true" /> : null}
          Escalate to manager
          {stacked && s && !s.available ? (
            <span className="ml-auto min-w-0 truncate text-xs font-normal text-muted-foreground">
              {s.reason}
            </span>
          ) : null}
        </Button>
      )}
      {s && !s.available && !stacked ? (
        <span className="text-xs text-muted-foreground mt-1.5">{s.reason}</span>
      ) : null}
      {escalated ? (
        <span
          className="text-xs text-muted-foreground mt-1.5"
          title={absoluteTime(escalated)}
        >
          Manager emailed {relativeTime(escalated)}
        </span>
      ) : null}
      {result ? (
        <span className={result.ok ? "tile-note" : "tile-note attention"}>
          {result.text}
        </span>
      ) : null}
    </div>
  );
}

/* --- Bulk actions ------------------------------------------------------------ */

export function BulkBar({
  session,
  selected,
  tagsInSelection,
  onDone,
  onClear,
}: {
  session: SessionInfo;
  selected: readonly string[];
  tagsInSelection: readonly string[];
  onDone: (summary: string) => void;
  onClear: () => void;
}) {
  const members = useAsync(() => api.users(), []);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [tag, setTag] = useState("");
  // The resolution chosen from the menu, waiting on the confirm dialog and
  // its note (I-3): closing many cases at once is never one click.
  const [pending, setPending] = useState<
    { resolution: ResolutionValue; fpCause?: FPCause } | undefined
  >();
  const [note, setNote] = useState("");

  const run = async (action: BulkAction, verb: string): Promise<boolean> => {
    setBusy(true);
    setError(undefined);
    try {
      const r = await inboxApi.bulk(selected, action);
      onDone(bulkSummary(r, verb));
      return true;
    } catch (err) {
      setError(message(err, "The bulk action failed"));
      return false;
    } finally {
      setBusy(false);
    }
  };

  const others: User[] = assignableMembers(members.data ?? [], session.user_id);
  const n = selected.length;
  const resolveAs = (v: ResolutionValue, fpCause?: FPCause) => {
    setNote("");
    setPending({ resolution: v, fpCause });
  };
  const confirmResolve = async () => {
    if (!pending || !note.trim()) return;
    const v = pending.resolution;
    const ok = await run(
      v === "false_positive"
        ? {
            action: "resolve",
            resolution: v,
            fp_cause: pending.fpCause ?? "detector",
            note: note.trim(),
          }
        : { action: "resolve", resolution: v, note: note.trim() },
      "Resolved",
    );
    if (ok) setPending(undefined);
  };
  const pendingLabel = pending
    ? `${RESOLUTIONS.find((r) => r.value === pending.resolution)?.label.toLowerCase()}${
        pending.resolution === "false_positive"
          ? ` (${FP_CAUSES.find((c) => c.value === (pending.fpCause ?? "detector"))?.label.toLowerCase()})`
          : ""
      }`
    : "";

  // The mockup's table foot: "Assign selected…" and "Resolve selected…" as
  // menus, beside Tag… and Clear. Every action of the old bar is here: assign
  // to me or to a member, resolve as any resolution (false positive records
  // what misfired), add a tag, remove one.
  return (
    <div
      className="inbox-bulk flex flex-wrap items-center gap-2"
      role="region"
      aria-label="Bulk actions"
    >
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="outline"
            size="sm"
            intent="share"
            disabled={busy || n === 0}
            title={
              n === 0
                ? "Select incidents first; then assign them together."
                : `Give the ${n} selected to someone; they are notified.`
            }
          >
            <UserRoundPlus aria-hidden="true" />
            {n > 0 ? `Assign ${n} selected…` : "Assign selected…"}
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" aria-label="Assign selected to">
          <DropdownMenuItem
            onSelect={() =>
              void run(
                { action: "assign", assigned_to: session.user_id },
                "Assigned",
              )
            }
          >
            Assign to me
          </DropdownMenuItem>
          {others.length > 0 ? <DropdownMenuSeparator /> : null}
          {others.map((u) => (
            <DropdownMenuItem
              key={u.id}
              onSelect={() =>
                void run({ action: "assign", assigned_to: u.id }, "Assigned")
              }
            >
              {memberLabel(u)}
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="outline"
            size="sm"
            intent="approve"
            disabled={busy || n === 0}
            title={
              n === 0
                ? "Select incidents first; then resolve them together."
                : `Close the ${n} selected with one resolution; they leave the open queue.`
            }
          >
            <CircleCheck aria-hidden="true" />
            {n > 0 ? `Resolve ${n} selected…` : "Resolve selected…"}
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" aria-label="Resolve selected as">
          {RESOLUTIONS.map((r) =>
            r.value === "false_positive" ? (
              <DropdownMenuSub key={r.value}>
                <DropdownMenuSubTrigger>{r.label}</DropdownMenuSubTrigger>
                <DropdownMenuSubContent aria-label="If false positive, what misfired">
                  <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">
                    What misfired (recorded with each)
                  </DropdownMenuLabel>
                  {FP_CAUSES.map((c) => (
                    <DropdownMenuItem
                      key={c.value}
                      onSelect={() => resolveAs("false_positive", c.value)}
                    >
                      {c.label}
                    </DropdownMenuItem>
                  ))}
                </DropdownMenuSubContent>
              </DropdownMenuSub>
            ) : (
              <DropdownMenuItem
                key={r.value}
                onSelect={() => resolveAs(r.value)}
              >
                {r.label}
              </DropdownMenuItem>
            ),
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      <Popover>
        <PopoverTrigger asChild>
          <Button
            variant="outline"
            size="sm"
            intent="configure"
            disabled={busy || n === 0}
          >
            <Tag aria-hidden="true" />
            Tag…
          </Button>
        </PopoverTrigger>
        <PopoverContent align="end" className="w-72">
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              const t = normaliseTag(tag);
              if (!t) {
                setError("A tag is 1-40 letters, digits, spaces or _ . : / -");
                return;
              }
              void run({ action: "tag", tags: [t] }, "Tagged").then(() =>
                setTag(""),
              );
            }}
          >
            <Input
              aria-label="Tag selected"
              placeholder="Tag"
              value={tag}
              maxLength={40}
              onChange={(e) => setTag(e.target.value)}
            />
            <Button
              variant="outline"
              size="sm"
              type="submit"
              className="h-9"
              disabled={busy || !tag.trim()}
            >
              Tag
            </Button>
          </form>
          {tagsInSelection.length > 0 ? (
            <div className="mt-3 border-t border-border pt-3">
              <p className="mt-0 mb-2 text-xs text-muted-foreground">
                Remove a tag from the selection
              </p>
              <div
                className="flex flex-wrap gap-1.5"
                aria-label="Remove a tag from selected"
              >
                {tagsInSelection.map((t) => (
                  <Button
                    key={t}
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={busy}
                    aria-label={`Remove tag ${t}`}
                    onClick={() =>
                      void run({ action: "untag", tags: [t] }, "Untagged")
                    }
                  >
                    {t}
                    <X aria-hidden="true" />
                  </Button>
                ))}
              </div>
            </div>
          ) : null}
        </PopoverContent>
      </Popover>
      {n > 0 ? (
        <Button type="button" variant="ghost" size="sm" onClick={onClear}>
          Clear
        </Button>
      ) : null}
      <Dialog
        open={!!pending}
        onOpenChange={(o) => (o || busy ? undefined : setPending(undefined))}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>
              Resolve {n} incident{n === 1 ? "" : "s"} as {pendingLabel}?
            </DialogTitle>
            <DialogDescription>
              All {n} leave the open queue and their SLA clocks stop. Each one
              records this resolution, your note and your name in its history
              and the audit log. You can reopen any of them later, one at a
              time.
            </DialogDescription>
          </DialogHeader>
          <form
            className="flex flex-col gap-1.5"
            onSubmit={(e) => {
              e.preventDefault();
              void confirmResolve();
            }}
          >
            <label
              htmlFor="bulk-resolve-note"
              className="text-[13px] font-medium"
            >
              Why (required, added to each incident as a note)
            </label>
            <Textarea
              id="bulk-resolve-note"
              value={note}
              maxLength={8000}
              rows={3}
              placeholder="e.g. Test files from the QA share; the detector is being tuned."
              onChange={(e) => setNote(e.target.value)}
            />
            {error ? (
              <span className="text-xs font-semibold text-destructive">
                {error}
              </span>
            ) : null}
            <DialogFooter className="mt-2">
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => setPending(undefined)}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={busy || !note.trim()}>
                {busy ? "Resolving…" : `Resolve ${n}`}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
      {error ? (
        <span className="basis-full text-xs font-semibold text-destructive">
          {error}
        </span>
      ) : null}
    </div>
  );
}

/* --- Tuning ------------------------------------------------------------------- */

/**
 * What the false positives say: the policies and detectors that misfire
 * most, one concrete change for each, and how people answer warn and
 * justify prompts. Every suggestion opens the policy editor.
 */
export function TuningView({
  session,
  onTrusted,
}: {
  session: SessionInfo;
  onTrusted: () => void;
}) {
  const [days, setDays] = useState(30);
  const report = useAsync(() => inboxApi.tuning(days), [days]);
  const [note, setNote] = useState<string | undefined>();
  const isAdmin = session.role === "owner" || session.role === "admin";

  if (report.loading && !report.data) return <Loading />;
  if (report.error) return <Notice>{report.error}</Notice>;
  const r = report.data;
  if (!r) return null;

  const suggestions = rankSuggestions(r.suggestions);
  const policies = rankRates(r.policies);
  const detectors = rankRates(r.detectors);

  const trust = async (s: TuningSuggestion) => {
    setNote(undefined);
    try {
      await inboxApi.trust({
        destination: s.destination,
        policy_id: s.policy_id,
        note: `From tuning: ${s.false_positives} false positives in ${r.days} days`,
      });
      setNote(`${s.destination} is trusted for "${s.policy_name}".`);
      report.reload();
      onTrusted();
    } catch (err) {
      setNote(message(err, "Could not trust the destination"));
    }
  };

  return (
    <div className="inbox-tuning">
      <div className="filters">
        <span className="muted">From cases closed in the last</span>
        <Select value={String(days)} onValueChange={(v) => setDays(Number(v))}>
          <SelectTrigger
            size="sm"
            aria-label="Window"
            className="w-fit min-w-[110px]"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {[7, 30, 90].map((d) => (
              <SelectItem key={d} value={String(d)}>
                {d} days
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      {note ? <Notice>{note}</Notice> : null}

      <Card className="card">
        <h3 className="card-title">Tuning suggestions</h3>
        {suggestions.length === 0 ? (
          <EmptyState>
            Nothing to change yet. Suggestions appear once a policy has at least
            three closed cases and two false positives.
          </EmptyState>
        ) : (
          <ol className="inbox-suggestions">
            {suggestions.map((s) => (
              <li
                key={`${s.policy_id}-${s.kind}-${s.detector ?? s.destination ?? ""}`}
              >
                <div>
                  <strong>{suggestionTitle(s)}</strong>{" "}
                  <span className="muted">
                    on{" "}
                    <Link to={policyEditorLink(s.policy_id)}>
                      {s.policy_name}
                    </Link>{" "}
                    · {percent(s.rate)} false positives ({s.false_positives} of{" "}
                    {s.resolved})
                  </span>
                </div>
                <div className="text-xs text-muted-foreground mt-1.5">
                  {s.reason} Would have avoided {s.avoided}
                  {s.kind !== "move_to_simulate"
                    ? `, keeping all ${s.kept_true} confirmed`
                    : ""}
                  .
                </div>
                <div className="triage-actions">
                  <Button asChild variant="outline" size="sm">
                    <Link to={policyEditorLink(s.policy_id)}>Open policy</Link>
                  </Button>
                  {s.kind === "trust_destination" && isAdmin ? (
                    <Button
                      variant="outline"
                      size="sm"
                      type="button"
                      onClick={() => void trust(s)}
                    >
                      Trust {s.destination}
                    </Button>
                  ) : null}
                </div>
              </li>
            ))}
          </ol>
        )}
      </Card>

      <AnalystFeedbackCard days={days} />

      <div className="grid-2" style={{ marginTop: 14 }}>
        <Card className="card">
          <h3 className="card-title">Policies by false-positive rate</h3>
          {policies.length === 0 ? (
            <EmptyState>No policy has enough closed cases yet.</EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Policy</th>
                  <th className="num">FP rate</th>
                  <th className="num">Closed</th>
                  <th>Most blamed</th>
                </tr>
              </thead>
              <tbody>
                {policies.map((p) => (
                  <tr key={p.policy_id}>
                    <td>
                      <Link to={policyEditorLink(p.policy_id)}>
                        {p.policy_name}
                      </Link>{" "}
                      <span className="muted">{p.stage}</span>
                    </td>
                    <td className="num">{percent(p.rate)}</td>
                    <td className="num">{p.resolved}</td>
                    <td className="mono">{p.top_detector || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card className="card">
          <h3 className="card-title">Detectors by false-positive rate</h3>
          {detectors.length === 0 ? (
            <EmptyState>No detector has enough closed cases yet.</EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Detector</th>
                  <th className="num">FP rate</th>
                  <th className="num">Closed</th>
                  <th className="num">Policies</th>
                </tr>
              </thead>
              <tbody>
                {detectors.map((d) => (
                  <tr key={d.detector}>
                    <td className="mono">{d.detector}</td>
                    <td className="num">{percent(d.rate)}</td>
                    <td className="num">{d.resolved}</td>
                    <td className="num">{d.policies}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>

      <Card className="card" style={{ marginTop: 14 }}>
        <h3 className="card-title">Warning responses</h3>
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ marginTop: -6 }}
        >
          For warn and justify policies: how often people went ahead or stopped,
          and the reasons they gave. Counted from events already recorded; no
          names.
        </p>
        {r.warnings.length === 0 ? (
          <EmptyState>No warn or justify prompts in this window.</EmptyState>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Policy</th>
                <th>Prompt</th>
                <th className="num">Shown</th>
                <th className="num">Proceeded</th>
                <th className="num">Cancelled</th>
                <th>Top reasons</th>
              </tr>
            </thead>
            <tbody>
              {r.warnings.map((w) => (
                <tr key={`${w.policy_id}-${w.verdict}`}>
                  <td>
                    <Link to={policyEditorLink(w.policy_id)}>
                      {w.policy_name || "Deleted policy"}
                    </Link>
                  </td>
                  <td>{w.verdict === "justify" ? "Justify" : "Warn"}</td>
                  <td className="num">{w.prompts}</td>
                  <td className="num">
                    {w.proceeded} ({percent(w.proceed_rate)})
                  </td>
                  <td className="num">{w.cancelled}</td>
                  <td>
                    {w.reasons.length === 0 ? (
                      <span className="muted">—</span>
                    ) : (
                      <ul className="inbox-reasons">
                        {w.reasons.map((j) => (
                          <li key={j.reason}>
                            “{j.reason}”{" "}
                            <span className="muted">×{j.count}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

/* --- Trusted activity ---------------------------------------------------------- */

/**
 * Destinations whose events are recorded but open no incident. Administrators
 * add and remove them; removal is reversible, and each entry shows how many
 * events it has kept out of the queue.
 */
export function TrustedActivityView({
  session,
  version,
}: {
  session: SessionInfo;
  /** Bumped when another view (tuning, the preview) adds an entry. */
  version: number;
}) {
  const isAdmin = session.role === "owner" || session.role === "admin";
  const [showRemoved, setShowRemoved] = useState(false);
  const entries = useAsync(
    () => inboxApi.trusted(showRemoved),
    [showRemoved, version],
  );
  const groups = useAsync(() => destinationsApi.list().catch(() => []), []);
  const policies = useAsync(() => api.policies().catch(() => []), []);
  const [mode, setMode] = useState<"host" | "group">("host");
  const [destination, setDestination] = useState("");
  const [group, setGroup] = useState("");
  const [policyId, setPolicyId] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const add = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await inboxApi.trust({
        ...(mode === "host"
          ? { destination: destination.trim() }
          : { destination_group: group }),
        policy_id: policyId || undefined,
        note: note.trim() || undefined,
      });
      setDestination("");
      setNote("");
      entries.reload();
    } catch (err) {
      setError(message(err, "Could not add the entry"));
    } finally {
      setBusy(false);
    }
  };

  const act = async (fn: () => Promise<unknown>) => {
    setError(undefined);
    try {
      await fn();
      entries.reload();
    } catch (err) {
      setError(message(err, "Could not change the entry"));
    }
  };

  const rows: TrustedActivity[] = entries.data ?? [];

  return (
    <div className="inbox-trusted">
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ marginTop: 0 }}
      >
        Events to a trusted destination are still recorded in full (All events
        shows them) but open no incident, so they never reach the queue. A host
        pattern like <span className="mono">*.example.com</span> covers the
        domain and its subdomains; a destination group follows its host patterns
        as they change.
      </p>
      {error ? <Notice>{error}</Notice> : null}

      {isAdmin ? (
        <form className="card inline-form" onSubmit={add}>
          <div className="field" style={{ margin: 0 }}>
            <label htmlFor="trust-mode">Trust</label>
            <Select
              value={mode}
              onValueChange={(v) => setMode(v as "host" | "group")}
            >
              <SelectTrigger id="trust-mode" className="w-[180px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="host">A host</SelectItem>
                <SelectItem value="group">A destination group</SelectItem>
              </SelectContent>
            </Select>
          </div>
          {mode === "host" ? (
            <div className="field" style={{ margin: 0, flex: 1 }}>
              <label htmlFor="trust-host">Host</label>
              <Input
                id="trust-host"
                placeholder="files.partner.example or *.partner.example"
                value={destination}
                onChange={(e) => setDestination(e.target.value)}
              />
            </div>
          ) : (
            <div className="field" style={{ margin: 0, flex: 1 }}>
              <label htmlFor="trust-group">Destination group</label>
              <Select
                value={group || "__choose__"}
                onValueChange={(v) => setGroup(v === "__choose__" ? "" : v)}
              >
                <SelectTrigger id="trust-group" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__choose__">Choose a group…</SelectItem>
                  {(groups.data ?? []).map((g) => (
                    <SelectItem key={g.slug} value={g.slug}>
                      {g.name} ({g.slug})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}
          <div className="field" style={{ margin: 0 }}>
            <label htmlFor="trust-policy">For</label>
            <Select
              value={policyId || "__all__"}
              onValueChange={(v) => setPolicyId(v === "__all__" ? "" : v)}
            >
              <SelectTrigger id="trust-policy" className="w-[180px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__all__">Every policy</SelectItem>
                {(policies.data ?? []).map((p) => (
                  <SelectItem key={p.ID} value={p.ID}>
                    {p.Name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="field" style={{ margin: 0, flex: 1 }}>
            <label htmlFor="trust-note">Why (optional)</label>
            <Input
              id="trust-note"
              maxLength={500}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Contracted vendor, sanctioned drive…"
            />
          </div>
          <Button
            variant="default"
            size="sm"
            type="submit"
            disabled={busy || (mode === "host" ? !destination.trim() : !group)}
          >
            Trust
          </Button>
        </form>
      ) : null}

      <div className="filters" style={{ marginTop: 14 }}>
        <label className="checkbox" style={{ margin: 0 }}>
          <input
            type="checkbox"
            checked={showRemoved}
            onChange={(e) => setShowRemoved(e.target.checked)}
          />
          Show removed entries
        </label>
      </div>

      {entries.loading && !entries.data ? (
        <Loading />
      ) : rows.length === 0 ? (
        <EmptyState>
          Nothing is trusted. Every matching event opens a case.
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <table className="table-cards">
            <thead>
              <tr>
                <th>Trusted</th>
                <th className="num">Kept out of the queue</th>
                <th>Added</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((t) => (
                <tr key={t.id} className={t.removed_at ? "muted" : undefined}>
                  <td data-label="Trusted">
                    <strong>{trustedScope(t)}</strong>
                    {t.note ? (
                      <div className="text-xs text-muted-foreground mt-1.5">
                        {t.note}
                      </div>
                    ) : null}
                    {t.removed_at ? (
                      <div className="text-xs text-muted-foreground mt-1.5">
                        Removed {relativeTime(t.removed_at)}
                        {t.removed_by_email ? ` by ${t.removed_by_email}` : ""}
                      </div>
                    ) : null}
                  </td>
                  <td data-label="Kept out" className="num">
                    {t.events_kept.toLocaleString()}
                    {t.last_kept_at ? (
                      <div
                        className="text-xs text-muted-foreground mt-1.5"
                        title={absoluteTime(t.last_kept_at)}
                      >
                        last {relativeTime(t.last_kept_at)}
                      </div>
                    ) : null}
                  </td>
                  <td data-label="Added" className="muted">
                    <span title={absoluteTime(t.created_at)}>
                      {relativeTime(t.created_at)}
                    </span>
                    {t.created_by_email ? ` by ${t.created_by_email}` : ""}
                  </td>
                  <td data-wide>
                    {isAdmin ? (
                      t.removed_at ? (
                        <Button
                          variant="outline"
                          size="sm"
                          type="button"
                          onClick={() =>
                            void act(() => inboxApi.restoreTrust(t.id))
                          }
                        >
                          Restore
                        </Button>
                      ) : (
                        // Not a confirm-twice button: removing is undone
                        // with Restore, from this same list.
                        <Button
                          variant="outline"
                          size="sm"
                          type="button"
                          title="Its events open cases again from now on. Restore undoes it."
                          onClick={() => void act(() => inboxApi.untrust(t.id))}
                        >
                          Remove
                        </Button>
                      )
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
