import {
  Fragment,
  useEffect,
  useState,
  type MouseEvent as ReactMouseEvent,
} from "react";
import {
  Link,
  useLocation,
  useNavigate,
  useSearchParams,
} from "react-router-dom";
import {
  api,
  policyApi,
  isPendingPublish,
  type Policy,
  type PolicyEvidence,
  type PolicyStage,
  type PublishOutcome,
  type SessionInfo,
} from "../lib/api";
import {
  absoluteTime,
  channelColor,
  channelLabel,
  relativeTime,
} from "../lib/format";
import { policyStatus } from "../lib/protection";
import {
  evidenceLine,
  nextStage,
  rolloutState,
  STAGE_INFO,
  STAGES,
  stageBadge,
} from "../lib/stages";
import { matrixPolicies, type MatrixPolicy } from "../lib/channelMatrix";
import { detectorLabel } from "../lib/policyForm";
import { rungOf } from "../lib/modeLadder";
import { useAsync } from "../lib/useAsync";
import { useMediaQuery } from "../lib/useMediaQuery";
import { StaggerChildVariants, useStaggerContainer } from "../lib/motion";
import { motion } from "motion/react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Hint } from "@/components/ui/hint";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { InfoTooltip } from "@/components/InfoTooltip";
import { PageHeader } from "@/components/PageHeader";
import { StatBand } from "@/components/StatBand";
import { EmptyState } from "@/components/EmptyState";
import { ErrorState } from "@/components/ErrorState";
import { BlockSkeleton } from "@/components/BlockSkeleton";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { Switch } from "@/components/ui/switch";
import {
  Ban,
  Download,
  Eye,
  FileDown,
  MoreHorizontal,
  Plus,
  Rocket,
  ScrollText,
  ShieldCheck,
  Table2,
  Tag,
  ToggleRight,
  Upload,
  type LucideIcon,
} from "lucide-react";
import { Loading, Notice, SeverityBadge } from "../components/ui";
import { PolicyChannels } from "./PolicyChannels";
import { downloadPolicies, ImportPoliciesSheet } from "./PolicyCode";
import {
  PolicyEditor,
  emptyEditorState,
  stateFromDetail,
  type EditorState,
} from "./PolicyEditor";
import {
  ImpactPreview,
  PendingBar,
  PublishedVersions,
  ReviewPublishSheet,
  useImpactPreview,
} from "./PolicyPublish";

/**
 * Every version a policy has ever published, newest first.
 *
 * GET /api/v1/policies/{id}/versions has returned this since PublishVersion
 * itself shipped -- every create and every update writes an immutable
 * version -- but nothing in the console read it back: the table showed only
 * the current version number, with no way to see what an earlier one said.
 * That is the fact an incident's own record cites ("this fired under policy
 * version 4") and the one worth checking before assuming a past incident
 * matches the rule in force today.
 *
 * A sub-component, not inline state on Policies itself, the same reason
 * Incidents.tsx's IncidentRow owns its own ticket-filing state: the fetch
 * belongs to whichever row is expanded, not to the page.
 */
function PolicyVersionHistory({
  policyId,
  onUnauthenticated,
}: {
  policyId: string;
  onUnauthenticated: () => void;
}) {
  const versions = useAsync(() => policyApi.versions(policyId), [policyId], {
    onUnauthenticated,
  });

  if (versions.loading && !versions.data) return <Loading />;
  if (versions.error) return <Notice>{versions.error}</Notice>;

  const rows = versions.data ?? [];
  if (rows.length === 0) {
    return (
      <p className="tile-note">
        No versions published yet -- this policy was created but never saved
        with a rule.
      </p>
    );
  }

  return (
    <div>
      {rows.map((v) => (
        <details key={v.version} className="rule-json">
          <summary>
            v{v.version} — published {absoluteTime(v.created_at)}
          </summary>
          <pre>{JSON.stringify(v.document, null, 2)}</pre>
        </details>
      ))}
    </div>
  );
}

type Editing =
  | { mode: "closed" }
  | { mode: "new" }
  | { mode: "edit"; id: string; state: EditorState; stage: PolicyStage };

/** Walks the stored match condition and collects the channel ids it names.
 *  A condition that names no channel fires on every channel (lib/channelMatrix). */
function channelsOf(match: unknown): string[] {
  const found = new Set<string>();
  const visit = (c: unknown) => {
    if (c == null || typeof c !== "object") return;
    const o = c as Record<string, unknown>;
    if (Array.isArray(o.channel)) {
      for (const ch of o.channel)
        if (typeof ch === "string" && ch) found.add(ch);
    }
    if (Array.isArray(o.all)) o.all.forEach(visit);
    if (Array.isArray(o.any)) o.any.forEach(visit);
  };
  visit(match);
  // The sentinel: the condition names channels, just none that match this
  // read (e.g. an older document) -- or it names every channel.
  return found.size > 0 ? [...found] : ["*"];
}

/** The data-type words a row's detectors and labels name, first-come order. */
function dataTypesOf(match: unknown): string[] {
  const out: string[] = [];
  const visit = (c: unknown) => {
    if (c == null || typeof c !== "object") return;
    const o = c as Record<string, unknown>;
    const data = o.data as Record<string, unknown> | undefined;
    if (data) {
      if (typeof data.detector === "string")
        out.push(detectorLabel(data.detector));
      if (typeof data.label === "string") out.push(data.label);
      if (typeof data.dataset === "string")
        out.push(`dataset ${data.dataset}`);
      if (typeof data.fingerprint === "string")
        out.push(`fingerprint ${data.fingerprint}`);
    }
    if (Array.isArray(o.all)) o.all.forEach(visit);
    if (Array.isArray(o.any)) o.any.forEach(visit);
  };
  visit(match);
  return [...new Set(out)];
}

/** Who the rule names: the subject, device and application clauses. */
function appliesTo(match: unknown): string[] {
  const counts: string[] = [];
  const visit = (c: unknown) => {
    if (c == null || typeof c !== "object") return;
    const o = c as Record<string, unknown>;
    const subject = o.subject as Record<string, unknown> | undefined;
    if (subject && Array.isArray(subject.users) && subject.users.length)
      counts.push(
        `${subject.users.length} ${
          subject.users.length === 1 ? "person" : "people"
        }`,
      );
    const device = o.device as Record<string, unknown> | undefined;
    const devCount =
      (Array.isArray(device?.ids) ? device.ids.length : 0) +
      (Array.isArray(device?.os) ? device.os.length : 0);
    if (devCount)
      counts.push(`${devCount} device ${devCount === 1 ? "rule" : "rules"}`);
    const app = o.application as Record<string, unknown> | undefined;
    if (app && Array.isArray(app.processes) && app.processes.length)
      counts.push(`${app.processes.length} application`);
    if (Array.isArray(o.all)) o.all.forEach(visit);
    if (Array.isArray(o.any)) o.any.forEach(visit);
  };
  visit(match);
  return counts;
}

/** The mode chip a stored verdict + stage reads as (the UI's three names). */
function ModeChip({ verdict, stage }: { verdict: string; stage: PolicyStage }) {
  const rung = rungOf(verdict, stage);
  const map: Record<
    string,
    { label: string; tone: "neutral" | "warning" | "danger"; icon: LucideIcon }
  > = {
    log: { label: "Monitor", tone: "neutral", icon: Eye },
    simulate: { label: "Monitor", tone: "neutral", icon: Eye },
    warn: { label: "Warn", tone: "warning", icon: Ban },
    justify: { label: "Warn & reason", tone: "warning", icon: Ban },
    block: { label: "Block", tone: "danger", icon: Ban },
  };
  const m = map[rung]!;
  const Icon = m.icon;
  return (
    <StatusChip variant="tint" tone={m.tone}>
      <Icon aria-hidden="true" />
      {m.label}
    </StatusChip>
  );
}

/** The policy's place in the publish lifecycle, restyled as chips. */
function PolicyStatusBadge({
  status,
  enabled,
}: {
  status: Parameters<typeof policyStatus>[0];
  enabled: boolean;
}) {
  if (!status)
    return enabled ? (
      <StatusChip variant="tint" tone="success">
        enabled
      </StatusChip>
    ) : (
      <StatusChip variant="tint" tone="neutral">
        disabled
      </StatusChip>
    );
  const b = policyStatus(status);
  const chip = (
    <StatusChip
      variant="outline"
      tone={statusToneOf(b.tone)}
      title={b.title}
      tabIndex={b.title ? 0 : undefined}
      className={b.title ? "cursor-help" : undefined}
    >
      {b.label}
    </StatusChip>
  );
  return b.title ? <Hint text={b.title}>{chip}</Hint> : chip;
}

/** A policy's stage, what it has done there, and -- for someone who may
 *  publish -- the control that moves it on. */
function StageCell({
  evidence,
  canChange,
  onChange,
}: {
  evidence: PolicyEvidence | undefined;
  canChange: boolean;
  onChange: (stage: PolicyStage) => void;
}) {
  const stage = evidence?.stage ?? "enforce";
  const badge = stageBadge(stage);
  const line = evidenceLine(evidence);
  return (
    <div className="stage-stack">
      {canChange ? (
        <select
          className="input input-compact"
          value={stage}
          aria-label="Stage"
          title={STAGE_INFO[stage].short}
          onChange={(e) => onChange(e.target.value as PolicyStage)}
        >
          {STAGES.map((s) => (
            <option key={s} value={s}>
              {STAGE_INFO[s].label}
            </option>
          ))}
        </select>
      ) : (
        <StatusChip
          variant="outline"
          tone={statusToneOf(badge.tone)}
          title={badge.title}
        >
          {badge.label}
        </StatusChip>
      )}
      {line ? <span className="tile-note stage-evidence">{line}</span> : null}
    </div>
  );
}

/**
 * The rollout card (policies.md §4.2): where the last publish is, ring by
 * ring, without leaving the page. The ring strip renders every ring the
 * server reports -- never a fixed three -- and an empty ring stays visible
 * as a compact muted tile, so the strip never lies about the ring count.
 * No promote, halt or roll-back control lives here: those are the rollout
 * page's act (the parity note's "do not add controls here"), and the card
 * links to it.
 */
function PoliciesRolloutCard({
  rollout,
}: {
  rollout: ReturnType<
    typeof useAsync<import("../lib/api").RolloutStatus>
  >;
}) {
  const st = rollout.data;
  if (rollout.error && !st)
    return (
      <ErrorState
        what="the rollout"
        onRetry={rollout.reload}
        hint="The ring positions and health for the last publish. The policy list still loads without it."
      />
    );
  if (!st) return null;

  const active = st.active;
  const totalDevices = st.rings.reduce((sum, r) => sum + r.devices, 0);
  const lastComplete = (st.recent ?? []).find((r) => r.status === "complete");
  const version = active ? active.bundle_version : lastComplete?.bundle_version;
  // The active row's health, read back as one rolling row the way the
  // Rollout page synthesises it (a server without per-scope rollouts sends
  // the newest as "active" plus the shared assessment).
  const assessing = active ? st.assessment : undefined;
  const note = active
    ? rolloutState({ ...active, assessment: assessing })
    : undefined;

  // The current ring's meter, when the health read says how many devices are
  // on the new version there (per-device detail beyond that is GA27).
  const healthFraction =
    assessing?.health && assessing.health.devices > 0
      ? assessing.health.on_version / assessing.health.devices
      : undefined;

  return (
    <>
      {st.enforcement.disabled ? (
        <Notice tone="error">
          Emergency stop is on: nothing is blocked anywhere, whatever these
          policies say. It is a control on the <Link to="/#emergency">Overview</Link>.
        </Notice>
      ) : null}
      <div className="card policies-rollout" style={{ marginBottom: 20 }}>
        <div className="flex flex-col gap-4 xl:flex-row xl:items-start">
          {/* Info */}
          <div className="min-w-0 xl:w-[300px] xl:shrink-0">
            <h2 className="card-title">
              <Rocket size={18} aria-hidden="true" className="text-link" />
              <Link
                to="/rollout"
                className="text-link underline-offset-2 hover:underline"
                title="Open the rollout page: rings, gates and history"
              >
                {active ? (
                  `Rollout · bundle v${active.bundle_version}`
                ) : version ? (
                  `Bundle v${version} is live`
                ) : (
                  "Rollout"
                )}
              </Link>
            </h2>
            {active ? (
              <p className="tile-note" style={{ marginTop: 4 }}>
                In this ring since{" "}
                <span title={absoluteTime(active.ring_entered_at)}>
                  {relativeTime(active.ring_entered_at)}
                </span>
                . Started{" "}
                <span title={absoluteTime(active.started_at)}>
                  {relativeTime(active.started_at)}
                </span>
                .
              </p>
            ) : null}
          </div>

          {/* Ring strip: one tile per ring the server reports. */}
          <div className="flex min-w-0 flex-1 flex-col gap-2">
            <div className="flex flex-col gap-2 2xl:flex-row 2xl:items-stretch">
              {st.rings.map((ring) => {
                const empty = ring.devices === 0;
                const reached =
                  !active &&
                  ((lastComplete && ring.ring <= (st.recent?.find((r) => r.status === "complete")?.ring ?? -1)) ||
                    totalDevices === 0);
                let label = "Waiting" as "Waiting" | "Checking" | "Delivered" | "Skipped";
                let tone: "neutral" | "warning" | "success" = "neutral";
                if (!active) {
                  if (empty) label = "Skipped";
                  else if (lastComplete && ring.ring <= lastComplete.ring) {
                    label = "Delivered";
                    tone = "success";
                  }
                } else if (ring.ring < active.ring) {
                  label = "Delivered";
                  tone = "success";
                } else if (ring.ring === active.ring) {
                  if (assessing?.soaked && assessing.promote) {
                    label = "Delivered";
                    tone = "success";
                  } else {
                    label = "Checking";
                    tone = "warning";
                  }
                }
                const current = active ? ring.ring === active.ring : false;
                const meterWidth = !active
                  ? reached
                    ? 100
                    : 0
                  : ring.ring < active.ring
                    ? 100
                    : current
                      ? Math.round((healthFraction ?? 0) * 100)
                      : 0;
                return (
                  <div
                    key={ring.ring}
                    className={
                      "min-w-[190px] flex-1 rounded-lg border p-3 " +
                      (empty
                        ? "border-border text-foreground-secondary"
                        : current
                          ? "border-primary bg-tone-info-bg/40 ring-1 ring-primary/40"
                          : "border-border bg-card")
                    }
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={
                          "text-[13.5px] font-semibold " +
                          (current ? "text-link" : "")
                        }
                      >
                        {ring.name}
                      </span>
                      <StatusChip variant="outline" tone={tone}>
                        {label}
                      </StatusChip>
                    </div>
                    <div className="mt-1 text-xs text-foreground-secondary tabular-nums">
                      {ring.devices} {ring.devices === 1 ? "device" : "devices"}
                      {empty ? " · skipped" : null}
                      {ring.pinned > 0 ? ` · ${ring.pinned} pinned` : null}
                    </div>
                    <div
                      className="mt-2 h-[5px] overflow-hidden rounded-full bg-muted"
                      role="img"
                      aria-label={`${ring.name}: ${meterWidth}% of the ring is on the new version`}
                    >
                      <div
                        className="h-full rounded-full bg-primary"
                        style={{ width: `${meterWidth}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
            {note ? (
              <p className="tile-note flex items-start gap-2" style={{ marginTop: 8 }}>
                <ShieldCheck
                  size={15}
                  aria-hidden="true"
                  className="mt-0.5 shrink-0 text-link"
                />
                <span>{note.text}</span>
              </p>
            ) : null}
          </div>

          {/* The rollout page owns the widening controls; this card links. */}
          <div className="flex shrink-0 flex-col gap-2 xl:w-[170px]">
            <InfoTooltip
              text="Rings, gates, history and the promote, halt and roll-back controls live on the rollout page; opening it changes nothing."
            >
              <Button variant="ghost" intent="neutral" size="sm" asChild>
                <Link to="/rollout">
                  Open rollout
                  <span aria-hidden="true">→</span>
                </Link>
              </Button>
            </InfoTooltip>
          </div>
        </div>
      </div>
    </>
  );
}

/** The published version as a chip, and the button that shows its history. */
function PolicyVersion({
  policy,
  open,
  onToggle,
}: {
  policy: Policy;
  open: boolean;
  onToggle: () => void;
}) {
  if (policy.CurrentVersion <= 0) return <>—</>;
  // The version is a label (a chip); the history is the link-style button
  // beside it.
  return (
    <span className="inline-flex items-center gap-1">
      <Badge variant="neutral" className="tabular-nums">
        v{policy.CurrentVersion}
      </Badge>
      <InfoTooltip text="Show every version this policy has published.">
        <button
          type="button"
          className={buttonVariants({ variant: "link", size: "sm" })}
          aria-expanded={open}
          aria-label={`Version history of ${policy.Name}`}
          onClick={onToggle}
        >
          History
        </button>
      </InfoTooltip>
    </span>
  );
}

/**
 * The rarer row actions behind one ⋯ button (C5). Delete used to be an
 * outline button whose text had 1.1:1 contrast; here it is a menu item in
 * the danger text colour, and the filled red appears only in the confirm.
 */
export function PolicyRowMenu({
  name,
  onDelete,
  onEdit,
  onVersion,
  nextStageLabel,
  onNextStage,
  deviceControl = false,
}: {
  name: string;
  onDelete: () => void;
  /** The editor link; omitted on the card list, where Edit is its own button. */
  onEdit?: () => void;
  /** Toggle the row's version history; omitted where a History button shows it. */
  onVersion?: () => void;
  /** One step up the trial ladder; the label names the target stage, and it
   *  is omitted where the Stage column's own select already offers it. */
  nextStageLabel?: string;
  onNextStage?: () => void;
  /** Device-control rules open in their own page, not the policy editor. */
  deviceControl?: boolean;
}) {
  const [confirming, setConfirming] = useState(false);
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label={`More actions for ${name}`}
            title="More actions for this policy, including Delete."
          >
            <MoreHorizontal aria-hidden="true" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          {onEdit ? (
            <DropdownMenuItem onSelect={() => onEdit()}>
              {deviceControl ? "Open in Device control" : "Open in editor"}
            </DropdownMenuItem>
          ) : null}
          {onVersion ? (
            <DropdownMenuItem
              onSelect={() => onVersion()}
              title="Show every version this policy has published."
            >
              Version history
            </DropdownMenuItem>
          ) : null}
          {nextStageLabel && onNextStage ? (
            <DropdownMenuItem
              onSelect={() => onNextStage()}
              title="Moves the policy to the next trial stage; it takes effect when you publish."
            >
              Move to {nextStageLabel}
            </DropdownMenuItem>
          ) : null}
          <DropdownMenuItem
            variant="destructive"
            title="Delete this policy. Devices keep enforcing it until the next publish."
            onSelect={() => setConfirming(true)}
          >
            Delete…
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <AlertDialog open={confirming} onOpenChange={setConfirming}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete “{name}”?</AlertDialogTitle>
            <AlertDialogDescription>
              The policy is removed from this list now. Devices keep enforcing
              it until the next publish.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={onDelete}>
              Delete policy
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

/**
 * The On switch for one row (policies.md §4.4). Turning on needs no
 * confirm; turning off goes through the caller's confirm when the policy
 * warns or blocks. The API call is the row's Deliberately-not-via-the-editor
 * setEnabled.
 */
function OnSwitch({
  policy,
  canChange,
  onToggle,
}: {
  policy: Policy;
  canChange: boolean;
  onToggle: (policy: Policy, next: boolean) => void;
}) {
  return (
    <InfoTooltip
      text={
        policy.Enabled
          ? "Turning this off removes the policy from the next bundle; devices keep enforcing it until they receive that bundle."
          : "Turning this on adds the policy to the next bundle, which starts at the pilot ring."
      }
    >
      <Switch
        checked={policy.Enabled}
        disabled={!canChange}
        aria-label={`${policy.Enabled ? "Turn off" : "Turn on"} ${policy.Name}`}
        title={
          canChange
            ? undefined
            : "Changing policies needs an owner or admin role."
        }
        onCheckedChange={(next) => onToggle(policy, next)}
      />
    </InfoTooltip>
  );
}

export function Policies({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const policies = useAsync(() => api.policies(), [], { onUnauthenticated });
  // What is live and what is not yet. Refreshed with every change made here,
  // and on a timer for changes made elsewhere (a colleague's publish, a
  // detector saved on its own page).
  const pending = useAsync(() => api.bundlePending(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  const bundles = useAsync(() => api.bundles(), [], { onUnauthenticated });
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  // Each policy's stage and what it has done since it got there.
  // Where the last publish has got to, for the rollout card under the header.
  const rollout = useAsync(() => api.rolloutStatus(), [], {
    onUnauthenticated,
    refreshMs: 30_000,
  });
  const evidence = useAsync(() => api.policyEvidence(), [], {
    refreshMs: 120_000,
    onUnauthenticated,
  });
  // The fleet's protection picture, for the header's device sentence: the
  // same home read the Overview's "protected" figure comes from.
  const home = useAsync(() => api.home(), [], { onUnauthenticated });
  // The 7-day fleet total the footer quotes (policies.md §7): the same
  // summaryRange("7d") call the Overview KPI and the Events band read, so
  // the number cannot drift between the two screens.
  const week = useAsync(() => api.summaryRange("7d"), [], {
    onUnauthenticated,
  });
  // Every policy's document in one read, the same source the Channels view
  // and the import/export code use -- not one call per row. Re-read when
  // the list or the evidence moves, the way the Channels view re-keys.
  const versionKey =
    (policies.data ?? [])
      .map((p) => `${p.ID}:${p.CurrentVersion}:${p.Enabled}`)
      .join(",") +
    `|${(evidence.data ?? []).map((e) => e.stage).join(",")}`;
  const exported = useAsync(() => api.exportPolicies(), [versionKey], {
    onUnauthenticated,
  });
  const evidenceFor = new Map<string, PolicyEvidence>(
    (evidence.data ?? []).map((e) => [e.policy_id, e]),
  );
  // The export joined onto the list by name: each row's channels, data
  // types, verdict and stage without a fetch per row.
  const matrix = new Map<string, MatrixPolicy>(
    matrixPolicies(exported.data?.policies ?? [], policies.data ?? []).map(
      (m) => [m.name, m],
    ),
  );
  const impact = useImpactPreview();
  const [editing, setEditing] = useState<Editing>({ mode: "closed" });
  const [error, setError] = useState<string | undefined>();
  const [historyFor, setHistoryFor] = useState<string | undefined>();
  const toggleHistory = (id: string) =>
    setHistoryFor((cur) => (cur === id ? undefined : id));
  // Below 640 px the list is a stack of cards: the table does not fit a
  // phone, and the page must not scroll sideways.
  const narrow = useMediaQuery(POLICY_CARDS_QUERY);
  // The list, or the channel x setting matrix derived from it. The view
  // switch lives in the header's ⋯ menu, not a tab (policies.md §4.3).
  const [view, setView] = useState<"list" | "channels">("list");
  const [reviewing, setReviewing] = useState(false);
  const [importing, setImporting] = useState(false);
  const [published, setPublished] = useState<
    { result: PublishOutcome; scope: string } | undefined
  >();
  // The turning-off confirm: off is the act that quietly stops enforcement,
  // and a policy that Warns or Blocks asks before it goes quiet.
  const [turningOff, setTurningOff] = useState<Policy | null>(null);
  const location = useLocation();
  const navigate = useNavigate();
  const stagger = useStaggerContainer();

  const isAdmin = session.role === "owner" || session.role === "admin";
  const canPublish = pending.data?.can_publish ?? false;

  // Every edit here changes what is pending.
  const changed = () => {
    policies.reload();
    pending.reload();
    evidence.reload();
  };

  const onPublished = (result: PublishOutcome, scope: string) => {
    setReviewing(false);
    setPublished({ result, scope });
    impact.clear();
    pending.reload();
    bundles.reload();
    evidence.reload();
  };

  const setStage = async (policy: Policy, stage: PolicyStage) => {
    setError(undefined);
    try {
      await api.setPolicyStage(policy.ID, stage);
      changed();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not change the stage",
      );
    }
  };

  // /bundles now lands on this page's history (App.tsx); scroll there once
  // it has rendered. The ⋯ menu's "Published versions" lands on the same
  // hash, so the scroll effect above is the one place it is honoured.
  const versionsReady = bundles.data !== undefined;
  useEffect(() => {
    if (location.hash === "#versions" && versionsReady) {
      document.getElementById("versions")?.scrollIntoView({ block: "start" });
    }
  }, [location.hash, versionsReady]);

  const openEdit = async (policy: Policy) => {
    setError(undefined);
    try {
      // The stage, read fresh: the editor's mode ladder reads the verdict
      // and the stage together, and the evidence poll may be minutes old.
      const [detail, stages] = await Promise.all([
        policyApi.get(policy.ID),
        api.policyEvidence().catch(() => [] as PolicyEvidence[]),
      ]);
      // A device-control rule is edited as one: the policy editor would
      // save its own match and drop the rule it was compiled from.
      if (detail.document.device_control) {
        navigate("/device-control");
        return;
      }
      const stage =
        stages.find((e) => e.policy_id === policy.ID)?.stage ??
        evidenceFor.get(policy.ID)?.stage ??
        "enforce";
      // This used to refuse any policy the form could not round-trip, because
      // the form rebuilt the rule from its own fields and a clause it could
      // not show was a clause it would delete on save. The form now renders
      // every selector the evaluator acts on and carries anything else
      // through untouched, naming it in a notice (lib/policyForm.ts), so
      // opening is always safe.
      setEditing({
        mode: "edit",
        id: policy.ID,
        state: stateFromDetail(detail),
        stage,
      });
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not open the policy",
      );
    }
  };

  // ?edit=<id> opens that policy in the editor on arrival: how a tuning
  // suggestion and an incident's preview link to "the policy editor". Taken
  // out of the address once handled, so a reload does not reopen it.
  const [search, setSearch] = useSearchParams();
  const editLink = search.get("edit");
  const linkedPolicy = editLink
    ? (policies.data ?? []).find((p) => p.ID === editLink)
    : undefined;
  useEffect(() => {
    if (!editLink || !policies.data) return;
    const next = new URLSearchParams(search);
    next.delete("edit");
    setSearch(next, { replace: true });
    if (linkedPolicy && isAdmin) void openEdit(linkedPolicy);
    // openEdit and search are fresh closures every render; the link is
    // handled once, when it and the list are both present.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [editLink, policies.data]);

  // Deliberately not routed through the editor. Disabling a rule is the thing
  // somebody does while work has stopped across a branch network, and it must
  // not be able to change what the rule matches.
  const setEnabled = async (policy: Policy, enabled: boolean) => {
    setError(undefined);
    try {
      await policyApi.setEnabled(policy.ID, enabled);
      toast(
        enabled
          ? `“${policy.Name}” added to the next bundle.`
          : `“${policy.Name}” removed from the next bundle.`,
      );
      changed();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : `Could not ${enabled ? "enable" : "disable"} the policy`,
      );
    }
  };

  const toggleEnabled = (policy: Policy, next: boolean) => {
    if (next) {
      void setEnabled(policy, true);
      return;
    }
    // Turning off the policy that stops or holds people asks first; the
    // rest just goes quiet.
    const m = matrix.get(policy.Name);
    const rung = m
      ? rungOf(m.document.action?.verdict ?? "log", m.stage ?? "enforce")
      : undefined;
    if (rung === "warn" || rung === "justify" || rung === "block") {
      setTurningOff(policy);
      return;
    }
    void setEnabled(policy, false);
  };

  const remove = async (policy: Policy) => {
    setError(undefined);
    try {
      await policyApi.remove(policy.ID);
      changed();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const rows = policies.data ?? [];
  const enabled = rows.filter((p) => p.Enabled).length;

  // Stat band cell 3: the enabled policies grouped by what the ladder reads
  // them as -- warn-or-block against log-only (policies.md §4.1).
  let warnBlock = 0;
  let logOnly = 0;
  for (const p of rows) {
    if (!p.Enabled) continue;
    const m = matrix.get(p.Name);
    if (!m) continue;
    const rung = rungOf(
      m.document.action?.verdict ?? "log",
      m.stage ?? "enforce",
    );
    if (rung === "warn" || rung === "justify" || rung === "block")
      warnBlock += 1;
    else logOnly += 1;
  }

  // Stat band cell 4: the bundle the rollout is carrying, or the newest
  // live one when nothing is rolling.
  const activeRollout = rollout.data?.active;
  const lastComplete = (rollout.data?.recent ?? []).find(
    (r) => r.status === "complete",
  );
  const bundleVersion = activeRollout
    ? activeRollout.bundle_version
    : lastComplete?.bundle_version ?? home.data?.bundle_version;

  // The header's device sentence, from the same home read the Overview's
  // "protected" figure uses (policies.md §7). No number is invented while
  // the read is out.
  const deviceSentence = (() => {
    const counts = home.data?.counts;
    if (!counts || counts.live === 0) return undefined;
    const tail = "where Block only logs what it would have stopped.";
    return counts.monitoring === counts.live
      ? `All ${counts.live} devices are in Monitor mode, ${tail}`
      : `${counts.monitoring} of ${counts.live} devices are in Monitor mode, ${tail}`;
  })();

  // A row click outside any control opens the editor (policies.md §4.4);
  // on a phone the card does the same. Nobody without the editor's role
  // gets the shortcut.
  const rowClick =
    (policy: Policy) =>
    (event: ReactMouseEvent) => {
      if (!isAdmin || editing.mode !== "closed") return;
      const el = event.target as HTMLElement;
      if (el.closest("button, a, input, select, textarea, details, label"))
        return;
      void openEdit(policy);
    };

  return (
    <motion.div {...stagger}>
      <PageHeader
        title="Policies"
        description={
          <>
            What DSS ONE looks for, where it goes, and what happens.{" "}
            {deviceSentence ?? null}{" "}
            <Link to="/destinations">Destinations</Link> ·{" "}
            <Link to="/rollout">Rollout</Link>
          </>
        }
        actions={
          <>
            {isAdmin && editing.mode === "closed" ? (
              <InfoTooltip
                text="Start from a ready-made policy for Aadhaar, PAN or card numbers; nothing is published until you choose to."
              >
                <Button intent="configure" asChild>
                  <Link to="/policy-templates">
                    <Tag aria-hidden="true" />
                    Templates
                  </Link>
                </Button>
              </InfoTooltip>
            ) : null}
            {isAdmin && editing.mode === "closed" ? (
              <Button
                onClick={() => setEditing({ mode: "new" })}
                aria-label="New policy"
              >
                <Plus aria-hidden="true" />
                New policy
              </Button>
            ) : null}
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  aria-label="More policy actions"
                  aria-haspopup="menu"
                >
                  <MoreHorizontal aria-hidden="true" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-56">
                <DropdownMenuLabel>More policy actions</DropdownMenuLabel>
                <DropdownMenuItem
                  onSelect={() =>
                    downloadPolicies().catch((err) =>
                      setError(
                        err instanceof Error
                          ? err.message
                          : "Could not export",
                      ),
                    )
                  }
                >
                  <Download aria-hidden="true" />
                  Export policies
                </DropdownMenuItem>
                {canPublish ? (
                  <DropdownMenuItem onSelect={() => setImporting(true)}>
                    <Upload aria-hidden="true" />
                    Import…
                  </DropdownMenuItem>
                ) : null}
                {rows.length > 0 ? (
                  <DropdownMenuItem
                    onSelect={() =>
                      setView(view === "list" ? "channels" : "list")
                    }
                  >
                    {view === "list" ? (
                      <>
                        <Table2 aria-hidden="true" />
                        Channels view
                      </>
                    ) : (
                      <>
                        <FileDown aria-hidden="true" />
                        List view
                      </>
                    )}
                  </DropdownMenuItem>
                ) : null}
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  onSelect={() =>
                    navigate(location.pathname + location.search + "#versions")
                  }
                >
                  <ScrollText aria-hidden="true" />
                  Published versions
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </>
        }
      />

      <motion.div variants={StaggerChildVariants}>
        <StatBand
          loading={policies.loading && !policies.data}
          cells={[
            {
              key: "policies",
              icon: <ShieldCheck aria-hidden="true" />,
              tileTone: "sky",
              value: rows.length,
              label:
                pending.data && pending.data.changes.length > 0
                  ? `policies · ${pending.data.changes.length} pending change${
                      pending.data.changes.length === 1 ? "" : "s"
                    }`
                  : "policies",
              hint: "Every policy in this workspace; a pending change is any saved edit that has not reached a device.",
            },
            {
              key: "enabled",
              icon: <ToggleRight aria-hidden="true" />,
              tileTone: "emerald",
              value: enabled,
              label: `enabled · ${rows.length - enabled} off`,
              hint: "Enabled policies go into the next published bundle; off ones stay out of it.",
            },
            {
              key: "mode",
              icon: <Ban aria-hidden="true" />,
              tileTone: "orange",
              valueLabel: exported.data ? `${warnBlock} / ${logOnly}` : "—",
              label: "warn or block / log only",
              hint: "What the enabled policies do to a match: hold or stop it, or only record it.",
            },
            {
              key: "bundle",
              icon: <Rocket aria-hidden="true" />,
              tileTone: "indigo",
              valueLabel: bundleVersion ? `v${bundleVersion}` : "—",
              label: activeRollout
                ? `bundle at the ${activeRollout.ring_name} ring`
                : "live bundle",
              hint: "The bundle the rollout is carrying now, or the newest published one when nothing is rolling.",
            },
          ]}
        />
      </motion.div>

      {error ? <Notice>{error}</Notice> : null}

      <motion.div variants={StaggerChildVariants}>
        <PoliciesRolloutCard rollout={rollout} />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <PendingBar
          pending={pending.data}
          error={pending.error}
          preview={impact.preview}
          previewBusy={impact.busy}
          onPreview={impact.run}
          onReview={() => setReviewing(true)}
        />
      </motion.div>

      {published && isPendingPublish(published.result) ? (
        <Notice tone="warning">
          Sent for approval: this{" "}
          {published.result.speed
            ? `${published.result.speed} publish`
            : "restore"}{" "}
          to <strong>{published.scope}</strong> waits for a second person under{" "}
          <Link to="/change-approvals">Change approvals</Link>. Nothing reaches
          a device until they approve it
          {published.result.speed
            ? ", and it is refused if the policies change before then."
            : "."}
        </Notice>
      ) : published && !isPendingPublish(published.result) ? (
        <Notice tone="success">
          Published <strong>v{published.result.version}</strong>
          {published.result.restored_from
            ? ` (v${published.result.restored_from}'s content)`
            : ""}{" "}
          to <strong>{published.scope}</strong> with{" "}
          {published.result.policy_count}{" "}
          {published.result.policy_count === 1 ? "policy" : "policies"}.{" "}
          {published.result.speed === "cautious"
            ? "It is at the pilot ring now and waits there, as at every ring, for someone to widen it — "
            : published.result.speed === "emergency"
              ? "It moves through the rings without waiting, halting only on unhealthy agents — "
              : "It is at the pilot ring now and widens while the fleet stays healthy — "}
          <Link to="/rollout">follow the rollout</Link>.
          {published.result.superseded
            ? ` v${published.result.superseded}'s rollout stopped where it was.`
            : ""}
        </Notice>
      ) : null}

      {impact.error && !reviewing ? <Notice>{impact.error}</Notice> : null}
      {impact.preview && !reviewing ? (
        <div className="card" style={{ marginBottom: 20 }}>
          <h2 className="card-title">If every enabled policy were in force</h2>
          <ImpactPreview preview={impact.preview} />
        </div>
      ) : null}

      {importing ? (
        <ImportPoliciesSheet
          onClose={() => setImporting(false)}
          onApplied={changed}
        />
      ) : null}

      {reviewing ? (
        <ReviewPublishSheet
          groups={groups.data ?? []}
          bundles={bundles.data ?? []}
          preview={impact.preview}
          previewBusy={impact.busy}
          previewError={impact.error}
          onPreview={impact.run}
          onClose={() => setReviewing(false)}
          onPublished={onPublished}
          onUnauthenticated={onUnauthenticated}
        />
      ) : null}

      {!isAdmin ? (
        <Notice tone="warning">
          Editing policies requires an admin role. What is enabled here decides
          what every endpoint enforces.
        </Notice>
      ) : null}

      {editing.mode === "new" ? (
        <PolicyEditor
          initial={emptyEditorState()}
          onSaved={() => {
            setEditing({ mode: "closed" });
            changed();
          }}
          onCancel={() => setEditing({ mode: "closed" })}
        />
      ) : null}

      {editing.mode === "edit" ? (
        <PolicyEditor
          initial={editing.state}
          policyId={editing.id}
          stage={editing.stage}
          onSaved={() => {
            setEditing({ mode: "closed" });
            changed();
          }}
          onCancel={() => setEditing({ mode: "closed" })}
        />
      ) : null}

      <motion.div variants={StaggerChildVariants}>
        {policies.loading && !policies.data ? (
          <BlockSkeleton rows={8} label="Loading policies" />
        ) : policies.error ? (
          <ErrorState what="policies" onRetry={policies.reload} />
        ) : view === "channels" && rows.length > 0 ? (
          <PolicyChannels
            policies={rows}
            canEdit={isAdmin}
            onOpen={(p) => {
              openEdit(p);
              window.scrollTo({ top: 0, behavior: "smooth" });
            }}
            onUnauthenticated={onUnauthenticated}
            version={versionKey}
          />
        ) : (
          <div className="table-wrap policies-table">
            {rows.length === 0 ? (
              <EmptyState
                title="No policies yet"
                hint="Start from a template; it begins in Monitor and blocks nothing until you publish it."
                action={
                  isAdmin ? (
                    <div className="flex flex-wrap justify-center gap-2">
                      <Button intent="configure" asChild>
                        <Link to="/policy-templates">
                          <Tag aria-hidden="true" />
                          Templates
                        </Link>
                      </Button>
                      <Button onClick={() => setEditing({ mode: "new" })}>
                        <Plus aria-hidden="true" />
                        New policy
                      </Button>
                    </div>
                  ) : undefined
                }
              />
            ) : narrow ? (
              <ul
                className="m-0 list-none divide-y divide-border p-0"
                aria-label="Policies"
              >
                {rows.map((policy) => (
                  <li
                    key={policy.ID}
                    className="flex min-w-0 flex-col gap-3 p-4"
                    data-testid="policy-card"
                    onClick={rowClick(policy)}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-semibold break-words">
                          {policy.Name}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          Order {policy.EvalOrder}
                        </div>
                      </div>
                      <PolicyVersion
                        policy={policy}
                        open={historyFor === policy.ID}
                        onToggle={() => toggleHistory(policy.ID)}
                      />
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={policy.Severity} />
                      <PolicyStatusBadge
                        status={pending.data?.policies[policy.ID]}
                        enabled={policy.Enabled}
                      />
                    </div>
                    <StageCell
                      evidence={evidenceFor.get(policy.ID)}
                      canChange={canPublish}
                      onChange={(stage) => setStage(policy, stage)}
                    />
                    {isAdmin ? (
                      <PolicyRowActions
                        policy={policy}
                        onSetEnabled={(on) => setEnabled(policy, on)}
                        onEdit={() => openEdit(policy)}
                        onDelete={() => remove(policy)}
                      />
                    ) : null}
                    {historyFor === policy.ID ? (
                      <div
                        className="-mx-4 -mb-4 min-w-0 overflow-x-auto px-4 py-3"
                        style={{ background: "var(--wash)" }}
                      >
                        <PolicyVersionHistory
                          policyId={policy.ID}
                          onUnauthenticated={onUnauthenticated}
                        />
                      </div>
                    ) : null}
                  </li>
                ))}
              </ul>
            ) : (
              <table>
                <thead className="bg-head">
                  <tr>
                    <th>Name</th>
                    <th>Status</th>
                    <th>Channels</th>
                    <th>Data types</th>
                    <th>Mode</th>
                    <th>Applies to</th>
                    <th>Stage</th>
                    <th className="num">Version</th>
                    <th
                      title="On or off in the next bundle; devices keep the published bundle until it moves."
                    >
                      On
                    </th>
                    {isAdmin ? <th /> : null}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((policy) => {
                    const m = matrix.get(policy.Name);
                    const next = canPublish
                      ? nextStage(
                          evidenceFor.get(policy.ID)?.stage ?? "enforce",
                        )
                      : undefined;
                    return (
                      <Fragment key={policy.ID}>
                        <tr
                          data-off={policy.Enabled ? undefined : true}
                          onClick={rowClick(policy)}
                        >
                          <td className="cell-text">
                            <div className="font-medium">{policy.Name}</div>
                            <div className="text-xs text-muted-foreground">
                              Order {policy.EvalOrder}
                            </div>
                          </td>
                          <td>
                            <PolicyStatusBadge
                              status={pending.data?.policies[policy.ID]}
                              enabled={policy.Enabled}
                            />
                          </td>
                          <td>
                            <ChannelsCell
                              channels={m ? channelsOf(m.document.match) : []}
                            />
                          </td>
                          <td>
                            <TypesCell types={m ? dataTypesOf(m.document.match) : []} />
                          </td>
                          <td>
                            {m ? (
                              <ModeChip
                                verdict={m.document.action?.verdict ?? "log"}
                                stage={m.stage ?? "enforce"}
                              />
                            ) : (
                              <span className="text-muted-foreground">—</span>
                            )}
                          </td>
                          <td>
                            {appliesTo(m?.document.match).length === 0 ? (
                              <span className="text-foreground-secondary">
                                All devices
                              </span>
                            ) : (
                              <span className="text-foreground-secondary">
                                {appliesTo(m?.document.match).join(" · ")}
                              </span>
                            )}
                          </td>
                          <td className="stage-cell">
                            <StageCell
                              evidence={evidenceFor.get(policy.ID)}
                              canChange={canPublish}
                              onChange={(stage) => setStage(policy, stage)}
                            />
                          </td>
                          <td className="num">
                            <PolicyVersion
                              policy={policy}
                              open={historyFor === policy.ID}
                              onToggle={() => toggleHistory(policy.ID)}
                            />
                          </td>
                          <td data-always>
                            <OnSwitch
                              policy={policy}
                              canChange={isAdmin}
                              onToggle={toggleEnabled}
                            />
                          </td>
                          {isAdmin ? (
                            <td data-always>
                              <PolicyRowMenu
                                name={policy.Name}
                                onEdit={() => openEdit(policy)}
                                onVersion={() => toggleHistory(policy.ID)}
                                deviceControl={!!m?.document.device_control}
                                nextStageLabel={
                                  next ? STAGE_INFO[next].label : undefined
                                }
                                onNextStage={() => {
                                  if (next) void setStage(policy, next);
                                }}
                                onDelete={() => remove(policy)}
                              />
                            </td>
                          ) : null}
                        </tr>
                        {historyFor === policy.ID ? (
                          <tr>
                            <td
                              colSpan={isAdmin ? 10 : 9}
                              style={{ background: "var(--wash)" }}
                            >
                              <PolicyVersionHistory
                                policyId={policy.ID}
                                onUnauthenticated={onUnauthenticated}
                              />
                            </td>
                          </tr>
                        ) : null}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}
      </motion.div>

      <p className="tile-note" style={{ marginTop: 16 }}>
        Enabling, editing or disabling a policy — or saving a custom detector,
        fingerprint, dataset or label — changes nothing on an endpoint until it
        is published. Each publish starts at the pilot ring and widens ring by
        ring on the <Link to="/rollout">Rollout</Link> page.
        {rows.length > 0 && week.data ? (
          <InfoTooltip text="Sensitive events in the last 7 days across the whole fleet, the same figure the Overview and Events pages quote; individual policies do not break it down.">
            <span className="inline-flex cursor-help" tabIndex={0}>
              <strong className="tabular-nums">
                {rows.length} policies · {week.data.events_day} matches in 7 days
              </strong>
            </span>
          </InfoTooltip>
        ) : null}
      </p>

      <motion.div variants={StaggerChildVariants}>
        <PublishedVersions
          bundles={bundles}
          groups={groups.data ?? []}
          pending={pending.data}
          canRestore={canPublish}
          onRestored={onPublished}
          onUnauthenticated={onUnauthenticated}
        />
      </motion.div>

      {/* The turning-off confirm, raised by a row's switch. */}
      <AlertDialog
        open={turningOff !== null}
        onOpenChange={(open) => {
          if (!open) setTurningOff(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Turn off {turningOff?.Name ?? "this policy"}?
            </AlertDialogTitle>
            <AlertDialogDescription>
              It warns or blocks today, so devices stop enforcing it once they
              receive the next bundle. Turning it back on adds it to the one
              after that.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep it on</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (turningOff) void setEnabled(turningOff, false);
                setTurningOff(null);
              }}
            >
              Turn off
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </motion.div>
  );
}

/** Below this width the policies list is cards, not a table. */
export const POLICY_CARDS_QUERY = "(max-width: 639.98px)";

/** Up to three channel squares, the rest as a "+N" with its title. */
function ChannelsCell({ channels }: { channels: string[] }) {
  const named = channels.filter((c) => c !== "*");
  if (named.length === 0) {
    return (
      <span
        className="text-xs text-foreground-secondary"
        title="This policy names no channel, so it fires on every channel."
      >
        any channel
      </span>
    );
  }
  const shown = named.slice(0, 3);
  const rest = named.slice(3);
  return (
    <span className="inline-flex items-center gap-1">
      {shown.map((ch) => (
        <span
          key={ch}
          className="inline-flex size-[26px] items-center justify-center rounded-[6px] border font-medium"
          style={{
            borderColor: channelColor(ch),
            color: channelColor(ch),
            background: `color-mix(in srgb, ${channelColor(ch)} 12%, transparent)`,
          }}
          title={channelLabel(ch)}
        >
          {channelLabel(ch).slice(0, 1)}
        </span>
      ))}
      {rest.length > 0 ? (
        <span
          className="text-xs text-foreground-secondary"
          title={rest.map((c) => channelLabel(c)).join(", ")}
        >
          +{rest.length}
        </span>
      ) : null}
    </span>
  );
}

/** Up to two data-type chips, the rest as a "+N" with its title. */
function TypesCell({ types }: { types: string[] }) {
  if (types.length === 0)
    return <span className="text-muted-foreground">—</span>;
  const shown = types.slice(0, 2);
  const rest = types.slice(2);
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {shown.map((t) => (
        <StatusChip key={t} variant="tint" tone="neutral">
          {t}
        </StatusChip>
      ))}
      {rest.length > 0 ? (
        <span
          className="text-xs text-foreground-secondary"
          title={rest.join(", ")}
        >
          +{rest.length}
        </span>
      ) : null}
    </span>
  );
}

/** Enable or disable, Edit, and the ⋯ menu, for one policy (the card
 *  list's row actions; the table's row click covers the same edits). */
function PolicyRowActions({
  policy,
  onSetEnabled,
  onEdit,
  onDelete,
}: {
  policy: Policy;
  onSetEnabled: (enabled: boolean) => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  return (
    <div style={{ display: "flex", gap: 6 }}>
      <button
        className={buttonVariants({ variant: "outline", size: "sm" })}
        onClick={() => onSetEnabled(!policy.Enabled)}
        title={
          policy.Enabled
            ? "Stop this rule firing. The rule text is not changed and no new version is published."
            : "Turn this rule on. It reaches endpoints when you publish."
        }
      >
        {policy.Enabled ? "Disable" : "Enable"}
      </button>
      <button
        className={buttonVariants({ variant: "outline", size: "sm" })}
        onClick={onEdit}
      >
        Edit
      </button>
      <PolicyRowMenu name={policy.Name} onDelete={onDelete} />
    </div>
  );
}
