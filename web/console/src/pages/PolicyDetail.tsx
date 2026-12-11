import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  ArrowLeft,
  CalendarClock,
  MessageSquareWarning,
  Pencil,
  Power,
  ScrollText,
  Users,
} from "lucide-react";
import {
  api,
  policyApi,
  type PolicyDetail as PolicyRecord,
  type PolicyStage,
  type SessionInfo,
  type SimulationResult,
} from "../lib/api";
import { directoryGroups, policySummary } from "../lib/api-p5";
import { inboxApi } from "../lib/inbox";
import { contextApi, SCHEDULE_STATE_LABEL } from "../lib/policyContext";
import { stateFromDetail } from "../lib/policyForm";
import { policySentence, whoSummary } from "../lib/policySummaries";
import { diffPolicyDocuments } from "../lib/policyDiff";
import { GOAL_INFO, STATE_INFO, goalOf, stateOf } from "../lib/policyState";
import { channelLabel, fullTime, humanize, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { PageHeader } from "@/components/PageHeader";
import { BlockSkeleton } from "@/components/BlockSkeleton";
import { InfoTooltip } from "@/components/InfoTooltip";
import { ChannelChip, ChannelIcon } from "@/components/ChannelIcon";
import { WhereItStands } from "@/components/WhereItStands";
import { Notice, SeverityBadge } from "../components/ui";
import {
  PageTabs,
  PageTabsContent,
  PageTabsList,
  PageTabsTrigger,
} from "./pageTabs";

/** The window every count on this page covers. */
const WINDOW_DAYS = 7;

const CARD =
  "flex min-w-0 flex-col gap-3 rounded-lg border border-border bg-card p-4 shadow-sm";
const CARD_TITLE = "m-0 text-[13px] font-semibold text-foreground";
const NOTE = "m-0 text-[12.5px] text-foreground-secondary";

const TABS = ["overview", "matches", "settings", "history"] as const;
type Tab = (typeof TABS)[number];
const TAB_LABELS: Record<Tab, string> = {
  overview: "Overview",
  matches: "Matches",
  settings: "Settings",
  history: "History",
};

const ON_HINT =
  "Turning this on adds the policy to the next bundle, which starts at the pilot ring.";
const OFF_HINT =
  "Turning this off removes the policy from the next bundle; devices keep enforcing it until they receive that bundle.";
const ROLE_HINT = "Changing policies needs an owner or admin role.";

/**
 * v2: a policy's own page (/policies/<id>). Read-only: what the policy
 * says in one sentence, where it stands, and what it has done over the last
 * week -- by channel, by device group and in people's own responses -- with
 * its matches, settings and saved versions a tab each. Edit opens the
 * five-step editor on its own address (/policies/<id>/edit); Turn off and
 * Turn on are the list's own switch, the same call and, like it, no
 * confirm.
 *
 * Everything here is read from APIs the list and the editor already call;
 * a card or row whose source is not there (a role that may not read the
 * approval queue, say) is left out rather than shown empty.
 */
export function PolicyDetail({
  policyId,
  session,
  canEdit,
  back,
  onEdit,
  onMissing,
  onChanged,
  onUnauthenticated,
}: {
  policyId: string;
  session: SessionInfo;
  /** Owner or admin: Edit, Turn on/off and Move are theirs. */
  canEdit: boolean;
  back: { label: string; onBack: () => void };
  onEdit: (policy: PolicyRecord) => void;
  /** The policy could not be read: the caller says so and leaves. */
  onMissing: (message: string) => void;
  /** Something here changed what is pending (on/off, stage). */
  onChanged: () => void;
  onUnauthenticated: () => void;
}) {
  const detail = useAsync(() => policyApi.get(policyId), [policyId], {
    onUnauthenticated,
  });
  const evidence = useAsync(() => api.policyEvidence(), [], {
    onUnauthenticated,
  });
  const summary = useAsync(() => policySummary("7d"), [], {
    onUnauthenticated,
  });
  const dirGroups = useAsync(() => directoryGroups(), [], {
    onUnauthenticated,
  });
  const devGroups = useAsync(() => api.deviceGroups(), [], {
    onUnauthenticated,
  });
  const customs = useAsync(() => api.customDetectors(), [], {
    onUnauthenticated,
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [search, setSearch] = useSearchParams();
  const tabParam = search.get("tab") as Tab | null;
  const tab: Tab = tabParam && TABS.includes(tabParam) ? tabParam : "overview";
  const setTab = (next: string) => {
    const sp = new URLSearchParams(search);
    if (next === "overview") sp.delete("tab");
    else sp.set("tab", next);
    setSearch(sp, { replace: true });
  };

  const failed = detail.error && !detail.data;
  useEffect(() => {
    if (failed) onMissing(`Could not open the policy: ${detail.error}`);
    // Once per failure.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [failed]);

  const policy = detail.data;
  const stage =
    (evidence.data ?? []).find((e) => e.policy_id === policyId)?.stage ??
    "enforce";
  const state = useMemo(
    () => (policy ? stateFromDetail(policy) : undefined),
    [policy],
  );
  const names = useMemo(
    () =>
      new Map<string, string>([
        ...(dirGroups.data ?? []).map((g) => [g.id, g.name] as const),
        ...(devGroups.data ?? []).map((g) => [g.ID, g.Name] as const),
      ]),
    [dirGroups.data, devGroups.data],
  );

  if (!policy || !state || evidence.loading) {
    return failed ? null : (
      <BlockSkeleton rows={6} label="Loading the policy" />
    );
  }

  const who = whoSummary(state, names);
  const everyone = who === "Everyone on the devices it is published to";
  const sentence = policySentence(
    state,
    customs.data ?? [],
    stage,
    policy.Enabled,
  );
  const policyState = STATE_INFO[stateOf(stage, policy.Enabled)];
  const row = summary.data?.policies.find((r) => r.id === policyId);
  const deviceControl = !!policy.document.device_control;

  const toggle = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await policyApi.setEnabled(policyId, !policy.Enabled);
      detail.reload();
      evidence.reload();
      onChanged();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : `Could not ${policy.Enabled ? "disable" : "enable"} the policy`,
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-w-0 flex-col gap-5" data-slot="policy-detail">
      <div className="flex min-w-0 flex-col gap-1">
        <Link
          to="/policies"
          onClick={(e) => {
            e.preventDefault();
            back.onBack();
          }}
          className="inline-flex w-fit items-center gap-1.5 text-[13px] font-medium text-muted-foreground no-underline hover:text-link focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        >
          <ArrowLeft aria-hidden="true" className="size-3.5" />
          {back.label}
        </Link>
        <PageHeader
          title={
            <span data-crumb-child={policy.Name} className="break-words">
              {policy.Name}
            </span>
          }
          description={
            <span className="mt-1 flex flex-wrap items-center gap-1.5">
              <StatusChip
                tone={statusToneOf(policyState.tone)}
                title={policyState.short}
              >
                {policyState.label}
              </StatusChip>
              <StatusChip tone="neutral" variant="tint" title={who}>
                <Users aria-hidden="true" />
                {everyone ? "Everyone" : who}
              </StatusChip>
              <SeverityBadge severity={policy.Severity} />
              {row ? (
                <StatusChip tone="info" variant="tint">
                  {row.matches.toLocaleString()}{" "}
                  {row.matches === 1 ? "match" : "matches"} in {WINDOW_DAYS}{" "}
                  days
                </StatusChip>
              ) : null}
              {row?.last_changed_by ? (
                <span
                  className="text-xs text-foreground-secondary"
                  title={
                    row.last_changed_at ? fullTime(row.last_changed_at) : ""
                  }
                >
                  Changed{" "}
                  {row.last_changed_at
                    ? `${relativeTime(row.last_changed_at)} `
                    : ""}
                  by {row.last_changed_by}
                </span>
              ) : null}
            </span>
          }
          actions={
            <>
              <InfoTooltip
                text={
                  canEdit ? (policy.Enabled ? OFF_HINT : ON_HINT) : ROLE_HINT
                }
              >
                <span className="inline-flex">
                  <Button
                    type="button"
                    variant="outline"
                    disabled={!canEdit || busy}
                    onClick={() => void toggle()}
                  >
                    <Power aria-hidden="true" />
                    {policy.Enabled ? "Turn off" : "Turn on"}
                  </Button>
                </span>
              </InfoTooltip>
              <InfoTooltip
                text={
                  !canEdit
                    ? ROLE_HINT
                    : deviceControl
                      ? "A device-control rule is edited on Device control."
                      : "Opens the policy editor."
                }
              >
                <span className="inline-flex">
                  <Button
                    type="button"
                    disabled={!canEdit}
                    onClick={() => onEdit(policy)}
                  >
                    <Pencil aria-hidden="true" />
                    Edit
                  </Button>
                </span>
              </InfoTooltip>
            </>
          }
        />
      </div>

      {error ? <Notice>{error}</Notice> : null}

      <section
        aria-label="Policy summary"
        data-slot="policy-sentence"
        className={cn(CARD, "gap-1.5")}
      >
        <p className="m-0 text-[15px] leading-relaxed text-foreground">
          When someone sends{" "}
          <strong className="font-semibold text-primary">
            {sentence.data}
          </strong>{" "}
          to{" "}
          <strong className="font-semibold text-primary">
            {sentence.channels}
          </strong>
          ,{" "}
          <strong className="font-semibold text-primary">
            {sentence.outcome}
          </strong>
          .
        </p>
        {policy.description ? (
          <p className={NOTE}>{policy.description}</p>
        ) : null}
      </section>

      <WhereItStands
        policyId={policyId}
        name={policy.Name}
        severity={policy.Severity}
        document={policy.document}
        stage={stage}
        enabled={policy.Enabled}
        canChange={canEdit}
        onMoved={() => {
          detail.reload();
          evidence.reload();
          onChanged();
        }}
      />

      <PolicyTabs
        tab={tab}
        onTab={setTab}
        policy={policy}
        stage={stage}
        who={everyone ? "Everyone" : who}
        session={session}
        onUnauthenticated={onUnauthenticated}
      />
    </div>
  );
}

/** The four tabs. The week's replay is read once here, for Overview and
 *  Matches alike, so switching between them does not replay it again. */
function PolicyTabs({
  tab,
  onTab,
  policy,
  stage,
  who,
  session,
  onUnauthenticated,
}: {
  tab: Tab;
  onTab: (tab: string) => void;
  policy: PolicyRecord;
  stage: PolicyStage;
  who: string;
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  // The same replay the editor's "Simulate on last 7 days" and Where it
  // stands' "Preview last week" run: this policy's rule over the stored
  // events of the last week, with its channel and device breakdown.
  const replay = useAsync(
    () =>
      policyApi.simulate({
        name: policy.Name,
        severity: policy.Severity,
        document: policy.document,
        window_days: WINDOW_DAYS,
        policy_id: policy.ID,
      }),
    [policy.ID, policy.CurrentVersion],
    { onUnauthenticated },
  );
  const matched = replay.data?.matched;
  return (
    <PageTabs value={tab} onValueChange={onTab} className="min-w-0">
      <PageTabsList aria-label="Policy">
        {TABS.map((t) => (
          <PageTabsTrigger
            key={t}
            value={t}
            count={t === "matches" ? matched : undefined}
          >
            {TAB_LABELS[t]}
          </PageTabsTrigger>
        ))}
      </PageTabsList>
      <PageTabsContent value="overview" className="mt-5 min-w-0">
        <Overview
          policy={policy}
          replay={replay}
          session={session}
          onUnauthenticated={onUnauthenticated}
        />
      </PageTabsContent>
      <PageTabsContent value="matches" className="mt-5 min-w-0">
        <Matches replay={replay} />
      </PageTabsContent>
      <PageTabsContent value="settings" className="mt-5 min-w-0">
        <Settings
          policy={policy}
          stage={stage}
          who={who}
          onUnauthenticated={onUnauthenticated}
        />
      </PageTabsContent>
      <PageTabsContent value="history" className="mt-5 min-w-0">
        <History policy={policy} onUnauthenticated={onUnauthenticated} />
      </PageTabsContent>
    </PageTabs>
  );
}

interface Replay {
  data?: SimulationResult;
  error?: string;
  loading: boolean;
}

/* --- Overview ------------------------------------------------------------ */

function Overview({
  policy,
  replay,
  session,
  onUnauthenticated,
}: {
  policy: PolicyRecord;
  replay: Replay;
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  return (
    <div className="grid min-w-0 gap-4 lg:grid-cols-3">
      <ByChannel replay={replay} />
      <ByGroup replay={replay} onUnauthenticated={onUnauthenticated} />
      <Feedback
        policy={policy}
        session={session}
        onUnauthenticated={onUnauthenticated}
      />
    </div>
  );
}

/** One labelled bar: the label, a bar scaled to the largest, the count. */
function BarRow({
  label,
  count,
  max,
}: {
  label: ReactNode;
  count: number;
  max: number;
}) {
  const pct = max > 0 ? Math.max(2, Math.round((count / max) * 100)) : 0;
  return (
    <li className="grid grid-cols-[minmax(0,9rem)_minmax(0,1fr)_auto] items-center gap-3 text-[13px]">
      <span className="flex min-w-0 items-center gap-1.5 truncate text-foreground">
        {label}
      </span>
      <span
        aria-hidden="true"
        className="h-2 overflow-hidden rounded-full bg-muted"
      >
        <span
          className="block h-full rounded-full bg-primary"
          style={{ width: `${pct}%` }}
        />
      </span>
      <span className="text-right font-medium tabular-nums text-foreground">
        {count.toLocaleString()}
      </span>
    </li>
  );
}

function ByChannel({ replay }: { replay: Replay }) {
  const rows = Object.entries(replay.data?.by_channel ?? {})
    .filter(([, n]) => n > 0)
    .sort((a, b) => b[1] - a[1]);
  const max = rows[0]?.[1] ?? 0;
  return (
    <section className={CARD} aria-label="Matches by channel">
      <h3 className={CARD_TITLE}>Matches by channel · {WINDOW_DAYS} d</h3>
      {replay.loading && !replay.data ? (
        <BlockSkeleton rows={3} />
      ) : replay.error && !replay.data ? (
        <Notice>Could not replay the last week: {replay.error}</Notice>
      ) : rows.length === 0 ? (
        <p className={NOTE}>No matches in the last {WINDOW_DAYS} days.</p>
      ) : (
        <ul className="m-0 flex list-none flex-col gap-2.5 p-0">
          {rows.map(([channel, n]) => (
            <BarRow
              key={channel}
              max={max}
              count={n}
              label={
                <>
                  <ChannelIcon channel={channel} />
                  <span className="truncate">{channelLabel(channel)}</span>
                </>
              }
            />
          ))}
        </ul>
      )}
      <p className={cn(NOTE, "mt-auto")}>
        This version&apos;s rule replayed over the stored events of the last{" "}
        {WINDOW_DAYS} days.
      </p>
    </section>
  );
}

/** Matches per device group: the replay's per-device counts, each device
 *  put in the group it is in now. Left out when no matched device is in a
 *  group, or the device list cannot be read. */
function ByGroup({
  replay,
  onUnauthenticated,
}: {
  replay: Replay;
  onUnauthenticated: () => void;
}) {
  const devices = useAsync(() => api.devices(), [], { onUnauthenticated });
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  const matchedDevices = (replay.data?.devices ?? []).filter(
    (d) => d.matched > 0,
  );
  if (!devices.data || !groups.data || matchedDevices.length === 0) return null;
  const groupOf = new Map(devices.data.map((d) => [d.ID, d.DeviceGroupID]));
  const nameOf = new Map(groups.data.map((g) => [g.ID, g.Name]));
  const totals = new Map<string, number>();
  let grouped = false;
  for (const d of matchedDevices) {
    const gid = groupOf.get(d.device_id);
    const name = gid ? nameOf.get(gid) : undefined;
    if (name) grouped = true;
    const key = name ?? "In no device group";
    totals.set(key, (totals.get(key) ?? 0) + d.matched);
  }
  if (!grouped) return null;
  const rows = [...totals.entries()].sort((a, b) => b[1] - a[1]);
  const max = rows[0]?.[1] ?? 0;
  return (
    <section className={CARD} aria-label="Matches by group">
      <h3 className={CARD_TITLE}>By group</h3>
      <ul className="m-0 flex list-none flex-col gap-2.5 p-0">
        {rows.map(([name, n]) => (
          <BarRow
            key={name}
            max={max}
            count={n}
            label={<span className="truncate">{name}</span>}
          />
        ))}
      </ul>
      <p className={cn(NOTE, "mt-auto")}>
        By the device group each matched device is in now.
      </p>
    </section>
  );
}

/** What people did when the policy reached them, over the same week: the
 *  incident tuning report (closed as a false positive; warned and carried
 *  on; gave a reason) and the exception requests naming this policy. */
function Feedback({
  policy,
  session,
  onUnauthenticated,
}: {
  policy: PolicyRecord;
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const tuning = useAsync(() => inboxApi.tuning(WINDOW_DAYS), [], {
    onUnauthenticated,
  });
  // An auditor may not read the pending queue (Approvals.tsx); the decided
  // history is open to every role.
  const canSeeQueue = session.role !== "auditor";
  const requests = useAsync(
    async () => {
      const [pending, decided] = await Promise.all([
        canSeeQueue ? api.approvals() : Promise.resolve([]),
        api.decidedApprovals(),
      ]);
      return [...pending, ...decided];
    },
    [canSeeQueue],
    { onUnauthenticated },
  );
  if (tuning.loading || requests.loading) {
    return (
      <section className={CARD} aria-label="People's feedback">
        <h3 className={CARD_TITLE}>People&apos;s feedback</h3>
        <BlockSkeleton rows={3} />
      </section>
    );
  }

  const rows: { label: string; count: number; hint: string }[] = [];
  if (tuning.data) {
    const rate = tuning.data.policies.find((p) => p.policy_id === policy.ID);
    rows.push({
      label: "Closed as a false positive",
      count: rate?.false_positives ?? 0,
      hint: "Incidents from this policy an analyst closed as a false positive.",
    });
    const goal = goalOf(policy.document.action?.verdict);
    if (goal === "warn" || goal === "justify") {
      const w = tuning.data.warnings.find((x) => x.policy_id === policy.ID);
      if (goal === "warn")
        rows.push({
          label: "Carried on past the warning",
          count: w?.proceeded ?? 0,
          hint: "People who saw the warning and went ahead.",
        });
      rows.push({
        label: "Gave a reason and carried on",
        count: w?.justified ?? 0,
        hint: "People who wrote or picked a business reason, which is recorded.",
      });
      rows.push({
        label: "Cancelled",
        count: w?.cancelled ?? 0,
        hint: "People who stopped when the policy reached them.",
      });
    }
  }
  if (requests.data) {
    const since = Date.now() - WINDOW_DAYS * 24 * 3600 * 1000;
    const mine = requests.data.filter(
      (r) => r.policy_id === policy.ID && Date.parse(r.requested_at) >= since,
    );
    rows.push({
      label: "Asked for an exception",
      count: mine.filter((r) => r.kind === "exception").length,
      hint: "Exception requests that name this policy.",
    });
    const approvals = mine.filter((r) => r.kind !== "exception").length;
    if (approvals > 0)
      rows.push({
        label: "Asked an approver",
        count: approvals,
        hint: "Requests for an approver to let one transfer through.",
      });
  }
  if (rows.length === 0) return null;
  return (
    <section className={CARD} aria-label="People's feedback">
      <h3 className={CARD_TITLE}>People&apos;s feedback</h3>
      <dl className="m-0 flex flex-col">
        {rows.map((r) => (
          <div
            key={r.label}
            className="flex items-baseline justify-between gap-3 border-b border-border py-2 text-[13px] last:border-b-0"
            title={r.hint}
          >
            <dt className="flex items-center gap-1.5 text-foreground-secondary">
              <MessageSquareWarning
                aria-hidden="true"
                className="size-3.5 shrink-0 text-primary"
              />
              {r.label}
            </dt>
            <dd className="m-0 font-semibold tabular-nums text-foreground">
              {r.count.toLocaleString()}
            </dd>
          </div>
        ))}
      </dl>
      <p className={cn(NOTE, "mt-auto")}>Over the last {WINDOW_DAYS} days.</p>
    </section>
  );
}

/* --- Matches ------------------------------------------------------------- */

const TH =
  "h-9 px-3 text-left text-xs font-semibold whitespace-nowrap text-foreground-secondary";
const TD = "px-3 py-2.5 align-middle text-[13px]";

function eventHref(eventId: string): string {
  return `/events?open=${encodeURIComponent(eventId)}`;
}

function Matches({ replay }: { replay: Replay }) {
  const navigate = useNavigate();
  if (replay.loading && !replay.data)
    return <BlockSkeleton rows={5} label="Loading matches" />;
  if (replay.error && !replay.data)
    return <Notice>Could not replay the last week: {replay.error}</Notice>;
  const samples = replay.data?.samples ?? [];
  const matched = replay.data?.matched ?? 0;
  return (
    <section className={cn(CARD, "p-0")} aria-label="Matches">
      {samples.length === 0 ? (
        <p className={cn(NOTE, "p-4")}>
          No matches in the last {WINDOW_DAYS} days.
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse">
            <thead>
              <tr className="border-b border-border">
                <th className={TH}>When</th>
                <th className={TH}>Person</th>
                <th className={TH}>Channel</th>
                <th className={TH}>What the device did</th>
              </tr>
            </thead>
            <tbody>
              {samples.map((s) => (
                <tr
                  key={s.event_id}
                  className="cursor-pointer border-b border-border last:border-b-0 hover:bg-muted/40"
                  onClick={(e) => {
                    if ((e.target as HTMLElement).closest("a")) return;
                    navigate(eventHref(s.event_id));
                  }}
                >
                  <td className={TD}>
                    <Link
                      to={eventHref(s.event_id)}
                      title={fullTime(s.occurred_at)}
                      className="whitespace-nowrap text-foreground hover:text-link"
                    >
                      {relativeTime(s.occurred_at)}
                    </Link>
                  </td>
                  <td className={cn(TD, "max-w-[18rem] truncate")}>
                    {s.user || (
                      <span className="text-foreground-secondary">
                        Not reported
                      </span>
                    )}
                  </td>
                  <td className={TD}>
                    <ChannelChip channel={s.channel} />
                  </td>
                  <td className={TD}>
                    <StatusChip
                      tone={
                        s.actual === "block" || s.actual === "quarantine"
                          ? "danger"
                          : s.actual === "warn" ||
                              s.actual === "justify" ||
                              s.actual === "approve"
                            ? "warning"
                            : "neutral"
                      }
                      variant="tint"
                    >
                      {humanize(s.actual)}
                    </StatusChip>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className={cn(NOTE, "border-t border-border px-4 py-3")}>
        Every row links to its event and the full activity record.
        {matched > samples.length
          ? ` The ${samples.length} most recent of ${matched.toLocaleString()} matches.`
          : ""}
      </p>
    </section>
  );
}

/* --- Settings ------------------------------------------------------------ */

function Settings({
  policy,
  stage,
  who,
  onUnauthenticated,
}: {
  policy: PolicyRecord;
  stage: PolicyStage;
  who: string;
  onUnauthenticated: () => void;
}) {
  const analysis = useAsync(() => contextApi.analysis(), [], {
    onUnauthenticated,
  });
  const goal = goalOf(policy.document.action?.verdict);
  const schedule = analysis.data?.schedules?.[policy.ID];
  const rows: [string, ReactNode][] = [
    ["Enabled", policy.Enabled ? "On" : "Off: not in the next bundle"],
    ["Goal", `${GOAL_INFO[goal].label}. ${GOAL_INFO[goal].short}`],
    ["State", STATE_INFO[stateOf(stage, policy.Enabled)].label],
    ["Applies to", who],
    [
      "Evaluation order",
      `${policy.EvalOrder} (lower numbers are evaluated first)`,
    ],
    ["Severity", <SeverityBadge key="sev" severity={policy.Severity} />],
  ];
  if (analysis.data) {
    rows.push([
      "Schedule",
      schedule ? (
        <span className="inline-flex items-center gap-1.5">
          <CalendarClock aria-hidden="true" className="size-3.5" />
          {SCHEDULE_STATE_LABEL[schedule.state]}
          {schedule.active_from
            ? ` · from ${fullTime(schedule.active_from)}`
            : ""}
          {schedule.active_until
            ? ` · until ${fullTime(schedule.active_until)}`
            : ""}
        </span>
      ) : (
        "Always active"
      ),
    ]);
  }
  rows.push(["Version", `v${policy.CurrentVersion}`]);
  rows.push([
    "Rule",
    <details key="rule" className="rule-json">
      <summary>View as JSON</summary>
      <pre>{JSON.stringify(policy.document, null, 2)}</pre>
    </details>,
  ]);
  return (
    <section className={CARD} aria-label="Settings">
      <dl className="m-0 flex flex-col">
        {rows.map(([label, value]) => (
          <div
            key={label}
            className="grid gap-1 border-b border-border py-2.5 text-[13px] last:border-b-0 sm:grid-cols-[11rem_minmax(0,1fr)] sm:gap-4"
          >
            <dt className="text-foreground-secondary">{label}</dt>
            <dd className="m-0 min-w-0 break-words text-foreground">{value}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

/* --- History ------------------------------------------------------------- */

function History({
  policy,
  onUnauthenticated,
}: {
  policy: PolicyRecord;
  onUnauthenticated: () => void;
}) {
  const versions = useAsync(
    () => policyApi.versions(policy.ID),
    [policy.ID, policy.CurrentVersion],
    { onUnauthenticated },
  );
  if (versions.loading && !versions.data)
    return <BlockSkeleton rows={4} label="Loading versions" />;
  if (versions.error && !versions.data)
    return <Notice>{versions.error}</Notice>;
  const rows = versions.data ?? [];
  return (
    <section className={cn(CARD, "p-0")} aria-label="History">
      {rows.length === 0 ? (
        <p className={cn(NOTE, "p-4")}>
          No versions saved yet: this policy was created but never saved with a
          rule.
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse">
            <thead>
              <tr className="border-b border-border">
                <th className={TH}>Version</th>
                <th className={TH}>Change</th>
                <th className={TH}>Who</th>
                <th className={TH}>When</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((v, i) => {
                const previous = rows[i + 1];
                const changes = previous
                  ? diffPolicyDocuments(previous.document, v.document)
                  : [];
                const fields = [...new Set(changes.map((c) => c.field))];
                const change = !previous
                  ? "Created"
                  : fields.length === 0
                    ? `Same rule as v${previous.version}`
                    : fields.length > 3
                      ? `${fields.slice(0, 3).join(", ")} and ${fields.length - 3} more`
                      : fields.join(", ");
                return (
                  <tr
                    key={v.version}
                    className="border-b border-border last:border-b-0"
                  >
                    <td className={TD}>
                      <span className="inline-flex items-center gap-2">
                        <strong className="font-semibold">v{v.version}</strong>
                        {v.version === policy.CurrentVersion ? (
                          <StatusChip tone="info">Current</StatusChip>
                        ) : null}
                        {v.discarded ? (
                          <StatusChip tone="neutral">
                            Discarded draft
                          </StatusChip>
                        ) : null}
                      </span>
                    </td>
                    <td className={cn(TD, "min-w-[14rem]")}>{change}</td>
                    <td className={TD}>
                      {v.created_by_email ?? (
                        <span className="text-foreground-secondary">
                          No longer in this workspace
                        </span>
                      )}
                    </td>
                    <td
                      className={cn(TD, "whitespace-nowrap")}
                      title={fullTime(v.created_at)}
                    >
                      {relativeTime(v.created_at)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <p className={cn(NOTE, "border-t border-border px-4 py-3")}>
        <ScrollText
          aria-hidden="true"
          className="mr-1.5 inline size-3.5 align-[-2px]"
        />
        Compare any two versions, or restore one, from the{" "}
        <Link to="/releases" className="text-link hover:underline">
          release history
        </Link>
        .
      </p>
    </section>
  );
}
